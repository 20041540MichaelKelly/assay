package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
	"github.com/20041540MichaelKelly/assay/internal/report"
)

// ghEvent is the part of the GitHub event file that Assay reads.
type ghEvent struct {
	Before     string `json:"before"`
	After      string `json:"after"`
	Ref        string `json:"ref"`
	Deleted    bool   `json:"deleted"`
	Repository struct {
		DefaultBranch string `json:"default_branch"`
	} `json:"repository"`
	PullRequest *struct {
		Base struct {
			SHA string `json:"sha"`
			Ref string `json:"ref"`
		} `json:"base"`
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
	} `json:"pull_request"`
}

// cmdCI grades the event that started the GitHub Action and writes the results
// for the job log, the step summary, the step outputs and SARIF.
func cmdCI(args []string, env func(string) string, stdout, stderr io.Writer, dir string) int {
	o := options{format: "terminal"}
	var sarif string
	fl := newFlagSet("ci")
	passFlags(fl, &o)
	fl.StringVar(&sarif, "sarif", "", "also write a SARIF report to this file")
	pos, code := parseFlags(fl, args, stdout, stderr)
	if code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return failf(stderr, "ci takes no arguments, but got %q; see assay help", pos[0])
	}
	if err := checkOptions(&o); err != nil {
		return failf(stderr, "%v", err)
	}

	event := env("GITHUB_EVENT_NAME")
	switch event {
	case "push", "pull_request", "pull_request_target", "workflow_dispatch", "schedule":
	default:
		return failf(stderr, "the event %q is not supported; Assay runs on push, pull_request, workflow_dispatch and schedule", show(event))
	}
	ws := env("GITHUB_WORKSPACE")
	if ws == "" {
		ws = dir
	}
	path := env("GITHUB_EVENT_PATH")
	if path == "" {
		return failf(stderr, "GITHUB_EVENT_PATH is not set, so the event cannot be read")
	}
	raw, err := os.ReadFile(resolve(dir, path))
	if err != nil {
		return failf(stderr, "cannot read the event file: %v", err)
	}
	var ev ghEvent
	if err := json.Unmarshal(raw, &ev); err != nil {
		return failf(stderr, "the event file is not valid JSON: %v", err)
	}

	now := time.Now()
	repo := gitx.Repo{Dir: ws}
	var res finding.Result
	head := ""
	switch event {
	case "push":
		if ev.Deleted {
			fmt.Fprintf(stdout, "The push deletes %s, so there is nothing to grade.\n", show(ev.Ref))
			return exitPass
		}
		base := ev.Before
		if zeroSHA(base) {
			base = ""
		}
		toMain := ev.Repository.DefaultBranch != "" && ev.Ref == "refs/heads/"+ev.Repository.DefaultBranch
		res, err = engine.GradePush(repo, engine.Push{Base: base, Head: ev.After, Main: ev.Repository.DefaultBranch, ToMain: toMain, Pass: o.pass, Now: now})
		head = ev.After
	case "pull_request", "pull_request_target":
		if ev.PullRequest == nil {
			return failf(stderr, "the event has no pull_request, so there is nothing to compare")
		}
		pr := ev.PullRequest
		res, err = engine.GradePush(repo, engine.Push{Base: pr.Base.SHA, Head: pr.Head.SHA, Main: pr.Base.Ref, ToMain: false, Pass: o.pass, Now: now})
		head = pr.Head.SHA
	default:
		res, err = engine.GradeFolder(ws, o.pass, now)
	}
	if err != nil {
		return failf(stderr, "%v", err)
	}

	if head != "" {
		if err := engine.Suggest(repo, head, &res); err != nil { // the grade stands without them
			fmt.Fprintf(stderr, "assay: could not look for repairs: %v\n", err)
		}
	}

	// Every output is written, whatever the grade; the first write error is
	// reported and makes the exit code 2.
	var werr error
	keep := func(err error) {
		if err != nil && werr == nil {
			werr = err
		}
	}
	keep(report.Terminal(stdout, res, false))
	keep(report.Annotations(stdout, res))
	if p := env("GITHUB_STEP_SUMMARY"); p != "" {
		var md bytes.Buffer
		if err := report.Markdown(&md, res); err != nil {
			keep(err)
		} else {
			keep(appendFile(resolve(dir, p), md.Bytes()))
		}
	}
	if p := env("GITHUB_OUTPUT"); p != "" {
		keep(appendFile(resolve(dir, p), fmt.Appendf(nil, "grade=%s\nscore=%d\npass=%t\n", res.Grade, res.Score, res.Pass)))
	}
	if sarif != "" {
		var buf bytes.Buffer
		if err := report.SARIF(&buf, res); err != nil {
			keep(err)
		} else {
			keep(saveReport(resolve(dir, sarif), buf.Bytes()))
		}
	}
	if werr != nil {
		return failf(stderr, "cannot write the results: %v", werr)
	}
	return verdict(res.Pass, o.reportOnly)
}

// appendFile adds data to the end of a file, creating it when missing.
func appendFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
