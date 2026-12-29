package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
	"github.com/20041540MichaelKelly/assay/internal/report"
)

// cmdFix repairs what it can. Without --write it only shows what it would do.
func cmdFix(args []string, env func(string) string, stdout, stderr io.Writer, dir string) int {
	o := options{format: "terminal"}
	var write, push bool
	var rule, test string
	fl := newFlagSet("fix")
	fl.BoolVar(&write, "write", false, "change the files")
	fl.BoolVar(&push, "push", false, "repair only what the commits not yet on the remote added")
	fl.StringVar(&rule, "rule", "", "repair only this rule, such as T201")
	fl.StringVar(&test, "test", "", "command that has to pass after each repair, such as \"npm test\"; needs --write")
	fl.StringVar(&o.format, "format", "terminal", "terminal, json or patch")
	fl.StringVar(&o.out, "out", "", "write the report to this file instead of stdout")
	fl.BoolVar(&o.noColor, "no-color", false, "never colour the terminal report")
	pos, code := parseFlags(fl, args, stdout, stderr)
	if code >= 0 {
		return code
	}
	if o.format != "terminal" && o.format != "json" && o.format != "patch" {
		return failf(stderr, "the format must be terminal, json or patch, not %q", o.format)
	}
	if test != "" && !write {
		return failf(stderr, "--test runs on the changed files, so it needs --write")
	}
	folder, err := folderArg(pos, dir)
	if err != nil {
		return failf(stderr, "%v", err)
	}
	rule = strings.ToUpper(rule)
	var added map[string]bool
	if push {
		if added, err = addedByPush(folder); err != nil {
			return failf(stderr, "%v", err)
		}
	}
	only := func(f finding.Finding) bool {
		return (rule == "" || f.RuleID == rule) && (added == nil || added[f.RuleID+"\x00"+f.Path+"\x00"+f.LineText()])
	}

	root, err := os.OpenRoot(folder)
	if err != nil {
		return failf(stderr, "%v", err)
	}
	defer root.Close()
	var keep func(string, []byte) bool
	refused := 0
	if test != "" {
		fmt.Fprintf(stderr, "assay: running %q before any change\n", test)
		if msg, err := runTest(folder, test); err != nil {
			return failf(stderr, "%q fails before any change, so it cannot judge the repairs: %v\n%s", test, err, msg)
		}
		keep = func(p string, src []byte) bool {
			old, err := readIn(root, p)
			if err != nil || writeIn(root, p, src) != nil {
				return false
			}
			if _, err := runTest(folder, test); err != nil {
				refused++
				if err := writeIn(root, p, old); err != nil {
					fmt.Fprintf(stderr, "assay: %s could not be put back: %v\n", show(p), err)
				}
				return false
			}
			return true
		}
	}
	res, err := engine.FixFolder(folder, time.Now(), only, keep)
	if err != nil {
		return failf(stderr, "%v", err)
	}
	if write {
		for p, src := range res.Files {
			if err := writeIn(root, p, src); err != nil {
				return failf(stderr, "cannot change %s: %v", show(p), err)
			}
		}
	}
	var buf bytes.Buffer
	switch o.format {
	case "json":
		err = report.RepairsJSON(&buf, res, write)
	case "patch":
		buf.WriteString(res.Patch())
	default:
		err = report.Repairs(&buf, res, write, useColor(stdout, env, &o))
		if refused > 0 {
			fmt.Fprintf(&buf, "%s made %q fail and was put back.\n", plural(refused, "repair"), show(test))
		}
	}
	if err != nil {
		return failf(stderr, "cannot build the report: %v", err)
	}
	if o.out != "" {
		if err := saveReport(resolve(dir, o.out), buf.Bytes()); err != nil {
			return failf(stderr, "cannot write the report: %v", err)
		}
	} else if _, err := stdout.Write(buf.Bytes()); err != nil {
		return failf(stderr, "cannot write the report: %v", err)
	}
	return exitPass
}

// addedByPush lists the problems that the commits not yet on the remote added.
func addedByPush(folder string) (map[string]bool, error) {
	if err := openRepo(folder); err != nil {
		return nil, err
	}
	repo := gitx.Repo{Dir: folder}
	head, err := repo.Commit("HEAD")
	if err != nil {
		return nil, err
	}
	base := ""
	if up, err := repo.Commit("@{upstream}"); err == nil {
		base = up
	}
	r, err := engine.GradePush(repo, engine.Push{Base: base, Head: head, Now: time.Now()})
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, f := range r.Findings {
		out[f.RuleID+"\x00"+f.Path+"\x00"+f.LineText()] = true
	}
	return out, nil
}

func readIn(root *os.Root, p string) ([]byte, error) {
	f, err := root.Open(filepath.FromSlash(p))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// writeIn changes a file that is already there. It keeps its rights, and never
// follows a link out of the folder.
func writeIn(root *os.Root, p string, b []byte) error {
	name := filepath.FromSlash(p)
	if st, err := root.Lstat(name); err != nil {
		return err
	} else if !st.Mode().IsRegular() {
		return errors.New("not a plain file")
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// runTest runs a command the way a person would type it, and returns the end of
// what it said.
func runTest(dir, command string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, "sh", "-c", command)
	if runtime.GOOS == "windows" {
		c = exec.CommandContext(ctx, "cmd", "/c", command)
	}
	c.Dir = dir
	out, err := c.CombinedOutput()
	if len(out) > 2000 {
		out = out[len(out)-2000:]
	}
	return string(out), err
}
