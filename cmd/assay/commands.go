package main

import (
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
)

// cmdDiff grades the commits that are not yet on the remote.
func cmdDiff(args []string, env func(string) string, stdout, stderr io.Writer, dir string) int {
	o := options{format: "terminal"}
	var base, head, main string
	fl := newFlagSet("diff")
	fl.StringVar(&base, "base", "", "commit the push is compared with; defaults to the upstream branch")
	fl.StringVar(&head, "head", "HEAD", "commit to grade")
	fl.StringVar(&main, "main", "", "name of the main branch")
	passFlags(fl, &o)
	formatFlags(fl, &o)
	pos, code := parseFlags(fl, args, stdout, stderr)
	if code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return failf(stderr, "diff takes no folder, but got %q; see assay help", pos[0])
	}
	if err := checkOptions(&o); err != nil {
		return failf(stderr, "%v", err)
	}
	if err := openRepo(dir); err != nil {
		return failf(stderr, "%v", err)
	}
	repo := gitx.Repo{Dir: dir}
	headSHA, err := repo.Commit(head)
	if err != nil {
		return failf(stderr, "%v", err)
	}
	exact := base != ""
	if base == "" {
		if up, err := repo.Commit("@{upstream}"); err == nil {
			base = up
		}
	} else if base, err = repo.Commit(base); err != nil {
		return failf(stderr, "%v", err)
	}
	res, err := engine.GradePush(repo, engine.Push{Base: base, Head: headSHA, Main: main, Exact: exact, Pass: o.pass, Now: time.Now()})
	if err != nil {
		return failf(stderr, "%v", err)
	}
	if err := engine.Suggest(repo, headSHA, &res); err != nil {
		return failf(stderr, "%v", err)
	}
	return emit(res, &o, env, stdout, stderr, dir)
}

// cmdScan grades every file in a folder as it is on disk.
func cmdScan(args []string, env func(string) string, stdout, stderr io.Writer, dir string) int {
	o := options{format: "terminal"}
	fl := newFlagSet("scan")
	passFlags(fl, &o)
	formatFlags(fl, &o)
	pos, code := parseFlags(fl, args, stdout, stderr)
	if code >= 0 {
		return code
	}
	if err := checkOptions(&o); err != nil {
		return failf(stderr, "%v", err)
	}
	folder, err := folderArg(pos, dir)
	if err != nil {
		return failf(stderr, "%v", err)
	}
	res, err := engine.GradeFolder(folder, o.pass, time.Now())
	if err != nil {
		return failf(stderr, "%v", err)
	}
	return emit(res, &o, env, stdout, stderr, dir)
}

// cmdBaseline records the problems found in a folder now, so that only new
// ones are reported later.
func cmdBaseline(args []string, stdout, stderr io.Writer, dir string) int {
	fl := newFlagSet("baseline")
	pos, code := parseFlags(fl, args, stdout, stderr)
	if code >= 0 {
		return code
	}
	folder, err := folderArg(pos, dir)
	if err != nil {
		return failf(stderr, "%v", err)
	}
	b, err := engine.MakeBaseline(folder)
	if err != nil {
		return failf(stderr, "%v", err)
	}
	path := filepath.Join(folder, engine.BaselineFile)
	if err := saveReport(path, b.Bytes()); err != nil {
		return failf(stderr, "cannot write the baseline: %v", err)
	}
	fmt.Fprintf(stdout, "Wrote %s with %s. Secrets are never included in a baseline.\n", path, plural(len(b.Entries), "problem"))
	return exitPass
}
