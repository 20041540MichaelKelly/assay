package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
	"github.com/20041540MichaelKelly/assay/internal/report"
)

// cmdHistory grades the commits of the past one by one, and shows when each
// problem came in and how long it stayed.
func cmdHistory(args []string, env func(string) string, stdout, stderr io.Writer, dir string) int {
	o := options{format: "terminal"}
	max, head := 300, "HEAD"
	fl := newFlagSet("history")
	fl.IntVar(&max, "max", 300, "how many commits to look at, from the newest back")
	fl.StringVar(&head, "head", "HEAD", "commit to end at")
	fl.StringVar(&o.format, "format", "terminal", "terminal, html or json")
	fl.StringVar(&o.out, "out", "", "write the report to this file instead of stdout")
	fl.BoolVar(&o.noColor, "no-color", false, "never colour the terminal report")
	pos, code := parseFlags(fl, args, stdout, stderr)
	if code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return failf(stderr, "history takes no folder, but got %q; see assay help", pos[0])
	}
	if o.format != "terminal" && o.format != "html" && o.format != "json" {
		return failf(stderr, "the format must be terminal, html or json, not %q", o.format)
	}
	if max < 1 {
		return failf(stderr, "--max must be at least 1")
	}
	if err := openRepo(dir); err != nil {
		return failf(stderr, "%v", err)
	}
	repo := gitx.Repo{Dir: dir}
	sha, err := repo.Commit(head)
	if err != nil {
		return failf(stderr, "%v", err)
	}
	var step func(int, int)
	if f, ok := stderr.(*os.File); ok {
		if st, err := f.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
			step = func(i, n int) {
				fmt.Fprintf(f, "\r%d of %d commits", i, n)
				if i == n {
					fmt.Fprint(f, "\r\x1b[K")
				}
			}
		}
	}
	t, err := engine.Replay(repo, sha, max, step)
	if err != nil {
		return failf(stderr, "%v", err)
	}
	if len(t.Points) == 0 {
		return failf(stderr, "none of the commits could be read")
	}
	if t.Failed > 0 {
		fmt.Fprintf(stderr, "assay: %s could not be read and were left out\n", plural(t.Failed, "commit"))
	}
	name := filepath.Base(dir)
	if top, err := gitx.Top(dir); err == nil {
		name = filepath.Base(top)
	}
	var buf bytes.Buffer
	switch o.format {
	case "html":
		err = report.HistoryHTML(&buf, t, name, time.Now())
	case "json":
		err = report.HistoryJSON(&buf, t, name, time.Now())
	default:
		err = report.History(&buf, t, name, time.Now(), useColor(stdout, env, &o))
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
