// Command assay grades what a push adds, or a whole folder, for security
// problems. main only calls run, so that tests can drive the program directly.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
	"github.com/20041540MichaelKelly/assay/internal/report"
)

const (
	exitPass  = 0 // passed, or nothing to grade
	exitBelow = 1 // graded below the pass mark
	exitError = 2 // could not run
)

const usageText = `assay grades what a push adds, or a whole folder, for security problems: A to F.

Usage:
  assay diff [--base REF] [--head REF] [--main BRANCH] [flags]
        grade the commits not yet on the remote
  assay scan [FOLDER] [flags]
        grade every file as it is on disk
  assay fix [FOLDER] [--write] [--push] [--rule ID] [--test COMMAND]
        repair what can be repaired; without --write it only shows how
  assay history [--max N] [--format terminal|html|json] [--out FILE]
        grade the last commits one by one: when each problem came in, and
        how long it stayed
  assay baseline [FOLDER]
        write .assay-baseline.json with the problems found now
  assay push --remote NAME
        used by the pre-push hook; reads git's lines from stdin
  assay ci
        used by the GitHub Action
  assay hook install | uninstall
        add or remove the pre-push hook
  assay rules
        list every rule
  assay version
  assay help

Flags for diff, scan and ci:
  --pass A|B|C|D    lowest grade that passes; can only raise the bar
  --report-only     exit 0 even when the grade is below the pass mark
Flags for diff and scan:
  --format terminal|json|sarif|markdown
  --out FILE        write the report to FILE instead of stdout
  --no-color
Flags for fix:
  --write           change the files
  --push            only what the commits not yet on the remote added
  --rule ID         only this rule, such as T201
  --test COMMAND    keep a repair only if this still passes, such as "npm test"
  --format terminal|json|patch
Flags for ci:
  --sarif FILE      also write a SARIF report to FILE

Exit codes: 0 passed, 1 below the pass mark, 2 could not run.
`

func main() {
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "assay: %v\n", err)
		os.Exit(exitError)
	}
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr, wd))
}

// run does the whole job and returns the exit code: 0 passed, 1 below the
// pass mark, 2 could not run.
func run(args []string, env func(string) string, stdin io.Reader, stdout, stderr io.Writer, dir string) int {
	if env == nil {
		env = func(string) string { return "" }
	}
	if dir == "" {
		dir = "."
	}
	if len(args) == 0 {
		fmt.Fprint(stdout, usageText)
		return exitPass
	}
	name, rest := args[0], args[1:]
	switch name {
	case "help", "--help", "-h":
		if len(rest) > 0 {
			return failf(stderr, "%s takes no other arguments; see assay help", name)
		}
		fmt.Fprint(stdout, usageText)
		return exitPass
	case "version":
		if len(rest) > 0 {
			return failf(stderr, "version takes no arguments; see assay help")
		}
		fmt.Fprintf(stdout, "assay %s\n", engine.Version)
		return exitPass
	case "rules":
		if len(rest) > 0 {
			return failf(stderr, "rules takes no arguments; see assay help")
		}
		if err := listRules(stdout); err != nil {
			return failf(stderr, "cannot write the list: %v", err)
		}
		return exitPass
	case "diff":
		return cmdDiff(rest, env, stdout, stderr, dir)
	case "scan":
		return cmdScan(rest, env, stdout, stderr, dir)
	case "fix":
		return cmdFix(rest, env, stdout, stderr, dir)
	case "history":
		return cmdHistory(rest, env, stdout, stderr, dir)
	case "baseline":
		return cmdBaseline(rest, stdout, stderr, dir)
	case "push":
		return cmdPush(rest, env, stdin, stdout, stderr, dir)
	case "hook":
		return cmdHook(rest, env, stdout, stderr, dir)
	case "ci":
		return cmdCI(rest, env, stdout, stderr, dir)
	}
	return failf(stderr, "unknown command %q; see assay help", name)
}

// failf reports a run that could not finish. Every such error is exit 2.
func failf(stderr io.Writer, format string, a ...any) int {
	fmt.Fprintf(stderr, "assay: "+format+"\n", a...)
	return exitError
}

// options are the flags shared by the commands that print a report.
type options struct {
	pass       string
	reportOnly bool
	format     string
	out        string
	noColor    bool
}

func newFlagSet(name string) *flag.FlagSet {
	fl := flag.NewFlagSet(name, flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	return fl
}

func passFlags(fl *flag.FlagSet, o *options) {
	fl.StringVar(&o.pass, "pass", "", "lowest grade that passes: A, B, C or D")
	fl.BoolVar(&o.reportOnly, "report-only", false, "exit 0 even when the grade is below the pass mark")
}

func formatFlags(fl *flag.FlagSet, o *options) {
	fl.StringVar(&o.format, "format", "terminal", "report format: terminal, json, sarif or markdown")
	fl.StringVar(&o.out, "out", "", "write the report to this file instead of stdout")
	fl.BoolVar(&o.noColor, "no-color", false, "never colour the terminal report")
}

// parseFlags reads flags and arguments in any order. It returns the arguments
// that are not flags, or a code to exit with when parsing ended the run.
func parseFlags(fl *flag.FlagSet, args []string, stdout, stderr io.Writer) (pos []string, code int) {
	rest := args
	for {
		if err := fl.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fl.SetOutput(stdout)
				fmt.Fprintf(stdout, "Usage of assay %s:\n", fl.Name())
				fl.PrintDefaults()
				return nil, exitPass
			}
			return nil, failf(stderr, "%s: %v; see assay help", fl.Name(), err)
		}
		rest = fl.Args()
		if len(rest) == 0 {
			return pos, -1
		}
		pos = append(pos, rest[0])
		rest = rest[1:]
	}
}

// checkOptions validates the flag values and normalises the pass mark.
func checkOptions(o *options) error {
	if o.pass != "" {
		p := strings.ToUpper(o.pass)
		if len(p) != 1 || p < "A" || p > "D" {
			return fmt.Errorf("the pass mark must be A, B, C or D, not %q", o.pass)
		}
		o.pass = p
	}
	switch o.format {
	case "terminal", "json", "sarif", "markdown":
		return nil
	}
	return fmt.Errorf("the format must be terminal, json, sarif or markdown, not %q", o.format)
}

// openRepo checks that dir is inside a git repository.
func openRepo(dir string) error {
	if _, err := gitx.Top(dir); err != nil {
		return fmt.Errorf("%s is not inside a git repository", dir)
	}
	return nil
}

// resolve makes a relative path relative to the working folder.
func resolve(dir, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

// folderArg returns the folder to grade: the argument, else the repo root,
// else the working folder.
func folderArg(pos []string, dir string) (string, error) {
	if len(pos) > 1 {
		return "", fmt.Errorf("only one folder can be given, not %q", pos[1])
	}
	if len(pos) == 0 {
		if top, err := gitx.Top(dir); err == nil && top != "" {
			return top, nil
		}
		return dir, nil
	}
	p := resolve(dir, pos[0])
	st, err := os.Stat(p)
	if err != nil {
		return "", fmt.Errorf("cannot read the folder %s: %v", pos[0], err)
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%s is not a folder", pos[0])
	}
	return p, nil
}

// useColor says whether the report may use colour: only on a terminal, with
// the terminal format, no --out, no --no-color and NO_COLOR empty.
func useColor(w io.Writer, env func(string) string, o *options) bool {
	if o.format != "terminal" || o.out != "" || o.noColor || env("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// render writes a result in the chosen format.
func render(w io.Writer, res finding.Result, format string, color bool) error {
	switch format {
	case "json":
		return report.JSON(w, res)
	case "sarif":
		return report.SARIF(w, res)
	case "markdown":
		return report.Markdown(w, res)
	}
	return report.Terminal(w, res, color)
}

// emit writes the report, then decides the exit code. The report is written
// first, whatever the grade.
func emit(res finding.Result, o *options, env func(string) string, stdout, stderr io.Writer, dir string) int {
	var buf bytes.Buffer
	if err := render(&buf, res, o.format, useColor(stdout, env, o)); err != nil {
		return failf(stderr, "cannot build the report: %v", err)
	}
	if o.out != "" {
		if err := saveReport(resolve(dir, o.out), buf.Bytes()); err != nil {
			return failf(stderr, "cannot write the report: %v", err)
		}
	} else if _, err := stdout.Write(buf.Bytes()); err != nil {
		return failf(stderr, "cannot write the report: %v", err)
	}
	return verdict(res.Pass, o.reportOnly)
}

func verdict(pass, reportOnly bool) int {
	if pass || reportOnly {
		return exitPass
	}
	return exitBelow
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// show makes text from outside safe to print on one line.
func show(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

// saveReport writes a report. It will not write through a link: a push could
// carry one named like the report, pointing at a file of the machine it runs on.
func saveReport(path string, b []byte) error {
	if st, err := os.Lstat(path); err == nil && !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a plain file, so nothing was written to it", path)
	}
	return os.WriteFile(path, b, 0o644)
}
