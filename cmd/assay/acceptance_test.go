package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	hClean = "export const add = (a, b) => a + b;\n"
	hTLS   = "const a = new https.Agent({ rejectUnauthorized: false });\n"
	zero   = "0000000000000000000000000000000000000000"
)

type hw struct {
	t   *testing.T
	dir string
	env map[string]string
}

func hWorld(t *testing.T) *hw {
	root := t.TempDir()
	w := &hw{t, filepath.Join(root, "work"), map[string]string{}}
	os.Mkdir(w.dir, 0o755)
	w.git("init", "-q", "-b", "main")
	w.git("init", "-q", "--bare", "-b", "main", "../remote.git")
	w.git("remote", "add", "origin", "../remote.git")
	w.write("a.js", hClean)
	w.commit()
	w.git("push", "-q", "-u", "origin", "main")
	return w
}
func (w *hw) try(args ...string) (string, error) {
	c := exec.Command("git", args...)
	c.Dir = w.dir
	c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@a", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@a", "GIT_CONFIG_GLOBAL=/dev/null")
	if p := w.env["PATH"]; p != "" {
		c.Env = append(c.Env, "PATH="+p)
	}
	b, err := c.CombinedOutput()
	return strings.TrimSpace(string(b)), err
}
func (w *hw) git(args ...string) string {
	w.t.Helper()
	s, err := w.try(args...)
	if err != nil {
		w.t.Fatalf("git %v: %v %s", args, err, s)
	}
	return s
}
func (w *hw) write(n, c string) {
	os.MkdirAll(filepath.Dir(filepath.Join(w.dir, n)), 0o755)
	os.WriteFile(filepath.Join(w.dir, n), []byte(c), 0o644)
}
func (w *hw) commit() string {
	w.git("add", "-A")
	w.git("commit", "-q", "--allow-empty", "-m", "x")
	return w.git("rev-parse", "HEAD")
}
func (w *hw) run(stdin string, args ...string) (int, string, string) {
	var o, e bytes.Buffer
	c := run(args, func(k string) string { return w.env[k] }, strings.NewReader(stdin), &o, &e, w.dir)
	return c, o.String(), e.String()
}
func (w *hw) code(want int, stdin string, args ...string) (string, string) {
	w.t.Helper()
	c, o, e := w.run(stdin, args...)
	if c != want {
		w.t.Errorf("%v: exit %d want %d\nout %s\nerr %s", args, c, want, o, e)
	}
	if c == 2 && !strings.HasPrefix(e, "assay: ") {
		w.t.Errorf("%v: stderr %q", args, e)
	}
	return o, e
}

func TestAcceptanceBasics(t *testing.T) {
	w := hWorld(t)
	for _, a := range [][]string{{}, {"help"}, {"--help"}, {"-h"}} {
		if o, _ := w.code(0, "", a...); !strings.Contains(o, "scan") || !strings.Contains(o, "hook") {
			t.Errorf("%v usage %q", a, o)
		}
	}
	if o, _ := w.code(0, "", "version"); o != "assay 0.1.0\n" {
		t.Errorf("%q", o)
	}
	for _, a := range [][]string{{"nope"}, {"diff", "--nope"}, {"diff", "extra"}, {"scan", "a", "b"}, {"hook"}, {"hook", "nope"}, {"push"}, {"diff", "--pass", "E"}, {"diff", "--format", "pdf"}, {"scan", "--pass"}, {"scan", "missing-folder"}, {"diff", "--head", "nope"}} {
		w.code(2, "", a...)
	}
	o, _ := w.code(0, "", "rules")
	last := ""
	n := 0
	for _, id := range regexp.MustCompile(`(?m)^\W*([A-Z]\d{3})\b`).FindAllStringSubmatch(o, -1) {
		if id[1] <= last {
			t.Errorf("%s after %s", id[1], last)
		}
		last = id[1]
		n++
	}
	if n != 11+19+17+8 {
		t.Errorf("%d rules listed, want 46", n)
	}
}

func TestAcceptanceDiff(t *testing.T) {
	w := hWorld(t)
	w.write("b.js", hTLS)
	w.commit()
	o, _ := w.code(1, "", "diff")
	if !strings.Contains(o, "R101") || strings.Contains(o, "\x1b") {
		t.Errorf("%q", o)
	}
	w.code(0, "", "diff", "--report-only")
	w.code(0, "", "diff", "--base", "HEAD~1", "--pass", "d", "--report-only")
	var r struct{ Grade string }
	o, _ = w.code(1, "", "diff", "--format", "json")
	if json.Unmarshal([]byte(o), &r) != nil || r.Grade != "D" {
		t.Errorf("json %q", o)
	}
	o, _ = w.code(1, "", "diff", "--format=sarif", "--out", "x.sarif")
	b, err := os.ReadFile(filepath.Join(w.dir, "x.sarif"))
	if err != nil || !json.Valid(b) || strings.Contains(o, "2.1.0") {
		t.Errorf("--out: %v stdout %q", err, o)
	}
	w.code(2, "", "diff", "--out", "no/such/dir/x")
	o, _ = w.code(1, "", "diff", "--format", "markdown")
	if !strings.HasPrefix(o, "#") {
		t.Errorf("%q", o)
	}
}

func TestAcceptanceScanAndBaseline(t *testing.T) {
	w := hWorld(t)
	w.write("b.js", hTLS)
	w.code(1, "", "scan")
	w.code(1, "", "scan", w.dir, "--pass", "A")
	w.code(0, "", "scan", "--report-only", w.dir)
	o, _ := w.code(0, "", "baseline")
	if !strings.Contains(o, "1") || !strings.Contains(strings.ToLower(o), "secret") {
		t.Errorf("%q", o)
	}
	if _, err := os.Stat(filepath.Join(w.dir, ".assay-baseline.json")); err != nil {
		t.Error(err)
	}
	w.code(0, "", "scan")
	sub := filepath.Join(w.dir, "sub")
	os.Mkdir(sub, 0o755)
	var a, e bytes.Buffer
	if c := run([]string{"scan"}, func(string) string { return "" }, nil, &a, &e, sub); c != 0 || !strings.Contains(a.String(), "gnored") {
		t.Errorf("scan from a subfolder should do the whole repo: %d %s %s", c, a.String(), e.String())
	}
	w.write(".assay.json", `{"pass":`)
	w.code(2, "", "scan")
}

func TestAcceptancePush(t *testing.T) {
	w := hWorld(t)
	old := w.git("rev-parse", "HEAD")
	w.write("b.js", hTLS)
	bad := w.commit()
	w.code(0, "", "push", "--remote", "origin")
	w.code(2, "one two three\n", "push", "--remote", "origin")
	w.code(0, fmt.Sprintf("(delete) %s refs/heads/f %s\n", zero, old), "push", "--remote", "origin")
	_, e := w.code(1, fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", bad, old), "push", "--remote", "origin")
	if !strings.Contains(e, "--no-verify") {
		t.Errorf("stderr %q", e)
	}
	o, _ := w.code(1, fmt.Sprintf("refs/heads/ok %s refs/heads/ok %s\nrefs/heads/f %s refs/heads/f %s\n", old, zero, bad, zero), "push", "--remote", "origin")
	if !strings.Contains(o, "refs/heads/ok") || !strings.Contains(o, "refs/heads/f") {
		t.Errorf("refs not named: %q", o)
	}
	o, _ = w.code(1, fmt.Sprintf("refs/heads/f %s refs/heads/f %s\nrefs/heads/g %s refs/heads/g %s\n", bad, zero, bad, zero), "push", "--remote", "origin")
	if strings.Count(o, "/100") != 1 {
		t.Errorf("the same commit was graded %d times", strings.Count(o, "/100"))
	}
	w.code(2, fmt.Sprintf("refs/heads/f %s refs/heads/f %s\nrefs/heads/f %s refs/heads/f %s\n", strings.Repeat("ab", 20), zero, bad, zero), "push", "--remote", "origin")
	// a tag push
	w.code(1, fmt.Sprintf("refs/tags/v1 %s refs/tags/v1 %s\n", bad, zero), "push", "--remote", "origin")
}

func TestAcceptanceHook(t *testing.T) {
	w := hWorld(t)
	hook := filepath.Join(w.dir, ".git", "hooks", "pre-push")
	os.RemoveAll(filepath.Dir(hook))
	w.code(0, "", "hook", "uninstall")
	w.code(0, "", "hook", "install")
	st, err := os.Stat(hook)
	b, _ := os.ReadFile(hook)
	if err != nil || st.Mode().Perm() != 0o755 || !strings.Contains(string(b), "# assay pre-push hook") {
		t.Fatalf("%v %s", err, b)
	}
	// without assay on the PATH a push stops and says why; whoever runs this
	// test may well have it installed, so leave it out
	var dirs []string
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if _, err := os.Stat(filepath.Join(d, "assay")); err != nil {
			dirs = append(dirs, d)
			continue
		}
		clean := t.TempDir()
		es, _ := os.ReadDir(d)
		for _, e := range es {
			if e.Name() != "assay" {
				os.Symlink(filepath.Join(d, e.Name()), filepath.Join(clean, e.Name()))
			}
		}
		dirs = append(dirs, clean)
	}
	w.env["PATH"] = strings.Join(dirs, ":")
	w.write("b.js", hClean)
	w.commit()
	if s, err := w.try("push", "origin", "main"); err == nil || !strings.Contains(s, "Install it:") {
		t.Errorf("no assay on PATH: %v %s", err, s)
	}
	bin := t.TempDir()
	if o, err := exec.Command("go", "build", "-o", filepath.Join(bin, "assay"), ".").CombinedOutput(); err != nil {
		t.Fatal(string(o))
	}
	w.env["PATH"] = bin + ":" + os.Getenv("PATH")
	if s, err := w.try("push", "origin", "main"); err != nil {
		t.Errorf("a clean push was stopped: %s", s)
	}
	w.write("c.js", hTLS)
	w.commit()
	if s, err := w.try("push", "origin", "main"); err == nil || !strings.Contains(s, "R101") {
		t.Errorf("a bad push went through: %s", s)
	}
	if s, err := w.try("push", "--no-verify", "origin", "main"); err != nil {
		t.Errorf("--no-verify: %s", s)
	}
	w.code(0, "", "hook", "uninstall")
	if _, err := os.Stat(hook); err == nil {
		t.Error("still there after uninstall")
	}
	// someone else's hook
	os.MkdirAll(filepath.Dir(hook), 0o755)
	os.WriteFile(hook, []byte("#!/bin/sh\necho mine\n"), 0o755)
	_, e := w.code(2, "", "hook", "install")
	if !strings.Contains(e, "assay push --remote") {
		t.Errorf("does not say what to add: %q", e)
	}
	w.code(2, "", "hook", "uninstall")
	if b, _ := os.ReadFile(hook); string(b) != "#!/bin/sh\necho mine\n" {
		t.Error("someone else's hook was changed")
	}
}

func (w *hw) event(name string, v any) {
	b, _ := json.Marshal(v)
	p := filepath.Join(filepath.Dir(w.dir), "event.json")
	os.WriteFile(p, b, 0o644)
	w.env["GITHUB_EVENT_NAME"], w.env["GITHUB_EVENT_PATH"], w.env["GITHUB_WORKSPACE"] = name, p, w.dir
	w.env["GITHUB_STEP_SUMMARY"], w.env["GITHUB_OUTPUT"] = filepath.Join(filepath.Dir(w.dir), "sum"), filepath.Join(filepath.Dir(w.dir), "out")
	os.WriteFile(w.env["GITHUB_STEP_SUMMARY"], []byte("before\n"), 0o644)
	os.WriteFile(w.env["GITHUB_OUTPUT"], []byte("x=1\n"), 0o644)
}

type m = map[string]any

func TestAcceptanceCI(t *testing.T) {
	w := hWorld(t)
	old := w.git("rev-parse", "HEAD")
	w.git("switch", "-qc", "f")
	w.write("b.js", hTLS)
	bad := w.commit()
	repo := m{"default_branch": "main"}
	w.event("push", m{"before": zero, "after": bad, "ref": "refs/heads/f", "repository": repo})
	o, _ := w.code(1, "", "ci", "--sarif", "r.sarif")
	if !strings.Contains(o, "::error file=b.js") || strings.Contains(o, "\x1b") {
		t.Errorf("%q", o)
	}
	s, _ := os.ReadFile(w.env["GITHUB_STEP_SUMMARY"])
	g, _ := os.ReadFile(w.env["GITHUB_OUTPUT"])
	sa, _ := os.ReadFile(filepath.Join(w.dir, "r.sarif"))
	if !strings.HasPrefix(string(s), "before\n#") || string(g) != "x=1\ngrade=D\nscore=59\npass=false\n" && string(g) != "x=1\ngrade=D\nscore=59\npass=false" || !json.Valid(sa) {
		t.Errorf("summary %q output %q sarif %v", s, g, json.Valid(sa))
	}
	w.code(0, "", "ci", "--report-only")
	w.event("pull_request", m{"pull_request": m{"base": m{"sha": old, "ref": "main"}, "head": m{"sha": bad}}, "repository": repo})
	w.code(1, "", "ci")
	w.event("push", m{"before": bad, "after": zero, "deleted": true, "ref": "refs/heads/f", "repository": repo})
	w.code(0, "", "ci")
	w.event("workflow_dispatch", m{"repository": repo})
	w.code(1, "", "ci")
	w.event("release", m{})
	w.code(2, "", "ci")
	w.event("push", m{"before": zero, "after": bad, "ref": "refs/heads/f", "repository": repo})
	os.WriteFile(w.env["GITHUB_EVENT_PATH"], []byte("{"), 0o644)
	w.code(2, "", "ci")
	w.env["GITHUB_EVENT_PATH"] = "/nope"
	w.code(2, "", "ci")
}

func TestAcceptanceSafetyErrorsNeverPass(t *testing.T) {
	w := hWorld(t)
	w.write(".assay.json", `{"pass":"Z"}`)
	w.commit()
	w.git("push", "-q", "origin", "main")
	w.write("b.js", hClean)
	h := w.commit()
	w.code(2, "", "diff", "--report-only")
	w.code(2, "", "scan", "--report-only")
	w.event("push", m{"before": h, "after": strings.Repeat("ab", 20), "ref": "refs/heads/main", "repository": m{"default_branch": "main"}})
	w.code(2, "", "ci", "--report-only")
	// a report is not written through a link that the push brought
	w1 := hWorld(t)
	victim := filepath.Join(filepath.Dir(w1.dir), "victim")
	os.WriteFile(victim, []byte("mine"), 0o644)
	os.Symlink(victim, filepath.Join(w1.dir, "assay.sarif"))
	w1.code(2, "", "scan", "--format", "sarif", "--out", "assay.sarif")
	if b, _ := os.ReadFile(victim); string(b) != "mine" {
		t.Error("a file outside the repo was overwritten")
	}
	// a summary that cannot be written is a failure, not a pass
	w2 := hWorld(t)
	old := w2.git("rev-parse", "HEAD")
	w2.write("b.js", hClean)
	n := w2.commit()
	w2.event("push", m{"before": old, "after": n, "ref": "refs/heads/main", "repository": m{"default_branch": "main"}})
	w2.code(0, "", "ci")
	w2.env["GITHUB_STEP_SUMMARY"] = "/no/such/dir/x"
	w2.code(2, "", "ci")
}

func TestAcceptanceSafetyAction(t *testing.T) {
	b, err := os.ReadFile("../../action.yml")
	if err != nil {
		t.Fatal(err)
	}
	in := false
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "run:") {
			in = true
		} else if in && strings.HasPrefix(strings.TrimSpace(l), "- ") {
			in = false
		}
		if in && strings.Contains(l, "${{") {
			t.Errorf("expression inside run: %s", l)
		}
	}
	for _, f := range []string{"../../action.yml", "../../examples/assay.yml", "../../.github/workflows/ci.yml"} {
		b, _ := os.ReadFile(f)
		for _, l := range regexp.MustCompile(`uses: (\S+)`).FindAllStringSubmatch(string(b), -1) {
			if l[1] != "./" && l[1] != "20041540MichaelKelly/assay@v0" && !regexp.MustCompile(`@[0-9a-f]{40}$`).MatchString(l[1]) {
				t.Errorf("%s: not pinned: %s", f, l[1])
			}
		}
	}
}
