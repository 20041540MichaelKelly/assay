package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	hole = "app.get('/u', async (req, res) => {\n  res.json(await db.query('SELECT * FROM u WHERE id = ' + req.query.id));\n});\n"
	shut = "app.get('/u', async (req, res) => {\n  res.json(await db.query('SELECT * FROM u WHERE id = $1', [req.query.id]));\n});\n"
	uses = `{"dependencies":{"pg":"8"}}`
)

func read(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFix(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "package.json", uses)
	commit(t, dir, "a.js", hole)
	code, out, _ := call(t, dir, nil, "", "fix")
	if code != 0 || !strings.Contains(out, "1 repair ready") || !strings.Contains(out, "F 39/100 → A 100/100") || read(t, dir, "a.js") != hole {
		t.Fatalf("a look must not change anything: %d\n%s", code, out)
	}
	// the patch is one that git takes
	if code, _, e := call(t, dir, nil, "", "fix", "--format", "patch", "--out", filepath.Join(dir, "p.patch")); code != 0 {
		t.Fatal(e)
	}
	gitRun(t, dir, "apply", "p.patch")
	if got := read(t, dir, "a.js"); got != shut {
		t.Fatalf("the patch gives\n%s", got)
	}
	gitRun(t, dir, "checkout", "-q", "a.js")
	code, out, _ = call(t, dir, nil, "", "fix", "--format", "json")
	var j struct {
		Written bool
		Repairs []struct{ File, Did, Diff string }
		After   struct{ Grade string }
	}
	if err := json.Unmarshal([]byte(out), &j); err != nil || code != 0 || j.Written || len(j.Repairs) != 1 || j.Repairs[0].File != "a.js" || j.After.Grade != "A" {
		t.Fatalf("%v %s", err, out)
	}
	if code, out, _ := call(t, dir, nil, "", "fix", "--rule", "T204"); code != 0 || !strings.Contains(out, "nothing to repair") {
		t.Fatalf("another rule: %d %s", code, out)
	}
	if code, out, _ := call(t, dir, nil, "", "fix", "--write"); code != 0 || !strings.Contains(out, "1 repair made") || read(t, dir, "a.js") != shut {
		t.Fatalf("%d %s", code, out)
	}
}

// With --test, a repair that breaks the project's own test is taken back.
func TestFixWithTest(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "package.json", uses)
	commit(t, dir, "a.js", hole)
	code, out, _ := call(t, dir, nil, "", "fix", "--write", "--test", "grep -q 'id = . +' a.js || grep -q \"id = ' +\" a.js")
	if code != 0 || !strings.Contains(out, "0 repairs made") || !strings.Contains(out, "was put back") || read(t, dir, "a.js") != hole {
		t.Fatalf("%d %s\n%s", code, out, read(t, dir, "a.js"))
	}
	if code, out, _ := call(t, dir, nil, "", "fix", "--write", "--test", "grep -q query a.js"); code != 0 || read(t, dir, "a.js") != shut {
		t.Fatalf("%d %s", code, out)
	}
	for _, args := range [][]string{{"--test", "true"}, {"--write", "--test", "false"}, {"--format", "sarif"}, {"nowhere"}} {
		if code, _, e := call(t, dir, nil, "", append([]string{"fix"}, args...)...); code != 2 || e == "" {
			t.Errorf("fix %v: code %d %s", args, code, e)
		}
	}
}

// --push leaves alone what was there before the push.
func TestFixPush(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "package.json", uses)
	old := commit(t, dir, "old.js", strings.ReplaceAll(hole, "/u", "/old"))
	gitRun(t, dir, "update-ref", "refs/remotes/origin/main", old)
	gitRun(t, dir, "config", "remote.origin.url", "x")
	gitRun(t, dir, "config", "remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*")
	gitRun(t, dir, "config", "branch.main.remote", "origin")
	gitRun(t, dir, "config", "branch.main.merge", "refs/heads/main")
	commit(t, dir, "a.js", hole)
	code, out, e := call(t, dir, nil, "", "fix", "--push", "--write")
	if code != 0 || read(t, dir, "a.js") != shut || !strings.Contains(read(t, dir, "old.js"), "' + req") {
		t.Fatalf("%d %s %s", code, out, e)
	}
}

func TestHistory(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "package.json", uses)
	commit(t, dir, "a.js", hole)
	commit(t, dir, "b.js", "export const b = 1;\n")
	commit(t, dir, "a.js", shut)
	commit(t, dir, "c.js", "document.body.innerHTML = location.hash;\n")
	code, out, e := call(t, dir, nil, "", "history")
	for _, want := range []string{"5 commits: 2 came in, 1 repaired, 1 open", "Still open", "at c.js:1", "Repaired", "SQL injection", "change a.js"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("code %d, no %q in\n%s%s", code, want, out, e)
		}
	}
	if code, out, _ := call(t, dir, nil, "", "history", "--max", "2"); code != 0 || !strings.Contains(out, "2 commits: 1 came in, 0 repaired, 1 open") || !strings.Contains(out, "Older commits") {
		t.Errorf("--max: %d\n%s", code, out)
	}
	if code, out, _ := call(t, dir, nil, "", "history", "--head", "HEAD~1", "--format", "json"); code != 0 || !json.Valid([]byte(out)) || strings.Contains(out, "c.js") {
		t.Errorf("--head: %d\n%s", code, out)
	}
	if code, out, _ := call(t, dir, nil, "", "history", "--format", "html", "--out", "h.html"); code != 0 || out != "" || !strings.HasPrefix(read(t, dir, "h.html"), "<!DOCTYPE html>") {
		t.Errorf("--out: %d %s", code, out)
	}
	for _, args := range [][]string{{"x"}, {"--max", "0"}, {"--format", "sarif"}, {"--head", "nothing"}} {
		if code, _, e := call(t, dir, nil, "", append([]string{"history"}, args...)...); code != 2 || e == "" {
			t.Errorf("history %v: code %d %s", args, code, e)
		}
	}
	if code, _, _ := call(t, t.TempDir(), nil, "", "history"); code != 2 {
		t.Error("a folder without git must be an error")
	}
}
