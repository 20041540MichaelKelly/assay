package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeKey is a token-shaped string, joined at run time so that no literal in
// this file looks like a real key.
func fakeKey() string {
	return strings.Join([]string{"AKIA", "Q3ZTB7VN2KXDRPLM"}, "")
}

func lookup(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// call runs the program and returns its exit code and both outputs.
func call(t *testing.T, dir string, env map[string]string, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, lookup(env), strings.NewReader(stdin), &out, &errb, dir)
	return code, out.String(), errb.String()
}

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester", "GIT_AUTHOR_EMAIL=tester@example.invalid",
		"GIT_COMMITTER_NAME=Tester", "GIT_COMMITTER_EMAIL=tester@example.invalid")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q")
	gitRun(t, dir, "symbolic-ref", "HEAD", "refs/heads/main")
	return dir
}

// commit writes a file, commits it and returns the commit ID.
func commit(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "change "+name)
	return gitRun(t, dir, "rev-parse", "HEAD")
}

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestUsageVersionAndUnknownCommands(t *testing.T) {
	dir := t.TempDir()
	if code, out, _ := call(t, dir, nil, ""); code != 0 || !strings.Contains(out, "Usage") {
		t.Fatalf("no arguments: code %d, out %q", code, out)
	}
	for _, a := range []string{"help", "--help", "-h"} {
		if code, out, _ := call(t, dir, nil, "", a); code != 0 || !strings.Contains(out, "Usage") {
			t.Fatalf("%s: code %d", a, code)
		}
	}
	if code, out, _ := call(t, dir, nil, "", "version"); code != 0 || out != "assay 0.2.0\n" {
		t.Fatalf("version: code %d, out %q", code, out)
	}
	code, _, errs := call(t, dir, nil, "", "bogus")
	if code != 2 || !strings.HasPrefix(errs, "assay: ") {
		t.Fatalf("unknown command: code %d, err %q", code, errs)
	}
	if code, _, errs := call(t, dir, nil, "", "version", "extra"); code != 2 || !strings.HasPrefix(errs, "assay: ") {
		t.Fatalf("leftover argument: code %d, err %q", code, errs)
	}
	if code, _, _ := call(t, dir, nil, "", "scan", "--nope"); code != 2 {
		t.Fatalf("unknown flag: code %d, want 2", code)
	}
	if code, _, _ := call(t, dir, nil, "", "help", "extra"); code != 2 {
		t.Fatalf("help with extra argument: code %d, want 2", code)
	}
}

func TestRulesListsEveryRuleSorted(t *testing.T) {
	code, out, _ := call(t, t.TempDir(), nil, "", "rules")
	if code != 0 {
		t.Fatalf("rules: code %d", code)
	}
	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n")[1:] {
		ids = append(ids, strings.Fields(line)[0])
	}
	for _, want := range []string{"R101", "T201", "S001", "S010", "S100", "G301", "G307"} {
		found := false
		for _, id := range ids {
			found = found || id == want
		}
		if !found {
			t.Errorf("rule %s is not listed", want)
		}
	}
	for i := 1; i < len(ids); i++ {
		if ids[i-1] >= ids[i] {
			t.Fatalf("rules not sorted by ID: %s before %s", ids[i-1], ids[i])
		}
	}
}

func TestPushGradesEachRef(t *testing.T) {
	repo := newRepo(t)
	base := commit(t, repo, "a.txt", "hello\n")
	gitRun(t, repo, "update-ref", "refs/remotes/origin/main", base)
	head := commit(t, repo, "b.txt", "fine\n")
	env := map[string]string{}

	line := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", head, base)
	code, out, errs := call(t, repo, env, line, "push", "--remote", "origin")
	if code != 0 || !strings.Contains(out, "grade") {
		t.Fatalf("clean push: code %d, out %q, err %q", code, out, errs)
	}

	secret := commit(t, repo, "config.txt", "key="+fakeKey()+"\n")
	line = fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", secret, base)
	code, out, errs = call(t, repo, env, line, "push", "--remote", "origin")
	if code != 1 {
		t.Fatalf("secret push: code %d, want 1 (out %q)", code, out)
	}
	if !strings.Contains(errs, "push stopped") || !strings.Contains(errs, "--no-verify") {
		t.Fatalf("missing stop message: %q", errs)
	}
	if strings.Contains(out, fakeKey()) || strings.Contains(errs, fakeKey()) {
		t.Fatal("the secret itself was printed")
	}

	// Two refs in one push: the header names each, and the worst result decides.
	line = fmt.Sprintf("refs/heads/main %s refs/heads/main %s\nrefs/heads/side %s refs/heads/side 0000000000000000000000000000000000000000\n", secret, base, head)
	code, out, _ = call(t, repo, env, line, "push", "--remote", "origin")
	if code != 1 || !strings.Contains(out, "refs/heads/side -> refs/heads/side") {
		t.Fatalf("two refs: code %d, out %q", code, out)
	}
}

func TestPushInputRules(t *testing.T) {
	repo := newRepo(t)
	base := commit(t, repo, "a.txt", "x\n")
	gitRun(t, repo, "update-ref", "refs/remotes/origin/main", base)

	if code, _, _ := call(t, repo, nil, "", "push", "--remote", "origin"); code != 0 {
		t.Fatalf("nothing on stdin: code %d, want 0", code)
	}
	if code, _, _ := call(t, repo, nil, "refs/heads/main "+base+"\n", "push", "--remote", "origin"); code != 2 {
		t.Fatalf("three fields: code %d, want 2", code)
	}
	deletion := "refs/heads/gone 0000000000000000000000000000000000000000 refs/heads/gone " + base + "\n"
	if code, _, _ := call(t, repo, nil, deletion, "push", "--remote", "origin"); code != 0 {
		t.Fatalf("deletion: code %d, want 0", code)
	}
	if code, _, _ := call(t, repo, nil, "refs/heads/main "+base+" refs/heads/main "+base+"\n", "push"); code != 2 {
		t.Fatalf("missing --remote: code %d, want 2", code)
	}
	if code, _, errs := call(t, t.TempDir(), nil, "refs/heads/main "+base+" refs/heads/main 0\n", "push", "--remote", "origin"); code != 2 || !strings.HasPrefix(errs, "assay: ") {
		t.Fatalf("not a repo: code %d, err %q", code, errs)
	}
	if code, _, _ := call(t, repo, nil, "refs/heads/main "+base+" refs/heads/main "+strings.Repeat("1", 40)+"\nbroken\n", "push", "--remote", "origin"); code != 2 {
		t.Fatalf("bad line among good ones: code %d, want 2", code)
	}
}

func TestScanExitCodesFormatsAndOut(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "config.txt", "key="+fakeKey()+"\n")

	if code, _, _ := call(t, dir, nil, "", "scan"); code != 1 {
		t.Fatalf("secret scan: code %d, want 1", code)
	}
	if code, _, _ := call(t, dir, nil, "", "scan", "--report-only"); code != 0 {
		t.Fatalf("report-only: code %d, want 0", code)
	}
	code, out, _ := call(t, dir, nil, "", "scan", "--report-only", "--format", "json")
	var parsed map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &parsed) != nil {
		t.Fatalf("json: code %d, output is not JSON", code)
	}
	if strings.Contains(out, fakeKey()) {
		t.Fatal("JSON report holds the secret")
	}
	if code, _, _ := call(t, dir, nil, "", "scan", "--format", "xml"); code != 2 {
		t.Fatalf("bad format: code %d, want 2", code)
	}
	if code, _, _ := call(t, dir, nil, "", "scan", "--pass", "Z"); code != 2 {
		t.Fatalf("bad pass mark: code %d, want 2", code)
	}
	if code, _, _ := call(t, dir, nil, "", "scan", "--out", "nowhere/report.json"); code != 2 {
		t.Fatalf("unwritable --out: code %d, want 2", code)
	}
	code, out, _ = call(t, dir, nil, "", "scan", "--report-only", "--format", "sarif", "--out", "report.sarif")
	if code != 0 || out != "" {
		t.Fatalf("--out: code %d, stdout %q; want the report in the file only", code, out)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "report.sarif")); err != nil || !json.Valid(b) {
		t.Fatalf("report file missing or not JSON: %v", err)
	}
	if code, _, _ := call(t, dir, nil, "", "scan", "a", "b"); code != 2 {
		t.Fatalf("two folders: code %d, want 2", code)
	}
}

func TestScanCleanFolderPasses(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "notes.txt"), "nothing to see\n")
	if code, _, _ := call(t, dir, nil, "", "scan", filepath.Join(dir, "notes.txt")); code != 2 {
		t.Fatalf("a file given as the folder: code %d, want 2", code)
	}
	if code, out, _ := call(t, dir, nil, "", "scan"); code != 0 || !strings.Contains(out, "grade") {
		t.Fatalf("clean folder: code %d, out %q", code, out)
	}
}

func TestDiffBaseAndHead(t *testing.T) {
	repo := newRepo(t)
	first := commit(t, repo, "a.txt", "one\n")
	second := commit(t, repo, "b.txt", "two\n")
	if code, _, errs := call(t, repo, nil, "", "diff", "--base", first, "--head", second); code != 0 {
		t.Fatalf("clean diff: code %d, err %q", code, errs)
	}
	if code, _, _ := call(t, repo, nil, "", "diff", "--base", "no-such-ref"); code != 2 {
		t.Fatalf("bad --base: code %d, want 2", code)
	}
	if code, _, _ := call(t, repo, nil, "", "diff", "--head", "no-such-ref"); code != 2 {
		t.Fatalf("bad --head: code %d, want 2", code)
	}
	if code, _, _ := call(t, repo, nil, "", "diff", "extra"); code != 2 {
		t.Fatalf("folder given to diff: code %d, want 2", code)
	}
	if code, _, _ := call(t, t.TempDir(), nil, "", "diff"); code != 2 {
		t.Fatalf("not a repo: code %d, want 2", code)
	}
}

func TestBaselineLeavesOutSecrets(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "config.txt", "key="+fakeKey()+"\n")
	code, out, errs := call(t, dir, nil, "", "baseline")
	if code != 0 || !strings.Contains(out, "0 problems") || !strings.Contains(out, "Secrets are never included") {
		t.Fatalf("baseline: code %d, out %q, err %q", code, out, errs)
	}
	b, err := os.ReadFile(filepath.Join(dir, ".assay-baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), fakeKey()) {
		t.Fatal("baseline holds a secret")
	}
}

func TestHookInstallAndUninstall(t *testing.T) {
	repo := newRepo(t)
	bin := t.TempDir()
	writeFile(t, filepath.Join(bin, "assay"), "#!/bin/sh\nexit 0\n")
	if err := os.Chmod(filepath.Join(bin, "assay"), 0o755); err != nil {
		t.Fatal(err)
	}
	withPath := map[string]string{"PATH": bin}
	noPath := map[string]string{"PATH": t.TempDir()}
	hook := filepath.Join(repo, ".git", "hooks", "pre-push")

	if code, out, errs := call(t, repo, withPath, "", "hook", "install"); code != 0 {
		t.Fatalf("install: code %d, out %q, err %q", code, out, errs)
	}
	b, err := os.ReadFile(hook)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "# assay pre-push hook") || !strings.Contains(string(b), `assay push --remote "$1"`) {
		t.Fatalf("hook content: %q", b)
	}
	if st, _ := os.Stat(hook); st.Mode().Perm() != 0o755 {
		t.Fatalf("hook mode %v, want 0755", st.Mode().Perm())
	}

	if code, _, _ := call(t, repo, noPath, "", "hook", "install"); code != 0 {
		t.Fatalf("install without assay on PATH: code %d, want 0", code)
	}
	if code, _, _ := call(t, repo, withPath, "", "hook", "install"); code != 0 {
		t.Fatalf("reinstall over our own hook: code %d, want 0", code)
	}

	if code, _, _ := call(t, repo, withPath, "", "hook", "uninstall"); code != 0 {
		t.Fatalf("uninstall: code %d, want 0", code)
	}
	if _, err := os.Stat(hook); !os.IsNotExist(err) {
		t.Fatal("hook still there after uninstall")
	}
	if code, out, _ := call(t, repo, withPath, "", "hook", "uninstall"); code != 0 || !strings.Contains(out, "nothing") {
		t.Fatalf("uninstall with no hook: code %d, out %q", code, out)
	}
}

func TestHookLeavesForeignHookAlone(t *testing.T) {
	repo := newRepo(t)
	hook := filepath.Join(repo, ".git", "hooks", "pre-push")
	if err := os.MkdirAll(filepath.Dir(hook), 0o755); err != nil {
		t.Fatal(err)
	}
	mine := "#!/bin/sh\necho mine\n"
	writeFile(t, hook, mine)

	if code, _, errs := call(t, repo, map[string]string{"PATH": t.TempDir()}, "", "hook", "install"); code != 2 || !strings.Contains(errs, `assay push --remote "$1"`) {
		t.Fatalf("install over foreign hook: code %d, err %q", code, errs)
	}
	if b, _ := os.ReadFile(hook); string(b) != mine {
		t.Fatal("foreign hook was changed by install")
	}
	if code, _, _ := call(t, repo, nil, "", "hook", "uninstall"); code != 2 {
		t.Fatalf("uninstall of foreign hook: code %d, want 2", code)
	}
	if b, _ := os.ReadFile(hook); string(b) != mine {
		t.Fatal("foreign hook was changed by uninstall")
	}
	if code, _, _ := call(t, t.TempDir(), nil, "", "hook", "install"); code != 2 {
		t.Fatalf("not a repo: code %d, want 2", code)
	}
	if code, _, _ := call(t, repo, nil, "", "hook", "sideways"); code != 2 {
		t.Fatalf("unknown hook subcommand: code %d, want 2", code)
	}
}

// ciEvent writes a GitHub event file and returns the environment for it.
func ciEnv(t *testing.T, ws, event, body string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "event.json")
	writeFile(t, p, body)
	return map[string]string{
		"GITHUB_EVENT_NAME":   event,
		"GITHUB_EVENT_PATH":   p,
		"GITHUB_WORKSPACE":    ws,
		"GITHUB_OUTPUT":       filepath.Join(dir, "output"),
		"GITHUB_STEP_SUMMARY": filepath.Join(dir, "summary.md"),
	}
}

func TestCIPushWritesEverything(t *testing.T) {
	repo := newRepo(t)
	base := commit(t, repo, "a.txt", "hello\n")
	gitRun(t, repo, "update-ref", "refs/remotes/origin/main", base)
	head := commit(t, repo, "config.txt", "key="+fakeKey()+"\n")

	body := fmt.Sprintf(`{"before":%q,"after":%q,"ref":"refs/heads/main","deleted":false,"repository":{"default_branch":"main"}}`, base, head)
	env := ciEnv(t, repo, "push", body)
	sarif := filepath.Join(t.TempDir(), "assay.sarif")
	code, out, errs := call(t, repo, env, "", "ci", "--sarif", sarif)
	if code != 1 {
		t.Fatalf("failing push: code %d, want 1 (out %q, err %q)", code, out, errs)
	}
	if !strings.Contains(out, "::error") {
		t.Errorf("no workflow annotation in %q", out)
	}
	o, _ := os.ReadFile(env["GITHUB_OUTPUT"])
	if !strings.Contains(string(o), "grade=") || !strings.Contains(string(o), "pass=false") {
		t.Errorf("outputs: %q", o)
	}
	s, _ := os.ReadFile(env["GITHUB_STEP_SUMMARY"])
	if !strings.Contains(string(s), "# Assay: grade") {
		t.Errorf("summary: %q", s)
	}
	if b, err := os.ReadFile(sarif); err != nil || !json.Valid(b) {
		t.Errorf("sarif file missing or not JSON: %v", err)
	}
	if code, _, _ := call(t, repo, env, "", "ci", "--report-only"); code != 0 {
		t.Errorf("report-only: code %d, want 0", code)
	}
}

func TestCIEventsAndErrors(t *testing.T) {
	repo := newRepo(t)
	base := commit(t, repo, "a.txt", "one\n")
	gitRun(t, repo, "update-ref", "refs/remotes/origin/main", base)
	head := commit(t, repo, "b.txt", "two\n")

	deleted := ciEnv(t, repo, "push", `{"before":"`+head+`","after":"0000000000000000000000000000000000000000","ref":"refs/heads/x","deleted":true}`)
	if code, out, _ := call(t, repo, deleted, "", "ci"); code != 0 || !strings.Contains(out, "nothing to grade") {
		t.Fatalf("deleted push: code %d, out %q", code, out)
	}

	pr := fmt.Sprintf(`{"pull_request":{"base":{"sha":%q,"ref":"main"},"head":{"sha":%q}}}`, base, head)
	if code, _, errs := call(t, repo, ciEnv(t, repo, "pull_request", pr), "", "ci"); code != 0 {
		t.Fatalf("pull request: code %d, err %q", code, errs)
	}
	if code, _, errs := call(t, repo, ciEnv(t, repo, "workflow_dispatch", `{}`), "", "ci"); code != 0 {
		t.Fatalf("workflow_dispatch: code %d, err %q", code, errs)
	}
	if code, _, _ := call(t, repo, ciEnv(t, repo, "issues", `{}`), "", "ci"); code != 2 {
		t.Fatalf("unsupported event: code %d, want 2", code)
	}
	noPath := ciEnv(t, repo, "push", `{}`)
	delete(noPath, "GITHUB_EVENT_PATH")
	if code, _, _ := call(t, repo, noPath, "", "ci"); code != 2 {
		t.Fatalf("no event path: code %d, want 2", code)
	}
	if code, _, _ := call(t, repo, ciEnv(t, repo, "push", `{not json`), "", "ci"); code != 2 {
		t.Fatalf("bad JSON: code %d, want 2", code)
	}
	missing := ciEnv(t, repo, "push", `{}`)
	missing["GITHUB_EVENT_PATH"] = filepath.Join(t.TempDir(), "absent.json")
	if code, _, _ := call(t, repo, missing, "", "ci"); code != 2 {
		t.Fatalf("missing event file: code %d, want 2", code)
	}
}
