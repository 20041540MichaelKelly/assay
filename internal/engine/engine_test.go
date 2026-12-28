package engine

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
)

// world is a remote and a clone of it.
type world struct {
	t   *testing.T
	dir string
}

func newWorld(t *testing.T, files map[string]string) *world {
	t.Helper()
	root := t.TempDir()
	w := &world{t, filepath.Join(root, "work")}
	os.Mkdir(w.dir, 0o755)
	w.git("init", "-q", "-b", "main")
	w.git("init", "-q", "--bare", "-b", "main", "../remote.git")
	w.git("remote", "add", "origin", "../remote.git")
	if files != nil {
		w.commit("start", files)
		w.git("push", "-q", "origin", "main")
	}
	return w
}

func (w *world) git(args ...string) string {
	w.t.Helper()
	c := exec.Command("git", args...)
	c.Dir = w.dir
	c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@a", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@a", "GIT_CONFIG_GLOBAL=/dev/null")
	b, err := c.CombinedOutput()
	if err != nil {
		w.t.Fatalf("git %v: %v\n%s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

// commit writes files ("" deletes one) and commits them.
func (w *world) commit(msg string, files map[string]string) string {
	w.t.Helper()
	for n, c := range files {
		p := filepath.Join(w.dir, n)
		if c == "" {
			os.Remove(p)
			continue
		}
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			w.t.Fatal(err)
		}
	}
	w.git("add", "-A")
	w.git("commit", "-q", "--allow-empty", "-m", msg)
	return w.git("rev-parse", "HEAD")
}

func (w *world) grade(p Push) finding.Result {
	w.t.Helper()
	if p.Head == "" {
		p.Head = "HEAD"
	}
	p.Now = time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	r, err := GradePush(gitx.Repo{Dir: w.dir}, p)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func ids(r finding.Result) string {
	var o []string
	for _, f := range r.Findings {
		o = append(o, f.RuleID)
	}
	return strings.Join(o, ",")
}

func (w *world) now() time.Time { return time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC) }

func (w *world) want(r finding.Result, grade, rules string) {
	w.t.Helper()
	if r.Grade != grade || ids(r) != rules {
		w.t.Errorf("got %s [%s], want %s [%s]\n%s\nnotes %q skipped %v ignored %v", r.Grade, ids(r), grade, rules, r.Why, r.Notes, r.Skipped, r.Ignored)
	}
}

const (
	clean = "export const add = (a, b) => a + b;\n"
	md5   = "const h = crypto.createHash('md5');\n"
	tls   = "const a = new https.Agent({ rejectUnauthorized: false });\n"
	sqli  = "app.get('/u', (req, res) => {\n  db.query(`SELECT * FROM u WHERE id = ${req.query.id}`);\n});\n"
)

var token = "gh" + "p_" + "a8Kd93jLqP0sTz5VbNc7RmXw2YhGf6Ue1BoQ"

func TestCleanAndWorst(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": clean})
	w.git("switch", "-qc", "f")
	w.commit("ok", map[string]string{"b.js": clean})
	w.want(w.grade(Push{}), "A", "")
	w.commit("sql", map[string]string{"c.js": sqli})
	w.want(w.grade(Push{}), "F", "T201")
}

func TestOldProblemsAreNotBlamed(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": tls + clean, "old/b.js": md5})
	w.git("switch", "-qc", "f")
	w.commit("edit nearby, move, reindent", map[string]string{"a.js": "// hi\n\n" + clean + "  " + tls, "old/b.js": "", "new/c.js": md5})
	w.want(w.grade(Push{}), "A", "")
	w.commit("a second one like the first", map[string]string{"a.js": tls + tls})
	w.want(w.grade(Push{}), "D", "R101")
}

func TestDeletedLineCausesProblem(t *testing.T) {
	good := "app.get('/u', (req, res) => {\n  const s = req.query.s;\n  if (!COLS.has(s)) return res.sendStatus(400);\n  db.query(`SELECT * FROM u ORDER BY ${s}`);\n});\n"
	w := newWorld(t, map[string]string{"a.js": good})
	w.git("switch", "-qc", "f")
	w.commit("tidy", map[string]string{"a.js": strings.Replace(good, "  if (!COLS.has(s)) return res.sendStatus(400);\n", "", 1)})
	w.want(w.grade(Push{}), "F", "T201")
}

func TestRemovedProtection(t *testing.T) {
	route := "import { requireAuth } from './auth';\napp.get('/admin', requireAuth, (req, res) => res.json(all));\napp.get('/me', requireAuth, me);\n"
	w := newWorld(t, map[string]string{"a.js": route, ".github/workflows/x.yml": "jobs:\n  a:\n    steps:\n      - uses: github/codeql-action/analyze@v4\n"})
	w.git("switch", "-qc", "f")
	w.commit("drop", map[string]string{"a.js": strings.Replace(route, "'/admin', requireAuth,", "'/admin',", 1)})
	r := w.grade(Push{})
	w.want(r, "D", "G301")
	if f := r.Findings[0]; f.Line != 2 || !strings.HasPrefix(f.Snippet, "removed: app.get('/admin', requireAuth") {
		t.Errorf("%+v", f)
	}
	// moved to another file: nothing lost
	w.git("reset", "-q", "--hard", "origin/main")
	w.commit("move", map[string]string{"a.js": "import { requireAuth } from './auth';\napp.get('/me', requireAuth, me);\n", "b.js": "app.get('/admin', requireAuth, (req, res) => res.json(all));\n"})
	w.want(w.grade(Push{}), "A", "")
	// the whole file goes: its routes go too
	w.git("reset", "-q", "--hard", "origin/main")
	w.commit("delete", map[string]string{"a.js": "", "c.js": clean})
	w.want(w.grade(Push{}), "A", "")
	// the security scan goes
	w.git("reset", "-q", "--hard", "origin/main")
	w.commit("ci", map[string]string{".github/workflows/x.yml": "", "c.js": clean})
	w.want(w.grade(Push{}), "D", "G307")
}

func TestSecretInHistory(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": clean})
	w.git("switch", "-qc", "f")
	c := w.commit("oops", map[string]string{"k.js": "const t = \"" + token + "\";\n"})
	w.commit("remove it", map[string]string{"k.js": "const t = process.env.T;\n"})
	r := w.grade(Push{})
	w.want(r, "F", "S003")
	if f := r.Findings[0]; f.Commit != c || !strings.Contains(f.Message, "still in the history") || strings.Contains(f.Snippet, token) {
		t.Errorf("%+v", f)
	}
	// once it is on the remote, later pushes are not blamed for it
	w.git("push", "-q", "-u", "origin", "f")
	old := w.git("rev-parse", "HEAD")
	w.commit("more", map[string]string{"b.js": clean})
	w.want(w.grade(Push{Base: old}), "A", "")
}

func TestSecretOnlyInMergeOfMain(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": clean})
	w.git("switch", "-qc", "f")
	old := w.commit("mine", map[string]string{"b.js": clean})
	w.git("push", "-q", "origin", "f")
	w.git("switch", "-q", "main")
	w.commit("someone else", map[string]string{"theirs.js": tls + "const t = \"" + token + "\";\n"})
	w.git("push", "-q", "origin", "main")
	w.git("switch", "-q", "f")
	w.git("merge", "-q", "--no-edit", "main")
	w.commit("mine again", map[string]string{"c.js": md5})
	w.want(w.grade(Push{Base: old}), "B", "R102")
}

func TestRebaseAndForcePush(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": clean})
	w.git("switch", "-qc", "f")
	old := w.commit("mine", map[string]string{"b.js": clean})
	w.git("push", "-q", "origin", "f")
	w.git("switch", "-q", "main")
	w.commit("someone else", map[string]string{"theirs.js": tls})
	w.git("push", "-q", "origin", "main")
	w.git("switch", "-q", "f")
	w.git("rebase", "-q", "main")
	w.want(w.grade(Push{Base: old}), "A", "")
	// the old commit is not here at all, as in a fresh CI checkout
	w.want(w.grade(Push{Base: strings.Repeat("ab", 20)}), "A", "")
}

func TestSettingsComeFromMain(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": clean, ".assay.json": `{"pass":"B"}`})
	w.git("switch", "-qc", "f")
	one := w.commit("lower the bar", map[string]string{".assay.json": `{"pass":"D","rules":{"R101":"off"},"exclude":["b.js"]}`})
	w.git("push", "-q", "origin", "f")
	w.commit("then use it", map[string]string{"b.js": tls})
	r := w.grade(Push{Base: one})
	w.want(r, "D", "R101")
	if r.Pass || !strings.Contains(strings.Join(r.Notes, "\n"), "This push changes .assay.json") {
		t.Errorf("pass %v notes %q", r.Pass, r.Notes)
	}
	// a pass mark on the command line can raise the bar but not lower it
	w.commit("medium", map[string]string{"b.js": md5})
	if r := w.grade(Push{Base: one, Pass: "D"}); !r.Pass || !strings.Contains(r.Why, "pass mark is B") {
		t.Errorf("%v %s", r.Pass, r.Why)
	}
	if r := w.grade(Push{Base: one, Pass: "A"}); r.Pass {
		t.Error("--pass A did not raise the bar")
	}
}

func TestIgnoreComments(t *testing.T) {
	note := "// assay:ignore R101 -- staging box with its own certificate\n"
	w := newWorld(t, map[string]string{"a.js": clean})
	w.git("switch", "-qc", "f")
	w.commit("high", map[string]string{"b.js": note + tls})
	r := w.grade(Push{})
	w.want(r, "D", "R101")
	fp := r.Findings[0].Fingerprint
	if !strings.Contains(strings.Join(r.Notes, "\n"), fp) {
		t.Errorf("the note does not say how to accept it: %q", r.Notes)
	}
	w.commit("medium", map[string]string{"b.js": "// assay:ignore R102 -- a cache key, not a password\n" + md5})
	r = w.grade(Push{})
	w.want(r, "A", "")
	if len(r.Ignored) != 1 {
		t.Errorf("ignored %v", r.Ignored)
	}
	// a reviewer accepts it on main
	w.commit("high again", map[string]string{"b.js": note + tls})
	w.git("switch", "-q", "main")
	w.commit("accept", map[string]string{".assay.json": `{"accept":["` + fp + `"]}`})
	w.git("push", "-q", "origin", "main")
	w.git("switch", "-q", "f")
	w.want(w.grade(Push{}), "A", "")
}

func TestAcceptingOneSecretDoesNotAcceptAnother(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": clean})
	w.git("switch", "-qc", "f")
	w.commit("one", map[string]string{"k.js": "const t = \"" + token + "\";\n"})
	a := w.grade(Push{}).Findings[0].Fingerprint
	w.git("commit", "-q", "--amend", "-m", "x")
	w.git("reset", "-q", "--hard", "origin/main")
	w.commit("two", map[string]string{"k.js": "const t = \"" + token[:36] + "ZZZZ" + "\";\n"})
	if b := w.grade(Push{}).Findings[0].Fingerprint; a == b {
		t.Error("two different tokens share a fingerprint")
	}
}

func TestPushToMain(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": clean, ".assay.json": `{"pass":"B"}`})
	old := w.git("rev-parse", "HEAD")
	w.commit("direct", map[string]string{"b.js": tls, ".assay.json": `{"pass":"D"}`})
	r := w.grade(Push{Base: old, ToMain: true})
	w.want(r, "D", "R101")
	if r.Pass {
		t.Error("a push to main lowered its own bar")
	}
	// in CI the remote main already points at the new commit
	w.git("push", "-q", "origin", "main")
	r = w.grade(Push{Base: old, Main: "main", ToMain: true})
	w.want(r, "D", "R101")
	if r.Pass {
		t.Error("in CI a push to main lowered its own bar")
	}
	h := w.git("rev-parse", "HEAD")
	w.commit("leak", map[string]string{"k.js": "x = \"" + token + "\"\n"})
	w.commit("unleak", map[string]string{"k.js": "x = 1\n"})
	w.git("push", "-q", "origin", "main")
	w.want(w.grade(Push{Base: h, Main: "main", ToMain: true}), "F", "S003")
}

func TestFirstPush(t *testing.T) {
	w := newWorld(t, nil)
	w.commit("one", map[string]string{"a.js": tls})
	w.want(w.grade(Push{ToMain: true}), "D", "R101")
}

func TestNoFalseA(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": clean})
	w.git("switch", "-qc", "f")
	w.commit("docs", map[string]string{"README.md": "hello\n"})
	r := w.grade(Push{})
	w.want(r, "-", "")
	if !r.Pass {
		t.Error("nothing to grade should not stop a push")
	}
	w.commit("java", map[string]string{"A.java": "class A {}\n"})
	r = w.grade(Push{})
	w.want(r, "-", "")
	if len(r.Skipped) != 1 {
		t.Errorf("%v", r.Skipped)
	}
	w.commit("huge", map[string]string{"big.js": strings.Repeat("a();\n", 500000)})
	w.want(w.grade(Push{}), "B", "")
	w.commit("nul", map[string]string{"big.js": "\x00" + tls})
	w.want(w.grade(Push{}), "B", "")
}

func TestOddNames(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": clean})
	w.git("switch", "-qc", "f")
	n := "sp ace/\"q\" b/é\n--x.js"
	w.commit("odd", map[string]string{n: tls, "diff --git a b.js": "--- a\n+++ b\n@@ -1 +1 @@\n" + tls})
	r := w.grade(Push{})
	w.want(r, "D", "R101,R101")
	if r.Findings[1].Path != n && r.Findings[0].Path != n {
		t.Errorf("%q", r.Findings[0].Path)
	}
	os.Symlink("/etc/passwd", filepath.Join(w.dir, "link.js"))
	w.commit("link", nil)
	if r := w.grade(Push{}); len(r.Skipped) != 1 || r.Skipped[0].Path != "link.js" {
		t.Errorf("%v", r.Skipped)
	}
	if _, err := GradePush(gitx.Repo{Dir: w.dir}, Push{Head: "--output=/tmp/x"}); err == nil {
		t.Error("a flag was taken as a commit")
	}
}

func TestFolderAndBaseline(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": tls, "b.js": md5, "k.js": "const t = \"" + token + "\";\n", ".gitignore": "node_modules\n", "node_modules/x.js": sqli})
	os.Symlink("/etc/passwd", filepath.Join(w.dir, "l.js"))
	r, err := GradeFolder(w.dir, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w.want(r, "F", "S003,R101,R102")
	b, err := MakeBaseline(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(w.dir, BaselineFile), b.Bytes(), 0o644)
	r, _ = GradeFolder(w.dir, "", time.Now())
	w.want(r, "F", "S003")
	if len(r.Ignored) != 2 {
		t.Errorf("%v", r.Ignored)
	}
	os.WriteFile(filepath.Join(w.dir, ConfigFile), []byte(`{"rules":{"S003":"off"}}`), 0o644)
	if _, err := GradeFolder(w.dir, "", time.Now()); err == nil {
		t.Error("secrets were switched off")
	}
}

// With the commit before the push missing, the push's own settings were once trusted.
func TestMissingBaseDoesNotTrustThePush(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": clean, ".assay.json": `{"pass":"B"}`})
	gone := strings.Repeat("ab", 20)
	w.commit("lower the bar", map[string]string{"b.js": tls, ".assay.json": `{"pass":"D","rules":{"R101":"off"}}`})
	r := w.grade(Push{Base: gone, ToMain: true}) // on a laptop: origin/main is the last known state
	w.want(r, "D", "R101")
	if r.Pass || !strings.Contains(r.Why, "pass mark is B") {
		t.Errorf("laptop: pass %v, %s", r.Pass, r.Why)
	}
	w.git("push", "-q", "origin", "main")
	r = w.grade(Push{Base: gone, Main: "main", ToMain: true}) // in CI after a force push: origin/main is the push itself
	w.want(r, "D", "R101")
	if r.Pass || !strings.Contains(strings.Join(r.Notes, "\n"), "default settings were used") {
		t.Errorf("CI: pass %v, %q", r.Pass, r.Notes)
	}
}

func TestProtectionNoise(t *testing.T) {
	src := "const isAdmin = user.role === 'admin';\nconst has_token = !!t;\nasync function f() { log('oauth authorize') }\n"
	w := newWorld(t, map[string]string{"a.js": src + "requireAuth(a);\nrequireAuth(b);\n" + clean, "a.test.js": "requireAuth(a);\n"})
	w.git("switch", "-qc", "f")
	w.commit("variables and tests are not checks", map[string]string{"a.js": "requireAuth(a);\nrequireAuth(b);\n" + clean, "a.test.js": clean})
	w.want(w.grade(Push{}), "A", "")
	w.commit("two gone from one file is one finding", map[string]string{"a.js": clean})
	r := w.grade(Push{})
	w.want(r, "D", "G301")
	if !strings.Contains(r.Findings[0].Message, "2 checks went from this file") {
		t.Errorf("%q", r.Findings[0].Message)
	}
}

// A new copy of an accepted line once had the same fingerprint as the old one.
func TestCopyOfBaselinedLineCounts(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": tls})
	b, err := MakeBaseline(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	w.commit("baseline", map[string]string{BaselineFile: string(b.Bytes())})
	w.git("push", "-q", "origin", "main")
	w.git("switch", "-qc", "f")
	w.commit("copy", map[string]string{"a.js": tls + clean + tls})
	w.want(w.grade(Push{}), "D", "R101")
	w.commit("move", map[string]string{"a.js": clean + tls})
	w.want(w.grade(Push{}), "A", "")
}

// On the first push to main in CI, origin/main is already the pushed commit.
func TestFirstPushToMainSearchesHistory(t *testing.T) {
	w := newWorld(t, nil)
	w.commit("oops", map[string]string{"k.js": "const t = \"" + token + "\";\n"})
	w.commit("remove it", map[string]string{"k.js": clean})
	w.want(w.grade(Push{ToMain: true, Main: "main"}), "F", "S003")
	w.git("push", "-q", "origin", "main")
	w.want(w.grade(Push{ToMain: true, Main: "main"}), "F", "S003")
}
