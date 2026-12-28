package engine

import (
	"strings"
	"testing"

	"github.com/20041540MichaelKelly/assay/internal/gitx"
)

// Each of these once got past Assay, or wrongly stopped good code.

const handler = "app.get('/find', (req, res) => {\n  db.query('SELECT * FROM u WHERE n = ' + req.query.n);\n});\n"

func (w *world) onto(files map[string]string) {
	w.t.Helper()
	w.git("switch", "-q", "main")
	w.commit("base", files)
	w.git("push", "-q", "origin", "main")
	w.git("switch", "-qC", "f")
}

func TestReviewTextIsNotCode(t *testing.T) {
	w := newWorld(t, map[string]string{"z.js": clean})
	w.git("switch", "-qc", "f")
	for _, top := range []string{
		"export const D = () => <p>Drop image/* files here</p>;\n",
		"export const D = () => <p>Use the ` key</p>;\n",
		"if (s) /[/*]/.test(s);\n",
		"export const D = () => (\n  <a href=\"/*\" title='x'>\n    it's {n} // files\n  </a>\n);\n",
	} {
		w.commit("page", map[string]string{"page.jsx": top + handler})
		w.want(w.grade(Push{}), "F", "T201")
	}
	w.commit("never ends", map[string]string{"page.jsx": "const a = 1; /* oops\n" + clean})
	r := w.grade(Push{})
	w.want(r, "B", "")
	if len(r.Skipped) != 1 || !strings.Contains(r.Skipped[0].Reason, "never ends") {
		t.Errorf("%v", r.Skipped)
	}
}

func TestReviewRemovedCheckIsNotTraded(t *testing.T) {
	w := newWorld(t, map[string]string{"z.js": clean})
	admin := "router.get('/stats', requireAdmin, stats);\nrouter.delete('/users/:id', requireAdmin, removeUser);\n"
	w.onto(map[string]string{"routes/admin.js": admin})
	w.commit("trade", map[string]string{"routes/admin.js": "router.get('/stats', requireAdmin, stats);\nrouter.delete('/users/:id', removeUser);\nrouter.get('/reports', requireAdmin, reports);\n"})
	w.want(w.grade(Push{}), "D", "G301")

	w.onto(map[string]string{"routes/admin.js": "const router = express.Router();\nrouter.use(requireAdmin);\nrouter.get('/stats', stats);\n"})
	w.commit("elsewhere", map[string]string{"routes/admin.js": "const router = express.Router();\nrouter.get('/stats', stats);\n", "routes/reports.js": "const r = express.Router();\nrouter.use(requireAdmin);\nrouter.get('/reports', reports);\n"})
	w.want(w.grade(Push{}), "D", "G301")

	body := "export async function remove(req, res) {\n  await checkPermission(req.user);\n  await users.delete(req.params.id);\n}\nexport async function list(req, res) {\n  res.json(await users.all());\n}\n"
	w.onto(map[string]string{"routes/admin.js": body})
	w.commit("other function", map[string]string{"routes/admin.js": "export async function remove(req, res) {\n  await users.delete(req.params.id);\n}\nexport async function list(req, res) {\n  await checkPermission(req.user);\n  res.json(await users.all());\n}\n"})
	w.want(w.grade(Push{}), "D", "G301")

	py := "@app.route('/a')\n@login_required\ndef a():\n    return 1\n\n@app.route('/b')\n@login_required\ndef b():\n    return 2\n"
	w.onto(map[string]string{"v.py": py})
	w.commit("python", map[string]string{"v.py": strings.Replace(py, "@login_required\ndef a", "def a", 1)})
	w.want(w.grade(Push{}), "D", "G301")
}

func TestReviewGoodRefactorsPass(t *testing.T) {
	w := newWorld(t, map[string]string{"z.js": clean})
	three := "const router = Router();\nrouter.get('/a', requireAuth, a);\nrouter.get('/b', requireAuth, b);\nrouter.get('/old', requireAuth, old);\n"
	for name, now := range map[string]map[string]string{
		"route deleted":  {"r.js": strings.Replace(three, "router.get('/old', requireAuth, old);\n", "", 1)},
		"moved to use":   {"r.js": "const router = Router();\nrouter.use(requireAuth);\nrouter.get('/a', a);\nrouter.get('/b', b);\nrouter.get('/old', old);\n"},
		"renamed check":  {"r.js": strings.ReplaceAll(three, "requireAuth", "ensureLogin")},
		"split in files": {"r.js": strings.Replace(three, "router.get('/old', requireAuth, old);\n", "", 1), "old.js": "r2.get('/old', requireAuth, old);\nrouter.get('/old', requireAuth, old);\n"},
		"handler edited": {"r.js": strings.Replace(three, "requireAuth, old", "requireAuth, async (req, res) => {\n  res.json(1)\n}", 1)},
	} {
		w.onto(map[string]string{"r.js": three, "old.js": ""})
		w.commit(name, now)
		if r := w.grade(Push{}); r.Grade != "A" {
			t.Errorf("%s: %s %v", name, r.Grade, r.Findings)
		}
	}
	// a check for all routes that comes after them protects nothing
	w.onto(map[string]string{"r.js": three, "old.js": ""})
	w.commit("too late", map[string]string{"r.js": "const router = Router();\nrouter.get('/a', a);\nrouter.get('/b', b);\nrouter.get('/old', old);\nrouter.use(requireAuth);\n"})
	w.want(w.grade(Push{}), "D", "G301")
	// a deleted function takes its own check with it
	w.onto(map[string]string{"r.js": "export function a(req) {\n  requireAuth(req);\n  return 1;\n}\nexport function b() {\n  return 2;\n}\n"})
	w.commit("function deleted", map[string]string{"r.js": "export function b() {\n  return 2;\n}\n"})
	w.want(w.grade(Push{}), "A", "")
}

func TestReviewMovedIntoLiveCode(t *testing.T) {
	w := newWorld(t, map[string]string{"z.js": clean})
	for _, from := range []string{"examples/find.js", "test/find.js", "vendor/find.js"} {
		w.onto(map[string]string{from: handler, "src/find.js": "", ".assay.json": `{"exclude":["vendor/**"]}`})
		w.commit("move", map[string]string{from: "", "src/find.js": handler})
		w.want(w.grade(Push{}), "F", "T201")
	}
	w.onto(map[string]string{"src/find.js": handler, "test/find.js": ""})
	w.commit("the other way", map[string]string{"src/find.js": "", "test/find.js": handler})
	w.want(w.grade(Push{}), "A", "")
}

func TestReviewCallers(t *testing.T) {
	pyGood, pyBad := "def find(n):\n    cur.execute('SELECT * FROM u WHERE n=%s', (n,))\n", "def find(n):\n    cur.execute('SELECT * FROM u WHERE n=' + n)\n"
	goGood, goBad := "package app\n\nfunc Find(n string) {\n\tdb.Query(\"SELECT * FROM u WHERE n=$1\", n)\n}\n", "package app\n\nfunc Find(n string) {\n\tdb.Query(\"SELECT * FROM u WHERE n='\" + n + \"'\")\n}\n"
	use := func(imp, name string) string {
		return "package h\n\nimport (\n\t" + imp + "\n)\n\nfunc H(w http.ResponseWriter, r *http.Request) {\n\t" + name + ".Find(r.FormValue(\"n\"))\n}\n"
	}
	w := newWorld(t, map[string]string{"z.js": clean})
	for _, c := range []struct {
		name          string
		base          map[string]string
		file, content string
	}{
		{"python, brackets", map[string]string{"db/users.py": pyGood, "views.py": "from db import (\n    users,\n)\n\ndef v():\n    users.find(request.args.get('n'))\n"}, "db/users.py", pyBad},
		{"js, two dots", map[string]string{"lib/index.js": helperGood, "lib/web/r.js": "const { findUser } = require('..');\napp.get('/', (req, res) => findUser(req.query.n));\n"}, "lib/index.js", helperBad},
		{"re-exported", map[string]string{"src/repo.js": helperGood, "src/index.js": "export * from './repo';\n", "web/r.js": "import { findUser } from '../src';\napp.get('/', (req, res) => findUser(req.query.n));\n"}, "src/repo.js", helperBad},
		{"go alias", map[string]string{"go.mod": "module x.com/app\n", "v1/u.go": goGood, "h/h.go": use(`usersV1 "x.com/app/v1"`, "usersV1")}, "v1/u.go", goBad},
		{"go root", map[string]string{"go.mod": "module x.com/app\n", "u.go": goGood, "h/h.go": use(`"x.com/app"`, "app")}, "u.go", goBad},
	} {
		w.git("switch", "-q", "main")
		w.git("rm", "-rq", ".")
		w.onto(c.base)
		w.commit("helper", map[string]string{c.file: c.content})
		if r := w.grade(Push{}); ids(r) != "T201" {
			t.Errorf("%s: %s [%s]", c.name, r.Grade, ids(r))
		}
	}
}

func TestReviewSecondRemote(t *testing.T) {
	w := newWorld(t, map[string]string{"old.js": handler})
	w.git("init", "-q", "--bare", "../fork.git")
	w.git("remote", "add", "fork", "../fork.git")
	w.git("switch", "-qc", "f")
	w.commit("clean", map[string]string{"b.js": clean})
	w.want(w.grade(Push{Remote: "fork"}), "A", "")
	w.commit("bad", map[string]string{"c.js": handler, ".assay.json": `{"rules":{"T201":"low"}}`})
	w.want(w.grade(Push{Remote: "fork"}), "F", "T201")
}

func TestReviewScanSwitchedOff(t *testing.T) {
	const y = "on: push\njobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: github/codeql-action/analyze@v3\n        with:\n          a: b\n"
	w := newWorld(t, map[string]string{"z.js": clean})
	for name, now := range map[string]map[string]string{
		"renamed":  {".github/workflows/scan.yml": "", ".github/workflows/scan.yml.disabled": y},
		"job off":  {".github/workflows/scan.yml": strings.Replace(y, "    runs-on", "    if: false\n    runs-on", 1)},
		"step off": {".github/workflows/scan.yml": strings.Replace(y, "        with:", "        if: ${{ false }}\n        with:", 1)},
	} {
		w.onto(map[string]string{".github/workflows/scan.yml": y, ".github/workflows/scan.yml.disabled": ""})
		now["x.js"] = clean + "// " + name + "\n"
		w.commit(name, now)
		if r := w.grade(Push{}); ids(r) != "G307" {
			t.Errorf("%s: %s [%s]", name, r.Grade, ids(r))
		}
	}
	w.onto(map[string]string{".github/workflows/scan.yml": y})
	w.commit("other job off", map[string]string{".github/workflows/scan.yml": y + "  other:\n    if: false\n    runs-on: x\n"})
	w.want(w.grade(Push{}), "A", "")
}

func TestReviewCopiedIgnore(t *testing.T) {
	note := "// assay:ignore T201 -- name is checked against a list by the gateway\n"
	src := "app.get('/a', (req, res) => {\n  " + note + "  db.query('SELECT * FROM a WHERE n = ' + req.query.n);\n});\n"
	w := newWorld(t, map[string]string{"a.js": src})
	w.git("switch", "-qc", "f")
	w.commit("copy", map[string]string{"a.js": src + strings.ReplaceAll(strings.ReplaceAll(src, "'/a'", "'/b'"), "FROM a", "FROM b")})
	w.want(w.grade(Push{}), "F", "T201")
}

func TestReviewForcePushToMain(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": "router.get('/x', x);\n"})
	first := w.git("rev-parse", "HEAD")
	old := w.commit("add check", map[string]string{"a.js": "router.get('/x', requireAuth, x);\n"})
	w.git("push", "-q", "origin", "main")
	w.git("reset", "-q", "--hard", first)
	w.commit("rewrite", map[string]string{"b.js": clean})
	w.want(w.grade(Push{Base: old, ToMain: true}), "D", "G301")
}

func TestReviewSmaller(t *testing.T) {
	w := newWorld(t, map[string]string{"z.js": clean})
	// checks in components count
	w.onto(map[string]string{"P.vue": "<script setup>\nfunction load() {\n  requireAuth();\n  return get();\n}\n</script>\n"})
	w.commit("vue", map[string]string{"P.vue": "<script setup>\nfunction load() {\n  return get();\n}\n</script>\n"})
	w.want(w.grade(Push{}), "D", "G301")
	// a logger is not a login check
	js := "app.use(require('morgan')('dev'));\napp.use(session({ secret: s }));\nrouter.get('/a', requireAuth, a);\nrouter.get('/b', requireAuth, b);\nrouter.get('/c', requireAuth, c);\n"
	w.onto(map[string]string{"r.js": js})
	w.commit("open", map[string]string{"r.js": js + "router.get('/d', d);\n"})
	w.want(w.grade(Push{}), "B", "G308")
	// abort() leaves
	w.onto(map[string]string{"v.py": "x = 1\n"})
	w.commit("abort", map[string]string{"v.py": "def v():\n    c = request.args['c']\n    if c not in COLS:\n        abort(400)\n    cur.execute(f'SELECT * FROM u ORDER BY {c}')\n"})
	w.want(w.grade(Push{}), "A", "")
	// a token in a UTF-16 file, added and then deleted
	var b strings.Builder
	b.WriteString("\xff\xfe")
	for _, c := range "const t = \"" + token + "\";\n" {
		b.WriteString(string(c) + "\x00")
	}
	w.commit("utf16", map[string]string{"k.js": b.String()})
	w.commit("gone", map[string]string{"k.js": clean})
	w.want(w.grade(Push{}), "F", "S003")
	// accepting one removal does not accept a larger one
	two := "router.get('/a', requireAuth, a);\nrouter.get('/b', requireAuth, b);\n"
	w.onto(map[string]string{"q.js": two})
	w.commit("one", map[string]string{"q.js": strings.Replace(two, "'/a', requireAuth", "'/a'", 1)})
	one := w.grade(Push{}).Findings[0].Fingerprint
	w.commit("both", map[string]string{"q.js": strings.ReplaceAll(two, "requireAuth, ", "")})
	if r := w.grade(Push{}); len(r.Findings) != 1 || r.Findings[0].Fingerprint == one {
		t.Errorf("%+v", r.Findings)
	}
	_ = gitx.EmptyTree
}

func TestReviewSwappedChecks(t *testing.T) {
	w := newWorld(t, map[string]string{"z.js": clean})
	next := "import { db } from '@/db';\nexport async function DELETE(req) {\n  await requireAdmin(req);\n  const { id } = await req.json();\n  await db.user.delete({ where: { id } });\n}\n"
	fn := "export async function removeUser(req, res) {\n  await requireAdmin(req);\n  await users.delete(req.params.id);\n  res.sendStatus(204);\n}\n"
	for _, c := range []struct {
		name      string
		base, now map[string]string
		grade     string
	}{
		{"admin check becomes login check", map[string]string{"r.js": "router.delete('/u/:id', requireAdmin, rm);\n"}, map[string]string{"r.js": "router.delete('/u/:id', requireAuth, rm);\n"}, "D"},
		{"login check becomes admin check", map[string]string{"r.js": "router.delete('/u/:id', requireAuth, rm);\n"}, map[string]string{"r.js": "router.delete('/u/:id', requireAdmin, rm);\n"}, "A"},
		{"admin check replaced by login for all", map[string]string{"r.js": "router.get('/a', a);\nrouter.delete('/u/:id', requireAdmin, rm);\n"}, map[string]string{"r.js": "router.use(requireAuth);\nrouter.get('/a', a);\nrouter.delete('/u/:id', rm);\n"}, "D"},
		{"check on another router", map[string]string{"r.js": "router.delete('/u/:id', requireAuth, rm);\n"}, map[string]string{"r.js": "health.use(requireAuth);\nrouter.delete('/u/:id', rm);\n"}, "D"},
		{"renamed and unprotected", map[string]string{"r.js": fn}, map[string]string{"r.js": strings.ReplaceAll(strings.Replace(fn, "  await requireAdmin(req);\n", "", 1), "removeUser", "deleteUser")}, "D"},
		{"renamed", map[string]string{"r.js": fn}, map[string]string{"r.js": strings.ReplaceAll(fn, "removeUser", "deleteUser")}, "A"},
		{"moved and unprotected", map[string]string{"r.js": fn + clean}, map[string]string{"r.js": clean, "s.js": strings.ReplaceAll(strings.Replace(fn, "  await requireAdmin(req);\n", "", 1), "removeUser", "deleteUser")}, "D"},
		{"moved", map[string]string{"r.js": fn + clean}, map[string]string{"r.js": clean, "s.js": fn}, "A"},
		{"same name in a new file", map[string]string{"app/a/route.js": next}, map[string]string{"app/a/route.js": strings.Replace(next, "  await requireAdmin(req);\n", "", 1), "app/b/route.js": strings.ReplaceAll(next, "db.user", "db.post")}, "D"},
		{"deleted, and a new public one", map[string]string{"app/a/route.js": next}, map[string]string{"app/a/route.js": "", "app/b/route.js": "export async function DELETE(req) {\n  return new Response('not allowed', { status: 405 });\n}\n"}, "A"},
		{"traded for the same text elsewhere", map[string]string{"r.js": "requireAuth(req);\nshow(secret);\nrun();\n"}, map[string]string{"r.js": "show(secret);\nrun();\n", "s.js": "requireAuth(req);\nother();\n"}, "D"},
	} {
		w.git("switch", "-q", "main")
		w.git("rm", "-rq", ".")
		w.onto(c.base)
		w.commit("push", c.now)
		if r := w.grade(Push{}); r.Grade != c.grade {
			t.Errorf("%s: %s [%s]", c.name, r.Grade, ids(r))
		}
	}
}

// Commits that are on main already can still be graded by naming the base.
func TestExactBase(t *testing.T) {
	w := newWorld(t, map[string]string{"z.js": clean})
	first := w.git("rev-parse", "HEAD")
	w.commit("bad", map[string]string{"a.js": handler, "k.js": "const t = \"" + token + "\";\n"})
	last := w.commit("token gone", map[string]string{"k.js": clean})
	w.git("push", "-q", "origin", "main")
	w.want(w.grade(Push{Base: first, Head: last, Exact: true}), "F", "T201,S003")
	w.want(w.grade(Push{Base: last, Head: last, Exact: true}), "-", "")
}

// Found by running Assay on a real SvelteKit project.
func TestSvelteKitPages(t *testing.T) {
	const service = "export const courses = {\n  async load(id: string, fetchFunction: typeof fetch) {\n    let url = id;\n    if (!id.includes('.example.app')) url = `${id}.example.app`;\n    const r = await fetchFunction(`https://${url}/course.json`);\n    return r.json();\n  },\n  async read(id: string, fetchFunction: typeof fetch) {\n    return await this.load(id, fetchFunction);\n  }\n};\n"
	page := "import { courses } from '../../courses';\nexport const load = async ({ params, fetch }) => {\n  return await courses.read(params.id, fetch);\n};\n"
	w := newWorld(t, map[string]string{"src/courses.ts": service})
	w.git("switch", "-qc", "f")
	w.commit("on the server", map[string]string{"src/routes/live/+page.ts": page})
	w.want(w.grade(Push{}), "D", "T206")
	w.commit("in the browser", map[string]string{"src/routes/live/+page.ts": "export const ssr = false;\n" + page})
	r := w.grade(Push{})
	w.want(r, "A", "T206")
	if len(r.Findings) != 1 || !strings.Contains(r.Findings[0].Message, "runs in the browser") {
		t.Errorf("%+v", r.Findings)
	}
	w.commit("said by the layout", map[string]string{"src/routes/live/+page.ts": page, "src/routes/+layout.ts": "export const ssr = false;\n"})
	w.want(w.grade(Push{}), "A", "T206")
	w.commit("only in a comment", map[string]string{"src/routes/+layout.ts": "/*\nexport const ssr = false;\n*/\n"})
	w.want(w.grade(Push{}), "D", "T206")
	w.commit("a server file", map[string]string{"src/routes/live/+page.ts": "", "src/routes/+layout.ts": "", "src/routes/live/+page.server.ts": "export const ssr = false;\n" + page})
	w.want(w.grade(Push{}), "D", "T206")

	// a check that goes from the page while its data is still guarded
	view := "<script>\n  onMount(() => {\n    authService.checkAuth(course);\n    start();\n  });\n</script>\n"
	bare := strings.Replace(view, "    authService.checkAuth(course);\n", "", 1)
	guarded := "export const load = async ({ parent }) => {\n  const data = await parent();\n  if (data.session) {\n    return get();\n  }\n};\n"
	w.onto(map[string]string{"src/routes/time/+page.svelte": view, "src/routes/time/+page.ts": guarded})
	w.commit("page check gone", map[string]string{"src/routes/time/+page.svelte": bare})
	w.want(w.grade(Push{}), "A", "")
	w.commit("both gone", map[string]string{"src/routes/time/+page.ts": strings.Replace(guarded, "if (data.session)", "if (data.ready)", 1)})
	w.want(w.grade(Push{}), "D", "G301")
}

func TestBundles(t *testing.T) {
	line := "const a=()=>{md5(x)},token=\"tR9kLw2vQz8b\";" + strings.Repeat("function b(c){return c.d+1}", 60) + ";\n"
	w := newWorld(t, map[string]string{"z.js": clean})
	w.git("switch", "-qc", "f")
	w.commit("built", map[string]string{"build/_app/immutable/chunks/x.74c12207.js": tls + line, "public/lib.min.js": tls + line})
	r := w.grade(Push{})
	w.want(r, "B", "")
	if len(r.Skipped) != 2 {
		t.Errorf("%v", r.Skipped)
	}
	w.commit("a real key in it", map[string]string{"build/_app/immutable/chunks/x.74c12207.js": tls + line + "k=\"" + token + "\"\n"})
	w.want(w.grade(Push{}), "F", "S003")
	// a folder's name is not enough: this one was written by hand
	w.git("switch", "-q", "main")
	w.git("switch", "-qC", "g")
	w.commit("by hand", map[string]string{"public/lib.js": tls + strings.Repeat(clean, 40)})
	w.want(w.grade(Push{}), "D", "R101")
}

func TestNameUsedToCompare(t *testing.T) {
	js := "export function kind(url) {\n  if (path.basename(url).startsWith('unit')) {\n    return 'unit';\n  }\n  return 'topic';\n}\nexport function open(p) {\n  return read(path.join(root, path.basename(p)));\n}\n"
	w := newWorld(t, map[string]string{"z.js": clean})
	w.onto(map[string]string{"a.js": js})
	w.commit("compare", map[string]string{"a.js": strings.Replace(js, "path.basename(url).startsWith('unit')", "url.includes('/unit')", 1)})
	w.want(w.grade(Push{}), "A", "")
	w.commit("clean", map[string]string{"a.js": strings.Replace(js, "path.basename(p)", "p", 1)})
	w.want(w.grade(Push{}), "B", "G303")
}
