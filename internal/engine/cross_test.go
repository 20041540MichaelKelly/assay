package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

const (
	helperBad  = "export function findUser(name) {\n  return db.query(`SELECT * FROM u WHERE n = '${name}'`);\n}\n"
	helperGood = "export function findUser(name) {\n  return db.query('SELECT * FROM u WHERE n = $1', [name]);\n}\n"
	caller     = "import { findUser } from './repo';\napp.get('/u', async (req, res) => {\n  res.json(await findUser(req.query.name));\n});\n"
)

func TestNewCallIntoOldHelper(t *testing.T) {
	w := newWorld(t, map[string]string{"src/repo.js": helperBad})
	w.git("switch", "-qc", "f")
	w.commit("call it", map[string]string{"src/r.js": caller})
	r := w.grade(Push{})
	w.want(r, "F", "T201")
	if f := r.Findings[0]; f.Path != "src/r.js" || f.Line != 3 || f.Trace[len(f.Trace)-1] != (finding.Step{Path: "src/repo.js", Line: 2, Note: "reaches db.query()"}) {
		t.Errorf("%+v", f)
	}
}

func TestHelperMadeDangerous(t *testing.T) {
	w := newWorld(t, map[string]string{"src/repo.js": helperGood, "src/r.js": caller, "src/other.js": "import { findUser } from './repo';\nfindUser('bob');\n"})
	w.git("switch", "-qc", "f")
	w.commit("helper only", map[string]string{"src/repo.js": helperBad})
	r := w.grade(Push{})
	w.want(r, "F", "T201")
	if f := r.Findings[0]; f.Path != "src/r.js" || !strings.Contains(f.Message, "did not change") {
		t.Errorf("%+v", f)
	}
	// the other way round, and a change that makes no difference
	w.git("switch", "-qc", "g")
	w.git("push", "-q", "-f", "origin", "g:main")
	w.git("fetch", "-q")
	w.commit("fix", map[string]string{"src/repo.js": helperGood})
	w.want(w.grade(Push{}), "A", "")
	w.commit("layout", map[string]string{"src/repo.js": "// note\n" + helperBad})
	w.want(w.grade(Push{}), "A", "")
}

func TestHelperTwoFilesAway(t *testing.T) {
	w := newWorld(t, map[string]string{
		"src/repo.js": helperGood,
		"src/svc.js":  "import { findUser } from './repo';\nexport const lookup = (n) => findUser(n.trim());\n",
		"src/r.js":    "import { lookup } from './svc';\napp.get('/u', (req, res) => lookup(req.query.name));\n",
	})
	w.git("switch", "-qc", "f")
	w.commit("helper only", map[string]string{"src/repo.js": helperBad})
	r := w.grade(Push{})
	w.want(r, "F", "T201")
	if r.Findings[0].Path != "src/r.js" {
		t.Errorf("%+v", r.Findings[0])
	}
}

func TestGoAndPythonHelpers(t *testing.T) {
	w := newWorld(t, map[string]string{
		"go.mod":     "module x.io/a\n",
		"h/h.go":     "package h\n\nimport \"x.io/a/store\"\n\nfunc H(w http.ResponseWriter, r *http.Request) {\n\tstore.ByName(r.FormValue(\"n\"))\n}\n",
		"store/s.go": "package store\n\nfunc ByName(n string) {\n\tdb.Query(\"SELECT * FROM u WHERE n=$1\", n)\n}\n",
		"v.py":       "from lib.db import find\n\ndef v():\n    find(request.args['n'])\n",
		"lib/db.py":  "def find(n):\n    cur.execute('SELECT * FROM u WHERE n=%s', (n,))\n",
	})
	w.git("switch", "-qc", "f")
	w.commit("both", map[string]string{
		"store/s.go": "package store\n\nfunc ByName(n string) {\n\tdb.Query(\"SELECT * FROM u WHERE n='\" + n + \"'\")\n}\n",
		"lib/db.py":  "def find(n):\n    cur.execute('SELECT * FROM u WHERE n=' + n)\n",
	})
	r := w.grade(Push{})
	w.want(r, "F", "T201,T201")
}

func TestIgnoreInUnchangedCallerIsTrusted(t *testing.T) {
	c := strings.Replace(caller, "  res.json", "  // assay:ignore T201 -- names come from a fixed list upstream\n  res.json", 1)
	w := newWorld(t, map[string]string{"src/repo.js": helperGood, "src/r.js": c})
	w.git("switch", "-qc", "f")
	w.commit("helper only", map[string]string{"src/repo.js": helperBad})
	w.want(w.grade(Push{}), "A", "")
}

func TestComponents(t *testing.T) {
	w := newWorld(t, map[string]string{"a.js": clean})
	w.git("switch", "-qc", "f")
	w.commit("vue", map[string]string{"P.vue": "<template>\n  <div v-html=\"q\" />\n</template>\n<script setup>\nconst q = route.query.q;\nconst a = new https.Agent({ rejectUnauthorized: false });\n</script>\n"})
	r := w.grade(Push{})
	w.want(r, "D", "T204,R101")
	if f := r.Findings[0]; f.Line != 2 || f.Snippet != `<div v-html="q" />` {
		t.Errorf("%+v", f)
	}
}

func TestOpenRoute(t *testing.T) {
	js := "router.get('/orders', requireAuth, list);\nrouter.post('/orders', requireAuth, create);\nrouter.get('/orders/:id', requireAuth, one);\n"
	py := "@app.get('/a')\ndef a(u=Depends(get_current_user)):\n    pass\n\n@app.get('/b')\n@login_required\ndef b():\n    pass\n\n@app.post('/c')\nasync def c(\n    item: Item,\n    user: User = Depends(current_user),\n):\n    pass\n\n"
	w := newWorld(t, map[string]string{"a.js": js, "b.py": py, "c.js": "app.use(requireAuth);\n" + js, "d.js": "app.get('/a', x);\napp.get('/b', y);\n"})
	w.git("switch", "-qc", "f")
	w.commit("open", map[string]string{
		"a.js": js + "router.get('/health', ok);\nrouter.delete('/orders/:id', async (req, res) => {\n  res.json(1);\n});\n",
		"b.py": py + "@app.delete('/d')\ndef verify_d():\n    pass\n",
		"c.js": "app.use(requireAuth);\n" + js + "router.delete('/orders/:id', remove);\n",
		"d.js": "app.get('/a', x);\napp.get('/b', y);\napp.get('/c', z);\napp.get('/d', z);\n",
	})
	r := w.grade(Push{})
	w.want(r, "B", "G308,G308")
	if r.Findings[0].Path != "a.js" || r.Findings[0].Line != 5 || r.Findings[1].Path != "b.py" || r.Findings[1].Line != 17 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestFolderAcrossFiles(t *testing.T) {
	w := newWorld(t, map[string]string{"src/repo.js": helperBad, "src/r.js": caller})
	r, err := GradeFolder(w.dir, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w.want(r, "F", "T201")
	if r.Findings[0].Severity != finding.Critical {
		t.Error(r.Findings[0].Severity)
	}
}

// A project can call its login check anything. Assay reads what it does.
func TestOwnLoginCheck(t *testing.T) {
	m := map[string]string{"lib/gate.ts": "export async function whoGoesThere() {\n  const s = await read()\n  if (!s) throw new Response('no', { status: 401 })\n  return s.user\n}\n"}
	for _, n := range []string{"orders", "users", "teams", "files", "plans"} {
		m["app/api/"+n+"/route.ts"] = "import { whoGoesThere } from '@/lib/gate'\nexport async function GET() {\n  const user = await whoGoesThere()\n  return Response.json(await list(user))\n}\n"
	}
	w := newWorld(t, m)
	w.git("switch", "-qc", "f")
	w.commit("open one", map[string]string{"app/api/purge/route.ts": "export async function POST() {\n  await purge()\n  return Response.json({})\n}\n"})
	r := w.grade(Push{})
	w.want(r, "B", "G308")
	if f := r.Findings[0]; f.Path != "app/api/purge/route.ts" || !strings.Contains(f.Message, "5 of the 5") || !strings.Contains(f.Message, "whoGoesThere()") {
		t.Errorf("%+v", f)
	}
	w.onto(map[string]string{"z.js": clean})
	w.commit("take one out", map[string]string{"app/api/users/route.ts": "export async function GET() {\n  return Response.json(await list())\n}\n"})
	w.want(w.grade(Push{}), "D", "G301")
	// one route that was open before is not this push's doing
	w = newWorld(t, map[string]string{"r.js": "router.get('/a', requireAuth, a);\nrouter.get('/b', requireAuth, b);\nrouter.get('/d', (q, r) => r.json(1));\n"})
	w.git("switch", "-qc", "f")
	w.commit("one more with a check", map[string]string{"r.js": "router.get('/a', requireAuth, a);\nrouter.get('/b', requireAuth, b);\nrouter.get('/c', requireAuth, c);\nrouter.get('/d', (q, r) => r.json(1));\n"})
	w.want(w.grade(Push{}), "A", "")
}
