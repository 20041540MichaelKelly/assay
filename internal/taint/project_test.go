package taint

import (
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

func project(files map[string]string) *Project {
	return &Project{
		Read: func(p string) (finding.File, bool) {
			c, ok := files[p]
			return finding.File{Path: p, Lang: finding.LangOf(p), Content: []byte(c)}, ok
		},
		List: func(d string) (out []string) {
			for f := range files {
				if path.Dir(f) == d {
					out = append(out, path.Base(f))
				}
			}
			sort.Strings(out)
			return
		},
	}
}

const (
	repoTS  = "import { db } from './pool';\nexport async function findUser(name: string) {\n  return db.query(`SELECT * FROM u WHERE n = '${name}'`);\n}\nexport const safeUser = (name: string) => db.query('SELECT * FROM u WHERE n = $1', [name]);\n"
	routeTS = "app.get('/u', async (req, res) => {\n  res.json(await findUser(req.query.name));\n});\n"
)

func TestAcrossFiles(t *testing.T) {
	const goMod = "module example.com/shop\n\ngo 1.24\n"
	for _, c := range []struct {
		name  string
		entry string
		files map[string]string
		want  string
	}{
		{"named import", "src/r.ts", map[string]string{"src/r.ts": "import { findUser } from './repo';\n" + routeTS, "src/repo.ts": repoTS}, "T201"},
		{"safe function in the same file", "src/r.ts", map[string]string{"src/r.ts": "import { safeUser as findUser } from './repo';\n" + routeTS, "src/repo.ts": repoTS}, ""},
		{"cleaned first", "src/r.ts", map[string]string{"src/r.ts": "import { findUser } from './repo';\napp.get('/', (req, res) => findUser(Number(req.query.n)))\n", "src/repo.ts": repoTS}, ""},
		{"renamed, .js ending", "src/r.ts", map[string]string{"src/r.ts": "import { findUser as f } from './repo.js';\napp.get('/', (req, res) => f(req.query.n))\n", "src/repo.ts": repoTS}, "T201"},
		{"namespace, folder index", "src/r.ts", map[string]string{"src/r.ts": "import * as repo from './repo';\napp.get('/', (req, res) => repo.findUser(req.query.n))\n", "src/repo/index.ts": repoTS}, "T201"},
		{"alias", "src/api/r.ts", map[string]string{"src/api/r.ts": "import { findUser } from '@/lib/repo';\n" + routeTS, "src/lib/repo.ts": repoTS}, "T201"},
		{"monorepo package", "apps/web/r.ts", map[string]string{"apps/web/r.ts": "import { findUser } from '@shop/db/repo';\n" + routeTS, "packages/db/src/repo.ts": repoTS}, "T201"},
		{"re-exported", "src/r.ts", map[string]string{"src/r.ts": "import { getUser } from './index';\napp.get('/', (req, res) => getUser(req.query.n))\n", "src/index.ts": "export { findUser as getUser } from './repo';\n", "src/repo.ts": repoTS}, "T201"},
		{"star re-export", "src/r.ts", map[string]string{"src/r.ts": "import { findUser } from '.';\n" + routeTS, "src/index.ts": "export * from './repo';\n", "src/repo.ts": repoTS}, "T201"},
		{"default export", "r.js", map[string]string{"r.js": "import run from './run';\napp.get('/', (req, res) => run(req.query.n))\n", "run.js": "import { exec } from 'child_process';\nexport default function (cmd) { exec('ls ' + cmd) }\n"}, "T202"},
		{"arrow as default export", "r.js", map[string]string{"r.js": "import run from './run';\napp.get('/', (req, res) => run(req.query.n))\n", "run.js": "import { exec } from 'child_process';\nexport default async (cmd) => { exec('ls ' + cmd) }\n"}, "T202"},
		{"named default export", "r.js", map[string]string{"r.js": "import run from './run';\napp.get('/', (req, res) => run(req.query.n))\n", "run.js": "import { exec } from 'child_process';\nexport default function runIt(cmd) { exec('ls ' + cmd) }\n"}, "T202"},
		{"require", "r.js", map[string]string{"r.js": "const { find } = require('./repo');\napp.get('/', (req, res) => find(req.query.n))\n", "repo.js": "function findUser(n) { return db.query('SELECT * FROM u WHERE n=' + n) }\nmodule.exports = { find: findUser };\n"}, "T201"},
		{"require whole", "r.js", map[string]string{"r.js": "const repo = require('./repo');\napp.get('/', (req, res) => repo.findUser(req.query.n))\n", "repo.js": "exports.findUser = (n) => db.query('SELECT * FROM u WHERE n=' + n);\n"}, "T201"},
		{"object of a class", "r.ts", map[string]string{"r.ts": "import { Repo } from './repo';\nconst users = new Repo();\napp.get('/', (req, res) => users.byName(req.query.n))\n", "repo.ts": "export class Repo {\n  async byName(n: string) { return this.db.query('SELECT * FROM u WHERE n=' + n) }\n}\n"}, "T201"},
		{"injected class", "c.ts", map[string]string{"c.ts": "import { Svc } from './svc';\n@Controller()\nexport class C {\n  constructor(private readonly svc: Svc) {}\n  @Get()\n  get(@Req() req) { return this.svc.byName(req.query.n) }\n}\n", "svc.ts": "export class Svc {\n  byName(n: string) { return this.db.query('SELECT * FROM u WHERE n=' + n) }\n}\n"}, "T201"},
		{"three files", "r.ts", map[string]string{"r.ts": "import { svc } from './svc';\napp.get('/', (req, res) => svc(req.query.n))\n", "svc.ts": "import { findUser } from './repo';\nexport const svc = (n) => findUser(n.trim());\n", "repo.ts": repoTS}, "T201"},
		{"files that import each other", "a.ts", map[string]string{"a.ts": "import { b } from './b';\nexport const a = (x) => b(x);\napp.get('/', (req, res) => a(req.query.n))\n", "b.ts": "import { a } from './a';\nexport const b = (x) => { if (y) a(x); return db.query('SELECT * FROM u WHERE n=' + x) }\n"}, "T201"},
		{"input read in another file", "r.ts", map[string]string{"r.ts": "import { getName } from './input';\napp.get('/', (req, res) => db.query('SELECT * FROM u WHERE n=' + getName(req)))\n", "input.ts": "export const getName = (req) => req.query.name;\n"}, "T201"},
		{"cleaned in another file", "r.ts", map[string]string{"r.ts": "import { toId } from './input';\napp.get('/', (req, res) => db.query('SELECT * FROM u WHERE n=' + toId(req.query.id)))\n", "input.ts": "export const toId = (x) => parseInt(x, 10);\n"}, ""},
		{"missing file", "r.ts", map[string]string{"r.ts": "import { findUser } from './gone';\n" + routeTS}, ""},
		{"package, not a file", "r.ts", map[string]string{"r.ts": "import { findUser } from 'some-lib';\n" + routeTS, "some-lib.ts": repoTS}, ""},
		{"above the root", "r.ts", map[string]string{"r.ts": "import { findUser } from '../../repo';\n" + routeTS, "repo.ts": repoTS}, ""},

		{"python from", "app/views.py", map[string]string{"app/views.py": "from app.db import find_user\n\n@app.route('/u')\ndef u():\n    return find_user(request.args['n'])\n", "app/db.py": "def find_user(n):\n    return cur.execute('SELECT * FROM u WHERE n=' + n)\n"}, "T201"},
		{"python relative, brackets", "app/views.py", map[string]string{"app/views.py": "from .db import (\n    other,\n    find_user as fu,\n)\n\ndef u():\n    return fu(n=request.args['n'])\n", "app/db.py": "def other(a):\n    pass\n\ndef find_user(m, n=None):\n    return cur.execute('SELECT * FROM u WHERE n=' + n)\n"}, "T201"},
		{"python module", "views.py", map[string]string{"views.py": "from lib import db\nimport lib.shell as sh\n\ndef u():\n    db.find(request.args['n'])\n    sh.run(request.args['n'])\n", "lib/__init__.py": "", "lib/db.py": "def find(n):\n    cur.execute('SELECT * FROM u WHERE n=%s', (n,))\n", "lib/shell.py": "import os\ndef run(c):\n    os.system('x ' + c)\n"}, "T202"},
		{"python class", "views.py", map[string]string{"views.py": "from repo import UserRepo\n\nrepo = UserRepo(conn)\n\ndef u():\n    return repo.by_name(request.args['n'])\n", "repo.py": "class UserRepo:\n    def by_name(self, n):\n        return self.cur.execute(f\"SELECT * FROM u WHERE n = '{n}'\")\n"}, "T201"},

		{"go same package", "h/h.go", map[string]string{"go.mod": goMod, "h/h.go": "package h\n\nfunc H(w http.ResponseWriter, r *http.Request) {\n\tfindUser(r.FormValue(\"n\"))\n}\n", "h/db.go": "package h\n\nfunc findUser(n string) {\n\tdb.Query(\"SELECT * FROM u WHERE n='\" + n + \"'\")\n}\n", "h/h_test.go": "package h\n"}, "T201"},
		{"go other package", "h/h.go", map[string]string{"go.mod": goMod, "h/h.go": "package h\n\nimport (\n\t\"net/http\"\n\n\t\"example.com/shop/internal/store\"\n)\n\nfunc H(w http.ResponseWriter, r *http.Request) {\n\tstore.FindUser(r.Context(), r.FormValue(\"n\"))\n}\n", "internal/store/s.go": "package store\n\nfunc FindUser(ctx context.Context, n string) {\n\tdb.QueryContext(ctx, \"SELECT * FROM u WHERE n='\"+n+\"'\")\n}\n"}, "T201"},
		{"go method of a field", "h/h.go", map[string]string{"go.mod": goMod, "h/h.go": "package h\n\nimport \"example.com/shop/store\"\n\ntype S struct{ users *store.Users }\n\nfunc (s *S) H(w http.ResponseWriter, r *http.Request) {\n\ts.users.ByName(r.FormValue(\"n\"))\n}\n", "store/s.go": "package store\n\nfunc (u *Users) ByName(n string) {\n\tu.db.Exec(fmt.Sprintf(\"DELETE FROM u WHERE n='%s'\", n))\n}\n"}, "T201"},
		{"go safe", "h/h.go", map[string]string{"go.mod": goMod, "h/h.go": "package h\n\nimport \"example.com/shop/store\"\n\nfunc H(w http.ResponseWriter, r *http.Request) {\n\tstore.ByName(r.FormValue(\"n\"))\n}\n", "store/s.go": "package store\n\nfunc ByName(n string) {\n\tdb.Exec(\"DELETE FROM u WHERE n=$1\", n)\n}\n"}, ""},

		{"vue", "P.vue", map[string]string{"P.vue": "<template>\n  <p>don't {{ q }}</p>\n  <div v-html=\"q\"></div>\n</template>\n<script setup>\nconst route = useRoute();\nconst q = route.query.q;\n</script>\n"}, "T204"},
		{"vue clean", "P.vue", map[string]string{"P.vue": "<template><div v-html=\"q\"></div></template>\n<script setup>\nconst q = DOMPurify.sanitize(route.query.q);\n</script>\n"}, ""},
		{"svelte", "P.svelte", map[string]string{"P.svelte": "<script>\n  const q = new URLSearchParams(location.search).get('q');\n</script>\n<p>{q}</p>\n{@html q}\n"}, "T204"},
		{"astro", "p.astro", map[string]string{"p.astro": "---\nconst q = Astro.url.searchParams.get('q');\n---\n<div set:html={q} />\n"}, "T204"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := project(c.files)
			f, _ := p.Read(c.entry)
			fs, note := p.Scan(f)
			if got := ids(fs); got != c.want || note != "" {
				t.Errorf("got [%s] want [%s] %s", got, c.want, note)
			}
			again, _ := project(c.files).Scan(f)
			if ids(again) != ids(fs) {
				t.Error("a second run differs")
			}
		})
	}
}

func TestTraceAcrossFiles(t *testing.T) {
	p := project(map[string]string{"src/r.ts": "import { svc } from './svc';\napp.get('/', (req, res) => {\n  svc(req.query.n);\n})\n", "src/svc.ts": "import { findUser } from './repo';\nexport const svc = (n) => {\n  const t = n.trim();\n  return findUser(t);\n};\n", "src/repo.ts": repoTS})
	f, _ := p.Read("src/r.ts")
	fs, _ := p.Scan(f)
	if len(fs) != 1 {
		t.Fatal(ids(fs))
	}
	var got []string
	for _, s := range fs[0].Trace {
		got = append(got, s.Path+":"+itoa(s.Line)+" "+s.Note)
	}
	want := ":3 user input enters here: req.query.n|:3 passed to svc()|src/svc.ts:3 stored in t|src/svc.ts:4 passed to findUser()|:3 reaches db.query() in src/repo.ts:3"
	if fs[0].Line != 3 || fs[0].Path != "src/r.ts" || strings.Join(got, "|") != want {
		t.Errorf("line %d\n got %s\nwant %s", fs[0].Line, strings.Join(got, "|"), want)
	}
}

func TestShape(t *testing.T) {
	shape := func(src string) string {
		p := project(map[string]string{"a.ts": src})
		f, _ := p.Read("a.ts")
		return p.Shape(f)
	}
	a := shape(repoTS)
	if a != shape("// moved down\n\n"+repoTS) || a == shape(strings.Replace(repoTS, "${name}", "${Number(name)}", 1)) {
		t.Error("the shape should change with the danger, not with the layout")
	}
}
