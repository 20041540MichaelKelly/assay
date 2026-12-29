package taint

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

func scan(p, src string) ([]finding.Finding, string) {
	return Scan(finding.File{Path: p, Lang: finding.LangOf(p), Content: []byte(src)})
}

func ids(fs []finding.Finding) string {
	var o []string
	for _, f := range fs {
		o = append(o, f.RuleID)
	}
	return strings.Join(o, ",")
}

type tc struct{ name, path, src, want string }

func run(t *testing.T, cs []tc) {
	for _, c := range cs {
		t.Run(c.name, func(t *testing.T) {
			fs, note := scan(c.path, c.src)
			if got := ids(fs); got != c.want || note != "" {
				t.Errorf("got [%s] want [%s] %s\n%s", got, c.want, note, c.src)
			}
		})
	}
}

func TestJS(t *testing.T) {
	run(t, []tc{
		{"sql template", "a.ts", "app.get('/u', async (req, res) => {\n  const id = req.query.id;\n  const r = await db.query(`SELECT * FROM u WHERE id = ${id}`);\n  res.json(r);\n});", "T201"},
		{"sql params", "a.ts", "app.get('/u', async (req, res) => {\n  const id = req.query.id;\n  const r = await db.query('SELECT * FROM u WHERE id = $1', [id]);\n});", ""},
		{"sql concat in var", "a.js", "function h(req, res) {\n  const { name } = req.body;\n  let q = 'SELECT * FROM u';\n  q += ' WHERE name = \"' + name + '\"';\n  conn.query(q, cb);\n}", "T201"},
		{"sql number", "a.js", "const id = Number(req.params.id);\ndb.query(`SELECT * FROM u WHERE id = ${id}`)", ""},
		{"sql arithmetic", "a.js", "const off = (req.query.page - 1) * 10;\ndb.query(`SELECT * FROM u LIMIT 10 OFFSET ${off}`)", ""},
		{"sql tagged", "a.ts", "const id = req.query.id;\nawait prisma.$queryRaw`SELECT * FROM u WHERE id = ${id}`;\nawait sql`SELECT ${id}`", ""},
		{"prisma unsafe generic", "a.ts", "const id = req.query.id;\nawait prisma.$queryRawUnsafe<User[]>(`SELECT * FROM u WHERE id = ${id}`)", "T201"},
		{"prisma raw", "a.ts", "const s = req.query.sort;\nawait prisma.$queryRaw`SELECT * FROM u ORDER BY ${Prisma.raw(s)}`", "T201"},
		{"allowlist return", "a.ts", "const s = req.query.sort;\nif (!ALLOWED.includes(s)) return res.status(400).end();\ndb.query(`SELECT * FROM u ORDER BY ${s}`)", ""},
		{"allowlist throw set", "a.ts", "const s = req.query.sort as string;\nif (!COLS.has(s)) {\n  throw new Error('bad');\n}\ndb.query(`SELECT * FROM u ORDER BY ${s}`)", ""},
		{"allowlist ternary", "a.ts", "const s = COLS.includes(req.query.sort) ? req.query.sort : 'id';\ndb.query(`SELECT * FROM u ORDER BY ${s}`)", ""},
		{"ternary literals", "a.ts", "const d = req.query.dir === 'desc' ? 'DESC' : 'ASC';\ndb.query(`SELECT * FROM u ORDER BY id ${d}`)", ""},
		{"allowlist redirect", "a.ts", "const s = req.query.sort;\nif (!ALLOWED.includes(s)) redirect('/users');\ndb.query(`SELECT * FROM u ORDER BY ${s}`)", ""},
		{"allowlist not found", "a.ts", "const s = req.query.sort;\nif (!ALLOWED.includes(s)) { notFound() }\ndb.query(`SELECT * FROM u ORDER BY ${s}`)", ""},
		{"a response redirect goes on", "a.ts", "const s = req.query.sort;\nif (!ALLOWED.includes(s)) res.redirect('/users');\ndb.query(`SELECT * FROM u ORDER BY ${s}`)", "T201"},
		{"check without leaving", "a.ts", "const s = req.query.sort;\nif (!ALLOWED.includes(s)) { console.warn('odd') }\ndb.query(`SELECT * FROM u ORDER BY ${s}`)", "T201"},
		{"inside positive check", "a.ts", "const s = req.query.sort;\nif (ALLOWED.includes(s)) { db.query(`SELECT * FROM u ORDER BY ${s}`) }", ""},
		{"after positive check", "a.ts", "const s = req.query.sort;\nif (ALLOWED.includes(s)) { log(s) }\ndb.query(`SELECT * FROM u ORDER BY ${s}`)", "T201"},
		{"cleaned in one branch", "a.ts", "let s = req.query.sort;\nif (x) { s = 'id' }\ndb.query(`SELECT * FROM u ORDER BY ${s}`)", "T201"},
		{"cleaned in both", "a.ts", "let s = req.query.sort;\nif (x) { s = 'id' } else { s = 'name' }\ndb.query(`SELECT * FROM u ORDER BY ${s}`)", ""},
		{"through function", "a.ts", "function find(name) {\n  return db.query(\"SELECT * FROM u WHERE n = '\" + name + \"'\");\n}\napp.get('/', (req, res) => { find(req.query.name) })", "T201"},
		{"through two functions, used before defined", "a.ts", "app.get('/', (req, res) => a(req.query.name));\nconst a = (x) => b(x.trim());\nconst b = async (y: string) => { await pool.query('SELECT * FROM t WHERE a=' + y) }", "T201"},
		{"function never given input", "a.ts", "function find(name) {\n  return db.query(\"SELECT * FROM u WHERE n = '\" + name + \"'\");\n}\nfind('bob')", ""},
		{"function returns input", "a.ts", "const getId = (req) => req.query.id;\napp.get('/', (req, res) => { db.query('SELECT * FROM u WHERE id=' + getId(req)) })", "T201"},
		{"returns its argument", "a.ts", "const wrap = (s) => `'${s}'`;\ndb.query('SELECT * FROM u WHERE id=' + wrap(req.query.id))", "T201"},
		{"graphql query", "a.ts", "client.query({ query: Q, variables: { id: req.params.id } })", ""},
		{"pg object", "a.ts", "pool.query({ text: `SELECT * FROM u WHERE id=${req.params.id}`, values: [] })", "T201"},
		{"search library", "a.ts", "const r = await search.query(req.query.q)", ""},
		{"exec", "a.js", "const { exec } = require('child_process');\nexec('ping ' + req.query.host)", "T202"},
		{"regexp exec", "a.js", "const { spawn } = require('child_process');\nconst m = /x/.exec(req.query.host); re.exec(req.query.host)", ""},
		{"execFile", "a.js", "const { execFile } = require('child_process');\nexecFile('ping', ['-c1', req.query.host])", ""},
		{"spawn shell", "a.js", "const cp = require('child_process');\ncp.spawn('ls', [req.query.d], { shell: true })", "T202"},
		{"spawn sh -c", "a.js", "import { spawn } from 'node:child_process'\nspawn('sh', ['-c', `ls ${req.query.d}`])", "T202"},
		{"eval", "a.js", "eval(req.body.code)", "T203"},
		{"new function", "a.js", "const f = new Function('a', req.body.code)", "T203"},
		{"innerHTML hash", "a.js", "const h = location.hash.slice(1);\ndocument.getElementById('x').innerHTML = '<b>' + h + '</b>'", "T204"},
		{"innerHTML var", "a.js", "el.innerHTML = decodeURIComponent(window.location.search)", "T204"},
		{"innerHTML clean", "a.js", "el.innerHTML = DOMPurify.sanitize(location.hash)", ""},
		{"textContent", "a.js", "el.textContent = location.hash", ""},
		{"dangerously", "a.tsx", "export default function P({ searchParams }) {\n  return <div dangerouslySetInnerHTML={{ __html: searchParams.q }} />\n}", "T204"},
		{"dangerously await", "a.tsx", "export default async function P({ params }: { params: Promise<{ id: string }> }) {\n  const { id } = await params;\n  return <div dangerouslySetInnerHTML={{ __html: `<b>${id}</b>` }} />\n}", "T204"},
		{"jsx escaped", "a.tsx", "export default function P({ searchParams }) {\n  return <p>don't {searchParams.q}</p>\n}", ""},
		{"res.send html", "a.js", "app.get('/', (req, res) => res.send(`<h1>Hi ${req.query.name}</h1>`))", "T204"},
		{"res.send raw", "a.js", "app.get('/', (req, res) => { res.send(req.query.name) })", "T204"},
		{"res.send object", "a.js", "app.post('/', (req, res) => { res.send({ ok: true, body: req.body }) })", ""},
		{"res.json", "a.js", "app.post('/', (req, res) => { res.json(req.body) })", ""},
		{"path", "a.js", "const fs = require('fs'); const path = require('path');\napp.get('/f', (req, res) => { fs.readFile(path.join(__dirname, 'files', req.query.f), cb) })", "T205"},
		{"path basename", "a.js", "const fs = require('fs');\nfs.readFile(path.join(dir, path.basename(req.query.f)), cb)", ""},
		{"path checked", "a.js", "const p = path.resolve(ROOT, req.query.f);\nif (!p.startsWith(ROOT)) return res.sendStatus(403);\nfs.readFile(p, cb)", ""},
		{"sendFile root", "a.js", "res.sendFile(req.params.f, { root: DIR })", ""},
		{"sendFile", "a.js", "res.sendFile('/srv/' + req.params.f)", "T205"},
		{"ssrf", "a.ts", "export async function GET(request: Request) {\n  const u = new URL(request.url).searchParams.get('u');\n  return fetch(u!);\n}", "T206"},
		{"ssrf fixed host", "a.ts", "const r = await fetch(`https://api.x.com/u/${req.params.id}`)", ""},
		{"ssrf base var", "a.ts", "const r = await fetch(`${API}/u/${req.params.id}`)", ""},
		{"ssrf host part", "a.ts", "const r = await axios.get('https://' + req.query.host + '/x')", "T206"},
		{"ssrf axios object", "a.ts", "await axios({ method: 'GET', url: req.body.url })", "T206"},
		{"ssrf body field is fine", "a.ts", "await axios({ method: 'POST', url: X, data: req.body })\nawait fetch(X, { body: req.body.a })", ""},
		{"redirect", "a.js", "res.redirect(req.query.next)", "T207"},
		{"redirect code", "a.js", "res.redirect(302, req.query.next)", "T207"},
		{"redirect own", "a.js", "res.redirect(`/users/${req.params.id}`)", ""},
		{"redirect slash", "a.js", "res.redirect('/' + req.query.next)", "T207"},
		{"redirect location", "a.js", "const p = new URLSearchParams(location.search);\nwindow.location.href = p.get('next')", "T207"},
		{"template", "a.js", "ejs.render(req.body.tpl, {})", "T208"},
		{"nosql", "a.js", "app.post('/l', async (req, res) => { const u = await User.findOne({ email: req.body.email, pw: req.body.pw }) })", "T209"},
		{"nosql string", "a.js", "const u = await User.findOne({ email: String(req.body.email) })", ""},
		{"nosql param", "a.js", "const u = await User.findOne({ _id: req.params.id })", ""},
		{"nosql typeof", "a.js", "const { email } = req.body;\nif (typeof email !== 'string') return res.sendStatus(400);\nawait User.findOne({ email })", ""},
		{"array find", "a.js", "const x = Items.find((i) => i.id === req.query.id)", ""},
		{"for of", "a.js", "for (const id of req.body.ids) {\n  db.query(`DELETE FROM u WHERE id = ${id}`)\n}", "T201"},
		{"forEach", "a.js", "req.body.ids.forEach((id) => { db.query(`DELETE FROM u WHERE id = ${id}`) })", "T201"},
		{"map join", "a.js", "const l = req.body.ids.map((id) => `'${id}'`).join(',');\ndb.query(`DELETE FROM u WHERE id IN (${l})`)", "T201"},
		{"map number", "a.js", "const l = req.body.ids.map(Number).join(',');\ndb.query(`DELETE FROM u WHERE id IN (${l})`)", ""},
		{"destructured handler", "a.js", "app.get('/', ({ query }, res) => { db.query('SELECT * FROM u WHERE id=' + query.id) })", "T201"},
		{"object fields apart", "a.js", "const o = { id: req.query.id, role: 'admin' };\ndb.query(`SELECT * FROM u WHERE role = '${o.role}'`)", ""},
		{"object field", "a.js", "const o = { id: req.query.id, role: 'admin' };\ndb.query(`SELECT * FROM u WHERE id = '${o.id}'`)", "T201"},
		{"this field", "a.ts", "class A { run(req) { this.id = req.query.id; this.db.query('SELECT * FROM u WHERE id=' + this.id) } }", "T201"},
		{"koa", "a.js", "router.get('/', async (ctx) => { await db.query('SELECT * FROM u WHERE id=' + ctx.query.id) })", "T201"},
		{"next json", "a.ts", "export async function POST(req: NextRequest) {\n  const body = await req.json();\n  await sql.unsafe(`INSERT INTO t VALUES ('${body.name}')`);\n}", "T201"},
		{"length", "a.js", "db.query(`SELECT * FROM u LIMIT ${req.body.ids.length}`)", ""},
		{"replace keeps class", "a.js", "const t = req.query.t.replace(/[^a-z0-9_]/gi, '');\ndb.query(`SELECT * FROM ${t}`)", ""},
		{"comment and string", "a.js", "// db.query(`SELECT ${req.query.id}`)\nconst s = 'db.query(req.query.id)'", ""},
		{"regex test guard", "a.js", "const id = req.query.id;\nif (!/^[a-z0-9]+$/.test(id)) return;\ndb.query(`SELECT * FROM u WHERE id='${id}'`)", ""},
		{"loose regex", "a.js", "const id = req.query.id;\nif (!/[a-z0-9]+/.test(id)) return;\ndb.query(`SELECT * FROM u WHERE id='${id}'`)", "T201"},
		{"equality", "a.js", "const k = req.query.k;\nif (k !== 'a' && k !== 'b') return;\ndb.query(`SELECT * FROM ${k}`)", ""},
		{"helper named for safety", "a.ts", "const getSafeUrl = (u) => { if (bad(u)) u = '/'; return u };\nres.redirect(getSafeUrl(req.query.next))", ""},
		{"helper named for danger", "a.ts", "const getUnsafeUrl = (u) => u;\nres.redirect(getUnsafeUrl(req.query.next))", "T207"},
		{"own address", "a.ts", "const u = new URL(window.location.href);\nu.searchParams.delete('x');\nwindow.location.href = u.toString()", ""},
		{"redirect to own request", "a.ts", "export function middleware(request) { return NextResponse.redirect(new URL('/login', request.url)) }", ""},
		{"back to referrer", "a.js", "res.redirect(req.get('Referrer') || '/')", ""},
		{"header into sql", "a.js", "db.query('SELECT * FROM u WHERE t=' + req.headers['x-id'])", "T201"},
		{"plain end", "a.js", "res.end(req.params.user)", ""},
		{"internal params name", "a.ts", "function run(q: string, params: P) { return db.query('SELECT * FROM t WHERE a = ' + params.a) }", ""},
	})
}

func TestPython(t *testing.T) {
	run(t, []tc{
		{"fstring", "a.py", "@app.route('/u')\ndef u():\n    uid = request.args.get('id')\n    cur.execute(f\"SELECT * FROM u WHERE id = {uid}\")\n    return 'ok'\n", "T201"},
		{"params", "a.py", "def u():\n    uid = request.args.get('id')\n    cur.execute(\"SELECT * FROM u WHERE id = %s\", (uid,))\n", ""},
		{"percent", "a.py", "def u():\n    cur.execute(\"SELECT * FROM u WHERE id = '%s'\" % request.form['id'])\n", "T201"},
		{"percent tuple", "a.py", "def u():\n    cur.execute(\"SELECT * FROM u WHERE id = '%s' AND a = %s\" % (request.form['id'], 1))\n", "T201"},
		{"format", "a.py", "def u():\n    q = \"SELECT * FROM u WHERE id = {}\".format(request.values['id'])\n    db.execute(q)\n", "T201"},
		{"int", "a.py", "def u():\n    uid = int(request.args['id'])\n    cur.execute(f\"SELECT * FROM u WHERE id = {uid}\")\n", ""},
		{"fastapi str", "a.py", "@app.get('/u/{name}')\nasync def u(name: str, db: Session = Depends(get_db)):\n    db.execute(text(f\"SELECT * FROM u WHERE n = '{name}'\"))\n", "T201"},
		{"fastapi int", "a.py", "@app.get('/u/{uid}')\nasync def u(uid: int, db=Depends(get_db)):\n    db.execute(f\"SELECT * FROM u WHERE id = {uid}\")\n", ""},
		{"plain function", "a.py", "def u(name: str):\n    db.execute(f\"SELECT * FROM {name}\")\n", ""},
		{"os.system", "a.py", "def p():\n    os.system('ping ' + request.args['h'])\n", "T202"},
		{"subprocess list", "a.py", "import subprocess\ndef p():\n    subprocess.run(['ping', request.args['h']])\n", ""},
		{"subprocess shell", "a.py", "import subprocess\ndef p():\n    h = request.args['h']\n    subprocess.run(\n        f'ping {h}',\n        shell=True,\n    )\n", "T202"},
		{"shlex", "a.py", "import subprocess\ndef p():\n    h = shlex.quote(request.args['h'])\n    subprocess.run(f'ping {h}', shell=True)\n", ""},
		{"eval", "a.py", "def p():\n    return eval(request.data)\n", "T203"},
		{"literal_eval", "a.py", "def p():\n    return ast.literal_eval(request.data)\n", ""},
		{"open", "a.py", "def p():\n    with open(os.path.join('files', request.args['f'])) as f:\n        return f.read()\n", "T205"},
		{"secure_filename", "a.py", "def p():\n    f = secure_filename(request.files['f'].filename)\n    open(os.path.join('files', f), 'wb')\n", ""},
		{"path guard", "a.py", "def p():\n    x = os.path.realpath(os.path.join(BASE, request.args['f']))\n    if not x.startswith(BASE):\n        abort(403)\n        return\n    return open(x)\n", ""},
		{"requests", "a.py", "def p():\n    return requests.get(request.args['url'], timeout=5).text\n", "T206"},
		{"requests fixed", "a.py", "def p():\n    return requests.get(f\"https://api.x.com/{request.args['id']}\")\n", ""},
		{"field called cookie", "a.py", "def p():\n    return redirect(request.args['cookie'])\n", "T207"},
		{"redirect", "a.py", "def p():\n    return redirect(request.args.get('next') or '/')\n", "T207"},
		{"redirect guard", "a.py", "def p():\n    n = request.args.get('next')\n    if not url_has_allowed_host_and_scheme(n):\n        return redirect('/')\n    return redirect(n)\n", ""},
		{"ssti", "a.py", "def p():\n    return render_template_string('<h1>' + request.args['n'] + '</h1>')\n", "T208"},
		{"template var", "a.py", "def p():\n    return render_template_string('<h1>{{ n }}</h1>', n=request.args['n'])\n", ""},
		{"route html", "a.py", "@app.route('/h')\ndef h():\n    n = request.args['n']\n    return f'<h1>{n}</h1>'\n", "T204"},
		{"route html escaped", "a.py", "@app.route('/h')\ndef h():\n    n = escape(request.args['n'])\n    return f'<h1>{n}</h1>'\n", ""},
		{"allowlist in", "a.py", "def p():\n    c = request.args['c']\n    if c not in ALLOWED:\n        raise ValueError(c)\n    cur.execute(f'SELECT * FROM u ORDER BY {c}')\n", ""},
		{"inline if", "a.py", "def p():\n    c = request.args['c'] if request.args['c'] in ALLOWED else 'id'\n    cur.execute(f'SELECT * FROM u ORDER BY {c}')\n", ""},
		{"one-line guard", "a.py", "def p():\n    c = request.args['c']\n    if c not in ALLOWED: return 'no'\n    cur.execute(f'SELECT * FROM u ORDER BY {c}')\n", ""},
		{"branch dedent", "a.py", "def p():\n    c = 'id'\n    if x:\n        if y:\n            c = request.args['c']\n    cur.execute(f'SELECT * FROM u ORDER BY {c}')\n", "T201"},
		{"through function", "a.py", "def find(n, conn):\n    return conn.execute('SELECT * FROM u WHERE n = ' + n)\n\ndef p():\n    return find(conn=c, n=request.args['n'])\n", "T201"},
		{"for", "a.py", "def p():\n    for i in request.json['ids']:\n        cur.execute(f'DELETE FROM u WHERE id = {i}')\n", "T201"},
		{"comprehension", "a.py", "def p():\n    s = ','.join([f\"'{i}'\" for i in request.json['ids']])\n    cur.execute(f'DELETE FROM u WHERE id IN ({s})')\n", "T201"},
		{"comprehension int", "a.py", "def p():\n    s = ','.join([str(int(i)) for i in request.json['ids']])\n    cur.execute(f'DELETE FROM u WHERE id IN ({s})')\n", ""},
		{"django", "a.py", "def v(request):\n    return User.objects.raw(\"SELECT * FROM u WHERE n = '%s'\" % request.GET['n'])\n", "T201"},
		{"method", "a.py", "class V:\n    def get(self):\n        return self.find(request.args['n'])\n    def find(self, n):\n        self.cur.execute('SELECT * FROM u WHERE n=' + n)\n", "T201"},
	})
}

func TestGo(t *testing.T) {
	h := func(b string) string {
		return "package a\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n" + b + "\n}\n"
	}
	run(t, []tc{
		{"sprintf", "a.go", h("\tid := r.URL.Query().Get(\"id\")\n\trows, err := db.Query(fmt.Sprintf(\"SELECT * FROM u WHERE id = '%s'\", id))"), "T201"},
		{"params", "a.go", h("\tid := r.URL.Query().Get(\"id\")\n\trows, err := db.Query(\"SELECT * FROM u WHERE id = $1\", id)"), ""},
		{"context", "a.go", h("\tq := \"SELECT * FROM u WHERE id = \" + r.FormValue(\"id\")\n\tdb.QueryRowContext(ctx, q)"), "T201"},
		{"atoi", "a.go", h("\tid, err := strconv.Atoi(r.FormValue(\"id\"))\n\tdb.Query(fmt.Sprintf(\"SELECT * FROM u WHERE id = %v\", id))"), ""},
		{"percent d", "a.go", h("\tvar in Input\n\tjson.NewDecoder(r.Body).Decode(&in)\n\tdb.Query(fmt.Sprintf(\"SELECT * FROM u WHERE id = %d\", in.ID))"), ""},
		{"decode", "a.go", h("\tvar in Input\n\tif err := json.NewDecoder(r.Body).Decode(&in); err != nil {\n\t\treturn\n\t}\n\tdb.Exec(\"DELETE FROM u WHERE n = '\" + in.Name + \"'\")"), "T201"},
		{"exec sh", "a.go", h("\texec.Command(\"sh\", \"-c\", \"ping \"+r.FormValue(\"h\")).Run()"), "T202"},
		{"exec arg", "a.go", h("\texec.Command(\"ping\", r.FormValue(\"h\")).Run()"), ""},
		{"fprintf html", "a.go", h("\tfmt.Fprintf(w, \"<h1>%s</h1>\", r.FormValue(\"n\"))"), "T204"},
		{"fprintf text", "a.go", h("\tfmt.Fprintf(w, \"hello %s\", r.FormValue(\"n\"))"), ""},
		{"fprintf escaped", "a.go", h("\tfmt.Fprintf(w, \"<h1>%s</h1>\", html.EscapeString(r.FormValue(\"n\")))"), ""},
		{"path", "a.go", h("\tb, _ := os.ReadFile(filepath.Join(dir, r.PathValue(\"f\")))"), "T205"},
		{"path base", "a.go", h("\tb, _ := os.ReadFile(filepath.Join(dir, filepath.Base(r.PathValue(\"f\"))))"), ""},
		{"path prefix", "a.go", h("\tp := filepath.Join(dir, r.PathValue(\"f\"))\n\tif !strings.HasPrefix(p, dir) {\n\t\treturn\n\t}\n\tos.Open(p)"), ""},
		{"ssrf", "a.go", h("\tresp, err := http.Get(r.FormValue(\"u\"))"), "T206"},
		{"ssrf fixed", "a.go", h("\tresp, err := http.Get(\"https://api.x.com/\" + r.FormValue(\"u\"))\n\thttp.Get(fmt.Sprintf(\"https://api.x.com/%s\", r.FormValue(\"u\")))\n\thttp.Get(fmt.Sprintf(\"%s/%s\", base, r.FormValue(\"u\")))"), ""},
		{"redirect", "a.go", h("\thttp.Redirect(w, r, r.FormValue(\"next\"), 302)"), "T207"},
		{"map allowlist", "a.go", h("\tc := r.FormValue(\"c\")\n\tif !allowed[c] {\n\t\treturn\n\t}\n\tdb.Query(\"SELECT * FROM u ORDER BY \" + c)"), ""},
		{"map ok", "a.go", h("\tc := r.FormValue(\"c\")\n\tif _, ok := allowed[c]; !ok {\n\t\treturn\n\t}\n\tdb.Query(\"SELECT * FROM u ORDER BY \" + c)"), ""},
		{"slices", "a.go", h("\tc := r.FormValue(\"c\")\n\tif !slices.Contains(cols, c) {\n\t\treturn\n\t}\n\tdb.Query(\"SELECT * FROM u ORDER BY \" + c)"), ""},
		{"through method", "a.go", "package a\n\nfunc (s *Store) find(ctx context.Context, name string) error {\n\t_, err := s.db.ExecContext(ctx, \"DELETE FROM u WHERE n='\"+name+\"'\")\n\treturn err\n}\n\n" + h("\ts.find(r.Context(), r.FormValue(\"n\"))")[11:], "T201"},
		{"gin", "a.go", "package a\n\nimport \"github.com/gin-gonic/gin\"\n\nfunc h(c *gin.Context) {\n\tid := c.Param(\"id\")\n\tdb.Raw(\"SELECT * FROM u WHERE id = \" + id)\n}\n", "T201"},
		{"gin exec", "a.go", "package a\n\nimport \"github.com/gin-gonic/gin\"\n\nfunc h(c *gin.Context) {\n\tid := c.Param(\"id\")\n\tdb.Exec(\"DELETE FROM u WHERE id = \" + id)\n}\n", "T201"},
		{"not gin", "a.go", "package a\n\nfunc h(c *Client) {\n\tid := c.Query(\"id\")\n\tdb.Exec(\"DELETE FROM u WHERE id = \" + id)\n}\n", ""},
	})
}

func TestTrace(t *testing.T) {
	fs, _ := scan("a.ts", "function find(name) {\n  return db.query(\"SELECT * FROM u WHERE n = '\" + name + \"'\");\n}\napp.get('/', (req, res) => {\n  const n = req.query.name;\n  find(n);\n})")
	if len(fs) != 1 {
		t.Fatal(ids(fs))
	}
	var got []string
	for _, s := range fs[0].Trace {
		got = append(got, s.Note)
	}
	if fs[0].Line != 2 || strings.Join(got, "|") != "user input enters here: req.query.name|stored in n|passed to find()|reaches db.query()" {
		t.Errorf("line %d %v", fs[0].Line, got)
	}
}

func TestHostileSpeed(t *testing.T) {
	for _, u := range []string{"f(", "{", "a=b+", "a.b(c=>{", "`${", "if(a){", "x?y:", "function f(a){", "a=req.query.x;", "a||", "f(g(h(1)));", "[", "if (a) b=c; else ", "for(const a of b){"} {
		for _, p := range []string{"a.js", "a.py", "a.go"} {
			start := time.Now()
			scan(p, strings.Repeat(u, 300000/len(u)))
			if d := time.Since(start); d > 12*time.Second {
				t.Errorf("%s %q took %v", p, u, d)
			}
		}
	}
}

func FuzzScan(f *testing.F) {
	for _, s := range []string{"const {a:{b}} = req.body; db.query(a+b)", "if (!A.includes(x)) return; f(x)", "a => b => c", "def f(a):\n  if a: return b\n", "func f(a, b string) {", "x ? y : z", "if x, ok := m[y]; !ok {", "@app.get()\ndef"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, p := range []string{"a.ts", "a.py", "a.go"} {
			if _, n := scan(p, s); strings.Contains(n, "could not be read") {
				t.Fatalf("%s panicked on %q", p, s)
			}
		}
	})
}

func TestFixesHost(t *testing.T) {
	old := regexp.MustCompile(`^(\w+:)?//[^/{}\s]+/|^/[^/\\]`)
	for _, s := range []string{"", "/", "//", "/a", "/\\", "//a", "//a/", "///", "https://", "https://a", "https://a.b/", "https://a.b/c", "https://a b/", "https://{x}/", "https:/a/", "http//a/", "a:b//c/", ":", "://a/", "x", "/{x}", "/\n", "https://a\tb/", "_1://h:80/x", "é://a/"} {
		if fixesHost(s) != old.MatchString(s) {
			t.Errorf("%q: %v", s, fixesHost(s))
		}
	}
}

// A compiled bundle holding a file as one long string, used many times, once
// kept a push waiting for minutes.
func TestLongStrings(t *testing.T) {
	src := "const f = \"" + strings.Repeat("TVqQAAMAAAAEAAAA", 50000) + "\";\n" + strings.Repeat("a.b = g(\"x\" + \""+strings.Repeat("QUJD", 1000)+"\");\n", 80)
	src += "function h() { return [" + strings.Repeat("\"y\" + z, ", 15000) + "0] }\ndb.query('SELECT * FROM u WHERE a=' + req.query.a)\n"
	start := time.Now()
	if fs, note := scan("a.js", src); ids(fs) != "T201" || note != "" {
		t.Errorf("%v %s", fs, note)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %v", d)
	}
}
