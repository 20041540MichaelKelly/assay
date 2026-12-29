package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

type repairCase struct {
	name, path, src, want string // want "" means that a person has to decide
	pkg                   string // package.json, requirements.txt or go.mod
}

func repairs() []repairCase {
	pg, my := `{"dependencies":{"pg":"8"}}`, `{"dependencies":{"mysql2":"3"}}`
	return []repairCase{
		{"pg, added", "a.js", `app.get("/u", async (req, res) => { res.json(await db.query("SELECT * FROM u WHERE id = " + req.query.id)); });`,
			`app.get("/u", async (req, res) => { res.json(await db.query("SELECT * FROM u WHERE id = $1", [req.query.id])); });`, pg},
		{"pg, template with quotes", "a.js", "app.get('/u', async (req, res) => { res.json(await db.query(`SELECT * FROM u WHERE n = '${req.query.n}' AND a > ${req.query.a}`)); });",
			"app.get('/u', async (req, res) => { res.json(await db.query('SELECT * FROM u WHERE n = $1 AND a > $2', [req.query.n, req.query.a])); });", pg},
		{"mysql, like", "a.js", "app.get('/u', (req, res) => { db.query(`SELECT * FROM u WHERE n LIKE '%${req.query.n}%'`, (e, r) => res.json(r)); });",
			"app.get('/u', (req, res) => { db.query('SELECT * FROM u WHERE n LIKE ?', ['%' + req.query.n + '%'], (e, r) => res.json(r)); });", my},
		{"pg, in a variable", "a.js", "app.get('/u', async (req, res) => {\n  const sql = `SELECT * FROM u WHERE id = ${req.query.id}`;\n  res.json(await db.query(sql));\n});\n",
			"app.get('/u', async (req, res) => {\n  const sql = 'SELECT * FROM u WHERE id = $1';\n  res.json(await db.query(sql, [req.query.id]));\n});\n", pg},
		{"a column cannot be a parameter", "a.js", "app.get('/u', async (req, res) => { res.json(await db.query(`SELECT * FROM u ORDER BY ${req.query.by}`)); });", "", pg},
		{"unknown database", "a.js", `app.get("/u", async (req, res) => { res.json(await db.query("SELECT * FROM u WHERE id = " + req.query.id)); });`, "", ""},
		{"prisma", "a.ts", "app.get('/u', async (req, res) => { res.json(await prisma.$queryRawUnsafe(`SELECT * FROM u WHERE n = '${req.query.n}'`)); });",
			"app.get('/u', async (req, res) => { res.json(await prisma.$queryRaw`SELECT * FROM u WHERE n = ${req.query.n}`); });", ""},
		{"psycopg2", "a.py", "import psycopg2\n\ndef f(cur):\n    cur.execute(f\"SELECT * FROM u WHERE n = '{request.args['n']}' AND x LIKE 'a%'\")\n",
			"import psycopg2\n\ndef f(cur):\n    cur.execute(\"SELECT * FROM u WHERE n = %s AND x LIKE 'a%%'\", (request.args['n'],))\n", ""},
		{"sqlite3, percent", "a.py", "import sqlite3\n\ndef f(cur):\n    cur.execute(\"SELECT * FROM u WHERE a = '%s' AND b = %s\" % (request.args['a'], request.args['b']))\n",
			"import sqlite3\n\ndef f(cur):\n    cur.execute(\"SELECT * FROM u WHERE a = ? AND b = ?\", (request.args['a'], request.args['b']))\n", ""},
		{"Go, pq", "a.go", "package a\n\nimport (\n\t\"fmt\"\n\t\"net/http\"\n\n\t_ \"github.com/lib/pq\"\n)\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\trows, _ := db.Query(fmt.Sprintf(\"SELECT * FROM u WHERE n = '%s'\", r.FormValue(\"n\")))\n\tfmt.Println(rows)\n}\n",
			"package a\n\nimport (\n\t\"fmt\"\n\t\"net/http\"\n\n\t_ \"github.com/lib/pq\"\n)\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\trows, _ := db.Query(\"SELECT * FROM u WHERE n = $1\", r.FormValue(\"n\"))\n\tfmt.Println(rows)\n}\n", ""},
		{"exec", "a.js", "const { exec } = require('child_process');\napp.get('/p', (req, res) => {\n  exec(`ping -c 1 ${req.query.host}`, (e, out) => res.send(out));\n});\n",
			"const { execFile } = require('child_process');\napp.get('/p', (req, res) => {\n  execFile('ping', ['-c', '1', req.query.host], (e, out) => res.send(out));\n});\n", ""},
		{"exec through a pipe needs a shell", "a.js", "const { exec } = require('child_process');\napp.get('/p', (req, res) => {\n  exec(`cat ${req.query.f} | wc -l`, (e, out) => res.send(out));\n});\n", "", ""},
		{"promisify", "a.js", "import { exec } from 'node:child_process';\nconst run = promisify(exec);\napp.get('/p', async (req, res) => {\n  await run(`git clone \"${req.query.u}\" out`);\n});\n",
			"import { execFile } from 'node:child_process';\nconst run = promisify(execFile);\napp.get('/p', async (req, res) => {\n  await run('git', ['clone', req.query.u, 'out']);\n});\n", ""},
		{"os.system", "a.py", "import os\n\ndef f():\n    os.system(f\"ping -c 1 {request.args['h']}\")\n",
			"import os\nimport subprocess\n\ndef f():\n    subprocess.run([\"ping\", \"-c\", \"1\", request.args['h']])\n", ""},
		{"shell=True", "a.py", "import subprocess\n\ndef f():\n    subprocess.run(\"ls \" + request.args['d'], shell=True, check=True)\n",
			"import subprocess\n\ndef f():\n    subprocess.run([\"ls\", request.args['d']], check=True)\n", ""},
		{"Go, sh -c", "a.go", "package a\n\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\texec.Command(\"sh\", \"-c\", \"ping -c 1 \"+r.FormValue(\"h\")).Run()\n}\n",
			"package a\n\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\texec.Command(\"ping\", \"-c\", \"1\", r.FormValue(\"h\")).Run()\n}\n", ""},
		{"innerHTML", "a.js", "const q = new URLSearchParams(location.search).get('q');\nbox.innerHTML = q;\n", "const q = new URLSearchParams(location.search).get('q');\nbox.textContent = q;\n", ""},
		{"innerHTML with tags", "a.js", "const q = new URLSearchParams(location.search).get('q');\nbox.innerHTML = `<b>${q}</b>`;\n",
			"const escapeHtml = (s) => String(s).replace(/[&<>\"']/g, (c) => \"&#\" + c.charCodeAt(0) + \";\");\nconst q = new URLSearchParams(location.search).get('q');\nbox.innerHTML = `<b>${escapeHtml(q)}</b>`;\n", ""},
		{"res.send", "a.js", "const express = require('express');\nconst app = express();\napp.get('/h', (req, res) => { res.send('<h1>' + req.query.n + '</h1>'); });\n",
			"const express = require('express');\nconst escapeHtml = (s) => String(s).replace(/[&<>\"']/g, (c) => \"&#\" + c.charCodeAt(0) + \";\");\nconst app = express();\napp.get('/h', (req, res) => { res.send('<h1>' + escapeHtml(req.query.n) + '</h1>'); });\n", ""},
		{"Vue", "a.vue", "<template>\n  <div v-html=\"q\" />\n</template>\n<script setup>\nconst q = route.query.q;\n</script>\n", "<template>\n  <div v-text=\"q\" />\n</template>\n<script setup>\nconst q = route.query.q;\n</script>\n", ""},
		{"Go, page", "a.go", "package a\n\nimport (\n\t\"fmt\"\n\t\"net/http\"\n)\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tfmt.Fprintf(w, \"<h1>%s</h1>\", r.FormValue(\"n\"))\n}\n",
			"package a\n\nimport (\n\t\"fmt\"\n\t\"html\"\n\t\"net/http\"\n)\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tfmt.Fprintf(w, \"<h1>%s</h1>\", html.EscapeString(r.FormValue(\"n\")))\n}\n", ""},
		{"Flask, page", "a.py", "from flask import request\n\n@app.route('/h')\ndef h():\n    name = request.args.get('n')\n    return f\"<h1>{name}</h1>\"\n",
			"from flask import request\nimport html\n\n@app.route('/h')\ndef h():\n    name = request.args.get('n')\n    return f\"<h1>{html.escape(name)}</h1>\"\n", ""},
		{"innerHTML of something that is HTML", "a.js", "const q = new URLSearchParams(location.search).get('q');\nconst page = `<b>` + q;\nbox.innerHTML = page;\n",
			"const escapeHtml = (s) => String(s).replace(/[&<>\"']/g, (c) => \"&#\" + c.charCodeAt(0) + \";\");\nconst q = new URLSearchParams(location.search).get('q');\nconst page = `<b>` + escapeHtml(q);\nbox.innerHTML = page;\n", ""},
		{"inside a script, escaping is not enough", "a.js", "app.get('/h', (req, res) => { res.send(`<script>go(\"${req.query.n}\")</script>`); });\n", "", ""},
		{"inside a link, escaping is not enough", "a.js", "app.get('/h', (req, res) => { res.send(`<a href=\"${req.query.n}\">x</a>`); });\n", "", ""},
		{"path.join", "a.js", "const path = require('path');\napp.get('/f/:n', (req, res) => { res.sendFile(path.join(dir, req.params.n)); });\n",
			"const path = require('path');\napp.get('/f/:n', (req, res) => { res.sendFile(path.join(dir, path.basename(req.params.n))); });\n", ""},
		{"os.path.join", "a.py", "import os\n\ndef f():\n    return open(os.path.join(ROOT, request.args['f'])).read()\n", "import os\n\ndef f():\n    return open(os.path.join(ROOT, os.path.basename(request.args['f']))).read()\n", ""},
		{"NoSQL", "a.js", "app.post('/l', async (req, res) => { const u = await User.findOne({ email: req.body.email, on: true }); res.json(u); });",
			"app.post('/l', async (req, res) => { const u = await User.findOne({ email: String(req.body.email), on: true }); res.json(u); });", ""},
		{"nested repeats", "a.js", "app.post('/n', (req, res) => { res.json(/^([0-9]+)+#/.test(req.body.n)); });", "app.post('/n', (req, res) => { res.json(/^([0-9]+)#/.test(req.body.n)); });", ""},
		{"merge", "a.js", "function merge(a, b) {\n  for (const k in b) {\n    if (isObject(a[k]) && isObject(b[k])) merge(a[k], b[k]);\n    else a[k] = b[k];\n  }\n  return a;\n}\n",
			"function merge(a, b) {\n  for (const k in b) {\n    if (k === \"__proto__\" || k === \"constructor\" || k === \"prototype\") continue;\n    if (isObject(a[k]) && isObject(b[k])) merge(a[k], b[k]);\n    else a[k] = b[k];\n  }\n  return a;\n}\n", ""},
		{"first only", "a.js", `s = s.replace("<", "&lt;");`, `s = s.replace(/</g, "&lt;");`, ""},
		{"first only, pattern", "a.js", `s = s.replace(/'/, "\\'");`, `s = s.replace(/'/g, "\\'");`, ""},
		{"TLS", "a.js", `const a = new https.Agent({ rejectUnauthorized: false });`, `const a = new https.Agent({ rejectUnauthorized: true });`, ""},
		{"TLS, Python", "a.py", "requests.get(u, verify=False)\n", "requests.get(u, verify=True)\n", ""},
		{"strictSSL", "a.js", "get(u, { strictSSL: false });\n", "get(u, { strictSSL: true });\n", ""},
		{"Buffer", "a.js", "const b = new Buffer(opts.auth).toString('base64');\n", "const b = Buffer.from(opts.auth).toString('base64');\n", ""},
		{"yaml", "a.py", "import yaml\nx = yaml.load(open(p), Loader=yaml.Loader)\n", "import yaml\nx = yaml.safe_load(open(p))\n", ""},
		{"debug", "a.py", "app.run(debug=True)\n", "app.run(debug=False)\n", ""},
		{"socket", "a.js", "wss.on('connection', (ws) => {\n  ws.on('message', (m) => {\n    const d = JSON.parse(m);\n    use(d);\n  });\n});\n",
			"wss.on('connection', (ws) => {\n  ws.on('message', (m) => {\n    let d;\n    try { d = JSON.parse(m); } catch { return; }\n    use(d);\n  });\n});\n", ""},
		{"log", "a.js", "console.log(`key ${apiKey}`, user.password);\n", "console.log(`key [hidden]`, \"[hidden]\");\n", ""},
		{"secret", "a.js", "const stripe = require('stripe')('sk_li" + "ve_51HxT0aKq9ZbW3nVcYp7LmRd8');\n", "const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);\n", ""},
		{"secret, Python", "a.py", "DB_PASSWORD = 'hV7#kq9Lw2zR'\n", "import os\nDB_PASSWORD = os.environ['DB_PASSWORD']\n", ""},
		{"secret in the browser", "a.tsx", "export const stripeSecretKey = 'sk_li" + "ve_51HxT0aKq9ZbW3nVcYp7LmRd8';\n", "", ""},
		{"workflow", ".github/workflows/a.yml", "on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - name: greet\n        run: |\n          echo \"New: ${{ github.event.issue.title }}\"\n          echo done\n      - run: echo hi\n",
			"on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - name: greet\n        run: |\n          echo \"New: ${TITLE}\"\n          echo done\n        env:\n          TITLE: ${{ github.event.issue.title }}\n      - run: echo hi\n", ""},
	}
}

// Every repair is tried here the way assay fix tries it: the problem has to be
// gone, nothing new may come in, and the program has to read as one.
func TestRepairs(t *testing.T) {
	for _, c := range repairs() {
		m := map[string]string{c.path: c.src}
		if c.pkg != "" {
			m["package.json"] = c.pkg
		}
		dir := t.TempDir()
		for p, s := range m {
			os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755)
			if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		r, err := FixFolder(dir, time.Now(), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Before.Findings) == 0 {
			t.Errorf("%s: no problem found to begin with", c.name)
			continue
		}
		got := string(r.Files[c.path])
		if got != c.want {
			t.Errorf("%s:\n--- got\n%s\n--- want\n%s\nleft: %v", c.name, got, c.want, ruleIDs(r.Left))
		}
		if c.want != "" && len(r.After.Findings) > 0 {
			t.Errorf("%s: still there: %v", c.name, ruleIDs(r.After.Findings))
		}
		if b, _ := os.ReadFile(filepath.Join(dir, c.path)); string(b) != c.src {
			t.Errorf("%s: the file was changed", c.name)
		}
	}
}

func ruleIDs(fs []finding.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID)
	}
	return strings.Join(out, " ")
}
