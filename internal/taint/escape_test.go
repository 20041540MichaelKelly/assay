package taint

import (
	"strings"
	"testing"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

func rulesIn(lang, src string) string {
	p := map[string]string{"js": "src/a.js", "python": "a.py", "go": "a.go"}[lang]
	fs, _ := Scan(finding.File{Path: p, Lang: lang, Content: []byte(src)})
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID)
	}
	return strings.Join(out, " ")
}

func TestEscaping(t *testing.T) {
	for _, c := range []struct{ lang, src, want string }{
		{"js", `s = s.replace("<", "&lt;")`, "R120"},
		{"js", `s = s.replace(/</, "&lt;")`, "R120"},
		{"js", `s = s.replace(/</g, "&lt;")`, ""},
		{"js", `s = s.replaceAll("<", "&lt;")`, ""},
		{"js", `s = s.replace("'", "\\'")`, "R120"},
		{"js", `s = s.replace("'", "''")`, "R120"},
		{"js", `s = s.replace(/'/g, "''")`, ""},
		{"js", `s = p.replace("\\", "\\\\")`, "R120"},
		{"js", `s = p.replace(/\\/, "\\\\")`, "R120"},
		{"js", `n = name.replace("/", "%2f")`, ""}, // a scope has one slash
		{"js", `n = name.replace(" ", "-")`, ""},
		{"js", `n = name.replace("$", "")`, ""},
		{"js", `n = v.replace(/\[/g, "[")`, "R120"},
		{"js", `n = v.replace(/a/g, "a")`, ""},
		{"js", `p = p.replace(/\.\.\//g, "")`, "R121"},
		{"js", `p = p.replace("../", "")`, "R121"},
		{"js", `const T = /\.\.\//g; p = p.replace(T, "")`, "R121"},
		{"js", `while (p.includes("../")) { p = p.replace(/\.\.\//g, "") }`, ""},
		{"js", `do { q = p; p = p.replace(/\.\.\//g, "") } while (p !== q)`, ""},
		{"js", `h = h.replace(/<script[^>]*>/gi, "")`, "R121"},
		{"js", `h = h.replace(/<[^>]*>/g, "")`, ""},
		{"js", `h = h.replace(/\s+/g, "")`, ""},
		{"js", `if (url.startsWith("javascript:")) return ""`, "R122"},
		{"js", `if (/^\s*javascript:/i.test(url)) return ""`, "R122"},
		{"js", `if (/^\s*(javascript|vbscript|data):/i.test(url)) return ""`, ""},
		{"js", `if (u.protocol === "javascript:" || u.protocol === "data:") return ""`, ""},
		{"js", `a.href = "javascript:void(0)"`, ""},
		{"python", `p = p.replace("../", "")`, "R121"},
		{"python", `p = p.replace("a", "")`, ""},
		{"python", `import re
h = re.sub(r"<script[^>]*>", "", h)`, "R121"},
		{"go", `package a
func f(p string) string { return strings.ReplaceAll(p, "../", "") }`, "R121"},
	} {
		if got := rulesIn(c.lang, c.src); got != c.want {
			t.Errorf("%s\n   %q, want %q", c.src, got, c.want)
		}
	}
}

func TestMerging(t *testing.T) {
	for _, c := range []struct {
		name, src string
		bad       bool
	}{
		{"recursive merge", `function merge(a, b) { for (const k in b) { if (isObject(a[k]) && isObject(b[k])) merge(a[k], b[k]); else a[k] = b[k] } return a }`, true},
		{"merge that returns", `const merge = (a, b) => { Object.keys(b).forEach(key => { if (a[key] && typeof a[key] === "object") a[key] = merge(a[key], b[key]); else a[key] = b[key] }); return a }`, true},
		{"with a check", `function merge(a, b) { for (const k in b) { if (k === "__proto__") continue; if (isObject(a[k])) merge(a[k], b[k]); else a[k] = b[k] } }`, false},
		{"own keys of the target only", `function merge(a, b) { for (const k in b) { if (Object.hasOwn(a, k)) merge(a[k], b[k]); else a[k] = b[k] } }`, false},
		{"path set", `function set(obj, path, value) { const parts = path.split("."); let cur = obj; for (let i = 0; i < parts.length - 1; i++) { const key = parts[i]; if (!cur[key]) cur[key] = {}; cur = cur[key] } const last = parts[parts.length - 1]; cur[last] = value }`, true},
		{"path set by recursion", `function set(obj, path, value) { const key = path[0]; if (path.length === 1) { obj[key] = value; return } set(obj[key], path.slice(1), value) }`, true},
		{"deep clone", `function clone(o) { const out = {}; for (const k in o) { out[k] = typeof o[k] === "object" ? clone(o[k]) : o[k] } return out }`, false},
		{"flat copy", `function copy(a, b) { for (const k in b) a[k] = b[k]; return a }`, false},
		{"sort by reduce", `function sort(o) { return Object.keys(o).sort().reduce((a, k) => { a[k] = sort(o[k]); return a }, {}) }`, false},
		{"path set by reduce", `function set(obj, path, v) { const ks = path.split("."); const last = ks.pop(); ks.reduce((o, k) => (o[k] = o[k] || {}), obj)[last] = v }`, true},
		{"path set by reduce, long form", `function set(obj, path, v) { path.split(".").reduce(function (o, k, i, a) { if (i === a.length - 1) { o[k] = v } return o[k] }, obj) }`, true},
		{"path read by reduce", `function get(obj, path) { return path.split(".").reduce((o, k) => o && o[k], obj) }`, false},
		{"new object by reduce", `function pick(obj, path) { return path.split(".").reduce((o, k) => { o[k] = obj[k]; return o }, {}) }`, false},
		{"cache", `function put(key, value) { const e = seen[key] || (seen[key] = { key }); refresh(e); data[key] = value } function refresh(e) { last = e }`, false},
	} {
		if got := rulesIn("js", c.src) == "T212"; got != c.bad {
			t.Errorf("%s: %v (%s)", c.name, got, rulesIn("js", c.src))
		}
	}
}

func TestArchives(t *testing.T) {
	for _, c := range []struct{ lang, src, want string }{
		{"js", `const fs = require("fs"); tar.extract().on("entry", (header, s, next) => { s.pipe(fs.createWriteStream(path.join(dir, header.name))) })`, "T205"},
		{"js", `const fs = require("fs"); tar.extract().on("entry", (header, s, next) => { s.pipe(fs.createWriteStream(path.join(dir, path.basename(header.name)))) })`, ""},
		{"js", `const fs = require("fs"); tar.extract().on("entry", (header, s, next) => { s.pipe(fs.createWriteStream(path.join(dir, path.join("/", header.name)))) })`, ""},
		{"js", `const fs = require("fs"); tar.extract().on("entry", (header, s, next) => { const p = path.join(dir, header.name); if (!p.startsWith(dir + path.sep)) return next(); s.pipe(fs.createWriteStream(p)) })`, ""},
		{"js", `const f = require("graceful-fs"), x = opts.fs || f; x.readFile(req.query.p)`, "T205"},
		{"python", "import zipfile\nfor info in z.infolist():\n    open(os.path.join(d, info.filename), 'wb')\n", "T205"},
		{"go", "package a\nimport \"archive/zip\"\nfunc f(r *zip.Reader) { for _, f := range r.File { os.Create(filepath.Join(dir, f.Name)) } }", "T205"},
		{"go", "package a\nimport \"archive/zip\"\nfunc f(r *zip.Reader) { for _, f := range r.File { os.Create(filepath.Join(dir, filepath.Base(f.Name))) } }", ""},
	} {
		if got := rulesIn(c.lang, c.src); got != c.want {
			t.Errorf("%s\n   %q, want %q", c.src, got, c.want)
		}
	}
}

func TestPages(t *testing.T) {
	for _, c := range []struct{ src, want string }{
		{`el.innerHTML = other.textContent`, "T213"},
		{`el.innerHTML = other.innerHTML`, ""},
		{`$box.html($(this).attr("title"))`, "T213"},
		{`$box.text($(this).attr("title"))`, ""},
		{`const s = $(this).attr("data-target"); $(s).show()`, "L205"},
		{`const s = $(this).attr("data-target"); $("#" + s).show()`, ""},
		{`const s = $(this).attr("data-target"); $(document).find(s).show()`, ""},
		{`const p = $(this).data("popover"); $(p.tip).hide()`, ""},
		{`const n = $(this).text().length; el.innerHTML = "<b>" + n + "</b>"`, ""},
		{`const n = $(this).text().trim(); el.innerHTML = "<b>" + n + "</b>"`, "T213"},
	} {
		if got := rulesIn("js", c.src); got != c.want {
			t.Errorf("%s\n   %q, want %q", c.src, got, c.want)
		}
	}
}

func TestServers(t *testing.T) {
	for _, c := range []struct{ name, src, want string }{
		{"own path with a slash", "http.createServer((req, res) => { res.setHeader('Location', req.url + '/'); res.end() })", "T207"},
		{"in a template", "http.createServer((req, res) => { const u = url.parse(req.url); res.setHeader('location', `${u.pathname}/${q}`); res.end() })", "T207"},
		{"written head", "http.createServer((req, res) => { res.writeHead(302, { Location: req.url + '/' }); res.end() })", "T207"},
		{"slash taken off", "app.use((req, res, next) => { if (req.path.endsWith('/')) return res.redirect(301, req.path.slice(0, -1)); next() })", "T207"},
		{"slashes made one", "app.use((req, res, next) => { res.redirect(req.path.replace(/^\\/+/, '/') + '/') })", ""},
		{"with a host in front", "app.use((req, res, next) => { res.redirect('https://a.example' + req.url + '/') })", ""},
		{"back to the same page", "app.post('/x', (req, res) => { res.redirect(req.originalUrl) })", ""},
		{"parse in a socket", "wss.on('connection', ws => { ws.on('message', m => { const d = JSON.parse(m); use(d) }) })", "R123"},
		{"parse in a socket, caught", "wss.on('connection', ws => { ws.on('message', m => { try { use(JSON.parse(m)) } catch {} }) })", ""},
		{"parse when the body is in", "http.createServer((req, res) => { let b = ''; req.on('data', c => { b += c }); req.on('end', () => { use(JSON.parse(b)) }) })", "R123"},
		{"express, body in", "app.post('/x', (req, res) => { let b = ''; req.on('data', c => { b += c }); req.on('end', () => { use(JSON.parse(b)) }) })", "R123"},
		{"express, right here", "app.post('/x', (req, res) => { use(JSON.parse(req.body.x)) })", ""},
		{"decode in a bare server", "http.createServer((req, res) => { use(decodeURIComponent(req.url)) })", "R123"},
		{"a function given by name", "function onRequest(req, res) { use(decodeURIComponent(req.url)) } http.createServer(onRequest)", "R123"},
		{"decode in express", "app.get('/x', (req, res) => { use(decodeURIComponent(req.url)) })", ""},
		{"a config file", "http.createServer((req, res) => { use(JSON.parse(settings)) })", ""},
		{"a child process", "process.on('message', m => { use(JSON.parse(m)) }); new WebSocketServer()", ""},
		{"it catches everything", "process.on('uncaughtException', log); http.createServer((req, res) => { use(decodeURIComponent(req.url)) })", ""},
		{"kept on the request", "function a(req, res, next) { req.wanted = req.query.f; next() } function b(req, res) { res.sendFile(req.wanted) }", "T205"},
	} {
		if got := rulesIn("js", c.src); got != c.want {
			t.Errorf("%s\n   %q, want %q", c.name, got, c.want)
		}
	}
}

func TestNarrow(t *testing.T) {
	const f = "app.post('/x', (req, res) => { const x = req.body.x; res.json(%s) })"
	for _, c := range []struct{ expr, want string }{
		{`/^[a-z]+[a-z0-9]+[a-z]+$/.test(x)`, "T210"},
		{`x.length < 100 && /^[a-z]+[a-z0-9]+[a-z]+$/.test(x)`, ""},
		{`x?.length <= 100 && /^[a-z]+[a-z0-9]+[a-z]+$/.test(x)`, ""},
		{`(x?.length <= 100 && !/^[a-z]+[a-z0-9]+[a-z]+$/.test(x))`, ""},
		{`x.length > 100 || /^[a-z]+[a-z0-9]+[a-z]+$/.test(x)`, ""},
		{`x.length > 100 && /^[a-z]+[a-z0-9]+[a-z]+$/.test(x)`, "T210"},
		{`x.length < 100 || /^[a-z]+[a-z0-9]+[a-z]+$/.test(x)`, "T210"},
		{`x.length < 100 && ok || /^[a-z]+[a-z0-9]+[a-z]+$/.test(x)`, "T210"},
		{`ok || x.length < 100 && /^[a-z]+[a-z0-9]+[a-z]+$/.test(x)`, ""},
		{`x.length < 100 && /^(a+)+$/.test(x)`, "T210"}, // this one hangs on 30 characters
		{`/^\/(?!\/)/.test(x) ? res.redirect(x) : 0`, ""},
		{`!x.includes("..") && fs.readFileSync(x)`, ""},
		{`ok && fs.readFileSync(x)`, "T205"},
	} {
		if got := rulesIn("js", strings.Replace(f, "%s", c.expr, 1)); got != c.want {
			t.Errorf("%s\n   %q, want %q", c.expr, got, c.want)
		}
	}
}
