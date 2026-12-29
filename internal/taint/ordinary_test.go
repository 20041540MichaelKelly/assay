package taint

import (
	"strings"
	"testing"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

// inPackage scans one file of a package that others install.
func inPackage(src string, more map[string]string) string {
	files := map[string]string{"package.json": `{"name":"x","version":"1.0.0","keywords":["x"]}`, "i.js": src}
	for n, s := range more {
		files[n] = s
	}
	p := project(files)
	f, _ := p.Read("i.js")
	fs, note := p.Scan(f)
	return ids(fs) + note
}

// People write the same thing in many ways. Each of these builds a command from
// an argument, or does not.
func TestOrdinaryCommands(t *testing.T) {
	const exec = "const { exec } = require('child_process');\n"
	for name, src := range map[string]string{
		"added on":                  `exports.a = function (o) { var cmd = "df"; cmd += " " + o; exec(cmd) }`,
		"added on, words first":     `exports.a = function (o) { var cmd = "df "; cmd += o; exec(cmd) }`,
		"added on, maybe":           `exports.a = function (o) { var cmd = "df"; if (o.x) { cmd += " " + o.x } exec(cmd) }`,
		"in a case":                 `exports.a = function (o) { var cmd; switch (o.k) { case 1: cmd = "df " + o.x; break; default: cmd = "ls" } exec(cmd) }`,
		"from a function":           `exports.a = function (o) { exec(build(o)) }; function build(x) { var s = "df"; s = s + " " + x; return s }`,
		"from a method":             `class A { constructor(f) { this.f = f } cmd() { return "df " + this.f } run() { const c = this.cmd(); exec(c) } } module.exports = A`,
		"from an object":            `const tools = { build(x) { return "df " + x } }; exports.a = function (o) { exec(tools.build(o)) }`,
		"from module.exports":       `module.exports = function (f) { exec(module.exports.cmd(f)) }; module.exports.cmd = function (f) { return "df " + f }`,
		"util.format":               `const f = require("util").format; exports.a = function (o) { exec(f("df %s", o)) }`,
		"sprintf":                   `exports.a = function (o) { const c = sprintf("df %s", o); exec(c) }`,
		"concat":                    `exports.a = function (o) { exec("df ".concat(o.dir, " -k")) }`,
		"a list":                    `exports.a = function (o) { var l = ["df"]; l = l.concat(o.dir); exec(l.join(" ")) }`,
		"for each, by name":         `exports.a = function (l) { l.forEach(one) }; function one(f) { exec("df " + f) }`,
		"async.eachSeries":          `exports.a = function (l, cb) { async.eachSeries(l, function (f, next) { exec("df " + f.path, next) }, cb) }`,
		"a module made on the spot": `const P = (() => { function up(f) { exec("df " + f) } return { up: up } })(); module.exports = P`,
		"exports by name":           `for (const m in all) exports[m] = all[m]; const all = { df: function (o) { exec("df " + o) } }`,
		"spawn in a shell":          `exports.a = function (o) { require("child_process").spawn("df", [o], { shell: true }) }`,
	} {
		if got := inPackage(exec+src+"\n", nil); got != "L202" {
			t.Errorf("%s: got [%s]", name, got)
		}
	}
	for name, src := range map[string]string{
		"runs what it is given":  `exports.run = function (cmd) { exec(cmd) }`,
		"set back in every case": `exports.a = function (o) { var cmd = "df " + o; switch (1) { default: cmd = "ls" } cmd = "ls"; exec(cmd) }`,
		"a number":               `exports.a = function (o) { exec(require("util").format("kill %d", o)) }`,
		"no shell":               `exports.a = function (o) { require("child_process").spawn("df", [o]) }`,
	} {
		if got := inPackage(exec+src+"\n", nil); got != "" {
			t.Errorf("%s: got [%s]", name, got)
		}
	}
	for name, src := range map[string]string{
		"shelljs/global":      `require("shelljs/global"); exports.a = (o) => { exec("df " + o) }`,
		"compiled TypeScript": `const child_process_1 = require("child_process"); exports.a = (o) => (0, child_process_1.exec)("df " + o)`,
		"compiled by Babel":   `var _cp = require("child_process"); var _cp2 = _interopRequireDefault(_cp); exports.a = (o) => _cp2.default.exec("df " + o)`,
		"bundled by esbuild":  `var import_cp = __toESM(require("child_process"), 1); exports.a = (o) => import_cp.default.exec("df " + o)`,
	} {
		if got := inPackage(src+"\n", nil); got != "L202" {
			t.Errorf("%s: got [%s]", name, got)
		}
	}
}

// What a function in another file gives back, however it is exported.
func TestComesBackFromAnotherFile(t *testing.T) {
	for _, src := range []string{
		`module.exports = function clean(o) { return "" + o }`,
		`module.exports = function (o) { return "" + o }`,
		`module.exports = (o) => "" + o`,
		`module.exports = o => "" + o`,
		`module.exports = async function (o) { return "" + o }`,
		`function clean(o) { return "" + o } module.exports = clean`,
	} {
		got := inPackage(`const clean = require("./c"); module.exports = (o) => { require("child_process").exec("df " + clean(o)) }`, map[string]string{"c.js": src})
		if got != "L202" {
			t.Errorf("%s: got [%s]", src, got)
		}
	}
}

func TestOrdinaryFileServers(t *testing.T) {
	const top = "const http = require('http'), fs = require('fs'), path = require('path'), url = require('url');\n"
	for name, c := range map[string][2]string{
		"index for /":           {`var u = url.parse(req.url); if (u.pathname == "/") { u.pathname = "/index.html" } fs.readFile(path.join(dir, u.pathname), cb)`, "T205"},
		"match":                 {`var m = req.url.match(/\/(.*)/); if (m) { var f = m[1]; if (f === "") { f = "index.html" } fs.readFile(f, cb) }`, "T205"},
		"exec":                  {`var f = /^\/(\S+)/.exec(req.url)[1]; fs.readFile(f, cb)`, "T205"},
		"match of one name":     {`var f = req.url.match(/\/([^\/]+)$/)[1]; fs.readFile("./" + f, cb)`, ""},
		"match of digits":       {`var f = req.url.match(/\/(\d+)$/)[1]; fs.readFile("./" + f, cb)`, ""},
		"sendFile, joined":      {`res.sendFile(path.join(root, req.params.name))`, "T205"},
		"sendFile, with a root": {`res.sendFile(req.params.name, { root: dir })`, ""},
		"only looked up":        {`const f = path.join(dir, req.url); fs.stat(f, function (e, s) { send(f, res) })`, "T205"},
		"looked up, then read":  {`const f = path.join(dir, req.url); fs.stat(f, function (e, s) { fs.readFile(f, cb) })`, "T205"},
		"a page by name":        {`res.render(req.query.page)`, "T205"},
		"all of it as options":  {`res.render("page", req.query)`, "T208"},
		"spread into them":      {`res.render("page", { ...req.body })`, "T208"},
		"one option":            {`res.render("page", { q: req.query.q })`, ""},
		"in a variable":         {`const o = { q: req.query.q, all: req.body }; o.e = "x"; res.render("page", o)`, ""},
		"all in a variable":     {`const o = Object.assign({ a: 1 }, req.query); res.render("page", o)`, "T208"},
		"one that is all of it": {`res.render("page", { q: req.query })`, ""},
	} {
		if got := rulesIn("js", top+"http.createServer(function (req, res) { "+c[0]+" });\n"); got != c[1] {
			t.Errorf("%s: got [%s] want [%s]", name, got, c[1])
		}
	}
	if got := rulesIn("js", top+"class S { start() { http.createServer(this.handle.bind(this)) } handle(rq, rs) { fs.readFile(path.join(this.dir, rq.url), cb) } }"); got != "T205" {
		t.Errorf("a method as the handler: got [%s]", got)
	}
}

func TestOtherWaysToRunText(t *testing.T) {
	for name, c := range map[string][2]string{
		"vm.Script":                {`const vm = require("vm"); new vm.Script("x = " + req.query.x)`, "T203"},
		"global.eval":              {`global.eval(req.query.x)`, "T203"},
		"eval behind a comma":      {`(0, eval)("(" + req.query.x + ")")`, "T203"},
		"a timer with text":        {`setTimeout("go('" + req.query.x + "')", 10)`, "T203"},
		"a timer with a function":  {`setTimeout(function () { go(req.query.x) }, 10)`, ""},
		"require":                  {`require(req.query.m)`, "T203"},
		"the request package":      {`const rp = require("request-promise"); rp(req.query.url)`, "T206"},
		"something else, request":  {`request(req.query.url)`, ""},
		"a host":                   {`const http = require("http"); http.get({ host: req.query.h, path: "/" })`, "T206"},
		"a path on our own host":   {`const http = require("http"); http.get({ host: "a.example", path: req.query.p })`, ""},
		"any page can send this":   {`window.addEventListener("message", e => { box.innerHTML = e.data })`, "T204"},
		"only one page can":        {`window.addEventListener("message", e => { if (e.origin !== home) return; box.innerHTML = e.data })`, ""},
		"a worker, not a page":     {`worker.addEventListener("message", e => { box.innerHTML = e.data })`, ""},
		"a pattern from two texts": {`name.search("^" + req.query.q + "$")`, "T211"},
		"a search, not a pattern":  {`client.search(req.query.q)`, ""},
	} {
		if got := rulesIn("js", c[0]+"\n"); got != c[1] {
			t.Errorf("%s: got [%s] want [%s]", name, got, c[1])
		}
	}
	for name, c := range map[string][2]string{
		"eval(options.ratio)": {`exports.a = function (o) { return eval(o.ratio) }`, "L203"},
		"a time limit":        {`const vm = require("vm"); exports.a = function (ms) { return vm.runInContext("go()", box, { timeout: ms }) }`, ""},
		"eval(code)":          {`exports.a = function (code) { return eval(code) }`, ""},
		"a plugin by name":    {`exports.a = function (n) { return require("./plugins/" + n) }`, ""},
	} {
		if got := inPackage(c[0], nil); got != c[1] {
			t.Errorf("%s: got [%s] want [%s]", name, got, c[1])
		}
	}
}

func TestWaysToThePrototype(t *testing.T) {
	for name, src := range map[string]string{
		"last key by its place":     `function set(o, path, v) { var ks = path.split("."); for (var i = 0; i < ks.length - 1; i++) { if (!o[ks[i]]) o[ks[i]] = {}; o = o[ks[i]] } o[ks[ks.length - 1]] = v }`,
		"all in one line":           `function set(o, path, v) { let r = o; for (let i = 0; i < path.length - 1; i++) { r = r[path[i]] = r[path[i]] || {} } r[path[path.length - 1]] = v }`,
		"shift":                     `function set(o, path, v) { const ks = path.split("/"); while (ks.length > 1) { const k = ks.shift(); o = o[k] || (o[k] = {}) } o[ks.shift()] = v }`,
		"by recursion":              `function set(o, ks, v) { var k = ks.shift(); if (ks.length) { o[k] = o[k] || {}; set(o[k], ks, v) } else { o[k] = v } }`,
		"forEach with the rest":     `function set(o, ks, v) { var t = o; ks.slice(0, -1).forEach(function (k) { if (t[k] === undefined) t[k] = {}; t = t[k] }); var last = ks[ks.length - 1]; t[last] = v }`,
		"pieces with a key":         `function set(o, path, v) { const ps = parsePath(path); let t = o; for (let i = 0; i < ps.length; i++) { const p = ps[i]; const n = typeof p.k === "undefined" ? p.i : p.k; if (i === ps.length - 1) t[n] = v; else t = t[n] } }`,
		"merge in a loop":           `function merge(a, b) { const ks = Object.keys(b); for (let i = 0; i < ks.length; i++) { const k = ks[i]; if (isObject(b[k])) { a[k] = merge(a[k] || {}, b[k]) } else { a[k] = b[k] } } return a }`,
		"merge of arguments":        `function extend() { var to = Object(arguments[0]); for (var i = 1; i < arguments.length; i++) { for (var k in arguments[i]) { if (isObject(to[k])) extend(to[k], arguments[i][k]); else to[k] = arguments[i][k] } } return to }`,
		"merge of the rest":         `function extend(to, ...from) { for (const f of from) for (const k in f) { if (isObject(f[k])) extend(to[k], f[k]); else to[k] = f[k] } }`,
		"merge of a list":           `function deep(list) { var to = list[0]; for (var i = 1; i < list.length; i++) for (var k in list[i]) { if (isObject(to[k])) deep([to[k], list[i][k]]); else to[k] = list[i][k] } }`,
		"what to do is handed over": `function walk(a, b, f) { for (var k in b) { if (isObject(a[k])) walk(a[k], b[k], f); else f(a, b, k) } } function merge(a, b) { walk(a, b, function (x, y, k) { x[k] = y[k] }) }`,
		"sections of a file":        `function parse(text) { const out = {}; let name; text.split("\n").forEach(l => { let m = l.match(/^\[(.*)\]$/); if (m) { name = m[1]; if (!out[name]) out[name] = {}; return } m = l.match(/^(.*?)=(.*)$/); if (m) out[name][m[1]] = m[2] }) return out }`,
		"with TypeScript types":     `function set(o: any, path: string, v: unknown): void { const ks: string[] = path.split("."); let t: Record<string, any> = o; for (const k of ks.slice(0, -1)) { t = t[k] } t[ks[ks.length - 1]] = v }`,
	} {
		if got := rulesIn("js", src+"\n"); got != "T212" {
			t.Errorf("%s: got [%s]", name, got)
		}
	}
	for name, src := range map[string]string{
		"a check":                   `function set(o, path, v) { var ks = path.split("."); for (var i = 0; i < ks.length - 1; i++) { if (ks[i] === "__proto__") return; o = o[ks[i]] } o[ks[i]] = v }`,
		"a check with its own name": `const bad = ["__proto__", "constructor"]; function set(o, path, v) { var ks = path.split("."); if (ks.some(k => bad.includes(k))) return; for (var i = 0; i < ks.length - 1; i++) { o = o[ks[i]] } o[ks[i]] = v }`,
		"a function that checks":    `function risky(k) { return k === "__proto__" } function set(o, path, v) { var ks = path.split("."); if (ks.some(risky)) return; for (var i = 0; i < ks.length - 1; i++) { o = o[ks[i]] } o[ks[i]] = v }`,
		"a new object every time":   `function by(list) { const out = {}; for (const [a, bs] of Object.entries(list)) { out[a] = {}; for (const [b, v] of Object.entries(bs)) { out[a][b] = v } } return out }`,
		"no prototype at all":       `function by(list) { const out = Object.create(null); for (const a in list) { out[a] = out[a] || {}; for (const b in list[a]) out[a][b] = 1 } return out }`,
		"a grid":                    `function fill(g, w, h) { for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) g[y][x] = 0 }`,
		"one level":                 `function set(o, key, v) { o[key] = v }`,
		"only reads":                `function get(o, path) { var ks = path.split("."); for (var i = 0; i < ks.length; i++) { o = o[ks[i]] } return o }`,
		"keys of our own":           `function init(o) { for (const k of ["a", "b"]) { o[k].x = 1 } }`,
		"a fixed name at the end":   `function mark(o, path) { for (const k of path.split(".")) { o = o[k] } o.seen = true }`,
	} {
		if got := rulesIn("js", src+"\n"); strings.Contains(got, "T212") {
			t.Errorf("%s: got [%s]", name, got)
		}
	}
	for name, c := range map[string][2]string{
		"both keys from the caller": {`const all = {}; exports.add = function (lang, key, text) { all[lang] = all[lang] || {}; all[lang][key] = text }`, "T212"},
		"places in a grid":          {`exports.set = function (row, col, v) { grid[row][col] = v }`, ""},
		"a function kept inside":    {`const all = {}; function add(lang, key, text) { all[lang][key] = text } add("a", "b", "c")`, ""},
		"one key from the caller":   {`exports.set = function (key, v) { all[key] = v }`, ""},
	} {
		if got := inPackage(c[0], nil); got != c[1] {
			t.Errorf("%s: got [%s] want [%s]", name, got, c[1])
		}
	}
	src := "function set(o, path, v) {\n  const ks = path.split('.');\n  while (ks.length > 1) {\n    const k = ks.shift();\n    o = o[k];\n  }\n  o[ks[0]] = v;\n}\n"
	fs, _ := Scan(finding.File{Path: "a.js", Lang: "js", Content: []byte(src)})
	if len(fs) != 1 || fs[0].Line != 7 || len(fs[0].Trace) != 2 || fs[0].Trace[0].Line != 5 {
		t.Errorf("the way to it: %+v", fs)
	}
}
