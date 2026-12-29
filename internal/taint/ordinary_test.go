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

// Everything that comes in goes into the database, or only what was picked.
func TestSavesItAll(t *testing.T) {
	for src, want := range map[string]string{
		`User.create(req.body)`:                                                                    "T214",
		`User.findByIdAndUpdate(id, req.body, { new: true })`:                                      "T214",
		`db.collection("users").updateOne({ _id: id }, { $set: req.body })`:                        "T214",
		`const { prisma } = require("./prisma"); prisma.user.create({ data: { ...req.body } })`:    "T214",
		`async function f(request) { const body = await request.json(); await User.create(body) }`: "T214",
		`async function f(u) { Object.assign(u, req.body); await u.save() }`:                       "T214",
		`save(req.body); function save(data) { return User.create(data) }`:                         "T214",
		`User.create({ name: req.body.name })`:                                                     "",
		`const { name } = req.body; User.create({ name })`:                                         "",
		`User.create(Input.parse(req.body))`:                                                       "",
		`User.create(pick(req.body, ["name"]))`:                                                    "",
		`app.post("/x", validate(input), (req, res) => { User.create(req.body) })`:                 "",
		`cache.create(req.body)`:                                                                   "",
		`User.find({ $where: "this.name == '" + req.query.n + "'" })`:                              "T203",
		`User.findOne({ email: { $eq: req.body.email } })`:                                         "",
		`User.findOne({ email: req.body.email })`:                                                  "T209",
		`User.aggregate([{ $match: { team: req.body.team } }])`:                                    "T209",
	} {
		if got := rulesIn("js", src+"\n"); got != want {
			t.Errorf("%s: got [%s] want [%s]", src, got, want)
		}
	}
}

// The same in Python, where a record is filled with **.
func TestSavesItAllPython(t *testing.T) {
	const head = "from flask import request\nfrom models import User, db\n\n@app.route('/x', methods=['POST'])\ndef x():\n    "
	for src, want := range map[string]string{
		"db.session.add(User(**request.json))":                                                                               "T214",
		"data = request.get_json()\n    db.session.add(User(**data))":                                                        "T214",
		"db.session.add(User(**request.form.to_dict()))":                                                                     "T214",
		"for k, v in request.json.items():\n        setattr(user, k, v)":                                                     "T214",
		"User.objects.filter(id=1).update(**request.data)":                                                                   "T214",
		"data = request.get_json()\n    db.session.add(User(name=data['name']))":                                             "",
		"for k, v in request.json.items():\n        if k in ('name', 'mail'):\n            setattr(user, k, v)":              "",
		"for k, v in request.json.items():\n        if k not in ALLOWED:\n            continue\n        setattr(user, k, v)": "",
		"setattr(user, 'name', request.json['name'])":                                                                        "",
	} {
		if got := rulesIn("python", head+src+"\n"); got != want {
			t.Errorf("%s: got [%s] want [%s]", src, got, want)
		}
	}
}

// The website that asked is told that it may read the answer, with cookies.
func TestEveryOrigin(t *testing.T) {
	const cookies = ` res.header("Access-Control-Allow-Credentials", "true");`
	for src, want := range map[string]string{
		`res.header("Access-Control-Allow-Origin", req.headers.origin);` + cookies:                                                     "T215",
		`const o = req.get("origin") || "*"; res.set("Access-Control-Allow-Origin", o);` + cookies:                                     "T215",
		`const headers = { "Access-Control-Allow-Origin": req.headers.origin, "Access-Control-Allow-Credentials": "true" };`:           "T215",
		`const o = req.headers.origin; if (/^https:\/\/example\.com/.test(o)) res.header("Access-Control-Allow-Origin", o);` + cookies: "T215",
		`res.header("Access-Control-Allow-Origin", req.headers.origin);`:                                                               "",
		`const o = req.headers.origin; if (allowed.includes(o)) res.header("Access-Control-Allow-Origin", o);` + cookies:               "",
		`const o = req.headers.origin; if (/\.example\.com$/.test(o)) res.header("Access-Control-Allow-Origin", o);` + cookies:         "",
		`const o = req.headers.origin; res.header("Access-Control-Allow-Origin", allowed.includes(o) ? o : allowed[0]);` + cookies:     "",
	} {
		if got := rulesIn("js", src+"\n"); got != want {
			t.Errorf("%s: got [%s] want [%s]", src, got, want)
		}
	}
}

// Ways in that are not a request object.
func TestDoors(t *testing.T) {
	const run = `const { exec } = require("child_process");` + "\n"
	for name, c := range map[string][2]string{
		"NestJS":                    {`@Controller("x") class C { @Get() go(@Query("h") h: string) { exec("ping " + h) } }`, "T202"},
		"NestJS, a whole body":      {`@Controller("x") class C { @Post() go(@Body() body: Ping) { exec("ping " + body.h) } }`, "T202"},
		"NestJS, a number":          {`@Controller("x") class C { @Get(":id") go(@Param("id", ParseIntPipe) id: number) { exec("kill " + id) } }`, ""},
		"NestJS, a pipe":            {`@Controller("x") class C { @Get(":id") go(@Param("id", ParseUUIDPipe) id: string) { exec("kill " + id) } }`, ""},
		"NestJS, a service":         {`@Controller("x") class C { @Get() go(@Inject("s") s: string) { exec("ping " + s) } }`, ""},
		"GraphQL":                   {`const resolvers = { Query: { ping: (parent, args) => exec("ping " + args.h) } }`, "T202"},
		"GraphQL, unpacked":         {`const resolvers = { Mutation: { ping: async (_, { h }) => { exec("ping " + h) } } }`, "T202"},
		"some other object":         {`const colors = { Primary: { ping: (parent, args) => exec("ping " + args.h) } }`, ""},
		"tRPC":                      {`const r = router({ ping: publicProcedure.input(z.object({ h: z.string() })).mutation(async ({ input }) => { exec("ping " + input.h) }) })`, "T202"},
		"tRPC, opts":                {`const r = router({ ping: publicProcedure.input(z.object({ h: z.string() })).query((opts) => { exec("ping " + opts.input.h) }) })`, "T202"},
		"tRPC, a number":            {`const r = router({ ping: publicProcedure.input(z.object({ h: z.number() })).mutation(async ({ input }) => { exec("kill " + input.h) }) })`, ""},
		"tRPC, an id":               {`const r = router({ ping: publicProcedure.input(z.object({ h: z.string().uuid() })).mutation(async ({ input }) => { exec("kill " + input.h) }) })`, ""},
		"socket.io":                 {`io.on("connection", (socket) => { socket.on("ping", (h) => { exec("ping " + h) }) })`, "T202"},
		"ws":                        {`const wss = new WebSocketServer({ port: 1 }); wss.on("connection", (ws) => { ws.on("message", (d) => exec("ping " + d)) })`, "T202"},
		"a socket in the browser":   {`socket.on("ping", (h) => { exec("ping " + h) })`, ""},
		"a server action":           {`function P() { async function go(form) { "use server"; exec("ping " + form.get("h")) } }`, "T202"},
		"what was checked before":   {`@Controller("x") class C { @Post() go(@Body() body: Ping) { if (!isAllowed(body.h)) throw new Error("no"); exec("ping " + body.h) } }`, ""},
		"what was checked, too far": {`@Controller("x") class C { @Post() go(@Body() body: Ping) { if (!isAllowed(body.x)) throw new Error("no"); exec("ping " + body.h) } }`, "T202"},
	} {
		if got := rulesIn("js", run+c[0]+"\n"); got != c[1] {
			t.Errorf("%s: got [%s] want [%s]", name, got, c[1])
		}
	}
	if got := rulesIn("js", "\"use server\";\n"+run+"export async function ping(h) { exec('ping ' + h) }\nfunction kept(h) { exec('ping ' + h) }\n"); got != "T202" {
		t.Errorf("a file of server actions: got [%s]", got)
	}
}

// The same in Go and Python: one handler each, and what it does with a name
// that comes in with the request.
func TestOrdinaryGo(t *testing.T) {
	const top = "package a\n\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n"
	for name, body := range map[string]string{
		"in the head of an if":  "\tif s := r.FormValue(\"s\"); s != \"\" {\n\t\texec.Command(\"sh\", \"-c\", \"ping \"+s).Run()\n\t}\n",
		"added on, maybe":       "\tq := \"ping\"\n\tif s := r.FormValue(\"s\"); s != \"\" {\n\t\tq += \" \" + s\n\t}\n\texec.Command(\"sh\", \"-c\", q).Run()\n",
		"in the head of switch": "\tswitch s := r.FormValue(\"s\"); s {\n\tcase \"\":\n\tdefault:\n\t\texec.Command(\"sh\", \"-c\", \"ping \"+s).Run()\n\t}\n",
		"in a case":             "\tq := \"ls\"\n\tswitch r.FormValue(\"k\") {\n\tcase \"a\":\n\t\tq = \"ping \" + r.FormValue(\"s\")\n\tdefault:\n\t\tq = \"ls\"\n\t}\n\texec.Command(\"sh\", \"-c\", q).Run()\n",
		"a builder":             "\tvar b strings.Builder\n\tb.WriteString(\"ping \")\n\tb.WriteString(r.FormValue(\"s\"))\n\texec.Command(\"sh\", \"-c\", b.String()).Run()\n",
	} {
		if got := rulesIn("go", top+body+"}\n"); got != "T202" {
			t.Errorf("%s: got [%s]", name, got)
		}
	}
	for name, c := range map[string][2]string{
		"looked up in a table": {"\tif _, ok := hosts[r.FormValue(\"s\")]; !ok {\n\t\treturn\n\t}\n\ts := r.FormValue(\"s\")\n\tif _, ok := hosts[s]; !ok {\n\t\treturn\n\t}\n\texec.Command(\"sh\", \"-c\", \"ping \"+s).Run()\n", ""},
		"a client of our own":  {"\tc := &http.Client{}\n\tc.Get(r.FormValue(\"u\"))\n", "T206"},
	} {
		if got := rulesIn("go", top+c[0]+"}\n"); got != c[1] {
			t.Errorf("%s: got [%s] want [%s]", name, got, c[1])
		}
	}
}

func TestOrdinaryPython(t *testing.T) {
	const top = "import os\nfrom flask import request\n\n@app.route('/x')\ndef x():\n"
	for name, c := range map[string][2]string{
		"assigned in the condition": {"    if (h := request.args.get('h')):\n        os.system('ping ' + h)\n", "T202"},
		"kept by an object":         {"    p = Pinger(request.args['h'])\n    p.go()\n\nclass Pinger:\n    def __init__(self, h):\n        self.h = h\n\n    def go(self):\n        os.system('ping ' + self.h)\n", "T202"},
		"kept, but as a number":     {"    p = Pinger(request.args['h'])\n    p.go()\n\nclass Pinger:\n    def __init__(self, h):\n        self.h = int(h)\n\n    def go(self):\n        os.system('ping %s' % self.h)\n", ""},
		"a path object":             {"    from pathlib import Path\n    return (Path('files') / request.args['f']).read_text()\n", "T205"},
		"a path object, named":      {"    p = Path('files') / request.args['f']\n    p.unlink()\n", "T205"},
		"another open()":            {"    door.open()\n    return request.args['f']\n", ""},
		"an upload by its name":     {"    f = request.files['f']\n    f.save(os.path.join('up', f.filename))\n", "T205"},
		"an upload, name cleaned":   {"    f = request.files['f']\n    f.save(os.path.join('up', secure_filename(f.filename)))\n", ""},
		"a session":                 {"    s = requests.Session()\n    return s.get(request.args['u']).text\n", "T206"},
		"another s.get":             {"    s = {}\n    return s.get(request.args['u'])\n", ""},
	} {
		if got := rulesIn("python", top+c[0]); got != c[1] {
			t.Errorf("%s: got [%s] want [%s]", name, got, c[1])
		}
	}
	for name, c := range map[string][2]string{
		"an upload in FastAPI": {"from fastapi import FastAPI, UploadFile\n\n@app.post('/x')\nasync def x(file: UploadFile):\n    with open('up/' + file.filename, 'wb') as f:\n        f.write(await file.read())\n", "T205"},
		"Tornado":              {"class H(tornado.web.RequestHandler):\n    def get(self):\n        os.system('ping ' + self.get_argument('h'))\n", "T202"},
		"Django's extra()":     {"def v(request):\n    return User.objects.extra(where=['name = ' + request.GET['n']])\n", "T201"},
	} {
		if got := rulesIn("python", c[0]); got != c[1] {
			t.Errorf("%s: got [%s] want [%s]", name, got, c[1])
		}
	}
}
