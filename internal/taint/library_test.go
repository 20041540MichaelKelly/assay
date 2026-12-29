package taint

import (
	"strings"
	"testing"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

// There are many ways to give a function to others. In a package, all of them
// can be called with anything.
func TestWaysToExport(t *testing.T) {
	const hole = `require("child_process").exec("ls " + a)`
	for name, src := range map[string]string{
		"exports.f":             "exports.f = function(a) { HOLE };",
		"module.exports":        "module.exports = function(a) { HOLE };",
		"an object":             "function f(a) { HOLE }\nmodule.exports = { f };",
		"an object, new name":   "function f(a) { HOLE }\nmodule.exports = { g: f };",
		"a class":               "class X { m(a) { HOLE } }\nmodule.exports = X;",
		"a prototype":           "function X() {}\nX.prototype.m = function(a) { HOLE };\nmodule.exports = X;",
		"a whole prototype":     "function X() {}\nX.prototype = { m: function(a) { HOLE } };\nmodule.exports = X;",
		"a static":              "function X() {}\nX.m = function(a) { HOLE };\nmodule.exports = X;",
		"a chain":               "var X = module.exports = function() {};\nX.prototype.m = function(a) { HOLE };",
		"filled later":          "const X = {};\nX.m = function(a) { HOLE };\nmodule.exports = X;",
		"returned object":       "module.exports = function(o) { return { m(a) { HOLE } }; };",
		"returned by an arrow":  "module.exports = (o) => ({ m: (a) => { HOLE } });",
		"returned by its name":  "module.exports = function(o) { function m(a) { HOLE }\n return { m: m }; };",
		"returned function":     "module.exports = function(o) { return function(a) { HOLE }; };",
		"for browsers and Node": "(function(root, make) { if (typeof module === 'object') module.exports = make(); else root.x = make(); })(this, function() { function f(a) { HOLE }\n return { f: f }; });",
		"the other brackets":    "(function(root, make) { module.exports = make(); }(this, function() { var X = {}; X.f = function(a) { HOLE };\n return X; }));",
		"AMD":                   "define(['b'], function(b) { return { f: function(a) { HOLE } }; });",
		"through another one":   "function outer(a, cb) { inner(a, cb); }\nfunction inner(a) { HOLE }\nmodule.exports = outer;",
		"export":                "export const f = (a) => { HOLE };",
		"export default":        "export default class X { static m(a) { HOLE } }",
	} {
		p := project(map[string]string{"package.json": `{"name":"x","version":"1.0.0","main":"i.js"}`, "i.js": strings.ReplaceAll(src, "HOLE", hole+";") + "\n"})
		f, _ := p.Read("i.js")
		fs, note := p.Scan(f)
		if ids(fs) != "L202" || note != "" {
			t.Errorf("%s: got [%s] %s", name, ids(fs), note)
		}
	}
	for name, src := range map[string]string{
		"kept to itself":         "function f(a) { HOLE }\nf('b');\nmodule.exports = 1;",
		"kept inside":            "module.exports = function(o) { function m(a) { HOLE }\n m('b'); return 1; };",
		"kept inside a factory":  "(function(root, make) { module.exports = make(); })(this, function() { function f(a) { HOLE }\n f('b'); return {}; });",
		"a number":               "exports.f = function(a) { a = Number(a); HOLE };",
		"not a wrapper":          "(function(root, run) { run(); })(this, function() { return { f: function(a) { HOLE } }; });",
		"another require":        "exports.f = function(a) { require('./log').exec('ls ' + a); };",
		"a callback, not a gift": "exports.f = function(o) { o.on('x', function(a) { HOLE }); };",
	} {
		p := project(map[string]string{"package.json": `{"name":"x","version":"1.0.0","main":"i.js"}`, "i.js": strings.ReplaceAll(src, "HOLE", hole+";") + "\n"})
		f, _ := p.Read("i.js")
		if fs, _ := p.Scan(f); len(fs) > 0 {
			t.Errorf("%s: got [%s]", name, ids(fs))
		}
	}
}

// A module can be required on the spot, without a name.
func TestRequiredOnTheSpot(t *testing.T) {
	p := project(map[string]string{
		"r.js":   "app.get('/', (req, res) => require('./run').go(req.query.n));\napp.get('/b', (req, res) => { require('node:child_process').execSync('ls ' + req.query.n); });\napp.get('/c', (req, res) => require('./pure')(req.query.n));\n",
		"run.js": "exports.go = (n) => require('child_process').exec('ls ' + n);\n", "pure.js": "module.exports = (n) => n.length;\n"})
	f, _ := p.Read("r.js")
	fs, _ := p.Scan(f)
	if ids(fs) != "T202,T202" || fs[0].Trace[len(fs[0].Trace)-1].Path != "run.js" {
		t.Errorf("%s %+v", ids(fs), fs)
	}
}

// if (!parseInt(x)) return; lets "1; rm -rf ~" through: it starts with a number.
func TestWhatProvesAValue(t *testing.T) {
	for cond, want := range map[string]string{
		"!Number.parseInt(a)":  "L202",
		"!parseInt(a, 10)":     "L202",
		"isNaN(parseInt(a))":   "L202",
		"!print(a)":            "L202",
		"!hint(a)":             "L202",
		"!isInvalid(a)":        "L202",
		"isNaN(a)":             "",
		"!Number.isInteger(a)": "",
		"!validator.isInt(a)":  "",
		"!isSafe(a)":           "",
		"isInvalid(a)":         "",
		"isUnsafeName(a)":      "",
	} {
		p := project(map[string]string{"package.json": `{"name":"x","version":"1.0.0"}`,
			"i.js": "const { exec } = require('child_process');\nmodule.exports = function(a) {\n  if (" + cond + ") return;\n  exec('ls ' + a);\n};\n"})
		f, _ := p.Read("i.js")
		if fs, _ := p.Scan(f); ids(fs) != want {
			t.Errorf("if (%s) return: got [%s] want [%s]", cond, ids(fs), want)
		}
	}
}

// strict ? A : B is not an object with a key A.
func TestOneOfTwoPatterns(t *testing.T) {
	const src = "const A = /^([^-]+)-([a-z]+)([!-~]*)$/;\nconst B = /\\s+$/;\nexports.f = (s, strict) => s.match(strict ? A : B);\n"
	if got := inPackage(src, nil); got != "L210" {
		t.Errorf("got [%s]", got)
	}
}

func TestInsertHTML(t *testing.T) {
	for src, want := range map[string]string{
		"const q = new URLSearchParams(location.search).get('q');\ndocument.execCommand('insertHTML', false, q);\n":                "T204",
		"const q = new URLSearchParams(location.search).get('q');\ndoc.execCommand(\"inserthtml\", false, '<b>' + q);\n":           "T204",
		"const q = new URLSearchParams(location.search).get('q');\n// insertHTML\ndocument.execCommand('insertText', false, q);\n": "",
	} {
		if fs, _ := (&Project{}).Scan(finding.File{Path: "a.js", Lang: "js", Content: []byte(src)}); ids(fs) != want {
			t.Errorf("%s got [%s] want [%s]", src, ids(fs), want)
		}
	}
}
