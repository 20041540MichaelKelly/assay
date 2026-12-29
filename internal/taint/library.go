package taint

import (
	"regexp"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

// A package that others install is called by strangers. A function in it that
// puts its argument into a shell command is a hole in every program that hands
// it a file name from a user, even though no user is in sight here.

// asked describes such a finding. In a package that is not published the same
// code is only worth a word.
var asked = map[kind]rule{
	kSQL: {"L201", "SQL built from what a caller passes in", "It becomes part of an SQL statement. As soon as it comes from a user, they can read or change any data the query can reach.",
		"Take the value as a query parameter ($1 or ?), and pick table and column names from a fixed list.", "CWE-89", "A05:2025", finding.Medium},
	kCmd: {"L202", "Command built from what a caller passes in", "It becomes part of a shell command. As soon as it comes from a user, a file name for example, they can run any command.",
		"Start the program directly with a list of arguments and no shell: execFile(name, [arg]) or spawn(name, [arg]).", "CWE-78", "A05:2025", finding.High},
	kCode: {"L203", "Code built from what a caller passes in", "It becomes part of a program that is then run. As soon as it comes from a user, they can run anything.",
		"Pass the value to the code as a parameter instead of writing it into the text of the code.", "CWE-94", "A05:2025", finding.High},
	kXSS: {"L204", "HTML built from what a caller passes in", "It is put into the page as HTML without being escaped. As soon as it comes from a user, they can run scripts as whoever opens the page.",
		"Use textContent, or escape the value before it goes into the HTML.", "CWE-79", "A05:2025", finding.Medium},
	kSlow: {"L210", "Slow pattern on what a caller passes in", "", "Limit the length before the pattern sees it, or rewrite the pattern so that only one part can match each piece of text.", "CWE-1333", "A06:2025", finding.Low},
	kRegexp: {"L211", "Pattern built from what a caller passes in", "It becomes part of a regular expression. Special characters in it change what is matched, and some make it hang.",
		"Escape it first (RegExp.escape, escape-string-regexp, re.escape), or compare plain text.", "CWE-1333", "A05:2025", finding.Low},
}

// api is what a file gives to others.
type api struct {
	names map[string]bool // functions and classes, by the name they have here
	parts [][2]int        // values written right where they are exported
	calls map[string]bool // functions that this file calls itself
	given []given         // what the exported functions give back
	loose bool            // exports[name] = …: anything can be in it
}

// given is an object, or a function, that an exported function returns. Its
// methods are there for the caller as well.
type given struct{ a, b, inner int }

func (w *walker) exports() *api {
	x := &api{names: map[string]bool{}, calls: map[string]bool{}}
	ts := w.ts
	value := func(i int) {
		i = w.skipNL(i, len(ts))
		for i+1 < len(ts) && (ts[i].id("new") || ts[i].id("await")) {
			i++
		}
		if i >= len(ts) {
			return
		}
		if ts[i].kind == lex.Ident && !ts[i].id("function") && !ts[i].id("async") && !ts[i].id("class") {
			p, n := w.chain(i, len(ts))
			if n < len(ts) && ts[n].is("=") { // exports = module.exports = …
				return
			}
			x.names[p[0]] = true
			if n < len(ts) && ts[n].is("(") { // wrap(fn)
				for _, a := range w.args(n, len(ts)) {
					if name, ok := w.plain(a[0], a[1]); ok {
						x.names[name] = true
					}
				}
				x.parts = append(x.parts, [2]int{n, w.mate(n, len(ts))})
				for _, a := range w.args(n, len(ts)) { // new Type("x", { construct: build })
					if o := w.skipNL(a[0], a[1]); o < a[1] && ts[o].is("{") {
						for _, r := range w.args(o, a[1]) {
							if n := w.idents(r); len(n) == 1 || len(n) == 2 && w.hasPunct(r, ":") {
								x.names[n[len(n)-1]] = true
							}
						}
					}
				}
			}
			return
		}
		x.parts = append(x.parts, [2]int{i, w.exprEnd(i, len(ts), false)})
		if ts[i].is("{") {
			for _, a := range w.args(i, len(ts)) {
				if n := w.idents(a); len(n) == 1 || len(n) == 2 && w.hasPunct(a, ":") {
					x.names[n[len(n)-1]] = true
				}
			}
		}
	}
	defer func() { // const UI = { show(text) {…} }; export default UI
		for i := 2; i < len(ts); i++ {
			if ts[i].is("{") && ts[i-1].is("=") && ts[i-2].kind == lex.Ident && x.names[ts[i-2].text] {
				x.parts = append(x.parts, [2]int{i, w.mate(i, len(ts))})
			}
		}
	}()
	for i := 0; i+1 < len(ts); i++ {
		switch t := ts[i]; {
		case t.id("fn") && i > 1 && ts[i-1].is(".") && (ts[i-2].id("$") || ts[i-2].id("jQuery")): // a jQuery plugin
			if p, n := w.chain(i, len(ts)); len(p) > 1 && n < len(ts) && ts[n].is("=") {
				x.names[p[len(p)-1]] = true
				value(n + 1)
			}
		case t.id("export"):
			k := i + 1
			if ts[k].id("default") {
				k++
			}
			for k < len(ts) && (ts[k].id("async") || ts[k].id("abstract") || ts[k].id("declare")) {
				k++
			}
			if k+1 >= len(ts) {
				continue
			}
			switch {
			case ts[k].id("function"), ts[k].id("class"):
				x.parts = append(x.parts, [2]int{k, k + 1})
				if ts[k+1].is("*") {
					k++
				}
				if k+1 < len(ts) && ts[k+1].kind == lex.Ident {
					x.names[ts[k+1].text] = true
				}
			case ts[k].id("const"), ts[k].id("let"), ts[k].id("var"):
				if ts[k+1].kind == lex.Ident {
					x.names[ts[k+1].text] = true
				}
			case ts[k].is("{"):
				if e := w.mate(k, len(ts)); e+1 >= len(ts) || !ts[e+1].id("from") {
					for _, a := range w.args(k, len(ts)) {
						if n := w.idents(a); len(n) > 0 {
							x.names[n[0]] = true
						}
					}
				}
			case ts[k-1].id("default"):
				value(k)
			}
		case t.id("exports"):
			p, n := w.chain(i, len(ts))
			if n < len(ts) && ts[n].is("=") {
				if len(p) > 1 {
					x.names[p[len(p)-1]] = true
				}
				value(n + 1)
			}
			if n+1 < len(ts) && ts[n].is("[") && w.mate(n, len(ts))+1 < len(ts) && ts[w.mate(n, len(ts))+1].is("=") {
				x.loose = true
			}
		case t.kind == lex.Ident && ts[i+1].is("(") && !ts[i+1].tpl:
			if e := w.mate(i+1, len(ts)); e+1 < len(ts) && ts[e+1].is("{") && !(i > 0 && ts[i-1].is(".")) {
				continue // it is being written, not called
			}
			if p := w.prevSig(i); p >= 0 && ts[p].id("function") {
				continue
			}
			x.calls[t.text] = true
		}
	}
	made := w.factories()
	for i := 2; i+1 < len(ts); i++ { // const x = (() => { … return { run } })(); module.exports = x
		if !ts[i].is("(") || ts[i].tpl || !ts[i-1].is("=") || ts[i-2].kind != lex.Ident || !x.names[ts[i-2].text] || ts[i].mate < 0 {
			continue
		}
		if e := ts[i].mate + 1; e < len(ts) && !ts[e].is("(") && !(ts[ts[i].mate-1].is(")") && ts[i].mate-1 > i) {
			continue
		}
		for _, f := range w.fns {
			if f.path == "" && f.at > i && f.at <= i+2 && f.inner == 0 {
				if made == nil {
					made = map[*fn]bool{}
				}
				made[f] = true
			}
		}
	}
	for n, f := range w.fns {
		if n < 400 && (made[f] || f.inner == 0 && f.path == "" && x.public(w, f)) {
			w.returned(f, x)
		}
	}
	return x
}

// returned adds what f gives back to its caller: the methods of an object, or
// functions by their name.
func (w *walker) returned(f *fn, x *api) {
	ts := w.ts
	give := func(i int) {
		i = w.skipNL(i, f.b)
		for i < f.b && ts[i].is("(") && w.skipNL(i+1, f.b) < f.b && ts[w.skipNL(i+1, f.b)].is("{") {
			i = w.skipNL(i+1, f.b)
		}
		switch {
		case i >= f.b:
		case ts[i].is("{"):
			x.given = append(x.given, given{i, w.mate(i, len(ts)), f.inner + 1})
			for _, a := range w.args(i, len(ts)) {
				if n := w.idents(a); len(n) == 1 || len(n) == 2 && w.hasPunct(a, ":") {
					x.names[n[len(n)-1]] = true
				}
			}
		case ts[i].id("function"), ts[i].id("async"), ts[i].is("("):
			x.given = append(x.given, given{i - 1, i + 2, f.inner + 1})
		case ts[i].kind == lex.Ident && !ts[i].id("new"):
			if p, n := w.chain(i, len(ts)); len(p) == 1 && (n >= len(ts) || !ts[n].is("(")) {
				x.names[p[0]] = true
			}
		}
	}
	if p := w.prevSig(f.a); p >= 0 && ts[p].is("=>") { // (o) => ({ run(a) {…} })
		give(f.a)
		return
	}
	var inside [][2]int
	for _, g := range w.fns {
		if g != f && g.path == "" && g.inner == f.inner+1 && g.a >= f.a && g.b <= f.b {
			inside = append(inside, [2]int{g.a, g.b})
		}
	}
	for i := f.a; i < f.b && i < len(ts); i++ {
		for _, r := range inside {
			if i >= r[0] && i < r[1] {
				i = r[1] - 1
				break
			}
		}
		if ts[i].id("return") && i+1 < f.b && ts[i+1].kind != lex.Newline {
			give(i + 1)
		}
	}
}

// factories finds the functions that make a module for browsers and Node alike:
// (function (root, make) { module.exports = make() })(this, function () {…}) and
// define(["a"], function (a) {…}).
func (w *walker) factories() map[*fn]bool {
	ts := w.ts
	var made map[*fn]bool
	for i := 1; i+1 < len(ts); i++ {
		if !ts[i].is("(") || ts[i].mate < 0 {
			continue
		}
		p := w.prevSig(i)
		if p < 0 {
			continue
		}
		wraps := ts[p].is(")") && ts[p].mate >= 0 && (ts[ts[p].mate+1].id("function") || ts[ts[p].mate+1].is("(")) || ts[p].is("}") // })(…) and }(…)
		if !ts[p].id("define") && !(wraps && ts[p].mate >= 0 && w.hasExports(ts[p].mate, p)) {
			continue
		}
		for _, r := range w.args(i, len(ts)) {
			a := w.skipNL(r[0], r[1])
			for _, f := range w.fns {
				if f.inner == 0 && f.path == "" && f.at >= a && f.at <= a+2 && f.a > a && f.b <= r[1]+1 {
					if made == nil {
						made = map[*fn]bool{}
					}
					made[f] = true
				}
			}
		}
	}
	return made
}

// hasExports says whether the range exports something.
func (w *walker) hasExports(a, b int) bool {
	for i := a; i < b; i++ {
		if w.ts[i].id("exports") {
			return true
		}
	}
	return false
}

// public says whether others can call f.
func (x *api) public(w *walker, f *fn) bool {
	if len(x.names)+len(x.parts)+len(x.given) == 0 && !x.loose || strings.HasPrefix(f.name, "_") || strings.HasPrefix(f.name, "#") {
		return false
	}
	p := w.prevSig(f.at)
	for p >= 0 && (w.ts[p].id("async") || w.ts[p].id("static") || w.ts[p].is("*")) {
		p = w.prevSig(p)
	}
	if p >= 0 && (w.ts[p].id("private") || w.ts[p].id("protected") || w.ts[p].is("#")) {
		return false
	}
	if x.names[f.name] {
		return true
	}
	if c, ok := w.classAt(f.at); ok {
		return x.names[c.name] || f.inner == 0 && x.inPart(c.a)
	}
	if x.names[f.owner] {
		return true
	}
	if f.inner == 0 && x.inPart(f.at) {
		return true
	}
	for _, g := range x.given {
		if f.inner == g.inner && f.at > g.a && f.at < g.b {
			return true
		}
	}
	// a property of something, that this file never calls: it is there for others
	return f.name != "" && p > 0 && (w.ts[p].is(":") || w.ts[p].is("=") && p > 1 && w.ts[p-2].is(".")) && !x.calls[f.name]
}

func (x *api) inPart(i int) bool {
	for _, r := range x.parts {
		if i >= r[0] && i < r[1] {
			return true
		}
	}
	return false
}

// reSaysCode matches the names of what is there to be run. eval(options.ratio) is a surprise.
var reSaysCode = regexp.MustCompile(`(?i)code|script|source|src|expr|func|^fn$|callback|^cb$|body|^js|template|tpl|te?xt|str|command|cmd|content|program|eval|snippet|module|input|data|args|^\w?$`)

// reSaysPattern matches the names of what is meant to be a pattern.
var reSaysPattern = regexp.MustCompile(`(?i)pattern|regex|^re$|rgx|match|filter|glob|rule|expr|mask|format|source|delim|separator|^\w?$`)

// library finds what strangers can do to a file.
func (w *walker) library() {
	if w.lang != "js" || finding.IsTest(w.path) {
		return
	}
	any := false
	for _, f := range w.fns {
		any = any || len(f.sinks) > 0
	}
	if !any {
		return
	}
	made := w.proj != nil && w.proj.published(w.path)
	x := w.exports()
	for _, f := range w.fns {
		if len(f.sinks) == 0 || !x.public(w, f) {
			continue
		}
		for _, s := range f.sinks {
			if s.what == "require()" || s.what == "import()" {
				continue // loading what the caller names is ordinary
			}
			r, ok := asked[s.k]
			if s.k == kSel {
				r, ok = selector, s.name != "" && !saysHTML(s.name) && !s.part
			}
			if s.k == kXSS && reNumber.MatchString(first(s.name, f.params[min(s.param, len(f.params)-1)])) {
				continue
			}
			if !ok || s.param >= len(f.params) {
				continue
			}
			if !s.part && s.k != kSlow && s.k != kSel && (s.k != kXSS || saysHTML(first(s.name, f.params[s.param]))) && (s.k != kCode || reSaysCode.MatchString(first(s.name, f.params[s.param]))) &&
				(s.k != kRegexp || reSaysPattern.MatchString(first(s.name, f.params[s.param]))) {
				continue // it does what its name says
			}
			if !made {
				if s.k != kCmd && s.k != kCode {
					continue
				}
				r.sev = finding.Low
			}
			name := first(s.name, f.params[s.param])
			msg := "This function is there for others to call, and it uses what they pass in as " + name + ". " + r.msg
			if name == "" {
				msg = "This function is there for others to call, and it uses what they pass in. " + r.msg
			}
			if s.k == kSlow {
				msg += s.why
				if s.hard > 2 {
					r.sev = finding.Medium
				}
				if s.hard == 0 {
					r.sev = finding.High
				}
			}
			if w.hits["T2"+r.id[2:]+":"+itoa(s.line)].RuleID != "" {
				continue // a user was seen to reach it
			}
			r.msg = msg
			steps := append([]finding.Step{{Line: f.line, Note: "a caller passes in " + name}}, s.steps...)
			w.report(r, tok{line: s.line, col: s.col}, append(steps, reaches(s.what, s.line)))
		}
	}
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// report adds a finding, once for each line and rule.
func (w *walker) report(r rule, at tok, steps []finding.Step) {
	key := r.id + ":" + itoa(at.line)
	if _, dup := w.hits[key]; dup {
		return
	}
	sn := ""
	if at.line >= 1 && at.line <= len(w.lines) {
		sn = clip(strings.TrimSpace(w.lines[at.line-1]), 200)
	}
	w.order = append(w.order, key)
	w.hits[key] = finding.Finding{RuleID: r.id, Title: r.title, Message: r.msg, Fix: r.fix, Severity: r.sev, CWE: r.cwe, OWASP: r.owasp,
		Path: w.path, Line: at.line, Column: at.col, Snippet: sn, Trace: steps}
}
