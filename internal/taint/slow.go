package taint

import (
	"regexp"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
	"github.com/20041540MichaelKelly/assay/internal/redos"
)

// pattern is a regular expression written out in the file.
type pattern struct {
	re, flags string
	line      int // where it is written
	also      int // where the other one of a ? b : c is, when it is slow too
}

// findPatterns notes the names that stand for a pattern: const DATE = /…/,
// { em: /…/ }, P = re.compile(r"…"). A name used for two of them is left out.
func (w *walker) findPatterns() {
	if w.lang == "go" { // its engine never goes back, so nothing gets slow
		return
	}
	for i := 2; i < len(w.ts); i++ {
		if w.ts[i-2].kind != lex.Ident || !(w.ts[i-1].is("=") || w.ts[i-1].is(":")) {
			continue
		}
		p, ok := w.patternAt(i, w.exprEnd(i, len(w.ts), true))
		if !ok {
			continue
		}
		name := w.ts[i-2].text
		if w.pats == nil {
			w.pats = map[string]*pattern{}
		}
		if old, taken := w.pats[name]; taken && (old == nil || old.re != p.re || old.flags != p.flags) {
			w.pats[name] = nil
			continue
		}
		w.pats[name] = &p
	}
}

// patternAt reads the pattern that starts at i, or the one a name stands for.
func (w *walker) patternAt(i, end int) (pattern, bool) {
	if i = w.skipNL(i, end); i >= end {
		return pattern{}, false
	}
	t := w.ts[i]
	if t.kind == lex.Regex {
		re, flags, ok := redos.Split(t.text)
		return pattern{re: re, flags: flags, line: t.line}, ok
	}
	if t.id("new") && i+1 < end {
		i++
		t = w.ts[i]
	}
	if t.kind != lex.Ident {
		if t.kind == lex.String && w.lang == "python" {
			return w.written(t)
		}
		return pattern{}, false
	}
	if q := w.splitAt(i, end, "?"); len(q) == 2 && w.lang == "js" { // c ? /a/ : /b/
		if r := w.splitAt(q[1][0], end, ":"); len(r) == 2 {
			x, ok := w.patternAt(r[0][0], r[0][1])
			y, ok2 := w.patternAt(r[1][0], r[1][1])
			if ok && ok2 {
				_, slow := redos.Check(x.re, x.flags, false)
				if !slow {
					return y, true
				}
				if _, slow := redos.Check(y.re, y.flags, false); slow {
					x.also = y.line
				}
				return x, true
			}
		}
	}
	parts, n := w.chain(i, end)
	last := parts[len(parts)-1]
	if n+1 < end && w.ts[n].is("(") && w.ts[n+1].kind == lex.String && (last == "RegExp" || w.lang == "python" && dotted(parts) == "re.compile") {
		return w.written(w.ts[n+1])
	}
	if p := w.pats[last]; p != nil && !(n < end && w.ts[n].is("(")) {
		return *p, true
	}
	return pattern{}, false
}

// written finds a pattern given as a string, with its escapes undone.
func (w *walker) written(t tok) (pattern, bool) {
	if w.lits == nil {
		w.lits = map[[2]int]pattern{}
		for _, l := range redos.Literals(w.lang, []byte(w.src)) {
			w.lits[[2]int{l.Token.Line, l.Token.Col}] = pattern{re: l.Pattern, flags: l.Flags, line: l.Token.Line}
		}
	}
	p, ok := w.lits[[2]int{t.line, t.col}]
	return p, ok
}

var pyMatch = map[string]int{"match": 1, "search": 1, "fullmatch": 1, "findall": 1, "finditer": 1, "split": 1, "sub": 2, "subn": 2}

// PatternHere marks the step of a trace that shows the pattern itself.
const PatternHere = "the pattern is written here"

// slow looks at a call that puts text through a pattern.
func (w *walker) slow(parts []string, start, name, open, end int, sc *scope) {
	if w.lang == "go" {
		return
	}
	args := w.args(open, end)
	if len(args) == 0 {
		return
	}
	var p pattern
	var ok bool
	var v val
	meth := parts[len(parts)-1]
	receiver := func() val {
		if name-2 > start {
			return w.eval(start, name-2, sc, 0)
		}
		return val{}
	}
	arg := func(k int) val {
		if k >= len(args) {
			return val{}
		}
		return w.eval(w.kwarg(args[k]), args[k][1], sc, 0)
	}
	if w.lang == "js" {
		switch meth {
		case "test", "exec":
			if v = arg(0); len(v.from) == 0 {
				return
			}
			if start >= 2 && w.ts[start-1].is(".") && w.ts[start-2].kind == lex.Regex {
				p, ok = w.patternAt(start-2, start-1)
			} else if name-2 > start {
				p, ok = w.patternAt(start, name-2)
			}
		case "match", "matchAll", "search", "split", "replace", "replaceAll":
			if p, ok = w.patternAt(args[0][0], args[0][1]); ok {
				v = receiver()
			}
		}
	} else if n := pyMatch[meth]; n > 0 && len(parts) == 2 {
		if parts[0] == "re" {
			if p, ok = w.patternAt(args[0][0], args[0][1]); ok {
				v = arg(n)
			}
		} else if v = arg(n - 1); len(v.from) > 0 {
			p, ok = w.patternAt(start, name-2)
		}
	}
	if !ok || !v.bad(kSlow|kHang) {
		return
	}
	bad, ok := redos.Check(p.re, p.flags, w.lang == "python")
	if !ok {
		return
	}
	// text that went through replace(/-+/g, "-") holds no long run of dashes
	long := strings.Repeat(bad.Pump, 40)
	need := kSlow
	if bad.Exponential {
		need = kHang
	}
	var left []origin
next:
	for _, o := range v.from {
		if o.k&need == 0 {
			continue
		}
		o.k |= kSlow
		for _, f := range o.filters {
			if r := redos.Replacer(f.p.re, f.p.flags, false, true, f.to); r != nil && len(r(long)) < len(long)/2 {
				continue next
			}
		}
		left = append(left, o)
	}
	if v.from = left; len(left) == 0 {
		return
	}
	hard := bad.Degree
	if bad.Exponential {
		hard = 0
	}
	for _, l := range []int{p.line, p.also} {
		if l > 0 && l != w.ts[open-1].line {
			v = v.step(l, PatternHere)
		}
	}
	w.slowHit(v, bad.Explain(), hard, w.ts[open-1], "the pattern /"+clip(p.re, 40)+"/")
}

// slowHit records text that reaches a pattern that cannot cope with it.
func (w *walker) slowHit(v val, why string, hard int, at tok, what string) {
	for _, o := range v.from {
		if o.k&kSlow == 0 {
			continue
		}
		if o.fn >= 0 {
			w.paramHit(o, kSlow, at, what)
			f := w.fns[o.fn]
			for i := range f.sinks {
				if s := &f.sinks[i]; s.param == o.param && s.k == kSlow && s.line == at.line {
					s.why, s.hard = why, hard
				}
			}
			continue
		}
		if o.small && hard == 2 {
			continue // an address or a header is too short for this to matter
		}
		r := rules[kSlow]
		if hard == 2 {
			r.sev = finding.Medium
		}
		r.msg = "Text a user controls is put through a pattern that gets slower and slower with length, so one request can keep the server busy. " + why
		w.report(r, at, append(o.steps[:len(o.steps):len(o.steps)], finding.Step{Line: at.line, Note: "reaches " + what}))
	}
}

// number says whether a range is just a number.
func (w *walker) number(r [2]int) bool {
	i := w.skipNL(r[0], r[1])
	return i < r[1] && w.ts[i].kind == lex.Number && w.skipNL(i+1, r[1]) >= r[1]
}

// ---- merging that can reach the prototype ----

var pollution = rule{"T212", "Merging can change every object", "Called with a key named __proto__, this writes to the prototype that all objects share. Data from a user, JSON for example, can then switch on options or skip checks anywhere in the program.",
	"Skip the keys __proto__, constructor and prototype, or build the result with Object.create(null).", "CWE-1321", "A05:2025", finding.Medium}

var (
	reKeyList = regexp.MustCompile(`(?i)^(\w*keys|\w*props|properties|\w*path|paths|segments|parts|\w*names|segs)$`)
	reKeyName = regexp.MustCompile(`(?i)^(\w*key|k|\w*prop|property|name|attr|field)$`)
	reKeySafe = regexp.MustCompile(`(?i)proto|pollut|unsafe|issafe|safe(key|prop)|valid(key|prop|path)|(allowed|forbidden|blocked|denied|disallowed|dangerous|restricted)`)
)

// pollutes looks for a function that copies one object into another, all the
// way down, and lets the data choose every key on the way.
func (w *walker) pollutes(f *fn) (tok, bool) {
	ts, a, b := w.ts, f.a, f.b
	if b-a < 12 || b-a > 6000 {
		return tok{}, false
	}
	lists, keys := map[string]bool{}, map[string]bool{}
	for _, p := range f.params {
		if reKeyList.MatchString(p) {
			lists[p] = true
		}
	}
	listy := func(i, j int) bool { // Object.keys(x), path.split("."), or a name for one
		for ; i < j; i++ {
			if ts[i].kind == lex.Ident && (makesKeys[ts[i].text] || lists[ts[i].text] || w.lists[ts[i].text]) {
				return true
			}
		}
		return false
	}
	first := func(i int) string { // the first parameter of the callback at i
		for i < b && (ts[i].id("async") || ts[i].id("function") || ts[i].kind == lex.Newline) {
			i++
		}
		if i < b && ts[i].kind == lex.Ident && i+1 < b && ts[i+1].is("(") { // a named function
			i++
		}
		if i < b && ts[i].is("(") {
			i++
		}
		for i < b && (ts[i].is("[") || ts[i].is("{")) {
			i++
		}
		if i < b && ts[i].kind == lex.Ident {
			return ts[i].text
		}
		return ""
	}
	for i := a; i+3 < b; i++ {
		t := ts[i]
		if t.kind != lex.Ident {
			continue
		}
		switch {
		case ts[i+1].is("=") && !(i > a && ts[i-1].is(".")):
			e := w.exprEnd(i+2, b, true)
			if listy(i+2, e) {
				k := w.skipNL(i+2, e)
				if n := w.nameEnd(k, e); n < e && ts[n].is("[") { // key = path[i]
					keys[t.text] = true
				} else {
					lists[t.text] = true
				}
				for q := k; q+2 < e; q++ {
					if ts[q].is(".") && (ts[q+1].id("shift") || ts[q+1].id("pop")) {
						keys[t.text] = true
						delete(lists, t.text)
					}
				}
			}
		case t.text == "for" && ts[i+1].is("("):
			m := w.mate(i+1, b)
			for k := i + 2; k < m; k++ {
				if ts[k].id("in") || ts[k].id("of") && listy(k+1, m) {
					q := k - 1
					if ts[q].is("]") && ts[q].mate > 0 { // [key, value] of
						q = ts[q].mate + 1
					}
					if ts[q].kind == lex.Ident {
						keys[ts[q].text] = true
					}
					break
				}
			}
		case ts[i+1].is("(") && i > a && ts[i-1].is(".") && (t.text == "forEach" || t.text == "map" || t.text == "reduce" || t.text == "every" || t.text == "some"):
			from := i - 1
			for from > a && from > i-24 && !ts[from].is(";") && !(ts[from].kind == lex.Newline && !ts[from+1].is(".")) {
				from--
			}
			if listy(from, i) {
				if k := first(w.skipNL(i+2, b)); k != "" {
					keys[k] = true
				}
			}
		case ts[i+1].is("(") && (t.text == "forOwn" || t.text == "forIn" || t.text == "each" || t.text == "eachDeep"):
			if args := w.args(i+1, b); len(args) >= 2 { // _.forOwn(source, function (value, key) {
				s := w.skipNL(args[1][0], args[1][1])
				for s < args[1][1] && !ts[s].is("(") {
					s++
				}
				if s < args[1][1] {
					if ps := w.args(s, args[1][1]); len(ps) >= 2 {
						for _, r := range ps[:2] {
							if n := w.idents(r); len(n) > 0 && reKeyName.MatchString(n[0]) {
								keys[n[0]] = true
							}
						}
					}
				}
			}
		}
	}
	for _, p := range f.params { // copy(value, key)
		if len(keys) == 0 && reKeyName.MatchString(p) {
			keys[p] = true
		}
	}
	if len(keys) == 0 {
		return tok{}, false
	}
	if at, ok := w.walksDown(f, listy); ok {
		return at, true
	}
	// what a[key] is read into, and who is written to at a[key]
	type write struct {
		at    tok
		to    string
		empty bool
	}
	var writes []write
	from := map[string]string{}        // name → the object whose a[key] it holds
	at := func(i int) (string, bool) { // the a of a[key] at i, its "["
		if !ts[i].is("[") || ts[i].mate != i+2 || ts[i+1].kind != lex.Ident || !keys[ts[i+1].text] || ts[i-1].kind != lex.Ident {
			return "", false
		}
		return w.before(i), true
	}
	down := map[string]bool{} // objects that are replaced by their own a[key]
	for i := a + 1; i+2 < b; i++ {
		if to, ok := at(i); ok {
			if n := w.skipNL(i+3, b); n < b && ts[n].is("=") {
				v := w.skipNL(n+1, b)
				writes = append(writes, write{ts[i-1], to, v+1 < b && (ts[v].is("{") || ts[v].is("[")) && ts[v].mate == v+1})
			}
		}
		if ts[i].is("=") && ts[i-1].kind == lex.Ident && !(i > a+1 && ts[i-2].is(".")) {
			x := ts[i-1].text
			for k, e := i+1, w.exprEnd(i+1, b, true); k < e; k++ {
				if to, ok := at(k); ok && k > a {
					if to == x {
						down[x] = true
					} else if from[x] == "" {
						from[x] = to
					}
				} else if ts[k].kind == lex.Ident && from[ts[k].text] != "" && !ts[k-1].is(".") {
					if from[ts[k].text] == x {
						down[x] = true
					} else if from[x] == "" {
						from[x] = from[ts[k].text]
					}
				}
			}
		}
	}
	if len(writes) == 0 {
		return tok{}, false
	}
	deeper := map[string]bool{} // objects whose a[key] goes back into this function
	for i := a; i+1 < b; i++ {
		t := ts[i]
		if t.kind == lex.String && (t.text == "__proto__" || t.text == "constructor" || t.text == "prototype") || t.kind == lex.Regex && (strings.Contains(t.text, "proto") || strings.Contains(t.text, "constructor")) {
			return tok{}, false
		}
		if t.kind != lex.Ident {
			continue
		}
		if t.text == "__proto__" || ts[i+1].is("(") && reKeySafe.MatchString(t.text) || t.text == "create" && ts[i+1].is("(") && i+2 < b && ts[i+2].id("null") {
			return tok{}, false
		}
		if ts[i+1].is("(") && (t.text == "hasOwnProperty" || t.text == "hasOwn" || t.text == "call" && i > 1 && ts[i-2].id("hasOwnProperty") || t.text == "has" || t.text == "hasOwnProp") { // asked of the target
			on := w.before(i - 1)
			if args := w.args(i+1, b); len(args) == 2 {
				on, _ = w.plain(args[0][0], args[0][1])
			}
			for _, x := range writes {
				if on == x.to {
					return tok{}, false
				}
			}
		}
		if ts[i+1].is("(") && w.again(t.text, f) && !(i > 0 && ts[i-1].id("function")) {
			for _, r := range w.args(i+1, b) {
				for k := r[0]; k < r[1]; k++ {
					if to, ok := at(k); ok {
						deeper[to] = true
					} else if ts[k].kind == lex.Ident && from[ts[k].text] != "" && !ts[k-1].is(".") {
						deeper[from[ts[k].text]] = true
					}
				}
			}
		}
	}
	best := write{}
	for _, x := range writes {
		if !down[x.to] && (!deeper[x.to] || w.fresh(x.to, a, b) || w.collects(f, x.to)) || x.empty && best.to != "" {
			continue
		}
		best = x
	}
	return best.at, best.to != ""
}

// walksDown finds path.split(".").reduce((o, k) => o[k] = o[k] || {}, target),
// where every step hands on o[k].
func (w *walker) walksDown(f *fn, listy func(i, j int) bool) (tok, bool) {
	if len(f.params) < 2 {
		return tok{}, false
	}
	ts, o, k := w.ts, f.params[0], f.params[1]
	p := w.prevSig(f.at)
	for p >= 0 && (ts[p].id("async") || ts[p].id("function")) {
		p = w.prevSig(p)
	}
	if o == "" || k == "" || p < 3 || !ts[p].is("(") || !ts[p-1].id("reduce") {
		return tok{}, false
	}
	args := w.args(p, len(ts))
	if len(args) != 2 {
		return tok{}, false
	}
	if s := w.skipNL(args[1][0], args[1][1]); s >= args[1][1] || ts[s].is("{") || ts[s].is("[") || ts[s].id("new") {
		return tok{}, false
	}
	from := p - 2
	for from > 0 && from > p-24 && !ts[from].is(";") && !ts[from].is("{") && !(ts[from].kind == lex.Newline && !ts[from+1].is(".")) {
		from--
	}
	if !listy(from, p) {
		return tok{}, false
	}
	is := func(i int) bool { // o[k]
		return i+3 < len(ts) && ts[i].id(o) && ts[i+1].is("[") && ts[i+2].id(k) && ts[i+3].is("]")
	}
	write, on := -1, false
	for i := f.a; i < f.b; i++ {
		if !is(i) {
			continue
		}
		b := w.prevSig(i)
		on = on || b >= 0 && ts[b].id("return") || i == w.skipNL(f.a, f.b) || b >= 0 && ts[b].is("(") && w.prevSig(b) < f.a
		if n := w.skipNL(i+4, f.b); n < f.b && ts[n].is("=") {
			write = i
		}
	}
	for i := f.a; i < f.b; i++ {
		if ts[i].kind == lex.String && ts[i].text == "__proto__" {
			return tok{}, false
		}
	}
	if write < 0 || !on {
		return tok{}, false
	}
	return ts[write], true
}

// again says whether calling name runs f once more: it is f, or it holds f, or it hands f on.
func (w *walker) again(name string, f *fn) bool {
	if name == f.name {
		return name != ""
	}
	for _, g := range w.byNam[name] {
		if g.a <= f.a && f.b <= g.b || w.callsBack(name, f.name) {
			return true
		}
	}
	return false
}

// collects says whether name is what a reduce() into a new object builds up.
func (w *walker) collects(f *fn, name string) bool {
	if len(f.params) == 0 || f.params[0] != name {
		return false
	}
	p := w.prevSig(f.at)
	for p >= 0 && (w.ts[p].id("async") || w.ts[p].id("function")) {
		p = w.prevSig(p)
	}
	return p > 0 && w.ts[p].is("(") && (w.ts[p-1].id("reduce") || w.ts[p-1].id("reduceRight"))
}

// before reads the dotted name that ends right before i.
func (w *walker) before(i int) string {
	k := i - 1
	if k < 0 || w.ts[k].kind != lex.Ident {
		return ""
	}
	s := w.ts[k].text
	for k >= 2 && w.ts[k-1].is(".") && w.ts[k-2].kind == lex.Ident {
		k -= 2
		s = w.ts[k].text + "." + s
	}
	return s
}

func (w *walker) nameEnd(i, end int) int {
	for i < end && w.ts[i].kind == lex.Ident {
		if i++; i+1 < end && w.ts[i].is(".") {
			i++
			continue
		}
		break
	}
	return i
}

// fresh says whether a name only ever stands for an object made in [a, b).
func (w *walker) fresh(name string, a, b int) bool {
	made := false
	for i := a; i+2 < b; i++ {
		if !w.ts[i].id(name) || !w.ts[i+1].is("=") || i > a && w.ts[i-1].is(".") {
			continue
		}
		v := w.skipNL(i+2, b)
		if v >= b {
			return false
		}
		e := w.exprEnd(v, b, true)
		switch t := w.ts[v]; {
		case (t.is("{") || t.is("[")) && w.mate(v, b)+1 >= e, t.id("new"):
		case t.id("Object") && v+2 < b && (w.ts[v+2].id("create") || w.ts[v+2].id("assign") && v+4 < b && w.ts[v+4].is("{")):
		case t.id("Array"):
		default:
			return false
		}
		made = true
	}
	return made
}

// callsBack says whether the function called name uses the one called f.
func (w *walker) callsBack(name, f string) bool {
	if f == "" {
		return false
	}
	for _, g := range w.byNam[name] {
		for i := g.a; i < g.b; i++ {
			if w.ts[i].id(f) && !(i > 1 && w.ts[i-1].is(".") && !w.ts[i-2].id("this")) {
				return true
			}
		}
	}
	return false
}

var makesKeys = map[string]bool{"keys": true, "entries": true, "split": true, "getOwnPropertyNames": true, "ownKeys": true}

func (w *walker) merging() {
	if w.lang != "js" || finding.IsTest(w.path) {
		return
	}
	w.lists = map[string]bool{}
	for i := 1; i+1 < len(w.ts); i++ {
		if w.ts[i].is("=") && w.ts[i-1].kind == lex.Ident && w.ts[i+1].kind == lex.Ident {
			if p, n := w.chain(i+1, len(w.ts)); n < len(w.ts) && w.ts[n].is("(") && makesKeys[p[len(p)-1]] {
				w.lists[w.ts[i-1].text] = true
			}
		}
	}
	for _, f := range w.fns {
		at, ok := w.pollutes(f)
		if !ok {
			continue
		}
		r := pollution
		if w.proj != nil && w.proj.published(w.path) {
			r.sev = finding.High
		}
		w.report(r, at, nil)
	}
}
