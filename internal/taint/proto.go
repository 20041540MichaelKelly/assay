package taint

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

// Writing to an object that was reached with a key that somebody else chose:
//
//	target = target[key]  // "__proto__" leads to the object that all others inherit from
//	target[name] = value  // so this changes every object in the program
//
// What follows works out for each variable whether it stands for a list of such
// keys, for one of them, or for an object that was reached with one.

var pollution = rule{"T212", "Merging can change every object", "Called with a key named __proto__, this writes to the prototype that all objects share. Data from a user, JSON for example, can then switch on options or skip checks anywhere in the program.",
	"Skip the keys __proto__, constructor and prototype, or build the result with Object.create(null).", "CWE-1321", "A05:2025", finding.Medium}

var (
	reKeyList = regexp.MustCompile(`(?i)^(\w*keys|ks|steps|tokens|chain|fields|levels|accessor|\w*props|properties|\w*path|paths|segments|parts|\w*names|segs|pointer|namespace|ns|keypath|props?list)$`)
	reKeyName = regexp.MustCompile(`(?i)^(\w*key|k|\w*prop|property|name|attr|field)$`)
	reKeySafe = regexp.MustCompile(`(?i)proto|pollut|unsafe|issafe|safe(key|prop)|valid(key|prop|path)|(allowed|forbidden|blocked|denied|disallowed|dangerous|restricted)`)
	rePaths   = regexp.MustCompile(`(?i)path|parse|split|parts|keys|segments|tokens|pointer|compile|decode|unfold|props`)
	reOneKey  = regexp.MustCompile(`(?i)^(string|tostring|trim|unescape|decode\w*|normali[sz]e\w*|clean\w*|to\w*case|camel\w*|\w*key|\w*name|\w*prop)$`)
)

// trait is what a value can be. A value can be more than one of them.
type trait uint8

const (
	keyList trait = 1 << iota
	oneKey
	reached
	fromText // the keys were cut out of a text
	holder   // a list that holds such an object: arguments, or [target[key], source]
	traits   = 5
)

// slot is a variable: its name, and the function that it belongs to.
type slot struct {
	fn   int // -1 is the file, and -2 a property of "this"
	name string
}

// known is what was seen of a slot, and at which token it was seen first.
type known struct {
	is trait
	at [traits]int
}

func (k known) and(o known) known {
	for i := range traits {
		if t := trait(1 << i); o.is&t != 0 && k.is&t == 0 {
			k.is |= t
			k.at[i] = o.at[i]
		}
	}
	return k
}

func seen(t trait, at int) (k known) {
	k.is = t
	for i := range k.at {
		k.at[i] = at
	}
	return k
}

type protoWalk struct {
	*walker
	in     []int32           // token → the innermost function around it
	up     []int             // function → the one around it
	own    []map[string]bool // function → the names it declares
	safe   []bool            // function → it looks out for __proto__
	facts  map[slot]known
	asked  map[slot]bool  // objects that are asked whether the key is their own
	hands  map[slot][]int // parameter → the functions that are passed for it
	ret    []known        // function → what it gives back
	starts map[int]int    // a function's first token → the function
	api    *api           // see twoParams
	more   bool           // this round has learned something
	seeds  map[slot]bool  // parameters named after a path
	rest   map[int]bool   // functions whose last parameter takes all that is left
	depth  int
}

// merging reports writes to the prototype that a caller, or data, can cause.
func (w *walker) merging() {
	if w.lang != "js" || finding.IsTest(w.path) || !w.dynamic() {
		return
	}
	p := &protoWalk{walker: w, facts: map[slot]known{}, asked: map[slot]bool{}, hands: map[slot][]int{}, starts: map[int]int{}, seeds: map[slot]bool{}, rest: map[int]bool{}}
	before := w.work
	defer func() { // too tangled: say nothing more, and let the rest of the scan be
		if r := recover(); r != nil {
			if _, ok := r.(tooBig); !ok {
				panic(r)
			}
			w.work = before
		}
	}()
	w.work = 0
	p.prepare()
	for range 8 {
		p.more = false
		p.round()
		if !p.more {
			break
		}
	}
	for i, f := range w.fns {
		f.walks = p.ret[i].is&reached != 0
	}
	p.sinks()
	w.work = before
}

// dynamic says whether anything is read or written with a computed key.
func (w *walker) dynamic() bool {
	for i, t := range w.ts {
		if t.is("[") && t.mate > i+1 && i > 0 && (w.ts[i-1].kind == lex.Ident || w.ts[i-1].is(")") || w.ts[i-1].is("]")) &&
			w.ts[i+1].kind != lex.String && w.ts[i+1].kind != lex.Number {
			return true
		}
	}
	return false
}

func (p *protoWalk) prepare() {
	n := len(p.fns)
	p.in, p.up, p.own, p.safe, p.ret = make([]int32, len(p.ts)), make([]int, n), make([]map[string]bool, n), make([]bool, n), make([]known, n)
	for i := range p.in {
		p.in[i] = -1
	}
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(a, b int) bool { return p.fns[order[a]].at < p.fns[order[b]].at })
	for _, id := range order { // the outer ones first
		f := p.fns[id]
		p.starts[f.at] = id
		p.up[id] = -1
		if f.at < len(p.in) {
			p.up[id] = int(p.in[f.at])
		}
		p.own[id] = map[string]bool{}
		for _, x := range f.params {
			if x != "" {
				p.own[id][x] = true
			}
		}
		for i := f.at; i < f.a && i < f.at+400; i++ {
			if n := len(f.params); n > 0 && p.ts[i].is("...") && p.ts[i+1].id(f.params[n-1]) {
				p.rest[id] = true
			}
		}
		for i := f.a; i < f.b && i < len(p.in); i++ {
			p.tick()
			p.in[i] = int32(id)
		}
	}
	for i := 0; i < len(p.ts); i++ {
		if t := p.ts[i]; (t.id("var") || t.id("let") || t.id("const")) && !(i > 0 && p.ts[i-1].is(".")) && p.in[i] >= 0 {
			p.declare(i+1, p.own[p.in[i]])
		}
	}
	p.guards()
	for id, f := range p.fns {
		for _, x := range f.params {
			if reKeyList.MatchString(x) {
				p.seeds[slot{id, x}] = true
			}
		}
	}
}

// declare notes the names after var, let or const.
func (p *protoWalk) declare(i int, own map[string]bool) {
	ts, end := p.ts, len(p.ts)
	for i = p.skipNL(i, end); i < end; {
		switch t := ts[i]; {
		case t.kind == lex.Ident:
			own[t.text] = true
			i++
		case (t.is("{") || t.is("[")) && t.mate > i:
			for k := i + 1; k < t.mate; k++ {
				if n := p.skipNL(k+1, end); ts[k].kind == lex.Ident && n < end && (ts[n].is(",") || ts[n].is("}") || ts[n].is("]") || ts[n].is("=")) {
					own[ts[k].text] = true
				}
			}
			i = t.mate + 1
		default:
			return
		}
		if i = p.valueAt(i); i < end && ts[i].is("=") {
			i = p.exprEnd(i+1, end, true)
		}
		if i >= end || !ts[i].is(",") {
			return
		}
		i = p.skipNL(i+1, end)
	}
}

// valueAt skips a TypeScript type and finds the "=" after a declared name.
func (p *protoWalk) valueAt(i int) int {
	if i >= len(p.ts) || !p.ts[i].is(":") {
		return i
	}
	angle := 0
	for k := i + 1; k < len(p.ts) && k < i+120; k++ {
		switch t := p.ts[k]; {
		case t.is("("), t.is("["), t.is("{"):
			k = p.mate(k, len(p.ts))
		case t.is("<"):
			angle++
		case t.is(">"):
			angle--
		case t.is("="), t.is(";"), t.is(",") && angle <= 0:
			return k
		}
	}
	return i
}

// slotAt finds the variable that a name stands for at token i.
func (p *protoWalk) slotAt(name string, i int) slot {
	for f := int(p.in[i]); f >= 0; f = p.up[f] {
		if p.own[f][name] {
			return slot{f, name}
		}
	}
	return slot{-1, name}
}

// guards finds the functions that look out for the dangerous keys, and the
// objects that are asked whether a key is their own.
func (p *protoWalk) guards() {
	ts := p.ts
	names := map[string]bool{} // of lists and small functions that hold the dangerous keys
	danger := func(i int) bool {
		t := ts[i]
		switch t.kind {
		case lex.String:
			return t.text == "__proto__" || t.text == "constructor" || t.text == "prototype"
		case lex.Regex:
			return strings.Contains(t.text, "proto") || strings.Contains(t.text, "constructor")
		case lex.Ident:
			return t.text == "__proto__"
		}
		return false
	}
	for i := range ts {
		if !danger(i) {
			continue
		}
		if f := p.in[i]; f >= 0 && p.fns[f].b-p.fns[f].a < 60 && p.fns[f].name != "" {
			names[p.fns[f].name] = true
		}
		for k := i; k > 0 && k > i-12; k-- { // const bad = ["__proto__", …]
			if ts[k].is("=") && ts[k-1].kind == lex.Ident {
				names[ts[k-1].text] = true
				break
			}
			if ts[k].is(";") || ts[k].is("{") || ts[k].is("}") {
				break
			}
		}
	}
	for i := range ts {
		t := ts[i]
		called := t.kind == lex.Ident && i+1 < len(ts) && ts[i+1].is("(")
		if danger(i) || t.kind == lex.Ident && names[t.text] || called && reKeySafe.MatchString(t.text) || called && t.text == "create" && i+2 < len(ts) && ts[i+2].id("null") {
			// Everything in this function, and in the one that a callback is written in.
			f := int(p.in[i])
			for f >= 0 {
				p.safe[f] = true
				if b := p.prevSig(p.fns[f].at); p.fns[f].name != "" || b < 0 || !ts[b].is("(") && !ts[b].is(",") {
					break
				}
				f = p.up[f]
			}
		}
		if !called {
			continue
		}
		if x, ok := p.ownKey(i); ok {
			p.asked[p.slotAt(x, i)] = true
		}
	}
}

// ownKey recognises the ways to ask an object whether a key is its own, at the
// name of the call, and returns the object. "deep && !has(o, k)" does not count:
// without deep, nobody asks.
func (p *protoWalk) ownKey(i int) (string, bool) {
	ts := p.ts
	args := p.args(i+1, len(ts))
	on, from := "", i
	switch t := ts[i].text; {
	case t == "hasOwnProperty" && len(args) == 1 && i > 1 && ts[i-1].is("."):
		on, from = p.before(i-1), i-2
	case (t == "hasOwn" || t == "has" || t == "hasOwnProp" || t == "hasOwnProperty" || t == "call" && i > 1 && (ts[i-2].id("hasOwnProperty") || ts[i-2].id("hasOwn") || ts[i-2].id("hasOwnProp") || ts[i-2].id("has"))) && len(args) == 2:
		on, _ = p.plain(args[0][0], args[0][1])
		for from > 1 && ts[from-1].is(".") {
			from -= 2
		}
	}
	if on == "" || strings.Contains(on, ".") {
		return "", false
	}
	b := p.prevSig(from)
	for b >= 0 && ts[b].is("!") {
		b = p.prevSig(b)
	}
	if b > 0 && ts[b].is("&&") {
		if q := p.prevSig(b); ts[q].kind == lex.Ident && ts[q].text != on {
			return "", false
		}
	}
	return on, true
}

// watched says whether the code at token i is in a function that looks out for the keys.
func (p *protoWalk) watched(i int) bool {
	for f := int(p.in[i]); f >= 0; f = p.up[f] {
		if p.safe[f] {
			return true
		}
	}
	return false
}

func (p *protoWalk) learn(s slot, k known, at int) {
	if s.name == "" || k.is == 0 || p.watched(at) {
		return
	}
	if p.asked[s] {
		k.is &^= reached
	}
	old := p.facts[s]
	if now := old.and(k); now.is != old.is {
		p.facts[s] = now
		p.more = true
	}
}

// ---- one round over the file ----

func (p *protoWalk) round() {
	ts := p.ts
	for i := range ts {
		p.tick()
		t := ts[i]
		switch {
		case t.is("=") || t.is("??=") || t.is("||="):
			p.assignment(i)
		case t.id("for") && i+1 < len(ts) && ts[i+1].is("("):
			p.loop(i + 1)
		case t.id("return") && p.in[i] >= 0:
			p.gives(int(p.in[i]), i+1, p.exprEnd(i+1, int(p.fns[p.in[i]].b), false))
		case t.kind == lex.Ident && i+1 < len(ts) && ts[i+1].is("(") && !notMethod[t.text]:
			p.calling(i)
		}
	}
	for id, f := range p.fns {
		if f.a > 0 && f.b > f.a && !ts[f.a-1].is("{") { // x => x[key]
			p.gives(id, f.a, f.b)
		}
	}
}

func (p *protoWalk) gives(f, a, b int) {
	if k := p.what(a, b); k.is&^p.ret[f].is != 0 && !p.watched(a) {
		p.ret[f] = p.ret[f].and(k)
		p.more = true
	}
}

// target is the variable, or the property of this, that is assigned to at an "=".
func (p *protoWalk) target(eq int) (slot, bool) {
	ts := p.ts
	i := p.prevSig(eq)
	if i < 0 {
		return slot{}, false
	}
	if ts[i].kind != lex.Ident || i > 1 && ts[i-1].is(":") || i > 0 && ts[i-1].is("|") || ts[i].text == "any" { // name: Type =
		for k := i; k > 0 && k > eq-40; k-- {
			if ts[k].is(";") || ts[k].kind == lex.Newline || ts[k].is("=") {
				break
			}
			if (ts[k-1].id("let") || ts[k-1].id("const") || ts[k-1].id("var")) && ts[k].kind == lex.Ident && k+1 < eq && ts[k+1].is(":") {
				return p.slotAt(ts[k].text, k), true
			}
		}
		if ts[i].kind != lex.Ident {
			return slot{}, false
		}
	}
	if i > 1 && ts[i-1].is(".") {
		if ts[i-2].id("this") || ts[i-2].id("self") || ts[i-2].id("_this") || ts[i-2].id("that") {
			return slot{-2, ts[i].text}, true
		}
		return slot{}, false
	}
	return p.slotAt(ts[i].text, i), true
}

func (p *protoWalk) assignment(eq int) {
	s, ok := p.target(eq)
	if !ok {
		p.unpacked(eq)
		return
	}
	a, b := p.skipNL(eq+1, len(p.ts)), p.exprEnd(eq+1, len(p.ts), true)
	k := p.what(a, b)
	if k.is&keyList == 0 && a < b && p.ts[a].kind == lex.Ident && p.ts[a+1].is(".") && reKeyList.MatchString(s.name) { // keys = change.key
		if _, n := p.chain(a, b); n >= b {
			k = k.and(seen(keyList, eq))
		}
	}
	p.learn(s, k, eq)
}

// unpacked learns from const { key, restOfPath } = parse(path).
func (p *protoWalk) unpacked(eq int) {
	ts, m := p.ts, p.prevSig(eq)
	if m < 1 || !ts[m].is("}") && !ts[m].is("]") || ts[m].mate < 0 {
		return
	}
	if b := p.prevSig(ts[m].mate); b < 0 || ts[b].kind == lex.Ident && !ts[b].id("const") && !ts[b].id("let") && !ts[b].id("var") || ts[b].is("]") || ts[b].is(")") {
		return
	}
	k := p.what(eq+1, p.exprEnd(eq+1, len(ts), true))
	if k.is&(oneKey|keyList) == 0 {
		return
	}
	for i := ts[m].mate + 1; i < m; i++ {
		if n := p.skipNL(i+1, m+1); ts[i].kind != lex.Ident || ts[n].is(":") || ts[p.prevSig(i)].is("=") {
			continue
		}
		switch {
		case reKeyList.MatchString(ts[i].text) || ts[p.prevSig(i)].is("..."):
			p.learn(p.slotAt(ts[i].text, i), seen(keyList|k.is&fromText, eq), eq)
		case ts[m].is("]") || reKeyName.MatchString(ts[i].text):
			p.learn(p.slotAt(ts[i].text, i), seen(oneKey|k.is&fromText, eq), eq)
		}
	}
}

// loop learns from for (key in object) and for (const key of keys).
func (p *protoWalk) loop(open int) {
	ts, m := p.ts, p.mate(open, len(p.ts))
	for i := open + 1; i < m; i++ {
		if ts[i].is("(") || ts[i].is("[") || ts[i].is("{") {
			if x := p.mate(i, m); x < m {
				i = x
			}
			continue
		}
		if ts[i].is(";") {
			return
		}
		if !ts[i].id("in") && !ts[i].id("of") {
			continue
		}
		q := p.prevSig(i)
		if ts[q].is("]") && ts[q].mate > open { // [key, value] of Object.entries(object)
			q = p.skipNL(ts[q].mate+1, i)
		}
		if ts[q].kind != lex.Ident {
			return
		}
		at := p.slotAt(ts[q].text, p.skipNL(min(m+1, len(ts)-1), len(ts)-1))
		if ts[i].id("in") {
			p.learn(at, seen(oneKey, q), q)
		} else if k := p.what(i+1, m); k.is&keyList != 0 {
			p.learn(at, seen(oneKey|k.is&fromText, q), q)
		}
		return
	}
}

// function finds the function that is written, or named, as an argument.
func (p *protoWalk) function(r [2]int) int {
	i := p.skipNL(r[0], r[1])
	if i < r[1] && p.ts[i].id("async") {
		i = p.skipNL(i+1, r[1])
	}
	if i >= r[1] {
		return -1
	}
	if id, ok := p.starts[i]; ok {
		return id
	}
	if p.ts[i].kind == lex.Ident && p.skipNL(i+1, r[1]) >= r[1] {
		if fs := p.byNam[p.ts[i].text]; len(fs) == 1 {
			return fs[0].id
		}
	}
	return -1
}

func (p *protoWalk) param(f, n int) slot {
	if f < 0 || n >= len(p.fns[f].params) {
		return slot{}
	}
	return slot{f, p.fns[f].params[n]}
}

// calling learns what a call at i hands to the function that it calls.
func (p *protoWalk) calling(i int) {
	ts, name := p.ts, p.ts[i].text
	args := p.args(i+1, len(ts))
	method := i > 1 && ts[i-1].is(".")
	switch {
	case method && (name == "forEach" || name == "map" || name == "every" || name == "some" || name == "filter" || name == "find") && len(args) > 0:
		if k := p.what(p.chainStart(i-1), i-1); k.is&keyList != 0 {
			f := p.function(args[0])
			p.learn(p.param(f, 0), seen(oneKey|k.is&fromText, i), i)
		}
		return
	case method && name == "reduce" && len(args) > 0:
		if k := p.what(p.chainStart(i-1), i-1); k.is&keyList != 0 {
			if f := p.function(args[0]); f >= 0 {
				p.learn(p.param(f, 1), seen(oneKey|k.is&fromText, i), i)
				if len(args) > 1 {
					p.learn(p.param(f, 0), p.what(args[1][0], args[1][1]), i)
				}
				p.learn(p.param(f, 0), p.ret[f], i)
			}
		}
		return
	case !method && len(args) == 2 && (name == "forEach" || name == "each" || name == "map" || name == "every" || name == "some") && p.what(args[0][0], args[0][1]).is&keyList != 0: // forEach(path.split("."), key => …)
		p.learn(p.param(p.function(args[1]), 0), seen(oneKey|p.what(args[0][0], args[0][1]).is&fromText, i), i)
		return
	case (name == "forOwn" || name == "forIn" || name == "each" || name == "eachDeep" || name == "forEachOf") && len(args) >= 2: // _.forOwn(source, (value, key) => …, self)
		if f := p.function(args[1]); f >= 0 {
			if len(args) > 2 {
				p.learn(slot{f, "this"}, p.what(args[2][0], args[2][1]), i)
			}
			for n := range min(2, len(p.fns[f].params)) {
				if reKeyName.MatchString(p.fns[f].params[n]) {
					p.learn(p.param(f, n), seen(oneKey, i), i)
				}
			}
		}
		return
	}
	hand := func(f int, args [][2]int) {
		last := len(p.fns[f].params) - 1
		for n, r := range args {
			k := p.what(r[0], r[1])
			if k.is&reached != 0 {
				p.learn(slot{f, "arguments"}, seen(holder, r[0]), r[0])
				if p.rest[f] && n >= last {
					p.learn(p.param(f, last), seen(holder, r[0]), r[0])
				}
			}
			if p.rest[f] && n >= last {
				continue
			}
			s := p.param(f, n)
			if s.name == "" {
				continue
			}
			if g := p.function(r); g >= 0 && g != f {
				p.pass(s, g)
				continue
			}
			if i := p.skipNL(r[0], r[1]); i < r[1] && ts[i].kind == lex.Ident && p.skipNL(i+1, r[1]) >= r[1] {
				for _, g := range p.hands[p.slotAt(ts[i].text, i)] { // handed on
					p.pass(s, g)
				}
			}
			p.learn(s, k, r[0])
		}
	}
	for _, f := range p.callees(i, method) {
		hand(f, args)
	}
	if fs := p.byNam[p.ts[max(i-2, 0)].text]; method && name == "call" && len(args) > 0 && len(fs) == 1 { // merge.call(target, source)
		p.learn(slot{fs[0].id, "this"}, p.what(args[0][0], args[0][1]), i)
		hand(fs[0].id, args[1:])
	}
	if !method { // a parameter that is called: every function that is passed for it
		for _, f := range p.hands[p.slotAt(name, i)] {
			hand(f, args)
		}
	}
}

// pass notes that the function g is handed over as the parameter s.
func (p *protoWalk) pass(s slot, g int) {
	if l := p.hands[s]; len(l) < 8 && !slices.Contains(l, g) {
		p.hands[s] = append(l, g)
		p.more = true
	}
}

// ownArguments finds the function whose arguments are meant at token i. An arrow function has none.
func (p *protoWalk) ownArguments(i int) int {
	f := int(p.in[i])
	for f >= 0 {
		if at := p.fns[f].at; !p.ts[at].is("(") && !p.ts[at+1].is("=>") {
			break
		}
		f = p.up[f]
	}
	return f
}

// callees finds the functions of this file that a call at i can mean.
func (p *protoWalk) callees(i int, method bool) []int {
	fs := p.byNam[p.ts[i].text]
	if len(fs) == 0 || len(fs) > 3 || method && len(fs) > 1 || method && common[p.ts[i].text] {
		return nil
	}
	out := make([]int, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.id)
	}
	return out
}

// Methods of arrays, maps and strings go by these names too.
var common = map[string]bool{"get": true, "set": true, "add": true, "has": true, "push": true, "pop": true, "shift": true, "slice": true, "join": true, "concat": true,
	"replace": true, "split": true, "delete": true, "keys": true, "values": true, "entries": true, "call": true, "apply": true, "bind": true, "then": true, "find": true, "map": true}

// ---- what an expression is ----

// chainStart finds where the expression before the token at end begins: the a
// of a.b(c)[d] when end is right after it.
func (p *protoWalk) chainStart(end int) int {
	ts := p.ts
	i := end - 1
	for i >= 0 {
		for i > 0 && (ts[i].kind == lex.Newline || ts[i].is("!")) {
			i--
		}
		switch t := ts[i]; {
		case (t.is("]") || t.is(")")) && t.mate >= 0:
			m := t.mate
			if b := m - 1; b >= 0 && (ts[b].kind == lex.Ident && !keyword[ts[b].text] || ts[b].is("]") || ts[b].is(")")) {
				i = b
				continue
			}
			return m
		case t.kind == lex.Ident:
			b := p.prevSig(i)
			if b > 0 && (ts[b].is(".") || ts[b].is("?.")) {
				i = b - 1
				continue
			}
			return i
		default:
			return i + 1
		}
	}
	return 0
}

var keyword = map[string]bool{"return": true, "if": true, "while": true, "for": true, "in": true, "of": true, "typeof": true, "delete": true, "void": true, "case": true, "else": true, "await": true, "new": true, "do": true, "switch": true}

var listOps = map[string]bool{"slice": true, "concat": true, "filter": true, "map": true, "reverse": true, "splice": true, "sort": true, "flat": true}

// what works out what the expression in [a, b) can be.
func (p *protoWalk) what(a, b int) (k known) {
	if p.depth > 12 {
		return
	}
	p.depth++
	defer func() { p.depth-- }()
	ts := p.ts
	a = p.skipNL(a, b)
	for a < b && (ts[a].id("await") || ts[a].id("yield")) {
		a = p.skipNL(a+1, b)
	}
	if a >= b {
		return
	}
	if _, fn := p.starts[a]; fn {
		return
	}
	alone, sum, set, cond := true, false, -1, -1
	for i := a; i < b; i++ {
		p.tick()
		t := ts[i]
		if t.is("(") || t.is("[") || t.is("{") {
			i = p.mate(i, b)
			continue
		}
		if t.kind == lex.Ident && (t.text == "in" || t.text == "instanceof") && i > a {
			sum = true
		}
		if t.id("as") && i > a { // x as Type
			return p.what(a, i)
		}
		if t.kind != lex.Punct {
			continue
		}
		switch t.text {
		case "=":
			set = i
		case "?":
			if cond < 0 {
				cond = i
			}
		case "||", "??", "&&", "||=", "??=", ",":
			alone = false
		case "===", "==", "!==", "!=", "<", ">", "<=", ">=", "+", "-", "*", "/", "%", "|", "&", "=>":
			sum = true
		}
	}
	if set >= 0 { // a = b = c is c
		return p.what(set+1, b)
	}
	if cond >= 0 { // test ? this : that
		if r := p.splitAt(cond+1, b, ":"); len(r) > 1 {
			return p.what(r[0][0], r[0][1]).and(p.what(r[1][0], b))
		}
		return p.what(cond+1, b)
	}
	if !alone {
		for _, r := range p.splitAt(a, b, "||", "??", "||=", "??=", ",") {
			q := p.splitAt(r[0], r[1], "&&") // test && this
			k = k.and(p.what(q[len(q)-1][0], q[len(q)-1][1]))
		}
		return k
	}
	if sum || ts[a].id("typeof") || ts[a].is("!") {
		if r := p.splitAt(a, b, "+"); len(r) == 2 && ts[a].kind == lex.String && ts[a].text == "" { // "" + key
			return p.what(r[1][0], r[1][1])
		}
		return known{}
	}
	return p.follow(a, b)
}

// follow reads a chain of names, calls and keys from left to right.
func (p *protoWalk) follow(a, b int) (k known) {
	ts := p.ts
	i := a
	switch t := ts[i]; {
	case t.is("(") && t.tpl: // `${key}`
		m := p.mate(i, b)
		if ts[i+1].is("(") && ts[i+1].mate == m-1 {
			k = p.what(i+2, m-1)
		}
		i = m + 1
	case t.is("("):
		m := p.mate(i, b)
		k = p.what(i+1, m)
		i = m + 1
	case t.is("["): // [].concat(path), [...path]
		m := p.mate(i, b)
		if i+1 < m && ts[i+1].is("...") {
			k = p.what(i+2, p.exprEnd(i+2, m, true))
		} else {
			for _, r := range p.args(i, b) {
				if x := p.what(r[0], r[1]); x.is&reached != 0 {
					k = seen(holder, i)
				}
			}
		}
		i = m + 1
	case t.id("this") || t.id("self") || t.id("_this") || t.id("that"):
		if i+2 < b && ts[i+1].is(".") && ts[i+2].kind == lex.Ident && !(i+3 < b && ts[i+3].is("(")) {
			k = p.facts[slot{-2, ts[i+2].text}]
			i += 3
		} else {
			k = p.facts[slot{p.ownArguments(i), "this"}]
			i++
		}
	case t.kind == lex.Ident:
		if i+1 < b && ts[i+1].is("(") {
			m := p.mate(i+1, b)
			k = p.result(i, false)
			i = m + 1
			break
		}
		s := p.slotAt(t.text, i)
		if t.text == "arguments" {
			s.fn = p.ownArguments(i)
		}
		k = p.facts[s]
		if p.seeds[s] && k.is&keyList == 0 {
			k = k.and(seen(keyList, i))
		}
		i++
	case t.kind == lex.String && i+1 < b && ts[i+1].is("."): // "a,b".split(",") is nobody's choice
		return
	case t.is("{"): // { key: match[1], value: match[2] }
		m := p.mate(i, b)
		for _, r := range p.args(i, b) {
			for c := r[0]; c < r[1]; c++ {
				if ts[c].is(":") {
					if x := p.what(c+1, r[1]); x.is&(oneKey|keyList) != 0 {
						k = seen(oneKey|x.is&fromText, i)
					}
					break
				}
			}
		}
		i = m + 1
	default:
		i++
	}
	for i < b {
		p.tick()
		i = p.skipNL(i, b)
		if i >= b {
			break
		}
		t := ts[i]
		switch {
		case t.is("!"):
			i++
		case t.is(".") || t.is("?."):
			n := p.skipNL(i+1, b)
			if n >= b {
				return known{}
			}
			if ts[n].is("[") || ts[n].is("(") {
				i = n
				continue
			}
			if n+1 < b && ts[n+1].is("(") {
				k = p.method(k, a, n)
				i = p.mate(n+1, b) + 1
				continue
			}
			if k.is&oneKey != 0 && ts[n].text != "length" { // a parsed piece: part.key
				k.is &= oneKey | fromText
			} else {
				k = known{}
			}
			i = n + 1
		case t.is("["):
			m := p.mate(i, b)
			in := p.what(i+1, m)
			switch {
			case k.is&keyList != 0:
				k = seen(oneKey|k.is&fromText, i)
			case k.is&holder != 0:
				k = seen(reached, i)
			case in.is&(oneKey|keyList) != 0: // a path can be a single key
				k = seen(reached|in.is&fromText, i)
			default:
				k = known{}
			}
			i = m + 1
		case t.is("("):
			k = known{}
			i = p.mate(i, b) + 1
		default:
			return known{}
		}
	}
	return k
}

// method is what x.name(…) gives, for an x that is k. name is at n.
func (p *protoWalk) method(k known, a, n int) known {
	ts, name := p.ts, p.ts[n].text
	args := p.args(n+1, len(ts))
	switch {
	case name == "split":
		return seen(keyList|fromText, n)
	case name == "exec" || name == "match" || name == "matchAll":
		return seen(keyList|fromText, n)
	case (name == "keys" || name == "entries" || name == "ownKeys" || name == "getOwnPropertyNames") && (ts[a].id("Object") || ts[a].id("Reflect")):
		return seen(keyList, n)
	case k.is&keyList != 0 && (name == "shift" || name == "pop" || name == "at"):
		return seen(oneKey|k.is&fromText, n)
	case k.is&keyList != 0 && name == "join":
		return seen(oneKey|k.is&fromText, n)
	case k.is&keyList != 0 && listOps[name]:
		return k
	case k.is&holder != 0 && (name == "shift" || name == "pop" || name == "at"):
		return seen(reached, n)
	case k.is&holder != 0 && listOps[name]:
		return k
	case name == "call" && len(args) > 0, name == "from" && len(args) > 0 && ts[a].id("Array"): // [].slice.call(arguments)
		if k := p.what(args[0][0], args[0][1]); k.is&holder != 0 {
			return seen(holder, n)
		}
	case name == "concat" && len(args) > 0:
		return p.what(args[0][0], args[0][1])
	case k.is&oneKey != 0 && reOneKey.MatchString(name), k.is&oneKey != 0 && (name == "replace" || name == "toString" || name == "substr" || name == "substring" || name == "slice"):
		return known{is: k.is & (oneKey | fromText), at: k.at}
	}
	return p.result(n, true)
}

// result is what a call to the name at i gives back.
func (p *protoWalk) result(i int, method bool) (k known) {
	ts, name := p.ts, p.ts[i].text
	args := p.args(i+1, len(ts))
	fs := p.callees(i, method)
	for _, f := range fs {
		k = k.and(p.ret[f])
	}
	for n := range traits {
		if k.is&(1<<n) != 0 {
			k.at[n] = i
		}
	}
	if k.is != 0 {
		return k
	}
	var in known
	for _, r := range args {
		in = in.and(p.what(r[0], r[1]))
	}
	if name == "Object" && !method {
		return in
	}
	if in.is&(keyList|oneKey) == 0 {
		return known{}
	}
	parts := []string{name}
	for q := i; q > 1 && ts[q-1].is(".") && ts[q-2].kind == lex.Ident; q -= 2 {
		parts = append([]string{ts[q-2].text}, parts...)
	}
	if g := p.outside(parts); g != nil {
		if g.walks {
			return seen(reached|in.is&fromText, i)
		}
	}
	switch {
	case reOneKey.MatchString(name) && in.is&oneKey != 0:
		return seen(oneKey|in.is&fromText, i)
	case rePaths.MatchString(name):
		return seen(keyList|fromText, i)
	}
	return known{}
}

// ---- writes ----

type protoWrite struct {
	open  int // the "[" of the key
	rank  int // 3 writes a value, 2 one that is worked out, 1 goes deeper, 0 only makes room
	on    known
	key   known
	line  int
	more  []int // other lines of the function that write in the same way
	given *fn   // the caller passes in both keys, one for each level
}

func (p *protoWalk) sinks() {
	ts := p.ts
	best := map[int]protoWrite{}
	var order []int
	for i := 1; i < len(ts); i++ {
		if !ts[i].is("[") || ts[i].mate < i+2 {
			continue
		}
		n := p.skipNL(ts[i].mate+1, len(ts))
		if n >= len(ts) || !ts[n].is("=") && !ts[n].is("??=") && !ts[n].is("||=") || p.watched(i) {
			continue
		}
		start := p.chainStart(i)
		if start >= i || ts[start].is("[") || ts[start].is("{") {
			continue
		}
		key, on := p.what(i+1, ts[i].mate), p.what(start, i)
		x := protoWrite{open: i, on: on, key: key, line: ts[i].line}
		if key.is&(oneKey|keyList) == 0 || on.is&reached == 0 {
			if x.given = p.twoParams(start, i); x.given == nil {
				continue
			}
		}
		if p.justMade(start, i) {
			continue
		}
		x.rank = p.rank(n+1, p.exprEnd(n+1, len(ts), true))
		f := int(p.in[i])
		old, ok := best[f]
		if !ok {
			order = append(order, f)
		}
		if ok {
			more := old.more
			if x.rank < old.rank {
				x, old = old, x
			}
			x.more = append(more, old.line)
		}
		best[f] = x
	}
	library := p.proj != nil && p.proj.published(p.path)
	for _, f := range order {
		x := best[f]
		r := pollution
		if library {
			r.sev = finding.High
		}
		var steps []finding.Step
		add := func(at int, note string) {
			if l := ts[at].line; l != x.line && (len(steps) == 0 || steps[len(steps)-1].Line != l) {
				steps = append(steps, finding.Step{Line: l, Note: note})
			}
		}
		if x.given != nil {
			r.sev = finding.Medium
			add(x.given.at, "a caller passes in both keys: the first can be __proto__")
		} else {
			add(max(x.key.at[0], x.key.at[1]), "the key comes from outside: it can be __proto__")
			add(x.on.at[2], "with that key, this is the prototype that all objects share")
		}
		for _, l := range x.more[:min(3, len(x.more))] {
			if !slices.ContainsFunc(steps, func(s finding.Step) bool { return s.Line == l }) && l != x.line {
				steps = append(steps, finding.Step{Line: l, Note: "this writes with a key like that too"})
			}
		}
		sort.SliceStable(steps, func(a, b int) bool { return steps[a].Line < steps[b].Line })
		if len(steps) > 0 {
			steps = append(steps, finding.Step{Line: x.line, Note: "and this writes to it"})
		}
		p.report(r, ts[x.open-1], steps)
	}
}

var reCounts = regexp.MustCompile(`(?i)^(?:[ijnmxyzrc]|rows?|cols?|columns?|\w*(?:index|idx|pos|offset|num|count|line)|start|end|level|depth|size)$`)

// twoParams recognises object[a][b] = value in a package that others install,
// where a and b are what the caller passes in. [start, end) is object[a].
func (p *protoWalk) twoParams(start, end int) *fn {
	ts := p.ts
	if p.proj == nil || !p.proj.published(p.path) || end-start < 4 || !ts[end-1].is("]") || ts[end-1].mate != end-3 {
		return nil
	}
	a, b := ts[end-2], ts[end+1]
	if a.kind != lex.Ident || b.kind != lex.Ident || ts[end].mate != end+2 || reCounts.MatchString(a.text) || reCounts.MatchString(b.text) {
		return nil
	}
	s, t := p.slotAt(a.text, end), p.slotAt(b.text, end)
	if s.fn < 0 || s.fn != t.fn || !slices.Contains(p.fns[s.fn].params, a.text) || !slices.Contains(p.fns[s.fn].params, b.text) {
		return nil
	}
	if p.api == nil {
		p.api = p.exports()
	}
	if f := p.fns[s.fn]; p.api.public(p.walker, f) {
		return f
	}
	return nil
}

// justMade says whether the object a[key] at [start, end) was made a moment ago
// by a[key] = {}, whatever was there before.
func (p *protoWalk) justMade(start, end int) bool {
	ts, n := p.ts, end-start
	for i := start - 1; i > 0 && i > start-600; i-- {
		switch t := ts[i]; {
		case t.is("}"):
			if t.mate < 0 {
				return false
			}
			i = t.mate // a block that ended does not count
			continue
		}
		if !ts[i].is("=") || i < n {
			continue
		}
		v := p.skipNL(i+1, start)
		if !(ts[v].is("{") || ts[v].is("[") || ts[v].id("new") || ts[v].id("Object") && v+2 < start && ts[v+2].id("create")) {
			continue
		}
		same := true
		for k := range n {
			same = same && ts[i-n+k].kind == ts[start+k].kind && ts[i-n+k].text == ts[start+k].text
		}
		if !same {
			continue
		}
		if b := p.prevSig(i - n); b < 0 || ts[b].is(";") || ts[b].is("{") || ts[b].is("}") || ts[b].kind != lex.Punct && ts[i-n].line > ts[b].line || ts[b].is("]") && ts[i-n].line > ts[b].line {
			return true
		}
	}
	return false
}

// rank says how much of a hole a write of [a, b) makes.
func (p *protoWalk) rank(a, b int) int {
	ts := p.ts
	a = p.skipNL(a, b)
	empty := func(i int) bool { return i+1 < b && (ts[i].is("{") || ts[i].is("[")) && ts[i].mate == i+1 }
	if empty(a) {
		return 0
	}
	out := 3
	if t := ts[min(a, len(ts)-1)]; p.skipNL(a+1, b) >= b && (t.kind != lex.Ident || t.text == "undefined" || t.text == "null" || t.text == "true" || t.text == "false") {
		out = 2 // always the same value
	}
	for i := a; i < b; i++ {
		switch t := ts[i]; {
		case (t.is("||") || t.is("??") || t.is(":")) && empty(p.skipNL(i+1, b)):
			return 0
		case t.is("[") && i > a && ts[i-1].kind == lex.Ident && p.what(p.chainStart(i), min(p.mate(i, b)+1, b)).is&reached != 0 && p.facts[p.slotAt(ts[i-1].text, i)].is&reached != 0:
			out = min(out, 1) // made from what was there
		case t.kind == lex.Ident && i+1 < b && ts[i+1].is("("):
			out = min(out, 2)
			if len(p.byNam[t.text]) > 0 {
				out = 1
			}
		}
	}
	return out
}
