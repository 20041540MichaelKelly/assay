// Package taint follows text a user controls from where it enters to where it
// does damage: through variables, string building and functions, and into other
// files where the import can be worked out.
package taint

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

const (
	maxJoined = 20000     // bytes of text looked at when strings are added up
	maxSteps  = 8         // hops kept in a trace
	maxOrigin = 6         // origins kept on one value
	maxNest   = 150       // brackets or blocks inside each other
	budget    = 6_000_000 // token visits for one file
	maxBytes  = 1_500_000
)

// origin is one place a value may have come from: real user input, or a
// parameter of a function in this file (then fn >= 0).
type origin struct {
	fn, param int
	k         kind
	str       bool   // a plain text field, such as req.query.name
	part      bool   // it has been put into a longer text
	small     bool   // a server takes no more than a few thousand characters of it
	noObj     bool   // can only arrive as text, never as an object
	zip       bool   // the name of a file inside an archive
	page      bool   // read back from the page
	name      string // the property that was read, as in options.target
	option    bool   // and it was read from the options
	field     bool   // it is one field of an object, under a name that the program gave it
	steps     []finding.Step
	filters   []filter // replacements it has been through
}

// filter is a replace(pattern, to) for every match.
type filter struct {
	p  pattern
	to string
}

// val is what is known about a value. No origins means it is safe.
type val struct {
	from      []origin
	sql, html bool // built from text that looks like SQL or HTML
	host      bool // begins with text that fixes the host of a URL
	slash     bool // begins with a single "/"
	turn      bool // the path that was asked for, with a slash added or taken off
	text      bool // holds words from the program itself
	re        bool // built from text that looks like a pattern
}

func (v val) bad(k kind) bool {
	for _, o := range v.from {
		if o.k&k != 0 {
			return true
		}
	}
	return false
}

func (v val) without(k kind) val {
	out := v
	out.from = nil
	for _, o := range v.from {
		if o.k &^= k; o.k != 0 {
			out.from = append(out.from, o)
		}
	}
	return out
}

// inside says that the value is now a piece of a longer text.
func (v val) inside() val {
	out := v
	out.from = append([]origin(nil), v.from...)
	for i := range out.from {
		out.from[i].part = true
	}
	return out
}

func (v val) step(line int, note string) val {
	out := v
	out.from = make([]origin, len(v.from))
	for i, o := range v.from {
		if n := len(o.steps); n < maxSteps && (n == 0 || o.steps[n-1].Line != line || o.steps[n-1].Note != note) {
			o.steps = append(o.steps[:n:n], finding.Step{Line: line, Note: note})
		}
		out.from[i] = o
	}
	return out
}

func join(a, b val) val {
	out := val{sql: a.sql || b.sql, html: a.html || b.html, host: a.host && b.host, slash: a.slash && b.slash, turn: a.turn || b.turn, text: a.text || b.text, re: a.re || b.re}
	out.from = append(out.from, a.from...)
next:
	for _, o := range b.from {
		for i, p := range out.from {
			if p.fn == o.fn && p.param == o.param {
				out.from[i].k |= o.k
				out.from[i].part = p.part || o.part
				out.from[i].field = p.field && o.field
				out.from[i].small = p.small && o.small
				continue next
			}
		}
		if len(out.from) < maxOrigin {
			out.from = append(out.from, o)
		}
	}
	return out
}

// fn is a function defined in this file and what is known about it.
type fn struct {
	id     int
	name   string
	params []string
	sinks  []paramSink // what its parameters reach
	ret    val
	route  bool   // Python: has a route decorator
	path   string // set when it is in another file
	at     int    // the token it starts at
	line   int
	inner  int    // how many functions it is inside of
	owner  string // see walker.owner
	class  string // the class it makes objects of
	a, b   int    // its body
	walks  bool   // it returns an object that was reached with keys from its caller; see merging
}

type paramSink struct {
	param int
	k     kind
	line  int
	col   int
	what  string
	steps []finding.Step
	part  bool
	name  string // see origin.name
	why   string // kSlow: the evidence
	hard  int    // kSlow: how fast the work grows; 0 is exponential
}

type scope struct {
	vars   map[string]val
	up     *scope
	fn     *fn
	owner  string            // which object "this" is
	inner  int               // how many functions it is inside of
	undo   []map[string]*val // per open block: what each changed name was before
	route  bool
	cbArgs map[string]val
}

func (s *scope) find(name string) (val, bool) {
	for c := s; c != nil; c = c.up {
		if v, ok := c.vars[name]; ok {
			return v, true
		}
	}
	return val{}, false
}

func (s *scope) set(name string, v val, declare bool) {
	c := s
	if !declare {
		for q := s; q != nil; q = q.up {
			if _, ok := q.vars[name]; ok {
				c = q
				break
			}
		}
	}
	if n := len(c.undo); n > 0 {
		if _, seen := c.undo[n-1][name]; !seen {
			if old, ok := c.vars[name]; ok {
				c.undo[n-1][name] = &old
			} else {
				c.undo[n-1][name] = nil
			}
		}
	}
	c.vars[name] = v
}

func (s *scope) open() { s.undo = append(s.undo, map[string]*val{}) }

// shut ends a block. It puts the names it changed back as they were and
// returns what the block had made of them.
func (s *scope) shut() map[string]val {
	n := len(s.undo) - 1
	changed := map[string]val{}
	for name, old := range s.undo[n] {
		changed[name] = s.vars[name]
		if old == nil {
			delete(s.vars, name)
		} else {
			s.vars[name] = *old
		}
	}
	s.undo = s.undo[:n]
	return changed
}

type walker struct {
	lang  string
	sp    *spec
	ts    []tok
	src   string
	fns   []*fn
	byPos map[int]*fn
	byNam map[string][]*fn
	hits  map[string]finding.Finding
	order []string
	lines []string
	path  string
	work  int
	needs map[string]bool
	cb    map[int]val // value handed to the first parameter of the callback at this token
	dirty bool

	proj    *Project // nil when only this file is followed
	hops    int      // how many more files may be entered
	here    string   // Go: this file's folder
	imports map[string]binding
	holds   map[string]binding
	all     map[string]bool // every file imported, for Imports
	long    map[int]val     // see literal
	fetches map[string]bool // see isFetch
	where   int             // see browser
	at      int             // the name that is being read
	called  bool            // and it is the name of a call

	mods    map[string]string // JavaScript: a name here → what it is
	selfs   map[string]bool   // other names for this
	roles   map[string]string // other names for req and res
	asIs    map[string]bool   // modules that go by their own name
	protos  map[string]bool   // names with a prototype: they make objects
	serves  map[string]bool   // functions handed to createServer
	classes []class
	inst    map[string]val // what methods leave in this.name
	pats    map[string]*pattern
	defs    map[string][2]int  // see define
	out     *module            // what the file exports; see lookup
	looks   map[int]look       // see lookedUp
	bodies  map[int]int        // where the body of a function begins → where the function does
	lits    map[[2]int]pattern // see written
	plains  []string           // see plainFields; nil when nobody asked yet
	kinds   map[string]nameKind
	slows   map[string]bool // patterns found to be slow
}

type tooBig struct{}

func (w *walker) tick() {
	if w.work++; w.work > budget {
		panic(tooBig{})
	}
}

// Scan looks at one js, python or go file on its own. note is not empty when
// the file could not be followed; it says why.
func Scan(f finding.File) (out []finding.Finding, note string) {
	out, _, note = scanFile(f, nil, 0)
	return out, note
}

func tokens(f finding.File) ([]tok, string) {
	if f.Lang == "sfc" {
		script, template := lex.Component(f.Path, f.Content)
		toks, _, note := lex.LexNote("js", script)
		more, _ := lex.Lex("js", template) // after the script, so that its variables are known
		return prep("js", append(toks, more...)), note
	}
	toks, _, note := lex.LexNote(f.Lang, f.Content)
	return prep(f.Lang, toks), note
}

func scanFile(f finding.File, proj *Project, hops int) (out []finding.Finding, fns []*fn, note string) {
	lang := f.Lang
	if lang == "sfc" {
		lang = "js"
	}
	sp := specs[lang]
	if sp == nil || f.IsBinary() || len(f.Content) == 0 {
		return nil, nil, ""
	}
	if len(f.Content) > maxBytes {
		return nil, nil, "too large to follow data through"
	}
	w := &walker{lang: lang, sp: sp, path: f.Path, src: string(f.Content), lines: f.Lines(), needs: map[string]bool{}, kinds: map[string]nameKind{},
		byPos: map[int]*fn{}, byNam: map[string][]*fn{}, proj: proj, hops: hops, imports: map[string]binding{}, holds: map[string]binding{}}
	w.ts, note = tokens(f)
	w.mods, w.selfs, w.roles = nil, nil, nil
	defer func() {
		fns = w.fns
		if r := recover(); r != nil {
			if _, ok := r.(tooBig); ok {
				out, note = w.result(), "too complex to follow data all the way through"
				return
			}
			out, note = w.result(), "could not be read all the way through"
		}
	}()
	if proj != nil && hops > 0 {
		switch lang {
		case "js":
			w.jsImports()
		case "python":
			w.pyImports()
		case "go":
			w.goImports()
		}
		if len(w.imports) > 0 && lang != "go" {
			w.instances()
		}
	}
	if lang == "js" {
		w.findNames()
	}
	if lang != "go" {
		w.findClasses()
	}
	w.findPatterns()
	// Go round until what is known about each function stops changing, so the
	// order functions are written in does not matter.
	for round := 0; round < 5; round++ {
		w.hits, w.order, w.cb, w.dirty, w.looks = map[string]finding.Finding{}, nil, map[int]val{}, false, nil
		top := &scope{vars: map[string]val{}}
		w.walk(0, len(w.ts), top, 0)
		if !w.dirty {
			break
		}
	}
	w.lookups()
	w.library()
	w.merging()
	if !finding.IsTest(w.path) {
		w.escaping()
	}
	return w.result(), w.fns, note
}

func (w *walker) result() []finding.Finding {
	var out []finding.Finding
	for _, k := range w.order {
		out = append(out, w.hits[k])
	}
	finding.Sort(out)
	return out
}

func (w *walker) has(re string) bool {
	if re == "" {
		return true
	}
	v, ok := w.needs[re]
	if !ok {
		v = regexp.MustCompile(re).MatchString(w.src)
		w.needs[re] = v
	}
	return v
}

func (w *walker) mate(i, end int) int {
	if m := w.ts[i].mate; m > i && m < end {
		return m
	}
	return end
}

// ---- finding the shape of things ----

func (w *walker) skipNL(i, end int) int {
	for i < end && w.ts[i].kind == lex.Newline {
		i++
	}
	return i
}

func (w *walker) prevSig(i int) int {
	for i--; i >= 0 && w.ts[i].kind == lex.Newline; i-- {
	}
	return i
}

var binaryOps = map[string]bool{"+": true, "-": true, "*": true, "/": true, "%": true, "&&": true, "||": true, "??": true, "?": true, ":": true, ".": true, "?.": true,
	"=": true, "==": true, "===": true, "!=": true, "!==": true, "<": true, ">": true, "<=": true, ">=": true, "=>": true, ",": true, "(": true, "[": true, "{": true, "|": true, "&": true, "+=": true, ":=": true, "...": true, "!": true}

// exprEnd finds where the expression starting at i stops.
func (w *walker) exprEnd(i, end int, comma bool) int {
	start := i
	for i < end {
		w.tick()
		t := w.ts[i]
		if t.kind == lex.Newline {
			if i == start || w.lang == "python" {
				i++
				continue
			}
			p, n := w.prevSig(i), w.skipNL(i, end)
			if p >= start && w.ts[p].kind == lex.Punct && binaryOps[w.ts[p].text] || p < start {
				i++
				continue
			}
			if w.lang == "js" && n < end && w.ts[n].kind == lex.Punct && binaryOps[w.ts[n].text] {
				switch w.ts[n].text {
				case "{", "(", "[", "!", "...":
				default:
					i = n
					continue
				}
			}
			return i
		}
		if t.kind == lex.Punct {
			switch t.text {
			case ";", ")", "]", "}":
				return i
			case ",":
				if comma {
					return i
				}
			case "(", "[", "{":
				i = w.mate(i, end)
			}
		}
		i++
	}
	return end
}

// chain reads a dotted name such as req.query.id or r.URL.Query().Get at i.
// It stops before a call's "(" . next is the index after it.
func (w *walker) chain(i, end int) (parts []string, next int) {
	if parts = w.required(i, end); parts != nil {
		i += 4
	} else {
		parts = append(parts, w.ts[i].text)
		i++
	}
	for i < end {
		w.tick()
		j := i
		if w.lang != "go" {
			j = w.skipNL(i, end)
		}
		if j < end && w.ts[j].is("!") && j+1 < end && w.ts[j+1].kind == lex.Punct && strings.IndexByte(".)[,;", w.ts[j+1].text[0]) >= 0 && w.lang == "js" {
			j++ // TypeScript non-null
			if !w.ts[j].is(".") {
				i = j
				break
			}
		}
		if j+1 < end && (w.ts[j].is(".") || w.ts[j].is("?.")) {
			n := w.skipNL(j+1, end)
			if n < end && w.ts[n].kind == lex.Ident {
				parts = append(parts, w.ts[n].text)
				i = n + 1
				continue
			}
			if n < end && w.ts[n].is("[") {
				j = n // a?.["b"]
			} else {
				break
			}
		}
		if j < end && w.ts[j].is("[") {
			m := w.mate(j, end)
			if m == j+2 && w.ts[j+1].kind == lex.String {
				parts = append(parts, w.ts[j+1].text)
				i = m + 1
				continue
			}
			if m == j+2 && w.ts[j+1].kind == lex.Number {
				i = m + 1
				continue
			}
		}
		break
	}
	return short(parts), i
}

// short leaves out the middle of a very long name, a.b().c().d()…: only its
// start and its end are ever looked at, and a chain of thousands would take ages.
func short(parts []string) []string {
	if len(parts) <= 40 {
		return parts
	}
	return append(parts[:12:12], parts[len(parts)-12:]...)
}

// required names the module in require("x"), used on the spot and not kept in a
// variable: its known name, or one that leads to the file.
func (w *walker) required(i, end int) []string {
	ts := w.ts
	if w.lang != "js" || !ts[i].id("require") || i+4 >= end || !ts[i+1].is("(") || ts[i+2].kind != lex.String || !ts[i+3].is(")") || !ts[i+4].is(".") && !ts[i+4].is("(") {
		return nil
	}
	from := ts[i+2].text
	if name := modules[strings.TrimPrefix(from, "node:")]; name != "" {
		return strings.Split(name, ".")
	}
	if w.proj == nil || w.imports == nil || !strings.HasPrefix(from, ".") {
		return nil
	}
	local := "require(" + from + ")"
	if _, ok := w.imports[local]; !ok {
		x := w.proj.jsPath(w.path, from)
		if x == "" {
			return nil
		}
		w.imports[local] = binding{x, "*"}
	}
	return []string{local}
}

// args splits the range between a call's brackets at its commas.
func (w *walker) args(open, end int) [][2]int {
	m := w.mate(open, end)
	var out [][2]int
	a := open + 1
	for i := a; i < m && len(out) < 64; i++ {
		w.tick()
		if w.ts[i].kind != lex.Punct {
			continue
		}
		switch w.ts[i].text {
		case "(", "[", "{":
			i = w.mate(i, m)
		case ",":
			out = append(out, [2]int{a, i})
			a = i + 1
		}
	}
	if w.skipNL(a, m) < m {
		out = append(out, [2]int{a, m})
	}
	return out
}

// ---- what a value is ----

func (w *walker) splitAt(a, b int, words ...string) [][2]int {
	var out [][2]int
	s := a
	for i := a; i < b; i++ {
		w.tick()
		t := w.ts[i]
		if t.kind == lex.Punct && (t.text == "(" || t.text == "[" || t.text == "{") {
			i = w.mate(i, b)
			continue
		}
		if t.kind != lex.Punct && t.kind != lex.Ident {
			continue
		}
		for _, x := range words {
			if t.text == x {
				out = append(out, [2]int{s, i})
				s = i + 1
				break
			}
		}
	}
	return append(out, [2]int{s, b})
}

func (w *walker) eval(a, b int, sc *scope, depth int) val {
	a = w.skipNL(a, b)
	if a >= b || depth > maxNest {
		return val{}
	}
	switch w.lang {
	case "js":
		if t := w.ts[a]; t.id("async") || t.id("function") || w.isArrow(a, b) {
			return val{}
		}
		// c ? x : y is x or y; the condition does not matter
		if p := w.splitAt(a, b, "?"); len(p) > 1 {
			rest := w.splitAt(p[0][1]+1, b, ":")
			in, _, other := w.guards(p[0][0], p[0][1])
			v := w.under(in, rest[0], sc, depth)
			if len(rest) > 1 {
				v = join(v, w.under(other, [2]int{rest[0][1] + 1, b}, sc, depth))
			}
			return v
		}
		if p := w.splitAt(a, b, "||", "??"); len(p) > 1 {
			return w.any(p, sc, depth)
		}
		if p := w.splitAt(a, b, "&&"); len(p) > 1 {
			l := p[len(p)-1]
			return w.eval(l[0], l[1], sc, depth+1)
		}
	case "python":
		if w.ts[a].id("lambda") {
			return val{}
		}
		if p := w.splitAt(a, b, "if"); len(p) == 2 && p[0][1] > a {
			q := w.splitAt(p[1][0], b, "else")
			in, _, other := w.guards(q[0][0], q[0][1])
			v := w.under(in, p[0], sc, depth)
			if len(q) == 2 {
				v = join(v, w.under(other, q[1], sc, depth))
			}
			return v
		}
		if p := w.splitAt(a, b, "or"); len(p) > 1 {
			return w.any(p, sc, depth)
		}
		if p := w.splitAt(a, b, "and"); len(p) > 1 {
			l := p[len(p)-1]
			return w.eval(l[0], l[1], sc, depth+1)
		}
	case "go":
		if w.ts[a].id("func") {
			return val{}
		}
	}
	plus, arith, percent := false, false, false
	for i := a; i < b; i++ {
		w.tick()
		t := w.ts[i]
		if t.kind == lex.Ident && i > a {
			switch t.text {
			case "instanceof", "is", "not":
				return val{}
			case "in":
				if w.lang != "go" {
					return val{}
				}
			}
		}
		if t.kind != lex.Punct {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			i = w.mate(i, b)
		case "==", "===", "!=", "!==", "<=", ">=", "<", ">", "&&", "||":
			return val{} // true or false
		case "+":
			plus = true
		case "%":
			percent = true
		case "-", "/", "**":
			arith = arith || i > a
		case "*":
			arith = arith || i > a
		}
	}
	if arith && !plus && w.lang == "js" || percent && !plus && w.lang == "js" {
		return val{} // a number
	}
	var out val
	first, fixed, sep, n := true, false, false, 0
	said, pieces := false, 0 // a piece holds words of the program
	own := false             // the piece before is the path that was asked for
	lit, texts := "", 0
	for i := a; i < b; {
		w.tick()
		t := w.ts[i]
		if t.kind == lex.Newline {
			i++
			continue
		}
		if t.kind == lex.Punct && t.text != "(" && t.text != "[" && t.text != "{" {
			if t.text == "!" || t.text == "~" {
				_, i = w.primary(i+1, b, sc, depth+1)
				continue
			}
			i++
			continue
		}
		var v val
		start := i
		v, i = w.primary(i, b, sc, depth+1)
		if i <= start {
			i = start + 1
		}
		if t.kind == lex.String {
			if texts++; len(lit) < maxJoined {
				lit += t.text
			}
			if own && strings.HasPrefix(t.text, "/") {
				out.turn = true
			}
			if first {
				fixed = fixesHost(lit)
				out.slash = strings.HasPrefix(lit, "/") && !strings.HasPrefix(lit, "//")
			} else if n == 0 && !fixed {
				fixed = fixesHost(lit)
			}
		} else if len(v.from) == 0 {
			// a safe value in front, such as `${API}/users/`, is taken as the base address
			if first && !(t.kind == lex.Punct) {
				sep = true
			}
			if first && (v.host || v.slash) {
				fixed, out.slash = v.host, v.slash
			}
		} else {
			if first {
				fixed, out.slash = v.host, v.slash
				if v.host {
					sep = false
				}
			}
			n++
		}
		if !first || i < b {
			if len(v.from) > 0 && !first {
				switch {
				case fixed || sep:
					v = v.without(kSSRF | kRedirect)
				case out.slash && lit != "/":
					v = v.without(kSSRF | kRedirect)
				case out.slash:
					v = v.without(kSSRF)
				}
			}
		}
		if t.kind == lex.String && t.text == "" { // the empty start of a template
			continue
		}
		pieces++
		said = said || v.text
		if !first {
			v = v.without(kOwn)
		}
		own = first && v.bad(kOwn)
		slash := out.slash
		out = join(out, v)
		out.slash = slash
		first = false
	}
	if said && pieces > 1 {
		out = out.inside()
	}
	out.host = fixed
	if texts > 1 { // together they may say more than each did
		out.sql = out.sql || reSQL.MatchString(lit+" ")
		out.html = out.html || reHTML.MatchString(lit)
	}
	return out
}

// fixesHost says whether a text that starts with s stays on one host: s is
// "https://host/..." or a path. Written by hand, because it is asked often and
// a bundle can hold a string of a megabyte.
func fixesHost(s string) bool {
	if len(s) > 1 && s[0] == '/' && s[1] != '/' {
		return s[1] != '\\'
	}
	i := 0
	for i < len(s) && i < 64 && (s[i] == '_' || s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z') {
		i++
	}
	if i > 0 {
		if i >= len(s) || s[i] != ':' {
			return false
		}
		i++
	}
	if !strings.HasPrefix(s[i:], "//") {
		return false
	}
	n := strings.IndexAny(s[i+2:min(len(s), i+2+2000)], "/{} \t\r\n\f")
	return n > 0 && s[i+2+n] == '/'
}

// literal says what a string on its own tells. A long one is read only once.
var reLooksRE = regexp.MustCompile(`^\^|\.[*+]|\[\^|\(\?[:=!]|\\\\[wdsbWDSB]|[)\]][*+]`)

func (w *walker) literal(i int) val {
	t := w.ts[i].text
	if v, ok := w.long[i]; ok {
		return v
	}
	v := val{sql: reSQL.MatchString(t + " "), html: reHTML.MatchString(t), host: fixesHost(t), slash: strings.HasPrefix(t, "/"), text: strings.TrimSpace(t) != "", re: reLooksRE.MatchString(t)}
	if len(t) > 500 {
		if w.long == nil {
			w.long = map[int]val{}
		}
		w.long[i] = v
	}
	return v
}

// under evaluates a range knowing that some names have been checked.
func (w *walker) under(gs []guard, r [2]int, sc *scope, depth int) val {
	if len(gs) == 0 {
		return w.eval(r[0], r[1], sc, depth+1)
	}
	in := &scope{vars: map[string]val{}, up: sc, fn: sc.fn, owner: sc.owner, inner: sc.inner}
	for _, g := range gs {
		v, ok := sc.find(g.name)
		if !ok {
			v, _ = w.sourceNamed(g.name)
		}
		in.vars[g.name] = v.without(g.k)
	}
	return w.eval(r[0], r[1], in, depth+1)
}

func (w *walker) any(p [][2]int, sc *scope, depth int) val {
	var v val
	for i, r := range p {
		x := w.eval(r[0], r[1], sc, depth+1)
		if i == 0 {
			v = x
		} else {
			v = join(v, x)
		}
	}
	return v
}

// primary reads one value at i with everything attached to it: members, calls, indexes.
func (w *walker) primary(i, end int, sc *scope, depth int) (val, int) {
	i = w.skipNL(i, end)
	if i >= end {
		return val{}, end
	}
	if depth > maxNest {
		return val{}, i + 1
	}
	w.tick()
	t := w.ts[i]
	var v val
	var parts []string
	switch t.kind {
	case lex.String:
		v = w.literal(i)
		i++
		if w.lang == "python" && i < end && w.ts[i].is("%") { // "..." % x
			x, n := w.primary(i+1, end, sc, depth+1)
			x.sql, x.html, x.host, x.slash = v.sql, v.html, v.host, v.slash
			return x, n
		}
		if w.lang == "python" && i+2 < end && w.ts[i].is(".") && (w.ts[i+1].id("format") || w.ts[i+1].id("join")) && w.ts[i+2].is("(") {
			for _, a := range w.args(i+2, end) {
				x := w.eval(w.kwarg(a), a[1], sc, depth+1)
				if v.host {
					x = x.without(kSSRF | kRedirect)
				}
				v.from = join(v, x).from
			}
			return v, w.mate(i+2, end) + 1
		}
	case lex.Punct:
		m := w.mate(i, end)
		switch t.text {
		case "(":
			if p := w.args(i, end); len(p) > 1 {
				v = w.any(p, sc, depth)
			} else {
				v = w.eval(i+1, m, sc, depth+1)
			}
		case "[":
			if w.lang == "python" { // [f(x) for x in y]
				if q := w.splitAt(i+1, m, "for"); len(q) > 1 {
					v = w.comprehension(q, m, sc, depth)
					i = m + 1
					break
				}
			}
			v = w.any(append(w.args(i, end), [2]int{m, m}), sc, depth)
			if len(w.args(i, end)) == 0 {
				v = val{}
			}
		case "{":
			v = w.object(i, end, sc, depth, nil)
		default:
			return val{}, i + 1
		}
		i = min(m+1, end)
		v.host, v.slash = v.host && t.text == "(", v.slash && t.text == "("
	case lex.Ident:
		switch t.text {
		case "await", "new", "yield", "return", "async", "go", "defer":
			if n := w.skipNL(i+1, end); n < end && w.ts[n].kind == lex.Ident && t.text == "await" {
				if v, j := w.awaited(n, end, sc); j > 0 {
					return v, j
				}
			}
			return w.primary(i+1, end, sc, depth+1)
		case "typeof", "void", "delete", "not":
			_, n := w.primary(i+1, end, sc, depth+1)
			return val{}, n
		case "as", "satisfies":
			if w.lang == "js" { // a type: skip to the next operator
				for i++; i < end && !(w.ts[i].kind == lex.Punct && (w.ts[i].text == "+" || w.ts[i].text == ",")); i++ {
				}
				return val{}, i
			}
		case "function", "func", "lambda", "class":
			return val{}, end
		}
		w.at = i
		parts, i = w.chain(i, end)
		w.called = i < end && w.ts[i].is("(")
		parts = w.real(parts)
		v = w.name(parts, t, sc)
	default:
		if t.kind == lex.Regex && i+3 < end && w.ts[i+1].is(".") && w.ts[i+2].id("exec") && w.ts[i+3].is("(") {
			if p, ok := w.patternAt(i, i+1); ok {
				v = w.picked(p, w.eval(i+4, w.mate(i+3, end), sc, depth+1))
			}
			i = min(w.mate(i+3, end)+1, end)
			break
		}
		return val{}, i + 1
	}
	// calls, indexes and members after it
	for i < end {
		w.tick()
		j := i
		if w.lang != "go" {
			j = w.skipNL(i, end)
		}
		if j >= end || w.ts[j].kind != lex.Punct {
			break
		}
		switch w.ts[j].text {
		case "(":
			if j != i && w.lang == "js" {
				return v, i
			}
			if w.ts[j].tpl { // sql`...${x}`: the tag gets the pieces apart
				if len(parts) > 0 && w.sp.passSet[dotted(parts)] {
					v = w.eval(j+1, w.mate(j, end), sc, depth+1).without(kSQL)
				} else {
					v = val{}
				}
			} else {
				v = w.call(parts, v, j, end, sc, depth)
			}
			i = min(w.mate(j, end)+1, end)
			if parts != nil {
				parts[len(parts)-1] += "()"
			}
		case "[":
			i = min(w.mate(j, end)+1, end)
		case ".", "?.":
			n := w.skipNL(j+1, end)
			if n >= end || w.ts[n].kind != lex.Ident {
				if n < end && w.ts[n].is("(") {
					i = n
					continue
				}
				return v, j + 1
			}
			var more []string
			more, i = w.chain(n, end)
			if parts == nil {
				parts = []string{"()"}
			}
			parts = short(parts)
			for _, m := range more {
				parts = append(parts, m)
				_, inner := w.source(parts[:len(parts)-1], 0, false)
				if x, ok := w.source(parts, w.ts[n].line, i < end && w.ts[i].is("(")); ok && !inner {
					v = x
				} else if m == "length" || m == "size" {
					v = val{}
				} else if !(i < end && w.ts[i].is("(")) || len(more) > 1 {
					v = v.member([]string{"x", m}, 1, false)
				}
			}
		case "!":
			i = j + 1
		default:
			return v, i
		}
	}
	return v, i
}

// awaited handles Next.js "await params" and "(await params).id".
func (w *walker) awaited(n, end int, sc *scope) (val, int) {
	if _, bound := sc.find(w.ts[n].text); bound {
		return val{}, 0
	}
	if x, ok := w.source([]string{"await", w.ts[n].text}, w.ts[n].line, false); ok && !(n+1 < end && (w.ts[n+1].is("(") || w.ts[n+1].is("."))) {
		return x, n + 1
	}
	return val{}, 0
}

func (w *walker) comprehension(q [][2]int, m int, sc *scope, depth int) val {
	in := &scope{vars: map[string]val{}, up: sc, fn: sc.fn, owner: sc.owner, inner: sc.inner}
	for _, r := range q[1:] {
		p := w.splitAt(r[0], r[1], "in")
		if len(p) < 2 {
			continue
		}
		body := w.splitAt(p[1][0], m, "if")
		v := w.eval(body[0][0], body[0][1], sc, depth+1)
		for i := p[0][0]; i < p[0][1]; i++ {
			if w.ts[i].kind == lex.Ident {
				in.vars[w.ts[i].text] = v
			}
		}
	}
	return w.eval(q[0][0], q[0][1], in, depth+1)
}

// kwarg returns where the value starts in "name=value", or the start of a plain argument.
func (w *walker) kwarg(a [2]int) int {
	i := w.skipNL(a[0], a[1])
	if w.lang == "python" && i+1 < a[1] && w.ts[i].kind == lex.Ident && w.ts[i+1].is("=") {
		return i + 2
	}
	return i
}

// object evaluates { a: x, b, ...c }. With fields set, it also records each one.
func (w *walker) object(i, end int, sc *scope, depth int, fields map[string]val) val {
	var all val
	for _, a := range w.args(i, end) {
		s := w.skipNL(a[0], a[1])
		p := w.splitAt(s, a[1], ":")
		var v val
		key := ""
		if s < a[1] && (w.ts[s].kind == lex.Ident || w.ts[s].kind == lex.String) {
			key = w.ts[s].text
		}
		if len(p) > 1 {
			if p[0][1]-p[0][0] != 1 {
				key = ""
			}
			v = w.eval(p[0][1]+1, a[1], sc, depth+1)
		} else {
			v = w.eval(s, a[1], sc, depth+1)
		}
		if key == "$eq" {
			v = v.without(kNoSQL) // whatever it is, it is only compared
		}
		if fields != nil && key != "" {
			fields[key] = v
		}
		x := val{from: v.from}
		if s < a[1] && !w.ts[s].is("...") && len(v.from) > 0 {
			x = x.without(kWhole)
			x.from = append([]origin(nil), x.from...)
			for i := range x.from {
				x.from[i].field = true
			}
		}
		all = join(all, x)
	}
	return all
}

// reWhole matches a request's body, and not a field of it.
var reWhole = regexp.MustCompile(`^(?:req|request|ctx\.request)\.body$|^(?:req|request|ctx\.request|c\.req)\.(?:json|parseBody|formData)\(\)$`)

var rePyWhole = regexp.MustCompile(`^(?:self\.)?(?:flask\.)?request\.(?:json|form|data|POST|values)$|^(?:self\.)?(?:flask\.)?request\.(?:get_json|json|form)\(\)$`)

// rePyObject matches what a Python program can get an object from. All else is text.
var rePyObject = regexp.MustCompile(`request\.(?:json|data|get_json\(\))`)

// nameKind is what the patterns for input say about a name.
type nameKind struct{ input, browser, entry, own, header, whole bool }

// kindOf tries the patterns once for each name; the same names come back all the time.
func (w *walker) kindOf(name string) nameKind {
	is, ok := w.kinds[name]
	if ok {
		return is
	}
	w.work += 5 // this takes longer than looking at a token
	is.input = w.sp.sources.MatchString(name)
	is.browser = w.sp.browser != nil && w.sp.browser.MatchString(name)
	is.entry = w.sp.entry != nil && w.sp.entry.MatchString(name)
	if is.input || is.browser {
		is.own, is.header = reOwnURL.MatchString(name), reHeaders.MatchString(name)
		is.whole = w.lang == "js" && reWhole.MatchString(name) || w.lang == "python" && rePyWhole.MatchString(name)
	}
	w.kinds[name] = is
	return is
}

const django = `\bdjango\b|rest_framework`

// source says whether a dotted chain is user input.
func (w *walker) source(parts []string, line int, called bool) (val, bool) {
	if len(parts) > 8 { // the patterns only read the start: req.body.a.trim()…
		parts, called = parts[:8], false
	}
	name := dotted(parts)
	if called {
		name += "()"
	}
	is, k := w.kindOf(name), kind(0)
	if is.input && !(w.lang == "go" && (parts[0] == "c" || parts[0] == "ctx") && !w.has(webGo)) {
		k = kAll
	}
	if is.browser {
		k = kXSS | kRedirect | kCode
	}
	if k == 0 && is.entry && w.has(w.sp.entryIf) {
		return val{from: []origin{{fn: -1, k: kPath, zip: true, noObj: true, small: true, steps: []finding.Step{{Line: line, Note: clip(name, 60) + " is a name inside an archive, chosen by whoever made it"}}}}}, true
	}
	if k == 0 {
		return val{}, false
	}
	if k == kAll {
		k &^= kOwn
	}
	if w.lang == "python" && parts[0] == "self" && len(parts) > 1 && parts[1] == "kwargs" {
		if !w.has(django) {
			return val{}, false
		}
		k &^= kPath // a piece of the address between two slashes
	}
	if is.own {
		k &^= kSSRF | kRedirect
		if w.lang == "js" && k&kSQL != 0 {
			k |= kOwn
		}
	}
	if is.header {
		k &^= kXSS | kRedirect
	}
	if is.whole {
		k |= kWhole
	}
	str := len(parts) >= 3 && (parts[1] == "query" || parts[1] == "params") && !called || called && parts[len(parts)-1] == "get"
	noObj := len(parts) > 1 && (parts[1] == "params" || parts[1] == "headers" || parts[1] == "cookies" || parts[1] == "url") || called && parts[len(parts)-1] != "json" && parts[len(parts)-1] != "parseBody"
	if w.lang == "python" {
		noObj = !rePyObject.MatchString(name)
	}
	small := !(len(parts) > 1 && (parts[1] == "body" || parts[1] == "request" && len(parts) > 2 && parts[2] == "body") || called && (parts[len(parts)-1] == "json" || parts[len(parts)-1] == "text" || parts[len(parts)-1] == "formData" || parts[len(parts)-1] == "parseBody"))
	return val{from: []origin{{fn: -1, k: k, str: str, noObj: noObj, small: small, steps: []finding.Step{{Line: line, Note: "user input enters here: " + clip(name, 60)}}}}}, true
}

func (w *walker) name(parts []string, t tok, sc *scope) val {
	if l := parts[len(parts)-1]; len(parts) > 1 && (l == "length" || l == "size") {
		return val{}
	}
	if len(parts) == 2 && (w.lang != "js" || entryName[parts[0]]) { // unzip.on("entry", entry => … entry.path …)
		if x, ok := w.source(parts, t.line, false); ok && len(x.from) == 1 && x.from[0].k == kPath {
			return x
		}
	}
	if w.called && len(parts) > 2 && request[parts[0]] { // req.path.replace(…): what is replaced is req.path
		if _, ok := w.source(parts[:len(parts)-1], t.line, false); ok {
			w.called = false
			defer func() { w.called = true }()
			return w.name(parts[:len(parts)-1], t, sc)
		}
	}
	// a local variable that hides the name wins over the source pattern
	for n := len(parts); n > 0; n-- {
		if n == 1 && len(parts) > 1 && request[parts[0]] { // req.query.id is input, though req itself is a parameter
			if x, ok := w.source(parts, t.line, false); ok {
				return x
			}
			if x, ok := w.inst["req."+parts[1]]; ok && w.lang == "js" {
				return x
			}
		}
		if v, ok := sc.find(dotted(parts[:n])); ok {
			if n < len(parts) {
				if len(v.from) > 0 || n > 1 {
					return v.member(parts, n, w.called)
				}
				break
			}
			return v
		}
	}
	if x, ok := w.source(parts, t.line, false); ok {
		return x
	}
	if x, ok := w.kept(parts, sc); ok {
		return x.member(parts, 2, w.called)
	}
	if x, ok := w.props(parts, w.at); ok {
		return x
	}
	if x, ok := w.property(parts, t.line); ok {
		return x
	}
	return val{}
}

var entryName = map[string]bool{"entry": true, "header": true, "zipEntry": true, "_entry": true}

// member reads a property of a value that is known by its first n names.
func (v val) member(parts []string, n int, called bool) val {
	if called { // text.trim(): the last name is what is done to it
		parts = parts[:len(parts)-1]
	}
	if len(parts) <= n && n > 1 {
		return v.named(parts)
	}
	if len(parts) <= n {
		return v
	}
	v = v.without(kWhole)
	if v.bad(kSel) { // text from the page has no parts, so this was an object
		out := v
		out.from = nil
		for _, o := range v.from {
			if !o.page {
				out.from = append(out.from, o)
			}
		}
		v = out
	}
	return v.named(parts)
}

// named remembers which property of a parameter is meant.
func (v val) named(parts []string) val {
	if len(v.from) == 0 || len(parts) < 2 {
		return v
	}
	option := false
	for _, p := range parts[:len(parts)-1] {
		option = option || reOptions.MatchString(p)
	}
	out := v
	out.from = append([]origin(nil), v.from...)
	for i := range out.from {
		if o := &out.from[i]; o.fn >= 0 {
			o.name, o.option = parts[len(parts)-1], o.option || option
		}
	}
	return out
}

var reOptions = regexp.MustCompile(`(?i)^_?(options|opts|config|settings|defaults)$`)

// call works out what a call returns.
func (w *walker) call(parts []string, recv val, open, end int, sc *scope, depth int) val {
	v := w.returnOf(parts, recv, open, end, sc, depth)
	if v.bad(kWhole) && !w.keepsAll(parts) && w.known(parts) == nil {
		v = v.without(kWhole) // schema.parse(body), pick(body, "name")
	}
	return v
}

// keepsAll says whether a call gives back all fields of what it is given, or is
// the one that reads them from the request.
func (w *walker) keepsAll(parts []string) bool {
	if len(parts) == 0 {
		return true
	}
	name := dotted(parts)
	if w.lang == "python" {
		meth := parts[len(parts)-1]
		return name == "dict" || meth == "to_dict" || meth == "copy" || rePyWhole.MatchString(name+"()")
	}
	return wholeStays[name] || reWhole.MatchString(name+"()")
}

// Calls that keep all fields of what they are given.
var wholeStays = map[string]bool{"JSON.parse": true, "Object.assign": true, "Object.fromEntries": true, "structuredClone": true, "_.extend": true, "_.assign": true, "_.merge": true, "_.defaults": true}

func (w *walker) returnOf(parts []string, recv val, open, end int, sc *scope, depth int) val {
	args := w.args(open, end)
	if len(parts) == 0 {
		return val{}
	}
	name := dotted(parts)
	meth := parts[len(parts)-1]
	line := w.ts[open].line
	if x, ok := w.source(parts, line, true); ok {
		// req.query.id.trim() is a method on input, not a new place input comes from
		if _, inner := w.source(parts[:len(parts)-1], line, false); !inner || len(parts) == 1 {
			return x
		}
	}
	if x, ok := w.readBack(parts, args, line); ok {
		return x
	}
	if (meth == "map" || meth == "flatMap") && len(args) > 0 {
		a := w.skipNL(args[0][0], args[0][1])
		if a < args[0][1] && w.ts[a].id("async") {
			a++
		}
		if f := w.byPos[a]; f != nil {
			return val{from: f.ret.from, sql: f.ret.sql, html: f.ret.html}
		}
	}
	if meth == "map" && len(args) > 0 && len(recv.from) > 0 {
		a := w.skipNL(args[0][0], args[0][1])
		if nm, ok := w.plain(a, args[0][1]); ok {
			if w.sp.sets[nm] == kAll {
				return val{}
			}
			return recv.without(w.sp.sets[nm])
		}
	}
	k, isClean := w.sp.sets[name]
	if !isClean && len(parts) > 1 {
		if k2, ok := w.sp.sets[meth]; ok && len(recv.from) == 0 && k2 != kAll {
			k, isClean = k2, true
		}
	}
	if isClean {
		if k == kAll {
			return val{}
		}
		var v val
		for _, a := range args {
			v = join(v, w.eval(w.kwarg(a), a[1], sc, depth+1))
		}
		return v.without(k)
	}
	if reCleaner.MatchString(meth) && !strings.Contains(strings.ToLower(meth), "unsafe") {
		return val{} // getSafeRedirectUrl(x): trust a function named for the job
	}
	if f := w.known(parts); f != nil {
		out := f.ret
		out.from = nil
		for _, o := range f.ret.from {
			if o.fn >= 0 && o.fn != f.id && f.path == "" { // what the constructor was given, or the function around it
				out.from = append(out.from, o)
				continue
			}
			if o.fn < 0 {
				o.steps = in(f.path, o.steps)
				if f.path != "" && len(o.steps) < maxSteps {
					o.steps = append(o.steps, finding.Step{Line: line, Note: "comes back from " + f.name + "()"})
				}
				out.from = append(out.from, o)
				continue
			}
			if a, ok := w.argFor(f, o.param, args); ok && o.fn == f.id {
				v := w.eval(w.kwarg(a), a[1], sc, depth+1).without(kAll &^ o.k)
				if o.part {
					v = v.inside()
				}
				out.from = join(out, v.step(line, "goes through "+f.name+"()")).from
			}
		}
		return out
	}
	if len(args) > 0 && (w.lang == "go" && (name == "fmt.Sprintf" || name == "fmt.Errorf") || w.lang == "js" && (name == "util.format" || meth == "sprintf" || name == "printf")) {
		return w.sprintf(args, sc, depth)
	}
	if w.lang == "js" && meth == "vsprintf" && len(args) > 0 {
		return w.any(args, sc, depth).inside()
	}
	if w.sp.passSet[name] || len(parts) > 1 && w.sp.passSet[meth] && len(recv.from) == 0 {
		var v val
		for i, a := range args {
			x := w.eval(w.kwarg(a), a[1], sc, depth+1)
			if i > 0 && (name == "URL" || meth == "urljoin") {
				break // new URL(path, base): the first argument decides
			}
			if i == 0 {
				v = x
			} else {
				h, s := v.host, v.slash
				v = join(v, x)
				v.host, v.slash = h, s
			}
		}
		if (meth == "join" || meth == "resolve" || meth == "normalize" || meth == "Join" || meth == "Clean") && len(args) > 0 { // path.join("/", x) cannot leave "/"
			if s := w.skipNL(args[0][0], args[0][1]); s < args[0][1] && w.ts[s].kind == lex.String && w.ts[s].text == "/" {
				v = v.without(kPath)
			}
		}
		if meth == "concat" && (recv.text || v.text) {
			v = v.inside()
		}
		return v
	}
	if w.lang == "js" && len(args) == 1 && len(parts) > 1 { // what a pattern picks out of a text
		switch {
		case (meth == "match" || meth == "matchAll") && len(recv.from) > 0:
			if p, ok := w.patternAt(args[0][0], args[0][1]); ok {
				return w.picked(p, recv)
			}
		case meth == "exec" && open > 2:
			if p, ok := w.patternAt(open-3, open-2); ok {
				return w.picked(p, w.eval(args[0][0], args[0][1], sc, depth+1))
			}
		}
	}
	if w.sp.methSet[meth] && len(recv.from) > 0 {
		v := recv
		if (meth == "slice" || meth == "substring" || meth == "substr") && len(args) == 2 && w.number(args[1]) {
			v = v.without(kSlow) // no longer than this
		}
		if v.bad(kOwn) && len(args) > 0 { // the path without its last slash, or with one slash in front
			switch {
			case meth == "slice" || meth == "substr" || meth == "substring":
				if t, ok := w.alone(args[0]); ok && t.text == "0" {
					v.turn = true
				} else {
					v = v.without(kOwn)
				}
			case meth == "replace" && len(args) == 2:
				if p, ok := w.patternAt(args[0][0], args[0][1]); ok && strings.HasSuffix(p.re, "$") && !strings.HasPrefix(p.re, "^") {
					v.turn = true
				} else {
					v = v.without(kOwn)
				}
			}
		}
		if meth == "join" || meth == "concat" {
			v = v.inside()
		}
		if meth == "replace" || meth == "replaceAll" || meth == "concat" || meth == "join" {
			for _, a := range args {
				v = join(v, w.eval(w.kwarg(a), a[1], sc, depth+1))
			}
			if len(args) == 2 && meth[0] == 'r' && w.lang == "js" && v.bad(kSlow) {
				if p, ok := w.patternAt(args[0][0], args[0][1]); ok && strings.Contains(p.flags, "g") {
					if to, ok := w.alone(args[1]); ok && to.kind == lex.String {
						v.from = append([]origin(nil), v.from...)
						for i := range v.from {
							if o := &v.from[i]; len(o.filters) < 12 {
								o.filters = append(o.filters[:len(o.filters):len(o.filters)], filter{p, undo(to.text)})
							}
						}
					}
				}
			}
			// id.replace(/[^a-z0-9]/gi, "") keeps only what the class lists
			if len(args) == 2 && meth[0] == 'r' && w.lang == "js" {
				if a := w.skipNL(args[0][0], args[0][1]); a < args[0][1] && w.ts[a].kind == lex.Regex && reKeep.MatchString(w.ts[a].text) {
					return val{}
				}
			}
		}
		return v
	}
	if (meth == "join" || meth == "concat" || meth == "format") && len(args) > 0 { // [a, b].join(" ")
		if meth == "concat" {
			v := join(recv, w.any(args, sc, depth))
			if v.text {
				v = v.inside()
			}
			return v
		}
		return recv.inside()
	}
	return val{}
}

var reCleaner = regexp.MustCompile(`(?i)safe[A-Z_]|^(get|to|make|as)_?safe|saniti[sz]e|^escape|allow_?list|whitelist`)
var reKeep = regexp.MustCompile(`^/\[\^[\\\w-]+\]\+?/\w*g`)
var reVerb = regexp.MustCompile(`%[-+# 0-9.\[\]*]*([a-zA-Z%])`)

func (w *walker) sprintf(args [][2]int, sc *scope, depth int) val {
	f := w.skipNL(args[0][0], args[0][1])
	if f >= args[0][1] || w.ts[f].kind != lex.String {
		return w.any(args, sc, depth)
	}
	text := w.ts[f].text
	v := val{sql: reSQL.MatchString(text + " "), html: reHTML.MatchString(text), slash: strings.HasPrefix(text, "/"), text: strings.TrimSpace(reVerb.ReplaceAllString(text, "")) != ""}
	n := 1
	for _, m := range reVerb.FindAllStringSubmatchIndex(text, -1) {
		verb := text[m[2]:m[3]]
		if verb == "%" {
			continue
		}
		if n >= len(args) {
			break
		}
		x := w.eval(args[n][0], args[n][1], sc, depth+1)
		n++
		if strings.Contains("dtfgexXobcU", verb) || verb == "i" {
			continue // a number
		}
		if m[0] > 0 && fixesHost(text[:m[0]]) || n > 2 && m[0] > 0 && !strings.Contains(text[:m[0]], "://%") && strings.HasPrefix(text, "%") {
			x = x.without(kSSRF | kRedirect)
		}
		v.from = join(v, x).from
	}
	v.host = fixesHost(text)
	if v.text {
		v = v.inside()
	}
	return v
}

// known finds the function in this file that a call refers to. A method on some
// other object that happens to share a name is not followed, except in Go, where
// the receiver can have any name.
func (w *walker) known(parts []string) *fn {
	if w.lang == "js" && len(parts) > 1 { // module.exports.build(x)
		if parts[0] == "module" && parts[1] == "exports" && len(parts) > 2 {
			parts = parts[2:]
		} else if parts[0] == "exports" {
			parts = parts[1:]
		}
	}
	n := parts[len(parts)-1]
	own := len(parts) == 1 || len(parts) == 2 && (w.lang == "go" || parts[0] == "this" || parts[0] == "self" || parts[0] == "cls")
	if own {
		if fs := w.byNam[n]; len(fs) == 1 {
			return fs[0]
		} else if len(fs) > 1 {
			return nil
		}
	}
	if fs := w.byNam[n]; w.lang == "js" && len(parts) == 2 && len(fs) == 1 && w.ownedBy(fs[0], parts[0]) {
		return fs[0]
	}
	return w.outside(parts)
}

var reAnything = regexp.MustCompile(`(?:^|[^\\])(?:\\\\)*(?:\.|\\S|\[\\s\\S\]|\[\\S\\s\])[*+{]`)
var reAllBut = regexp.MustCompile(`\[\^([^\]]*)\][*+{]`)

// picked is what a pattern takes out of a text: all of it for (.*), nothing that
// can do harm for (\d+), and for ([^/]+) one part of a path.
func (w *walker) picked(p pattern, v val) val {
	if reAnything.MatchString(p.re) {
		return v.without(kOwn | kSlow | kHang)
	}
	m := reAllBut.FindAllStringSubmatch(p.re, -1)
	if m == nil {
		return val{}
	}
	drop := kOwn | kSlow | kHang | kSSRF | kRedirect
	for _, x := range []struct {
		k     kind
		chars string
	}{{kPath, "/"}, {kXSS, "<>"}} {
		all := true
		for _, c := range m {
			all = all && strings.ContainsAny(c[1], x.chars)
		}
		if all {
			drop |= x.k
		}
	}
	return v.without(drop)
}

// ownedBy says whether f is written in the object called name: const name = { f(x) {…} }.
func (w *walker) ownedBy(f *fn, name string) bool {
	at, ok := strings.CutPrefix(f.owner, "object ")
	if !ok {
		return false
	}
	k, err := strconv.Atoi(at)
	return err == nil && k > 1 && k < len(w.ts) && w.ts[k-1].is("=") && w.ts[k-2].id(name)
}

// in marks steps that happened in another file.
func in(p string, steps []finding.Step) []finding.Step {
	if p == "" {
		return steps
	}
	out := make([]finding.Step, len(steps))
	for i, s := range steps {
		if s.Path == "" {
			s.Path = p
		}
		out[i] = s
	}
	return out
}

// argFor finds the argument for parameter p. In Python it may be given by name.
func (w *walker) argFor(f *fn, p int, args [][2]int) ([2]int, bool) {
	named := false
	if w.lang == "python" {
		for i, a := range args {
			k := w.skipNL(a[0], a[1])
			if k+1 < a[1] && w.ts[k].kind == lex.Ident && w.ts[k+1].is("=") {
				if p < len(f.params) && w.ts[k].text == f.params[p] {
					return a, true
				}
				named = named || i <= p
			}
		}
	}
	if p >= len(args) || named {
		return [2]int{}, false
	}
	return args[p], true
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// hit records a dangerous value reaching a sink.
var (
	reFetchType = regexp.MustCompile(`(\w+)\??\s*:\s*typeof\s+(?:globalThis\.|window\.)?fetch\b`)
	reNoSSR     = regexp.MustCompile(`(?m)^\s*export\s+const\s+ssr\s*(?::\s*\w+\s*)?=\s*false\b`)
	reUseClient = regexp.MustCompile(`^\s*['"]use client['"]`)
	reUniversal = regexp.MustCompile(`(?:^|/)\+(?:page|layout)(?:\.svelte|\.ts|\.js)$`)
)

// isFetch says whether name is fetch under another name, such as a parameter
// that a test can replace.
func (w *walker) isFetch(name string) bool {
	if w.lang != "js" {
		return false
	}
	switch name {
	case "fetchFn", "fetchFunction", "fetchImpl", "customFetch", "_fetch":
		return true
	}
	if w.fetches == nil {
		w.fetches = map[string]bool{}
		for _, m := range reFetchType.FindAllStringSubmatch(w.src, -1) {
			w.fetches[m[1]] = true
		}
	}
	return w.fetches[name]
}

// browser says whether this file only ever runs in the browser: a SvelteKit
// page with "ssr = false", set here or in a layout above it, or a file marked
// "use client".
func (w *walker) browser() bool {
	if w.where == 0 {
		w.where = 1
		if w.lang == "js" && w.runsInBrowser() {
			w.where = 2
		}
	}
	return w.where == 2
}

func (w *walker) runsInBrowser() bool {
	text := func(p string) string {
		if w.proj == nil {
			return ""
		}
		f, ok := w.proj.Read(p)
		if !ok {
			return ""
		}
		return string(lex.Code(f))
	}
	own := string(lex.Code(finding.File{Path: w.path, Lang: finding.LangOf(w.path), Content: []byte(w.src)}))
	if reUseClient.MatchString(own) {
		return true
	}
	if !reUniversal.MatchString(w.path) {
		return false
	}
	if reNoSSR.MatchString(own) {
		return true
	}
	dir := path.Dir(w.path)
	if strings.HasSuffix(w.path, ".svelte") && (reNoSSR.MatchString(text(path.Join(dir, "+page.ts"))) || reNoSSR.MatchString(text(path.Join(dir, "+page.js")))) {
		return true
	}
	for d, n := dir, 0; n < 12; d, n = path.Dir(d), n+1 {
		for _, l := range []string{"+layout.ts", "+layout.js", "+layout.server.ts", "+layout.server.js"} {
			if reNoSSR.MatchString(text(path.Join(d, l))) {
				return true
			}
		}
		if d == "." || path.Base(d) == "routes" {
			break
		}
	}
	return false
}

func (w *walker) hit(v val, k kind, at tok, what string, sc *scope) {
	for _, o := range v.from {
		if o.k&k == 0 {
			continue
		}
		if k == kSel && o.part { // "#" + name stays a selector
			continue
		}
		if o.fn >= 0 {
			if k != kSel || o.option {
				w.paramHit(o, k, at, what)
			}
			continue
		}
		r := rules[k]
		if k == kSlow { // see slow
			continue
		}
		if o.zip && k == kPath {
			r.msg = "The name of a file inside an archive becomes a path. An archive can hold a name such as ../../server.js, and that file then lands outside the folder it is unpacked into."
			r.fix = "Resolve the path and check that it still starts with the folder: turn the entry down when path.relative(folder, target) starts with \"..\"."
		}
		if k == kSel {
			if r = selector; w.proj == nil || !w.proj.published(w.path) {
				r.sev = finding.Low
			}
		} else if o.page {
			if r = fromPage; w.proj != nil && w.proj.published(w.path) {
				r.sev = finding.Medium
			}
		}
		if what == renderOptions {
			r.title, r.sev = "Template options from the request", finding.High
			r.msg = "Everything the user sends becomes an option of the template. Some engines, EJS and Handlebars for example, also read their settings from there, and with those a user can read files or run code."
			r.fix = "Pick out what the page needs: res.render(\"page\", { name: req.query.name })."
		}
		if k == kSSRF && w.browser() {
			r.title, r.sev = "Page loads data from an address a user picks", finding.Low
			r.msg = "This runs in the browser, so it cannot reach your servers. But a link can make the page load and trust data from someone else's site."
		}
		w.report(r, at, append(o.steps[:len(o.steps):len(o.steps)], reaches(what, at.line)))
	}
}

// reaches is the last step of a trace. When the damage is in another file, what
// ends in its place, as written by call, and the step points there.
func reaches(what string, line int) finding.Step {
	if m := rePlace.FindStringSubmatch(what); m != nil {
		if n, err := strconv.Atoi(m[3]); err == nil {
			return finding.Step{Path: m[2], Line: n, Note: "reaches " + m[1]}
		}
	}
	return finding.Step{Line: line, Note: "reaches " + what}
}

var rePlace = regexp.MustCompile(`^(.+\(\)) in (.+):(\d+)$`)

func (w *walker) paramHit(o origin, k kind, at tok, what string) {
	f := w.fns[o.fn]
	for _, s := range f.sinks {
		if s.param == o.param && s.k == k && s.line == at.line && s.name == o.name && (s.part || !o.part) {
			return
		}
	}
	if len(f.sinks) < 64 {
		f.sinks = append(f.sinks, paramSink{param: o.param, k: k, line: at.line, col: at.col, what: what, steps: o.steps, part: o.part, name: o.name})
		w.dirty = true
	}
}
