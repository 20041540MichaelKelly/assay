package taint

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

type later struct {
	at int
	do func()
}

// walk reads statements in order from i to end. It reports whether the block
// always leaves (return, throw), so what it did to variables does not matter after it.
func (w *walker) walk(i, end int, sc *scope, depth int) (exits bool) {
	var pend []later
	flush := func(p int) {
		for k := 0; k < len(pend); {
			if pend[k].at <= p {
				do := pend[k].do
				pend = append(pend[:k], pend[k+1:]...)
				do()
				continue
			}
			k++
		}
	}
	defer func() { flush(1 << 60) }()
	declare, maybe, cases := false, false, false
	for i < end {
		w.tick()
		if len(pend) > 0 {
			flush(i)
		}
		t := w.ts[i]
		if t.kind == lex.Newline {
			i++
			continue
		}
		if f, a, b, next, expr := w.funcAt(i, end); f != nil {
			w.body(f, i, a, b, expr, sc, depth)
			i = next
			declare = false
			continue
		}
		if t.is("{") {
			m := w.mate(i, end)
			if depth >= maxNest {
				i++
				continue
			}
			if cases {
				w.cases(i+1, m, sc, depth)
			} else if maybe {
				w.maybe(i+1, m, sc, depth, nil)
			} else {
				w.walk(i+1, m, sc, depth+1)
			}
			maybe, cases = false, false
			i = m + 1
			continue
		}
		if t.is("@") && w.lang == "python" && w.atStart(i) {
			e := w.exprEnd(i+1, end, false)
			if e > i+1 {
				p, _ := w.chain(i+1, e)
				if len(p) > 1 && rePyRoute.MatchString(p[len(p)-1]) {
					sc.route = true
				}
			}
			i++
			continue
		}
		if t.is(";") {
			declare = false
			i++
			continue
		}
		if t.kind == lex.String && w.lang == "js" && i+1 < end && w.ts[i+1].is(":") && strings.EqualFold(t.text, "access-control-allow-origin") && w.has(withCookies) {
			w.hit(w.eval(i+2, w.exprEnd(i+2, end, true), sc, 0), kOrigin, t, t.text, sc)
		}
		if t.kind != lex.Ident {
			if (t.is("[") || t.is("{")) && declare {
				if n := w.destructure(i, end, sc, depth, &pend); n > 0 {
					i = n
					continue
				}
			}
			i++
			continue
		}
		p := w.prevSig(i)
		member := p >= 0 && (w.ts[p].is(".") || w.ts[p].is("?."))
		if !member && !(w.lang == "js" && t.text == "global") {
			switch t.text {
			case "const", "let", "var":
				declare = true
				n := w.skipNL(i+1, end)
				if n < end && (w.ts[n].is("{") || w.ts[n].is("[")) {
					if e := w.destructure(n, end, sc, depth, &pend); e > 0 {
						i = e
						continue
					}
				}
				i++
				continue
			case "import":
				if w.lang == "go" || n(w, i+1, end, "(") {
					break
				}
				i = max(w.exprEnd(i+1, end, false), i+1)
				continue
			case "if", "elif":
				if w.lang == "python" && !w.atStart(i) {
					i++
					continue
				}
				var ex bool
				i, ex = w.ifStmt(i, end, sc, depth)
				exits = exits || ex
				continue
			case "for", "while", "switch", "select", "catch", "except", "match", "case":
				if w.lang == "python" && !w.atStart(i) {
					i++
					continue
				}
				i = w.header(i, end, sc, depth)
				maybe, cases = true, w.lang != "python" && (t.text == "switch" || t.text == "select")
				continue
			case "return":
				e := w.exprEnd(i+1, end, false)
				w.returns(i+1, e, sc, depth)
				exits = true
				i++
				continue
			case "throw", "raise", "break", "continue", "panic":
				exits = true
				i++
				continue
			case "else", "try", "finally", "do", "with", "async", "await", "new", "export", "default", "static", "public", "private", "readonly", "global", "nonlocal", "go", "defer", "yield", "typeof", "not", "and", "or", "in", "of", "class", "extends", "type", "interface", "struct":
				i++
				continue
			case "$where", "$function", "$accumulator":
				if i+1 < end && w.ts[i+1].is(":") && w.lang == "js" {
					w.hit(w.eval(i+2, w.exprEnd(i+2, end, true), sc, 0), kCode, t, t.text+" in a MongoDB query", sc)
				}
			case "__html":
				if i+1 < end && w.ts[i+1].is(":") {
					w.hit(w.eval(i+2, w.exprEnd(i+2, end, true), sc, 0), kXSS, t, "dangerouslySetInnerHTML", sc)
				}
			}
			if p, n := w.chain(i, end); n < end && w.ts[n].is("(") && (leaves[dotted(p)] || w.lang == "js" && (dotted(p) == "redirect" || dotted(p) == "permanentRedirect")) {
				exits = true // abort(400), or redirect("/login") in Next.js
			}
			if n := w.assign(i, end, sc, depth, declare, &pend); n > 0 {
				i = n
				continue
			}
		}
		i = w.calls(i, end, sc, depth, member)
	}
	return exits
}

// Calls that end the request or the program, like a return.
var leaves = map[string]bool{"abort": true, "flask.abort": true, "exit": true, "sys.exit": true, "quit": true, "process.exit": true, "notFound": true, "forbidden": true, "unauthorized": true,
	"os.Exit": true, "log.Fatal": true, "log.Fatalf": true, "log.Fatalln": true}

var rePyRoute = regexp.MustCompile(`^(route|get|post|put|delete|patch|websocket|api_route)$`)

func n(w *walker, i, end int, s string) bool { i = w.skipNL(i, end); return i < end && w.ts[i].is(s) }

func (w *walker) atStart(i int) bool {
	p := i - 1
	if w.lang != "python" {
		if p >= 0 && w.ts[p].kind == lex.Newline {
			return true
		}
		p = w.prevSig(i)
	}
	return p < 0 || w.ts[p].is(";") || w.ts[p].is("{") || w.ts[p].is("}") || w.ts[p].id("else") || w.ts[p].id("var")
}

// maybe walks a block that may not run, and keeps both possibilities.
func (w *walker) maybe(a, b int, sc *scope, depth int, clear func()) bool {
	sc.open()
	if clear != nil {
		clear()
	}
	ex := w.walk(a, b, sc, depth+1)
	ch := sc.shut()
	if !ex {
		for k, v := range ch {
			sc.set(k, join(w.was(k, sc), v), false)
		}
	}
	return ex
}

// was is what a name stood for before a block that may have changed it. For
// u.pathname that can follow from what u is.
func (w *walker) was(name string, sc *scope) val {
	if v, ok := sc.find(name); ok {
		return v
	}
	if parts := strings.Split(name, "."); len(parts) > 1 && w.lang != "go" {
		return w.name(parts, tok{}, sc)
	}
	return val{}
}

// cases walks the inside of a switch. Each case may be the one that runs, so
// none of them takes back what another one did.
func (w *walker) cases(a, b int, sc *scope, depth int) {
	for i := a; i < b; {
		e := i + 1
		for ; e < b && !w.ts[e].id("case") && !w.ts[e].id("default"); e++ {
			if w.ts[e].is("(") || w.ts[e].is("[") || w.ts[e].is("{") {
				e = w.mate(e, b)
			}
		}
		e = min(e, b)
		to := i
		for to < e && !w.ts[to].id("break") {
			if w.ts[to].is("(") || w.ts[to].is("[") || w.ts[to].is("{") {
				to = w.mate(to, e)
			}
			to++
		}
		w.maybe(i, min(to, e), sc, depth, nil)
		i = e
	}
}

func (w *walker) header(i, end int, sc *scope, depth int) int {
	word := w.ts[i].text
	a, b := i+1, i+1
	if w.lang == "js" {
		a = w.skipNL(a, end)
		if a >= end || !w.ts[a].is("(") {
			return i + 1
		}
		b = w.mate(a, end)
		a++
	} else {
		b = w.toBrace(a, end)
	}
	if word == "for" {
		sep := map[string]string{"js": "of", "python": "in", "go": "range"}[w.lang]
		if p := w.splitAt(a, b, sep); len(p) == 2 {
			v := w.eval(p[1][0], p[1][1], sc, 0)
			var names []string
			for k := p[0][0]; k < p[0][1]; k++ {
				if w.ts[k].kind == lex.Ident {
					names = append(names, w.ts[k].text)
				}
			}
			for k, name := range names {
				if w.lang == "go" && len(names) > 1 && k == 0 {
					sc.set(name, val{}, true)
					continue
				}
				if name != "const" && name != "let" && name != "var" {
					sc.set(name, v, true)
				}
			}
			w.walk(p[1][0], p[1][1], sc, depth+1)
			return b + boolInt(w.lang == "js")
		}
	}
	w.walk(a, b, sc, depth+1)
	return b + boolInt(w.lang == "js")
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// toBrace finds the "{" that opens the block of a Go or Python statement.
func (w *walker) toBrace(i, end int) int {
	for ; i < end; i++ {
		w.tick()
		t := w.ts[i]
		if t.is("(") || t.is("[") {
			i = w.mate(i, end)
			continue
		}
		if t.is("{") {
			if w.lang == "python" || i == 0 || !(w.ts[i-1].id("interface") || w.ts[i-1].id("struct")) {
				return i
			}
			i = w.mate(i, end)
		}
	}
	return end
}

func (w *walker) ifStmt(i, end int, sc *scope, depth int) (next int, exits bool) {
	var a, b, p int
	if w.lang == "js" {
		a = w.skipNL(i+1, end)
		if a >= end || !w.ts[a].is("(") {
			return i + 1, false
		}
		b = w.mate(a, end)
		a++
		p = w.skipNL(b+1, end)
	} else {
		a = i + 1
		b = w.toBrace(a, end)
		p = b
	}
	w.walk(a, b, sc, depth+1)
	if p >= end || depth >= maxNest {
		return max(p, i+1), false
	}
	if w.lang == "go" { // if s := r.FormValue("s"); s != "" {
		if r := w.splitAt(a, b, ";"); len(r) > 1 && !w.hasAny(r[0], "ok") { // not for if _, ok := allowed[s]; !ok {
			a = r[len(r)-1][0]
		}
	}
	inside, after, other := w.guards(a, b)
	clear := func(gs []guard) func() {
		return func() {
			for _, g := range gs {
				if v, ok := w.checked(g.name, sc); ok {
					sc.set(g.name, v.without(g.k), false)
				}
			}
		}
	}
	block := func(p int) (int, int, int) { // from, to, after
		if w.ts[p].is("{") {
			m := w.mate(p, end)
			return p + 1, m, m + 1
		}
		e := w.exprEnd(p, end, false)
		if e < end && w.ts[e].is(";") {
			return p, e, e + 1
		}
		return p, max(e, p+1), max(e, p+1)
	}
	from, to, nx := block(p)
	sc.open()
	clear(inside)()
	ex1 := w.walk(from, to, sc, depth+1)
	ch1 := sc.shut()
	ex2 := false
	var ch2 map[string]val
	q := nx
	for q < end && (w.ts[q].kind == lex.Newline || w.lang == "python" && w.ts[q].is(";")) {
		q++
	}
	if q < end && (w.ts[q].id("else") || w.ts[q].id("elif")) {
		sc.open()
		clear(other)()
		r := w.skipNL(q+1, end)
		switch {
		case w.ts[q].id("elif"):
			nx, ex2 = w.ifStmt(q, end, sc, depth+1)
		case r < end && w.ts[r].id("if"):
			nx, ex2 = w.ifStmt(r, end, sc, depth+1)
		case r < end:
			f2, t2, n2 := block(r)
			ex2 = w.walk(f2, t2, sc, depth+1)
			nx = n2
		default:
			nx = end
		}
		ch2 = sc.shut()
		exits = ex1 && ex2
	}
	names := map[string]bool{}
	for k := range ch1 {
		names[k] = true
	}
	for k := range ch2 {
		names[k] = true
	}
	for k := range names {
		pre := w.was(k, sc)
		x, y := pre, pre
		if v, ok := ch1[k]; ok {
			x = v
		}
		if v, ok := ch2[k]; ok {
			y = v
		}
		switch {
		case ex1 && !ex2:
			sc.set(k, y, false)
		case ex2 && !ex1:
			sc.set(k, x, false)
		case !ex1:
			sc.set(k, join(x, y), false)
		}
	}
	if ex1 {
		clear(after)()
	}
	return nx, exits
}

func (w *walker) sourceNamed(name string) (val, bool) {
	return w.source(strings.Split(name, "."), 0, false)
}

// ---- guards: checks that make a value safe ----

type guard struct {
	name string
	k    kind
	good bool // the check being true means the value is safe
}

// guards reads a condition. inside holds what is safe when it is true, after
// what is safe once a block that leaves has not been taken, other what is safe
// in the else branch.
func (w *walker) guards(a, b int) (inside, after, other []guard) {
	if w.lang == "go" { // if _, ok := allowed[x]; !ok {
		if p := w.splitAt(a, b, ";"); len(p) == 2 {
			neg := n(w, p[1][0], b, "!")
			for i := p[0][0]; i+2 < p[0][1]; i++ {
				if w.ts[i].is("[") && i > a && w.ts[i-1].kind == lex.Ident {
					if name, ok := w.plain(i+1, w.mate(i, p[0][1])); ok {
						g := guard{name, kAll, !neg}
						if neg {
							return nil, []guard{g}, []guard{g}
						}
						return []guard{g}, nil, nil
					}
				}
			}
			a = p[1][0]
		}
	}
	and, or := "&&", "||"
	if w.lang == "python" {
		and, or = "and", "or"
	}
	ors, ands := w.splitAt(a, b, or), w.splitAt(a, b, and)
	for _, r := range ands {
		if len(ors) > 1 && len(ands) > 1 {
			break
		}
		if g, ok := w.atom(r[0], r[1]); ok && g.good && len(ors) == 1 {
			inside = append(inside, g)
		}
	}
	for _, r := range ors {
		if len(ands) > 1 {
			break
		}
		if g, ok := w.atom(r[0], r[1]); ok && !g.good {
			after = append(after, g)
			other = append(other, g)
		}
	}
	// x !== "a" && x !== "b" then leave: x is one of them afterwards
	if len(ands) >= 1 && len(ors) == 1 {
		name, all := "", true
		for _, r := range ands {
			p := w.splitAt(r[0], r[1], "!==", "!=")
			if len(p) != 2 {
				all = false
				break
			}
			l, ok := w.plain(p[0][0], p[0][1])
			s := w.skipNL(p[1][0], p[1][1])
			if !ok || s >= p[1][1] || w.ts[s].kind != lex.String || w.ts[s].text == "" || name != "" && name != l {
				all = false
				break
			}
			name = l
		}
		if all && name != "" {
			after = append(after, guard{name, kAll, false})
		}
	}
	return
}

// sized reads x.length or len(x).
func (w *walker) sized(a, b int) (string, bool) {
	a = w.skipNL(a, b)
	if a+2 < b && w.ts[a].id("len") && w.ts[a+1].is("(") {
		return w.plain(a+2, w.mate(a+1, b))
	}
	if a >= b || w.ts[a].kind != lex.Ident {
		return "", false
	}
	p, n := w.chain(a, b)
	if w.skipNL(n, b) < b || len(p) < 2 || p[len(p)-1] != "length" {
		return "", false
	}
	return dotted(w.real(p[:len(p)-1])), true
}

// found reads x.indexOf(y). dots says that y is "..".
func (w *walker) found(a, b int) (name string, dots, ok bool) {
	a = w.skipNL(a, b)
	if w.lang == "go" || a >= b || w.ts[a].kind != lex.Ident {
		return
	}
	p, n := w.chain(a, b)
	if len(p) < 2 || n >= b || !w.ts[n].is("(") || w.skipNL(w.mate(n, b)+1, b) < b {
		return
	}
	switch p[len(p)-1] {
	case "indexOf", "find", "search", "lastIndexOf":
	default:
		return
	}
	s := w.skipNL(n+1, b)
	if s < b && w.ts[s].kind == lex.String && !strings.Contains(w.ts[s].text, "..") {
		return
	}
	return dotted(w.real(p[:len(p)-1])), s < b && w.ts[s].kind == lex.String, true
}

func (w *walker) minus(r [2]int) bool {
	i := w.skipNL(r[0], r[1])
	return i+1 < r[1] && w.ts[i].is("-") && w.ts[i+1].text == "1"
}

// plain reads a range that is only a dotted name.
func (w *walker) plain(a, b int) (string, bool) {
	a = w.skipNL(a, b)
	for a < b && w.ts[a].is("(") && w.mate(a, b+1) == b-1 {
		a, b = a+1, b-1
	}
	if a >= b || w.ts[a].kind != lex.Ident {
		return "", false
	}
	p, n := w.chain(a, b)
	p = w.real(p)
	if w.lang == "js" && n < b && w.ts[n].id("as") {
		n = b
	}
	if w.skipNL(n, b) < b {
		return "", false
	}
	return dotted(p), true
}

var reAnchored = regexp.MustCompile(`^/\^[^.]*\$/[a-z]*$`)
var reAnchoredPy = regexp.MustCompile(`^\^?[^.]*(\$|\\Z)?$`)
var (
	reValidator = regexp.MustCompile(`(?i)allow|valid|safe|uuid|whitelist|permitted|known|trusted|digit|alnum|alphanumeric|numeric|identifier|^is_?int(?:eger)?$`)
	reFlunks    = regexp.MustCompile(`(?i)invalid|not_?valid|unsafe|unknown|not_?known|untrusted|disallow|not_?allowed|not_?permitted`) // says yes to what is wrong
)

// siteOnly says what text that fits a pattern can no longer do, when the pattern
// goes by the end of a website's name: /\.example\.com$/.
func siteOnly(re string) kind {
	re = strings.TrimRight(re, "abcdefghijklmnopqrstuvwxyz")
	if !strings.HasSuffix(re, `$/`) || strings.HasSuffix(re, `\$/`) {
		return 0
	}
	if strings.HasPrefix(re, `/^http`) && !reBareDot.MatchString(re) {
		return kOrigin | kSSRF | kRedirect
	}
	return kOrigin
}

var reBareDot = regexp.MustCompile(`(?:^|[^\\])\.`)

func (w *walker) atom(a, b int) (g guard, ok bool) {
	a = w.skipNL(a, b)
	neg := false
	for a < b {
		if w.ts[a].is("!") || w.lang == "python" && w.ts[a].id("not") {
			neg = !neg
			a = w.skipNL(a+1, b)
			continue
		}
		if w.ts[a].is("(") && w.mate(a, b+1) == b-1 {
			a, b = a+1, b-1
			continue
		}
		break
	}
	if a >= b {
		return
	}
	out := func(name string, k kind, good bool) (guard, bool) { return guard{name, k, good != neg}, name != "" }
	// comparisons
	for _, op := range []string{"===", "==", "!==", "!="} {
		if p := w.splitAt(a, b, op); len(p) == 2 {
			l, r := p[0], p[1]
			good := op[0] == '='
			rs := w.skipNL(r[0], r[1])
			ls := w.skipNL(l[0], l[1])
			if ls < l[1] && w.ts[ls].id("typeof") {
				if nm, ok := w.plain(ls+1, l[1]); ok && rs < r[1] {
					switch w.ts[rs].text {
					case "string":
						return out(nm, kNoSQL, good)
					case "number", "boolean":
						return out(nm, kAll, good)
					}
				}
				return
			}
			if nm, dots, hit := w.found(l[0], l[1]); hit {
				if dots { // x.indexOf("..") === -1
					return out(nm, kPath, good && w.minus(r))
				}
				if rs < r[1] && w.ts[rs].kind == lex.Number && w.ts[rs].text == "0" { // x.indexOf(folder) === 0
					return out(nm, kPath, good)
				}
				return
			}
			if nm, ok := w.plain(l[0], l[1]); ok && rs < r[1] && w.ts[rs].kind == lex.String && rs+1 >= w.skipNLback(r[1]) && w.ts[rs].text != "" {
				return out(nm, kAll, good)
			}
			return
		}
	}
	// x.length > 1000, len(x) > 1000, x.indexOf("..") >= 0
	for _, op := range []string{"<=", ">=", "<", ">"} {
		if p := w.splitAt(a, b, op); len(p) == 2 {
			if nm, ok := w.sized(p[0][0], p[0][1]); ok {
				return out(nm, kSlow, op[0] == '<')
			}
			if nm, ok := w.sized(p[1][0], p[1][1]); ok {
				return out(nm, kSlow, op[0] == '>')
			}
			if nm, dots, ok := w.found(p[0][0], p[0][1]); ok && dots {
				return out(nm, kPath, op[0] == '<')
			}
			return
		}
	}
	if w.lang != "go" {
		if p := w.splitAt(a, b, "in"); len(p) == 2 {
			le := p[0][1]
			if le-1 > a && w.ts[le-1].id("not") {
				neg = !neg
				le--
			}
			if s := w.skipNL(a, le); s < le && w.ts[s].kind == lex.String && strings.Contains(w.ts[s].text, "..") {
				if nm, ok := w.plain(p[1][0], b); ok {
					return out(nm, kPath, false)
				}
				return
			}
			if nm, ok := w.plain(a, le); ok {
				return out(nm, kAll, true)
			}
			return
		}
	}
	// a call: find the last one in the chain
	i := a
	var re string
	var parts []string
	if w.ts[i].kind == lex.Regex {
		re = w.ts[i].text
		if i+2 >= b || !w.ts[i+1].is(".") {
			return
		}
		parts, i = w.chain(i+2, b)
		parts = append([]string{"/re/"}, parts...)
	} else if w.ts[i].kind == lex.Ident || w.ts[i].is("[") {
		if w.ts[i].is("[") { // ["a", "b"].includes(x)
			m := w.mate(i, b)
			if m+2 >= b || !w.ts[m+1].is(".") {
				return
			}
			parts, i = w.chain(m+2, b)
			parts = append([]string{"[]"}, parts...)
		} else {
			parts, i = w.chain(i, b)
		}
	} else {
		return
	}
	open := -1
	recvEnd := i
	for i < b {
		if w.ts[i].is("[") && w.lang == "go" { // allowed[x]
			if nm, ok := w.plain(i+1, w.mate(i, b)); ok && w.mate(i, b)+1 >= b {
				return out(nm, kAll, true)
			}
			return
		}
		if !w.ts[i].is("(") {
			return
		}
		open, recvEnd = i, i
		i = w.skipNL(w.mate(i, b)+1, b)
		if i < b && w.ts[i].is(".") && i+1 < b && w.ts[i+1].kind == lex.Ident {
			var more []string
			more, i = w.chain(i+1, b)
			parts = append(append([]string{}, dotted(parts)+"()"), more...)
		} else {
			break
		}
	}
	if open < 0 || i < b {
		return
	}
	_ = recvEnd
	args := w.args(open, b)
	meth := parts[len(parts)-1]
	recv := dotted(parts[:len(parts)-1])
	arg := func(k int) string {
		if k < len(args) {
			if nm, ok := w.plain(args[k][0], args[k][1]); ok {
				return nm
			}
		}
		return ""
	}
	lit := func(k int) (string, bool) {
		if k < len(args) {
			if s := w.skipNL(args[k][0], args[k][1]); s < args[k][1] && w.ts[s].kind == lex.String {
				return w.ts[s].text, true
			}
		}
		return "", false
	}
	switch strings.ToLower(meth) {
	case "includes", "has", "hasownproperty", "contains":
		if s, isLit := lit(0); isLit {
			if strings.Contains(s, "..") {
				return out(recv, kPath, false)
			}
			return
		}
		if w.lang == "go" && meth == "Contains" {
			if s, isLit := lit(1); isLit {
				if strings.Contains(s, "..") {
					return out(arg(0), kPath, false)
				}
				return
			}
			if recv == "slices" {
				return out(arg(1), kAll, true)
			}
			return
		}
		return out(arg(0), kAll, true)
	case "hasown":
		return out(arg(1), kAll, true)
	case "test":
		if re == "" || reAnchored.MatchString(re) { // a named pattern is trusted
			return out(arg(0), kAll, true)
		}
		if reOwnSite.MatchString(re) { // /^\/(?!\/)/: a path of this site
			return out(arg(0), kRedirect, true)
		}
		if k := siteOnly(re); k != 0 {
			return out(arg(0), k, true)
		}
		return
	case "match", "fullmatch":
		if w.lang == "python" {
			s, isLit := lit(0)
			if !isLit {
				if len(args) == 1 {
					return out(arg(0), kAll, true)
				}
				return out(arg(1), kAll, true)
			}
			if reAnchoredPy.MatchString(s) && (meth == "fullmatch" || strings.HasSuffix(s, "$") || strings.HasSuffix(s, `\Z`)) {
				return out(arg(1), kAll, true)
			}
			if meth == "fullmatch" {
				s = "^" + strings.Trim(s, "^$") + "$"
			}
			if k := siteOnly("/" + s + "/"); k != 0 {
				return out(arg(1), k, true)
			}
			return
		}
		if len(args) == 1 {
			if s := w.skipNL(args[0][0], args[0][1]); s < args[0][1] && w.ts[s].kind == lex.Regex && !reAnchored.MatchString(w.ts[s].text) {
				if k := siteOnly(w.ts[s].text); k != 0 {
					return out(recv, k, true)
				}
				return
			}
			return out(recv, kAll, true)
		}
		return
	case "matchstring":
		return out(arg(len(args)-1), kAll, true)
	case "startswith", "hasprefix", "is_relative_to":
		nm, k := recv, 0
		if meth == "HasPrefix" {
			nm, k = arg(0), 1
		}
		if s, isLit := lit(k); isLit {
			if s == "/" {
				return
			}
			if fixesHost(s) && strings.Contains(s, "//") {
				return out(nm, kPath|kSSRF|kRedirect, true)
			}
		}
		return out(nm, kPath, true)
	case "isnan":
		return out(arg(0), kAll, false)
	case "islocal":
		return out(arg(0), kPath, true)
	case "isdigit", "isalnum", "isidentifier", "isnumeric", "isdecimal", "isalpha":
		return out(recv, kAll, true)
	case "url_has_allowed_host_and_scheme", "is_safe_url":
		return out(arg(0), kRedirect|kSSRF, true)
	}
	if reValidator.MatchString(meth) && len(args) > 0 {
		return out(arg(0), kAll, !reFlunks.MatchString(meth))
	}
	return
}

func (w *walker) skipNLback(b int) int {
	for b > 0 && w.ts[b-1].kind == lex.Newline {
		b--
	}
	return b
}

// ---- functions ----

func (w *walker) isArrow(a, b int) bool {
	if w.ts[a].id("async") && a+1 < b {
		a = w.skipNL(a+1, b)
	}
	if a >= b {
		return false
	}
	if w.ts[a].kind == lex.Ident {
		return a+1 < b && w.ts[a+1].is("=>")
	}
	if !w.ts[a].is("(") || w.ts[a].tpl {
		return false
	}
	m := w.mate(a, b)
	return m+1 < b && (w.ts[m+1].is("=>") || w.ts[m+1].is(":") && w.typeEnd(m+2, b, true) > 0)
}

// typeEnd skips a TypeScript return type and finds "=>" (arrow) or the body's "{".
func (w *walker) typeEnd(i, end int, arrow bool) int {
	for k := i; k < end && k < i+80; k++ {
		t := w.ts[k]
		if t.kind == lex.Newline {
			continue
		}
		if t.kind != lex.Punct {
			continue
		}
		switch t.text {
		case "=>":
			if arrow {
				return k
			}
			return -1
		case "{":
			p := w.ts[w.prevSig(k)]
			if k == i || p.is("<") || p.is("|") || p.is("&") || p.is(",") || p.is(":") {
				k = w.mate(k, end)
				continue
			}
			if arrow {
				return -1
			}
			return k
		case "(", "[":
			k = w.mate(k, end)
		case ";", ")", "]", "}", "=":
			return -1
		}
	}
	return -1
}

var notMethod = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "catch": true, "with": true, "function": true, "return": true, "super": true, "await": true, "new": true, "typeof": true, "else": true, "do": true, "import": true}

// funcAt recognises a function that starts at i. The body is [a, b); expr says
// it is a single expression whose value is returned.
func (w *walker) funcAt(i, end int) (f *fn, a, b, next int, expr bool) {
	t := w.ts[i]
	name := ""
	open := -1
	switch w.lang {
	case "js":
		switch {
		case t.id("function"):
			j := i + 1
			if j < end && w.ts[j].is("*") {
				j++
			}
			if j < end && w.ts[j].kind == lex.Ident {
				name = w.ts[j].text
				j++
			} else {
				name = w.assigned(i)
			}
			if j >= end || !w.ts[j].is("(") {
				return
			}
			open = j
		case t.kind == lex.Ident && i+1 < end && w.ts[i+1].is("=>"):
			if p := w.prevSig(i); p >= 0 && w.ts[p].is(".") {
				return
			}
			return w.arrow(i, i+1, end, i, -1)
		case t.is("(") && !t.tpl:
			m := w.mate(i, end)
			if m+1 >= end {
				return
			}
			arrow := -1
			if w.ts[m+1].is("=>") {
				arrow = m + 1
			} else if w.ts[m+1].is(":") {
				arrow = w.typeEnd(m+2, end, true)
			}
			if arrow < 0 {
				return
			}
			return w.arrow(i, arrow, end, -1, i)
		case t.kind == lex.Ident && i+1 < end && w.ts[i+1].is("(") && !w.ts[i+1].tpl && !notMethod[t.text]:
			m := w.mate(i+1, end)
			if m+1 >= end {
				return
			}
			body := -1
			if w.ts[m+1].is("{") {
				body = m + 1
			} else if w.ts[m+1].is(":") {
				body = w.typeEnd(m+2, end, false)
			}
			if body < 0 {
				return
			}
			if p := w.prevSig(i); p >= 0 && (w.ts[p].is(".") || w.ts[p].is("?.") || w.ts[p].is("?") || w.ts[p].is("=") || w.ts[p].is("(") || w.ts[p].id("new")) {
				return
			}
			name, open = t.text, i+1
		default:
			return
		}
		m := w.mate(open, end)
		body := -1
		if m+1 < end {
			if x := w.skipNL(m+1, end); x < end && w.ts[x].is("{") {
				body = x
			} else if w.ts[m+1].is(":") {
				body = w.typeEnd(m+2, end, false)
			}
		}
		if body < 0 {
			return
		}
		f = w.fnAt(i, name, open, -1, end)
		e := w.mate(body, end)
		return f, body + 1, e, e + 1, false
	case "python":
		if !t.id("def") || i+2 >= end || w.ts[i+1].kind != lex.Ident || !w.ts[i+2].is("(") {
			return
		}
		body := w.toBrace(w.mate(i+2, end), end)
		if body >= end {
			return
		}
		f = w.fnAt(i, w.ts[i+1].text, i+2, -1, end)
		e := w.mate(body, end)
		return f, body + 1, e, e + 1, false
	case "go":
		if !t.id("func") {
			return
		}
		j := i + 1
		if j < end && w.ts[j].is("(") {
			if m := w.mate(j, end); m+2 < end && w.ts[m+1].kind == lex.Ident && w.ts[m+2].is("(") {
				j = m + 1 // a receiver
			}
		}
		if j < end && w.ts[j].kind == lex.Ident {
			name = w.ts[j].text
			j++
		} else {
			name = w.assigned(i)
		}
		if j < end && w.ts[j].is("[") {
			j = w.mate(j, end) + 1 // type parameters
		}
		if j >= end || !w.ts[j].is("(") {
			return
		}
		for k := w.mate(j, end) + 1; k < end && k < j+400; k++ {
			x := w.ts[k]
			if x.is("{") {
				if w.ts[k-1].id("interface") || w.ts[k-1].id("struct") {
					k = w.mate(k, end)
					continue
				}
				f = w.fnAt(i, name, j, -1, end)
				e := w.mate(k, end)
				return f, k + 1, e, e + 1, false
			}
			if x.is("(") || x.is("[") {
				k = w.mate(k, end)
				continue
			}
			if x.kind == lex.Newline || x.is(")") || x.is(",") || x.is(";") {
				return
			}
		}
	}
	return
}

func (w *walker) arrow(at, arrow, end, single, open int) (f *fn, a, b, next int, expr bool) {
	f = w.fnAt(at, w.assigned(at), open, single, end)
	n := w.skipNL(arrow+1, end)
	if n < end && w.ts[n].is("{") {
		e := w.mate(n, end)
		return f, n + 1, e, e + 1, false
	}
	e := w.exprEnd(n, end, true)
	return f, n, e, max(e, at+1), true
}

// assigned finds the name in "name = (…) => …" or "name: function (…)".
func (w *walker) assigned(i int) string {
	p := w.prevSig(i)
	if p >= 0 && w.ts[p].id("async") {
		p = w.prevSig(p)
	}
	if p >= 1 && w.ts[p].id("default") && w.ts[p-1].id("export") {
		return "default"
	}
	if p < 1 || !(w.ts[p].is("=") || w.ts[p].is(":") || w.ts[p].is(":=")) {
		return ""
	}
	q := w.prevSig(p)
	if q < 0 || w.ts[q].kind != lex.Ident {
		return ""
	}
	if r := w.prevSig(q); w.ts[p].is("=") && r > 0 && w.ts[r].is(":") && w.ts[r-1].kind == lex.Ident {
		return w.ts[r-1].text // const name: Type = …
	}
	return w.ts[q].text
}

func (w *walker) fnAt(at int, name string, open, single, end int) *fn {
	if f := w.byPos[at]; f != nil {
		return f
	}
	f := &fn{id: len(w.fns), name: name, at: at, line: w.ts[at].line}
	w.fns = append(w.fns, f)
	w.byPos[at] = f
	w.dirty = true
	if single >= 0 {
		f.params = []string{w.ts[single].text}
	} else {
		for _, a := range w.args(open, end) {
			s := w.skipDecorators(w.skipNL(a[0], a[1]), a[1])
			for s < a[1] && (w.ts[s].is("...") || w.ts[s].is("*") || w.ts[s].is("**")) {
				s++
			}
			p := ""
			if s < a[1] && w.ts[s].kind == lex.Ident {
				p = w.ts[s].text
				for w.lang == "js" && (p == "private" || p == "public" || p == "readonly" || p == "protected") && s+1 < a[1] {
					s++
					p = w.ts[s].text
				}
			}
			if w.lang == "python" && (p == "self" || p == "cls") {
				continue
			}
			f.params = append(f.params, p)
		}
	}
	if name != "" {
		w.byNam[name] = append(w.byNam[name], f)
	}
	if c, ok := w.classAt(at); ok && (name == "constructor" || w.lang == "python" && name == "__init__") && c.name != "" { // new Name(…) calls it
		f.class = c.name
		w.byNam[c.name] = append(w.byNam[c.name], f)
	}
	return f
}

var request = map[string]bool{"req": true, "request": true, "ctx": true, "context": true, "event": true, "c": true, "r": true, "_req": true}
var fieldSource = map[string]bool{"query": true, "body": true, "params": true, "headers": true, "cookies": true}

// renderOptions is what a request reaches in res.render("page", req.query).
const renderOptions = "the options of res.render()"

// fromAnyPage says whether the function at a token, with its body in [a, b), gets
// the messages that other pages send to this one, and never asks where they are from.
func (w *walker) fromAnyPage(at, a, b int) bool {
	if w.lang != "js" {
		return false
	}
	p := w.prevSig(at)
	if p >= 0 && w.ts[p].id("async") {
		p = w.prevSig(p)
	}
	switch {
	case p > 3 && w.ts[p].is(",") && w.ts[p-1].kind == lex.String && w.ts[p-1].text == "message" && w.ts[p-2].is("(") && w.ts[p-3].id("addEventListener"):
		if w.ts[p-4].is(".") && !w.ts[p-5].id("window") && !w.ts[p-5].id("globalThis") {
			return false // a worker, a port or a socket
		}
	case p > 2 && w.ts[p].is("=") && w.ts[p-1].id("onmessage") && w.ts[p-2].is(".") && w.ts[p-3].id("window"):
	default:
		return false
	}
	for i := a; i < b; i++ {
		if w.ts[i].id("origin") || w.ts[i].id("source") {
			return false
		}
	}
	return true
}

func (w *walker) body(f *fn, at, a, b int, expr bool, up *scope, depth int) {
	sc := &scope{vars: map[string]val{}, up: up, fn: f, owner: w.owner(at, f), inner: up.inner}
	f.a, f.b, f.owner, f.inner = a, b, sc.owner, up.inner
	if w.bodies == nil {
		w.bodies = map[int]int{}
	}
	w.bodies[a] = at
	sc.inner++
	if sc.owner == "" { // a function inside a method
		sc.owner = up.owner
	}
	defer func() { w.keep(sc.owner, sc.vars) }()
	if len(f.params) > 0 && w.fromAnyPage(at, a, b) { // window.addEventListener("message", e => …)
		x := val{from: []origin{{fn: -1, k: kXSS | kRedirect | kCode, steps: []finding.Step{{Line: w.ts[at].line, Note: "any page can send this message, and nothing looks at its origin"}}}}}
		if f.params[0] != "" {
			sc.vars[f.params[0]+".data"] = x
		} else {
			sc.vars["data"] = x
		}
	}
	if f.name != "" && w.serves[f.name] && len(f.params) > 1 && len(f.params[0]) > 1 && len(f.params[1]) > 1 && w.roles != nil {
		for i, role := range []string{"req", "res"} {
			if p := f.params[i]; p != "request" && p != "response" && w.roles[p] == "" {
				w.roles[p], w.dirty = role, true
			}
		}
	}
	if w.lang == "python" && up.route {
		sc.route, up.route = true, false
		f.route = true
	}
	sym := func(p int) val {
		return val{from: []origin{{fn: f.id, param: p, k: kAll | kWhole}}}
	}
	// find the parameter list again to read types and patterns
	open := at
	for open < a && !w.ts[open].is("(") {
		open++
	}
	if w.lang == "go" && at+1 < a && w.ts[at+1].is("(") {
		if m := w.mate(at+1, a); m+2 < a && w.ts[m+1].kind == lex.Ident && w.ts[m+2].is("(") {
			open = m + 2
		}
	}
	cb, hasCB := w.cb[at]
	if w.lang == "js" && w.ts[at].kind == lex.Ident && at+1 < a && w.ts[at+1].is("=>") {
		p := w.ts[at].text
		if way, opened := w.doorAt(at, a); hasCB {
			sc.vars[p] = cb
		} else if !opened || !w.enter(sc, way, 0, at) {
			sc.vars[p] = sym(0)
		}
	} else if open < a {
		list := w.args(open, a)
		idx := 0
		handler := len(list) > 1 && w.hasAny(list[1], "res", "reply", "response", "_res")
		way, opened := w.doorAt(at, a)
		for n, r := range list {
			s := w.skipDecorators(w.skipNL(r[0], r[1]), r[1])
			for s < r[1] && (w.ts[s].is("...") || w.ts[s].is("*") || w.ts[s].is("**")) {
				s++
			}
			if s >= r[1] {
				idx++
				continue
			}
			if w.ts[s].is("{") || w.ts[s].is("[") {
				for _, q := range w.args(s, r[1]) {
					names := w.idents(q)
					if len(names) == 0 {
						continue
					}
					key, local := names[0], names[len(names)-1]
					if len(names) > 1 && w.hasPunct(q, "=") {
						local = names[0]
					}
					if opened {
						if v, ok := way.through(n, w.ts[q[0]].line, local, key); ok {
							sc.vars[local] = v
							for _, x := range w.plainFields() {
								if way.key != "" {
									sc.vars[local+"."+x] = val{}
								}
							}
							continue
						}
					}
					switch {
					case n == 0 && handler && fieldSource[key]:
						sc.vars[local], _ = w.source([]string{"req", key}, w.ts[q[0]].line, false)
					case key == "params" || key == "searchParams":
					case hasCB && n == 0:
						sc.vars[local] = cb
					default:
						sc.vars[local] = sym(idx).named([]string{"options", key})
					}
				}
				idx++
				continue
			}
			if w.ts[s].kind != lex.Ident {
				idx++
				continue
			}
			p := w.ts[s].text
			for w.lang == "js" && (p == "private" || p == "public" || p == "readonly" || p == "protected") && s+1 < r[1] {
				s++
				p = w.ts[s].text
			}
			if w.lang == "python" && (p == "self" || p == "cls") {
				continue
			}
			typ := w.typeOf(list, n, s, r)
			if name, ok := w.decorated(r[0], r[1]); ok && !reSafeType.MatchString(typ) {
				sc.vars[p], _ = door{note: "from the request, by @" + name, all: true}.through(n, w.ts[s].line, p, "")
				idx++
				continue
			}
			if opened && !reSafeType.MatchString(typ) && w.enter(sc, way, n, s) {
				idx++
				continue
			}
			switch {
			case hasCB && n == 0:
				sc.vars[p] = cb
			case reSafeType.MatchString(typ):
				sc.vars[p] = val{}
			case w.lang == "go" && (strings.Contains(typ, "http.") || strings.Contains(typ, ".Context") || typ == "error"):
				// the request itself, or nothing a user controls
			case w.lang == "python" && w.ts[s-1].is("**") && w.hasAny([2]int{open, a}, "request") && w.has(django): // def get(self, request, **kwargs)
				sc.vars[p] = val{from: []origin{{fn: -1, k: kAll &^ (kOwn | kPath), noObj: true, small: true, steps: []finding.Step{{Line: w.ts[s].line, Note: "user input enters here: " + p + " (from the address)"}}}}}
			case sc.route:
				in := val{from: []origin{{fn: -1, k: kAll, str: typ == "str", noObj: true, steps: []finding.Step{{Line: w.ts[s].line, Note: "user input enters here: " + p + " (from the route)"}}}}}
				if strings.Contains(typ, "UploadFile") {
					sc.vars[p], sc.vars[p+".filename"] = val{}, in
				} else if reNotInput.MatchString(typ) || w.hasAny(r, "Depends", "Security") {
					sc.vars[p] = val{}
				} else {
					sc.vars[p] = in
				}
			default:
				sc.vars[p] = sym(idx)
				if s > r[0] && w.ts[s-1].kind == lex.Ident { // constructor(private name: string)
					sc.vars["this."+p] = sym(idx)
				}
			}
			idx++
		}
	}
	if expr {
		w.returns(a, b, sc, 0)
	}
	w.walk(a, b, sc, min(depth+1, maxNest))
}

var reSafeType = regexp.MustCompile(`^\*?(int|int8|int16|int32|int64|uint|uint8|uint16|uint32|uint64|float|float32|float64|bool|boolean|number|bigint|Date|date|datetime|time\.\w+|UUID|uuid\.UUID|Decimal)(\|None|\|undefined|\|null)?$`)
var reNotInput = regexp.MustCompile(`^(Request|Response|Session|AsyncSession|BackgroundTasks|WebSocket|Connection|Settings|UploadFile|fastapi\.\w+)$`)

func (w *walker) typeOf(list [][2]int, n, s int, r [2]int) string {
	var b strings.Builder
	a := s + 1
	if w.lang == "go" {
		if w.skipNL(a, r[1]) >= r[1] { // a, b string: the type comes later
			for k := n + 1; k < len(list); k++ {
				q := w.skipNL(list[k][0], list[k][1])
				if w.skipNL(q+1, list[k][1]) < list[k][1] {
					a, r = q+1, list[k]
					break
				}
			}
		}
	} else {
		if a < r[1] && w.ts[a].is("?") {
			a++
		}
		if a >= r[1] || !w.ts[a].is(":") {
			return ""
		}
		a++
	}
	for ; a < r[1] && b.Len() < 60; a++ {
		if w.ts[a].is("=") {
			break
		}
		if w.ts[a].kind != lex.Newline {
			b.WriteString(w.ts[a].text)
		}
	}
	return b.String()
}

func (w *walker) idents(r [2]int) (out []string) {
	for i := r[0]; i < r[1] && len(out) < 8; i++ {
		if w.ts[i].kind == lex.Ident {
			out = append(out, w.ts[i].text)
		}
	}
	return
}

func (w *walker) hasPunct(r [2]int, s string) bool {
	for i := r[0]; i < r[1]; i++ {
		if w.ts[i].is(s) {
			return true
		}
	}
	return false
}

func (w *walker) hasAny(r [2]int, names ...string) bool {
	for i := r[0]; i < r[1]; i++ {
		w.tick()
		for _, n := range names {
			if w.ts[i].id(n) {
				return true
			}
		}
	}
	return false
}

func (w *walker) returns(a, b int, sc *scope, depth int) {
	if a >= b || sc.fn == nil {
		return
	}
	v := w.eval(a, b, sc, 0)
	if sc.route && v.html {
		w.hit(v, kXSS, w.ts[a], "the page this route returns", sc)
	}
	f := sc.fn
	old := f.ret
	f.ret = join(old, v)
	if len(old.from) == 0 {
		f.ret.host, f.ret.slash = v.host, v.slash
	}
	same := len(old.from) == len(f.ret.from) && old.sql == f.ret.sql && old.html == f.ret.html
	for i := range old.from {
		same = same && old.from[i].k == f.ret.from[i].k
	}
	if !same {
		w.dirty = true
	}
}

// ---- assignments ----

func (w *walker) destructure(i, end int, sc *scope, depth int, pend *[]later) int {
	m := w.mate(i, end)
	e := w.skipNL(m+1, end)
	if e < end && w.ts[e].is(":") {
		for ; e < end && !w.ts[e].is("=") && !w.ts[e].is(";"); e++ {
			if w.ts[e].is("{") || w.ts[e].is("(") {
				e = w.mate(e, end)
			}
		}
	}
	if e >= end || !w.ts[e].is("=") {
		return 0
	}
	a := e + 1
	b := w.exprEnd(a, end, true)
	rv := w.eval(a, b, sc, 0)
	base, simple := "", false
	s := w.skipNL(a, b)
	if s < b && !w.ts[s].id("await") {
		base, simple = w.plain(s, b)
	}
	*pend = append(*pend, later{b, func() { w.unpack(i, m, base, simple, rv, sc, 0) }})
	return a
}

func (w *walker) unpack(i, m int, base string, simple bool, rv val, sc *scope, depth int) {
	if depth > 10 {
		return
	}
	for _, r := range w.args(i, m+1) {
		s := w.skipNL(r[0], r[1])
		rest := s < r[1] && w.ts[s].is("...")
		if rest {
			s++
		}
		if s >= r[1] || w.ts[s].kind != lex.Ident && w.ts[s].kind != lex.String {
			continue
		}
		key, local := w.ts[s].text, w.ts[s].text
		v := rv
		if simple && !rest && w.ts[i].is("{") {
			v = w.name(append(strings.Split(base, "."), key), w.ts[s], sc)
		}
		if s+1 < r[1] && w.ts[s+1].is(":") {
			n := w.skipNL(s+2, r[1])
			if n < r[1] && (w.ts[n].is("{") || w.ts[n].is("[")) {
				w.unpack(n, w.mate(n, r[1]), base+"."+key, simple, v, sc, depth+1)
				continue
			}
			if n < r[1] {
				local = w.ts[n].text
			}
		}
		sc.set(local, v.step(w.ts[s].line, "stored in "+local), true)
	}
}

func (w *walker) assign(i, end int, sc *scope, depth int, declare bool, pend *[]later) int {
	if w.lang != "js" && !w.atStart(i) && !declare {
		switch {
		case w.lang == "go" && (w.ts[i-1].id("if") || w.ts[i-1].id("switch") || w.ts[i-1].id("for")): // if s := …; s != "" {
		case w.lang == "python" && i+1 < end && w.ts[i+1].is(":="): // if (s := …):
		default:
			return 0
		}
	}
	start := i
	type target struct {
		parts []string
		line  int
	}
	var left []target
	for {
		if w.ts[i].kind != lex.Ident {
			return 0
		}
		p, nx := w.chain(i, end)
		if !declare {
			p = w.real(p)
		}
		left = append(left, target{p, w.ts[i].line})
		i = nx
		if w.lang != "js" && i < end && w.ts[i].is(",") {
			i = w.skipNL(i+1, end)
			if i >= end {
				return 0
			}
			continue
		}
		break
	}
	if i < end && w.ts[i].is("[") { // m[k] = v
		i = w.mate(i, end) + 1
	}
	if i < end && (w.ts[i].is(":") && (declare || w.lang == "python") || declare && w.lang == "go" && w.ts[i].kind == lex.Ident) {
		for ; i < end; i++ {
			w.tick()
			t := w.ts[i]
			if t.is("=") {
				break
			}
			if t.kind == lex.Newline || t.is(";") || t.is(",") || t.is(")") {
				return 0
			}
			if t.is("{") || t.is("(") || t.is("[") {
				i = w.mate(i, end)
			}
		}
	}
	if i >= end || w.ts[i].kind != lex.Punct {
		return 0
	}
	op := w.ts[i].text
	switch op {
	case "=", ":=", "+=", "||=", "??=", "&&=":
	default:
		return 0
	}
	a := i + 1
	b := w.exprEnd(a, end, w.lang == "js")
	if len(left) > 1 {
		if rs := w.args2(a, b); len(rs) == len(left) {
			var vs []val
			for _, r := range rs {
				vs = append(vs, w.eval(r[0], r[1], sc, 0))
			}
			*pend = append(*pend, later{b, func() {
				for k, l := range left {
					sc.set(dotted(l.parts), vs[k].step(l.line, "stored in "+dotted(l.parts)), op == ":=")
				}
			}})
			return a
		}
		v := w.eval(a, b, sc, 0)
		*pend = append(*pend, later{b, func() {
			for _, l := range left {
				if n := dotted(l.parts); n != "err" && n != "ok" && n != "_" {
					sc.set(n, v.step(l.line, "stored in "+n), op == ":=")
				}
			}
		}})
		return a
	}
	name, line := dotted(left[0].parts), left[0].line
	var fields map[string]val
	var v val
	if s := w.skipNL(a, b); s < b && w.ts[s].is("{") && w.mate(s, end)+1 >= w.skipNLback(b) {
		fields = map[string]val{}
		v = w.object(s, b, sc, 0, fields)
	} else {
		v = w.eval(a, b, sc, 0)
	}
	if op != "=" && op != ":=" {
		old := w.name(left[0].parts, w.ts[start], sc)
		if t := w.skipNL(a, b); old.bad(kOwn) {
			if t < b && w.ts[t].kind == lex.String && strings.HasPrefix(w.ts[t].text, "/") {
				old.turn = true
			}
			v = v.without(kOwn)
		}
		h, s := old.host, old.slash
		if old.host || len(old.from) == 0 && old.slash {
			v = v.without(kSSRF | kRedirect)
		}
		v = join(old, v)
		v.host, v.slash = h, s
		if v.text && op == "+=" {
			v = v.inside()
		}
	}
	if len(left[0].parts) > 1 || name == "location" {
		last := left[0].parts[len(left[0].parts)-1]
		k := kind(0)
		switch {
		case w.sp.assign == nil || w.lang == "python" && !slices.Contains(left[0].parts, "headers"):
		case strings.HasSuffix(name, "location.href"):
			k = kRedirect
		case last == "location" && w.lang == "js":
			if len(left[0].parts) == 1 && !declare || reWindow.MatchString(name) {
				k = kRedirect
			}
		default:
			k = w.sp.assign[last]
		}
		if k != 0 && (k != kOrigin || w.has(withCookies)) {
			w.hit(v, k, w.ts[start], name, sc)
		}
	}
	*pend = append(*pend, later{b, func() {
		sc.set(name, v.step(line, "stored in "+name), declare || op == ":=")
		for f, x := range fields {
			sc.set(name+"."+f, x.step(line, "stored in "+name+"."+f), declare || op == ":=")
		}
	}})
	return a
}

var reWindow = regexp.MustCompile(`^(window|document|top|self|parent|globalThis)\.location$`)

// args2 splits a bare list a, b, c.
func (w *walker) args2(a, b int) [][2]int { return w.splitAt(a, b, ",") }

// ---- calls ----

// reOwnSite matches a pattern that wants one slash at the start, and not two.
var reOwnSite = regexp.MustCompile(`^/\^\\/(?:\(\?!|\[\^)[^)\]]*(?:/|\\\\)`)

var iterators = map[string]bool{"map": true, "forEach": true, "filter": true, "flatMap": true, "find": true, "some": true, "every": true, "then": true, "reduce": true}

// Functions that take a list first and then what to do with each thing in it.
var overLists = map[string]bool{"each": true, "eachSeries": true, "eachLimit": true, "eachOf": true, "mapSeries": true, "mapLimit": true, "forEach": true, "forEachSeries": true, "forEachLimit": true, "map": true, "reduce": true}
var goFill = map[string]bool{"Decode": true, "Unmarshal": true, "BindJSON": true, "ShouldBindJSON": true, "ShouldBind": true, "Bind": true, "BodyParser": true, "ShouldBindQuery": true, "BindQuery": true, "QueryParser": true, "BindUri": true, "ShouldBindUri": true}
var webGo = `gin-gonic|labstack/echo|gofiber|go-chi`

// narrow applies what has to be true for the call at i to run at all: in
// x.length < 100 && re.test(x), the pattern only sees short text. It returns
// true when it opened a layer of sc, which the caller has to shut.
func (w *walker) narrow(i int, sc *scope) bool {
	p := w.prevSig(i)
	if p > 0 && w.ts[p].is(".") && w.ts[p-1].kind == lex.Regex { // /re/.test(x)
		p = w.prevSig(p - 1)
	}
	for p >= 0 && (w.ts[p].is("!") || w.lang == "python" && w.ts[p].id("not")) {
		p = w.prevSig(p)
	}
	op := func(k int) string {
		switch t := w.ts[k]; {
		case t.is("&&"), t.is("||"):
			return t.text
		case w.lang == "python" && t.id("and"):
			return "&&"
		case w.lang == "python" && t.id("or"):
			return "||"
		}
		return ""
	}
	if p < 0 || op(p) == "" && !(w.lang == "js" && w.ts[p].is("?")) {
		return false
	}
	var gs []guard
	if w.ts[p].is("?") { // ok(x) ? use(x) : …
		k := p - 1
		for n := 0; k >= 0 && n < 400; k, n = k-1, n+1 {
			w.tick()
			t := w.ts[k]
			if t.mate >= 0 && t.mate < k && (t.is(")") || t.is("]") || t.is("}")) {
				k = t.mate
			} else if t.kind == lex.Punct && strings.Contains(" ( [ { ; , = => ? : ", " "+t.text+" ") || t.id("return") || t.id("await") || t.kind == lex.Newline {
				break
			}
		}
		gs, _, _ = w.guards(k+1, p)
		return w.cleared(gs, sc)
	}
	end, by, dark := p, op(p), false // dark: only the whole of a && b is known to be false, not which one
	for k, n := p-1, 0; n < 400; k, n = k-1, n+1 {
		w.tick()
		stop, o := k < 0, ""
		if !stop {
			t := w.ts[k]
			if t.mate >= 0 && t.mate < k && (t.is(")") || t.is("]") || t.is("}")) {
				k = t.mate
				continue
			}
			o = op(k)
			stop = t.kind == lex.Punct && strings.Contains(" ( [ { ; , = => ? : ", " "+t.text+" ") || t.id("return") || t.id("if") || t.id("elif") || t.id("while") || t.id("await")
		}
		if !stop && o == "" {
			continue
		}
		if by == "||" {
			dark = o == "&&"
		}
		if !dark {
			if g, ok := w.atom(k+1, end); ok && g.good == (by == "&&") {
				gs = append(gs, g)
			}
		}
		if stop {
			break
		}
		end, by = k, o
	}
	return w.cleared(gs, sc)
}

// cleared opens a layer of sc in which the guards hold.
func (w *walker) cleared(gs []guard, sc *scope) bool {
	if len(gs) == 0 {
		return false
	}
	sc.open()
	for _, g := range gs {
		if v, ok := w.checked(g.name, sc); ok {
			sc.set(g.name, v.without(g.k), false)
		}
	}
	return true
}

// checked is what is known of a name that a condition looks at. It may be a
// property of something: body.next, where body is what came in.
func (w *walker) checked(name string, sc *scope) (val, bool) {
	if v, ok := sc.find(name); ok {
		return v, true
	}
	if v, ok := w.sourceNamed(name); ok {
		return v, true
	}
	v := w.was(name, sc)
	return v, len(v.from) > 0
}

// calls handles a dotted name and every call hanging off it, and returns where to go on.
func (w *walker) calls(i, end int, sc *scope, depth int, member bool) int {
	start := i
	parts, n := w.chain(i, end)
	if member {
		parts = append([]string{"()"}, parts...)
	} else {
		parts = w.real(parts)
	}
	for {
		o := n
		if w.lang != "go" {
			o = w.skipNL(n, end)
		}
		if o >= end || !w.ts[o].is("(") || o != n && w.lang == "js" {
			return max(n, start+1)
		}
		m := w.mate(o, end)
		if w.ts[o].tpl {
			w.walk(o+1, m, sc, min(depth+1, maxNest))
		} else {
			narrowed := w.narrow(start, sc)
			w.sinks(parts, o, end, sc)
			w.slow(parts, start, n, o, end, sc)
			w.headers(parts, o, end, sc)
			w.jquery(parts, o, end, sc)
			w.crashes(parts, o, end, sc)
			if narrowed {
				sc.shut()
			}
			meth := parts[len(parts)-1]
			args := w.args(o, end)
			if len(parts) > 1 && iterators[meth] && len(args) > 0 && n-2 > start {
				if v := w.eval(start, n-2, sc, 0); len(v.from) > 0 {
					s := w.skipNL(args[0][0], args[0][1])
					if s < args[0][1] && w.ts[s].id("async") {
						s++
					}
					w.cb[s] = v
					if f := w.named(args[0]); f != nil { // files.forEach(remove)
						w.into(f, func(p int) (val, bool) { return v, p == 0 }, w.ts[o].line, w.ts[o-1], sc)
					}
				}
			}
			if w.lang == "js" && overLists[meth] && len(args) > 1 { // async.eachSeries(files, (file, next) => …)
				if v := w.eval(args[0][0], args[0][1], sc, 0); len(v.from) > 0 {
					s := w.skipNL(args[len(args)-1][0], args[len(args)-1][1])
					if s < args[1][1] && w.ts[args[1][0]].kind == lex.Ident || len(args) > 2 {
						for _, r := range args[1:] {
							if k := w.skipNL(r[0], r[1]); k < r[1] && w.byPos[k] != nil {
								s = k
								break
							}
						}
					}
					if s < end && w.ts[s].id("async") {
						s++
					}
					w.cb[s] = v
				}
			}
			if w.lang == "go" && goFill[meth] && len(args) > 0 {
				w.fill(parts, start, n, args, sc)
			}
			if grows[meth] && len(args) > 0 && !member && n-2 > start {
				w.grow(start, n-2, args, sc)
			}
			if depth >= maxNest {
				return o + 1
			}
			w.walk(o+1, m, sc, depth+1)
		}
		parts[len(parts)-1] += "()"
		n = min(m+1, end)
		j := n
		if w.lang != "go" {
			j = w.skipNL(n, end)
		}
		if j+1 < end && (w.ts[j].is(".") || w.ts[j].is("?.")) {
			if k := w.skipNL(j+1, end); k < end && w.ts[k].kind == lex.Ident {
				var more []string
				more, n = w.chain(k, end)
				parts = append(short(parts), more...)
				if !member {
					parts = w.real(parts)
				}
				if j2 := n; j2 < end && w.ts[j2].is("=") && w.sp.assign != nil { // $(x)[0].innerHTML = y
					if kd := w.sp.assign[parts[len(parts)-1]]; kd == kXSS {
						w.hit(w.eval(j2+1, w.exprEnd(j2+1, end, true), sc, 0), kd, w.ts[k], parts[len(parts)-1], sc)
					}
				}
				continue
			}
		}
		return n
	}
}

var grows = map[string]bool{"WriteString": true, "push": true, "unshift": true, "append": true, "extend": true, "insert": true, "add": true}

// grow handles list.push(x): the list now holds what x is.
func (w *walker) grow(a, b int, args [][2]int, sc *scope) {
	name, ok := w.plain(a, b)
	if !ok || strings.Contains(name, "(") {
		return
	}
	var v val
	for _, r := range args {
		v = join(v, w.eval(w.kwarg(r), r[1], sc, 0))
	}
	if len(v.from) == 0 && !v.html && !v.sql {
		return
	}
	parts := strings.Split(name, ".")
	old := w.name(parts, w.ts[a], sc)
	sc.set(name, join(old, val{from: v.step(w.ts[a].line, "added to "+name).from, html: v.html, sql: v.sql}), false)
}

// fill handles Go calls that write user input into &x.
func (w *walker) fill(parts []string, start, n int, args [][2]int, sc *scope) {
	a := args[len(args)-1]
	s := w.skipNL(a[0], a[1])
	if s < a[1] && w.ts[s].is("&") {
		s++
	}
	name, ok := w.plain(s, a[1])
	if !ok {
		return
	}
	var v val
	switch meth := parts[len(parts)-1]; meth {
	case "Decode":
		v = w.eval(start, n-2, sc, 0)
	case "Unmarshal":
		v = w.eval(args[0][0], args[0][1], sc, 0)
	default:
		if (parts[0] == "c" || parts[0] == "ctx") && w.has(webGo) {
			v = val{from: []origin{{fn: -1, k: kAll, steps: []finding.Step{{Line: w.ts[start].line, Note: "user input enters here: " + dotted(parts) + "()"}}}}}
		}
	}
	if len(v.from) > 0 {
		sc.set(name, v.step(w.ts[start].line, "read into "+name), false)
	}
}

var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "/bin/sh": true, "/bin/bash": true, "/usr/bin/env": true, "cmd": true, "cmd.exe": true, "powershell": true, "pwsh": true, "powershell.exe": true}

func (w *walker) shellOn(open, end int) bool {
	m := w.mate(open, end)
	for i := open + 1; i < m; i++ {
		w.tick()
		if w.ts[i].kind == lex.String && shells[w.ts[i].text] {
			return true
		}
		if w.ts[i].id("shell") && i+2 < m && (w.ts[i+1].is(":") || w.ts[i+1].is("=")) && (w.ts[i+2].id("true") || w.ts[i+2].id("True")) {
			return true
		}
	}
	return false
}

func (w *walker) sinks(parts []string, open, end int, sc *scope) {
	name := dotted(parts)
	meth := parts[len(parts)-1]
	line := w.ts[open].line
	at := w.ts[open-1]
	args := w.args(open, end)
	if w.lang == "python" && pathOps[meth] && len(parts) > 1 { // (Path("files") / name).read_text()
		if v := w.receiver(open, sc); v.bad(kPath) {
			w.hit(v, kPath, at, meth+"()", sc)
		}
	}
	if len(args) == 0 {
		return
	}
	if w.lang == "python" {
		w.savesAll(parts, args, at, sc)
	}
	ids := w.sp.sinkIndex[name]
	if len(parts) > 1 {
		ids = append(ids[:len(ids):len(ids)], w.sp.sinkIndex["*."+meth]...)
	}
	if len(parts) > 2 { // *.client.Get
		ids = append(ids, w.sp.sinkIndex["*."+parts[len(parts)-2]+"."+meth]...)
	}
	if len(parts) == 1 && len(ids) == 0 && (w.isFetch(name) && w.known(parts) == nil || name == "request" && w.fromPackage(open-1, "request")) {
		ids = w.sp.sinkIndex["fetch"]
	}
	for _, id := range ids {
		s := w.sp.sinks[id]
		if !w.has(s.needs) {
			continue
		}
		recv := ""
		if len(parts) > 1 {
			recv = strings.TrimSuffix(parts[len(parts)-2], "()")
		}
		if s.mode == 'b' && !w.eval(w.kwarg(args[0]), args[0][1], sc, 0).html {
			continue
		}
		shell := s.mode == 's'
		if shell && !w.shellOn(open, end) {
			continue
		}
		if s.mode == 'i' {
			if k := w.skipNL(args[0][0], args[0][1]); k >= args[0][1] || !strings.EqualFold(w.ts[k].text, "insertHTML") {
				continue
			}
		}
		if s.mode == 'r' && len(args) > 1 && w.hasAny([2]int{args[1][0], w.mate(open, end)}, "root") {
			continue
		}
		if s.mode == 'm' && (recv == "" || !(recv[0] >= 'A' && recv[0] <= 'Z' || strings.Contains(name, "collection")) || w.hasAny(args[0], "where", "$where")) {
			continue
		}
		if s.kind == kWhole && w.has(`(?i)validat|celebrate|schema\b|sanitize`) {
			continue // the body may well have been checked on the way here
		}
		if s.mode == 'W' && !(recv != "" && recv[0] >= 'A' && recv[0] <= 'Z' || strings.Contains(name, "collection")) {
			continue
		}
		if s.mode == 'c' && !w.hasAny(args[0], "ctx", "context", "Context", "Background", "TODO") {
			continue
		}
		if s.mode == 'w' && !w.hasAny(args[0], "w", "rw", "writer", "Writer") {
			continue
		}
		seen := map[int]bool{}
		for _, k := range s.args {
			if k == last {
				k = len(args) - 1
			}
			if k >= len(args) || seen[k] {
				continue
			}
			seen[k] = true
			a := args[k]
			from := w.skipNL(w.kwarg(a), a[1])
			if s.mode == 'q' && w.lang == "js" && from < a[1] && w.ts[from].is("{") {
				fields := map[string]val{}
				w.object(from, a[1], sc, 0, fields)
				for _, f := range []string{"text", "sql", "query"} {
					if v, ok := fields[f]; ok {
						w.hit(v, kSQL, at, name+"()", sc)
					}
				}
				continue
			}
			v := w.eval(from, a[1], sc, 0)
			if shell { // one word of the command
				v = v.inside()
			}
			if s.mode == 'P' { // prisma.user.create({ data: body })
				fields := map[string]val{}
				if from < a[1] && w.ts[from].is("{") {
					w.object(from, a[1], sc, 0, fields)
				}
				v = join(join(fields["data"], fields["create"]), fields["update"])
			}
			if s.mode == 'W' && from < a[1] && w.ts[from].is("{") { // { $set: body }
				fields := map[string]val{}
				w.object(from, a[1], sc, 0, fields)
				v = join(v, join(fields["$set"], fields["$setOnInsert"]))
			}
			if s.mode == 'o' {
				fields := map[string]val{}
				if from < a[1] && w.ts[from].is("{") {
					w.object(from, a[1], sc, 0, fields)
				}
				v = fields["path"]
			}
			if (s.kind == kSSRF) && w.lang == "js" && from < a[1] && w.ts[from].is("{") {
				fields := map[string]val{}
				w.object(from, a[1], sc, 0, fields)
				v = join(fields["url"], fields["uri"])
				for _, f := range []string{"host", "hostname", "baseURL"} {
					if x, ok := fields[f]; ok && !x.text {
						v = join(v, x)
					}
				}
			}
			if !v.bad(s.kind) {
				continue
			}
			switch s.mode {
			case 'q', 'c':
				if !v.sql && !reDB.MatchString(recv) {
					continue
				}
			case 'h':
				if !v.html && !(w.lang == "js" && allStr(v) && !w.has(`text/plain|\.type\(`)) && !(name == "HttpResponse" && len(args) == 1) {
					continue
				}
			case 'H', 'w':
				if !v.html && !w.anyHTML(args, sc) {
					continue
				}
			case 'm', 'O':
				v = objects(v)
			case 't':
				if !v.text { // a function
					continue
				}
			case 'l':
				w.lookedUp(v, at, name)
				continue
			case 'v':
				v = objects(v)
				whole := v.from[:0:0]
				for _, o := range v.from { // the names are fixed in { q: req.query.q }, but not in { ...req.body }
					if !o.field {
						whole = append(whole, o)
					}
				}
				if v.from = whole; v.text || allStr(v) {
					continue
				}
				w.hit(v, s.kind, at, renderOptions, sc)
				continue
			}
			if l := w.enters(from, a[1], s.kind, sc); l > 0 && l != at.line {
				note := "put into the text here"
				if w.ts[from].is("{") || w.ts[from].is("[") {
					note = "handed over here"
				}
				v = v.step(l, note)
			}
			w.hit(v, s.kind, at, name+"()", sc)
		}
	}
	if w.lang == "js" && len(parts) > 1 && (meth == "match" || meth == "search" || meth == "matchAll") { // text.search("^" + x) makes a pattern of it
		if v := w.eval(args[0][0], args[0][1], sc, 0); v.re && v.bad(kRegexp) {
			w.hit(v, kRegexp, at, meth+"()", sc)
		}
	}
	if f := w.known(parts); f != nil {
		w.into(f, func(p int) (val, bool) {
			a, ok := w.argFor(f, p, args)
			if !ok {
				return val{}, false
			}
			return w.eval(w.kwarg(a), a[1], sc, 0), true
		}, line, at, sc)
	}
}

// enters finds the line where a value that can do harm goes into an argument
// that is written over more than one line.
func (w *walker) enters(a, b int, k kind, sc *scope) int {
	if a >= b || w.ts[a].line == w.ts[b-1].line && w.ts[a].line == w.ts[max(a-1, 0)].line {
		return 0
	}
	for i := a; i < b && i < a+60; i++ {
		if w.ts[i].kind != lex.Ident || i > a && w.ts[i-1].is(".") || i+1 < b && w.ts[i+1].is(":") {
			continue
		}
		if v, _ := w.primary(i, b, sc, 1); v.bad(k) {
			return w.ts[i].line
		}
	}
	return 0
}

// lookedUp remembers that a path from outside is looked up. That alone says only
// whether a file is there, but what comes next may be out of sight.
func (w *walker) lookedUp(v val, at tok, name string) {
	for _, o := range v.from {
		if o.fn < 0 && !o.zip && o.k&kPath != 0 {
			if w.looks == nil {
				w.looks = map[int]look{}
			}
			w.looks[at.line] = look{o, at, name}
		}
	}
}

type look struct {
	o    origin
	at   tok
	name string
}

// lookups reports the paths that were looked up, where nothing else is said
// about the same input.
func (w *walker) lookups() {
	said := map[int]bool{} // lines where the input of a finding came in
	for _, k := range w.order {
		if f := w.hits[k]; f.RuleID == "T205" && len(f.Trace) > 0 {
			said[f.Trace[0].Line] = true
		}
	}
	lines := make([]int, 0, len(w.looks))
	for l := range w.looks {
		lines = append(lines, l)
	}
	sort.Ints(lines)
	for _, l := range lines {
		x := w.looks[l]
		if len(x.o.steps) == 0 || said[x.o.steps[0].Line] {
			continue
		}
		said[x.o.steps[0].Line] = true
		r := rules[kPath]
		r.sev = finding.Medium
		r.msg = "A user controls part of a path that is looked up here, so \"../\" tells them which files there are outside the folder. What happens to the file after that could not be followed."
		w.report(r, x.at, append(x.o.steps[:len(x.o.steps):len(x.o.steps)], reaches(x.name+"()", x.at.line)))
	}
}

// savesAll recognises the ways to put all fields of a request into a record in
// Python: User(**request.json), objects.create(**data), and setattr(user, key, …)
// with a key that somebody else chose.
func (w *walker) savesAll(parts []string, args [][2]int, at tok, sc *scope) {
	meth, name := parts[len(parts)-1], dotted(parts)
	set := name == "setattr" && len(args) == 3
	saves := strings.Contains(name, "objects") && (meth == "create" || meth == "update" || meth == "get_or_create" || meth == "update_or_create" || meth == "create_user")
	model := !set && !saves && meth != "" && meth[0] >= 'A' && meth[0] <= 'Z'
	if !set && !saves && !model || w.has(`(?i)pydantic|marshmallow|serializer|schema\b|validat|wtforms|sanitize|dataclass`) || model && !w.has(`\bsession\.add\(|\.save\(\)|\.objects\b`) {
		return
	}
	if set {
		v := w.eval(args[1][0], args[1][1], sc, 0)
		if v.bad(kCode) {
			v.from = append([]origin(nil), v.from...)
			for i := range v.from {
				v.from[i].k |= kWhole
			}
			w.hit(v, kWhole, at, "setattr(), which sets whatever field it is told to", sc)
		}
		return
	}
	for _, a := range args {
		if s := w.skipNL(a[0], a[1]); s < a[1] && w.ts[s].is("**") {
			w.hit(w.eval(s+1, a[1], sc, 0), kWhole, at, name+"()", sc)
		}
	}
}

// pathOps are the methods of a pathlib.Path that open or remove what it points to.
var pathOps = map[string]bool{"read_text": true, "read_bytes": true, "write_text": true, "write_bytes": true, "unlink": true, "rmdir": true, "iterdir": true, "open": true, "touch": true}

// Words of Python that can stand in front of a bracket without being called.
var pyWords = map[string]bool{"with": true, "return": true, "in": true, "and": true, "or": true, "not": true, "await": true, "if": true, "elif": true, "while": true, "yield": true, "else": true, "is": true, "assert": true, "for": true}

// receiver is the x of x.name(…), for the "(" of the call.
func (w *walker) receiver(open int, sc *scope) val {
	if open < 3 || !w.ts[open-2].is(".") {
		return val{}
	}
	i := open - 3
	for i > 0 {
		if m := w.ts[i].mate; m >= 0 && m < i {
			i = m
			if p := w.ts[max(i-1, 0)]; p.kind != lex.Ident || pyWords[p.text] {
				break
			}
			i--
			continue
		}
		if i < 2 || !w.ts[i-1].is(".") {
			break
		}
		i -= 2
	}
	return w.eval(i, open-2, sc, 0)
}

// fromPackage says whether the name at a token stands for a package that goes by name.
func (w *walker) fromPackage(i int, name string) bool {
	return w.asIs[name] && w.ts[i].id(name) || w.mods[w.ts[i].text] == name
}

// named finds the function of this file that a plain name stands for.
func (w *walker) named(r [2]int) *fn {
	if n, ok := w.plain(r[0], r[1]); ok {
		if fs := w.byNam[strings.TrimPrefix(n, "this.")]; len(fs) == 1 {
			return fs[0]
		}
	}
	return nil
}

// into follows the arguments of a call at a line into f, to what f does with them.
func (w *walker) into(f *fn, arg func(param int) (val, bool), line int, at tok, sc *scope) {
	for _, s := range f.sinks {
		v, ok := arg(s.param)
		if !ok || !v.bad(s.k) {
			continue
		}
		if s.k == kSlow {
			where := tok{line: s.line, col: s.col}
			if f.path != "" {
				where = at
			}
			w.slowHit(v.step(line, "passed to "+f.name+"()"), s.why, s.hard, where, s.what)
			continue
		}
		v = v.step(line, "passed to "+f.name+"()")
		if s.part {
			v = v.inside()
		}
		for i := range v.from {
			for _, st := range in(f.path, s.steps) {
				if len(v.from[i].steps) < maxSteps {
					v.from[i].steps = append(v.from[i].steps[:len(v.from[i].steps):len(v.from[i].steps)], st)
				}
			}
		}
		if f.path == "" {
			w.hit(v, s.k, tok{line: s.line, col: s.col}, s.what, sc)
			continue
		}
		// The damage is in another file. Report it here, where the input is handed over.
		what := s.what
		if !strings.Contains(what, " in ") {
			what += " in " + f.path + ":" + itoa(s.line)
		}
		w.hit(v, s.k, at, what, sc)
	}
}

func (w *walker) anyHTML(args [][2]int, sc *scope) bool {
	for _, a := range args {
		if w.eval(w.kwarg(a), a[1], sc, 0).html {
			return true
		}
	}
	return false
}

func allStr(v val) bool {
	for _, o := range v.from {
		if !o.str {
			return false
		}
	}
	return len(v.from) > 0
}

// objects keeps the origins that can arrive as an object rather than text.
func objects(v val) val {
	out := v
	out.from = nil
	for _, o := range v.from {
		if !o.noObj {
			out.from = append(out.from, o)
		}
	}
	return out
}
