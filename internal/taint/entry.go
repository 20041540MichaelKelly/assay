package taint

import (
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

// Entry is a place where a request comes in: a route, an API handler, a server
// action.
type Entry struct {
	Kind   string // which framework writes it like this
	What   string // "POST /api/users"
	Line   int
	Col    int
	Calls  []Call // what it calls, its middleware and wrappers first
	Asks   bool   // it turns people away itself
	Open   bool   // its name says that it is for everybody
	Hidden bool   // its code is somewhere this cannot see

	asked int // the line where it turns people away itself, or 0
}

// Call is one name that an entry uses.
type Call struct {
	Name  string
	Line  int
	Front bool // it stands in front of the handler, as middleware or a decorator
	wide  bool // it stands in front of all of them, as app.use(…) does
	whole bool // it is handed the whole request, so it may do the asking
}

var (
	reRouter   = regexp.MustCompile(`(?i)^(app|api|server|fastify|route|\w*router|\w*routes)$`)
	reNextAPI  = regexp.MustCompile(`(?:^|/)pages/api/.*\.(?:ts|js|tsx|jsx|mjs)$`)
	reNextApp  = regexp.MustCompile(`(?:^|/)app/(?:.*/)?route\.(?:ts|js|tsx|jsx|mjs)$`)
	reSvelte   = regexp.MustCompile(`(?:^|/)\+(?:page\.)?server\.(?:ts|js)$`)
	reDjango   = regexp.MustCompile(`(?:^|/)views(?:/[^/]+|_\w+)?\.py$`)
	reProc     = regexp.MustCompile(`(?i)procedure$|^\w*action(client)?$`)
	reOpenProc = regexp.MustCompile(`(?i)public|anon|unauth|open`)
	// asks: words that a check answers with
	reTurnedAway = regexp.MustCompile(`(?i)^(?:http_?)?(?:40[13]_?)?(?:un_?authori[sz]ed|forbidden|un_?authenticated|not_?authori[sz]ed|not_?authenticated|access_?denied|permission_?denied|not_?logged_?in|status_?unauthorized|status_?forbidden)(?:_?(?:error|exception|response|access|request))?\W*$`)
	reLoginPage  = regexp.MustCompile(`(?i)/(?:log-?in|sign-?in|auth)\b`)
)

var verbs = map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "all": true}

// entries finds the places in a file where requests come in.
func (w *walker) entries() []Entry {
	var out []Entry
	switch w.lang {
	case "js":
		out = w.jsEntries()
	case "python":
		out = w.pyEntries()
	case "go":
		out = w.goEntries()
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

// look adds what the range [a, b) calls to e, and notes whether it turns people away.
func (w *walker) look(e *Entry, a, b int) { w.collect(e, a, b, false) }

// collect also adds names that are only passed along, when bare is set.
func (w *walker) collect(e *Entry, a, b int, bare bool) {
	for i := a; i < b && i < len(w.ts); i++ {
		if w.ts[i].kind != lex.Ident || i > 0 && (w.ts[i-1].is(".") || w.ts[i-1].id("function") || w.ts[i-1].id("def") || w.ts[i-1].id("func") || w.ts[i-1].id("class")) {
			continue
		}
		parts, n := w.chain(i, b)
		if n < b && w.ts[n].is("(") || bare && (n >= b || w.ts[n].kind == lex.Newline || w.ts[n].kind == lex.Punct && strings.Contains(",)]};", w.ts[n].text)) {
			if len(e.Calls) < 200 && !(parts[0] == "require" && w.lang == "js") {
				e.Calls = append(e.Calls, Call{Name: dotted(parts), Line: w.ts[i].line, whole: n < b && w.takesRequest(n)})
			}
		}
	}
	if at := w.asksAt(a, b); at >= 0 {
		e.Asks = true
		if e.asked == 0 {
			e.asked = w.ts[at].line
		}
	}
}

var reRequest = regexp.MustCompile(`^(?:_?req|_?request|event|ctx|context|info|r|c|session|cookies|headers|locals|user)$`)

// takesRequest says whether the call whose arguments open at i is handed the
// request itself, or what says who sent it.
func (w *walker) takesRequest(i int) bool {
	if !w.ts[i].is("(") || w.ts[i].mate < 0 {
		return false
	}
	for k := i + 1; k < w.ts[i].mate; k++ {
		if t := w.ts[k]; t.mate > k {
			k = t.mate
		} else if t.kind == lex.Ident && reRequest.MatchString(t.text) && !w.ts[k-1].is(".") && !w.ts[k+1].is(".") {
			return true
		}
	}
	return false
}

// front is look for what stands in front of the handler.
func (w *walker) front(e *Entry, a, b int) {
	n := len(e.Calls)
	w.collect(e, a, b, true)
	for i := n; i < len(e.Calls); i++ {
		e.Calls[i].Front = true
	}
}

// asks says whether the range [a, b) can turn somebody away.
func (w *walker) asks(a, b int) bool { return w.asksAt(a, b) >= 0 }

func (w *walker) asksAt(a, b int) int {
	for i := a; i < b && i < len(w.ts); i++ {
		switch t := w.ts[i]; t.kind {
		case lex.Number:
			if t.text == "401" || t.text == "403" {
				return i
			}
		case lex.Ident, lex.String:
			if len(t.text) < 60 && reTurnedAway.MatchString(t.text) {
				return i
			}
			if t.kind == lex.String && len(t.text) < 120 && reLoginPage.MatchString(t.text) && w.inRedirect(i) {
				return i
			}
		}
	}
	return -1
}

// inRedirect says whether the text at i is where a redirect goes.
func (w *walker) inRedirect(i int) bool {
	for k, n := i-1, 0; k > 0 && n < 14; k, n = k-1, n+1 {
		if t := w.ts[k]; t.is("(") && w.ts[k-1].kind == lex.Ident {
			l := strings.ToLower(w.ts[k-1].text)
			if strings.Contains(l, "redirect") || l == "replace" || l == "push" {
				return true
			}
		} else if t.is(";") || t.is("{") {
			return false
		}
	}
	return false
}

// define finds where a name is defined in this file: the range of its value,
// with its wrappers, or of its function.
func (w *walker) define(name string) (a, b int, ok bool) {
	if w.defs == nil {
		w.defs = map[string][2]int{}
		add := func(n string, a, b int) {
			if _, twice := w.defs[n]; !twice && n != "" {
				w.defs[n] = [2]int{a, b}
			}
		}
		ts := w.ts
		for i := 0; i+2 < len(ts); i++ {
			t := ts[i]
			if t.kind != lex.Ident {
				continue
			}
			switch {
			case t.text == "function" || t.text == "def":
				k := i + 1
				if ts[k].is("*") {
					k++
				}
				if k+1 < len(ts) && ts[k].kind == lex.Ident && ts[k+1].is("(") {
					if e := w.bodyEnd(k + 1); e > 0 {
						add(ts[k].text, i, e)
					}
				}
			case t.text == "func" && w.lang == "go":
				k := i + 1
				if ts[k].is("(") { // a method
					k = w.mate(k, len(ts)) + 1
				}
				if k+1 < len(ts) && ts[k].kind == lex.Ident && ts[k+1].is("(") {
					if e := w.bodyEnd(k + 1); e > 0 {
						add(ts[k].text, i, e)
					}
				}
			case t.text == "class":
				if ts[i+1].kind == lex.Ident {
					for k := i + 2; k < len(ts) && k < i+60; k++ {
						if ts[k].is("{") {
							add(ts[i+1].text, i, w.mate(k, len(ts))+1)
							break
						}
					}
				}
			case ts[i+1].is("=") && !(i > 0 && ts[i-1].is(".")), ts[i+1].is(":") && w.lang == "js" && i > 0 && (ts[i-1].is(",") || ts[i-1].is("{") || ts[i-1].kind == lex.Newline):
				k := i + 1
				if ts[k].is(":") { // const f: Handler = …, or { f: … }
					for d := k; d < len(ts) && d < k+30 && !ts[d].is(",") && !ts[d].is(";") && !ts[d].is("}") && !ts[d].is("("); d++ {
						if ts[d].is("=") {
							k = d
							break
						}
					}
				}
				e := w.exprEnd(k+1, len(ts), true)
				if s := w.skipNL(k+1, e); ts[k].is(":") && !(s < e && (ts[s].id("async") || ts[s].id("function") || w.isArrow(s, e))) {
					continue // a value, not a function
				}
				add(t.text, k+1, e)
			case ts[i+1].is("(") && w.lang == "js" && i > 0 && (ts[i-1].kind == lex.Newline || ts[i-1].is("{") || ts[i-1].is("}") || ts[i-1].is(",") || ts[i-1].id("async")): // a method
				if e := w.bodyEnd(i + 1); e > 0 {
					add(t.text, i, e)
				}
			}
		}
	}
	r, ok := w.defs[name]
	return r[0], r[1], ok
}

// bodyEnd finds the end of the function whose parameters open at i.
func (w *walker) bodyEnd(i int) int {
	k := w.mate(i, len(w.ts)) + 1
	for n := 0; k < len(w.ts) && n < 60; k, n = k+1, n+1 {
		switch t := w.ts[k]; {
		case t.is("{"):
			if n > 0 && w.ts[k-1].is(":") && w.lang == "js" { // a type: f(): { a: string } {
				k = w.mate(k, len(w.ts))
				continue
			}
			return w.mate(k, len(w.ts)) + 1
		case t.is(";"), t.is("="), t.is(")"), t.is(","):
			return -1
		case t.is("("), t.is("["):
			k = w.mate(k, len(w.ts))
		}
	}
	return -1
}

// handler reads what stands where a handler goes: a function, a wrapper around
// one, or a name for one.
func (w *walker) handler(e *Entry, a, b int) {
	a = w.skipNL(a, b)
	if a >= b {
		e.Hidden = true
		return
	}
	w.look(e, a, b)
	if w.ts[a].kind != lex.Ident || w.ts[a].text == "async" || w.ts[a].text == "function" || w.ts[a].text == "func" {
		return
	}
	for _, r := range w.names(a, b) { // the function itself is elsewhere
		if len(e.Calls) < 200 && r[0] != "require" {
			e.Calls = append(e.Calls, Call{Name: dotted(r), Line: w.ts[a].line, Front: true})
		}
		if x, y, ok := w.define(r[len(r)-1]); ok {
			if x <= a && b <= y {
				continue
			}
			w.look(e, x, y)
			continue
		}
		if len(r) == 1 && (w.ts[a].text == r[0]) || len(r) > 1 {
			if g, x, y, ok := w.elsewhere(r); ok {
				e.Asks = e.Asks || g.asks(x, y)
				var more Entry
				g.look(&more, x, y)
				for _, c := range more.Calls {
					e.Calls = append(e.Calls, Call{Name: c.Name})
				}
				continue
			}
			if !w.arrowIn(a, b) {
				e.Hidden = true
			}
		}
	}
}

func (w *walker) arrowIn(a, b int) bool {
	return w.hasAny([2]int{a, b}, "function") || w.hasAny([2]int{a, b}, "=>") || w.hasAny([2]int{a, b}, "func")
}

// names lists the names at the top of a range: what is called, and what is
// passed along as it is. It does not go into functions written there.
func (w *walker) names(a, b int) (out [][]string) {
	for i := a; i < b; i++ {
		t := w.ts[i]
		if t.is("{") && t.mate > i {
			i = t.mate
			continue
		}
		if t.id("function") || t.id("async") || t.is("=>") || t.id("func") {
			return out
		}
		if t.kind != lex.Ident || t.id("await") || t.id("new") {
			continue
		}
		p, n := w.chain(i, b)
		out = append(out, p)
		i = n - 1
	}
	return out
}

// elsewhere finds the definition of an imported name in its own file.
func (w *walker) elsewhere(parts []string) (g *walker, a, b int, ok bool) {
	if w.proj == nil {
		return nil, 0, 0, false
	}
	last := parts[len(parts)-1]
	if w.lang == "go" {
		dirs := []string{w.here}
		if len(parts) > 1 {
			if x, ok := w.imports[parts[0]]; ok {
				dirs = []string{x.path}
			}
		}
		for _, d := range dirs {
			for _, n := range w.proj.List(d) {
				if strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
					if g := w.proj.outline(path.Join(d, n)); g != nil {
						if a, b, ok := g.define(last); ok {
							return g, a, b, true
						}
					}
				}
			}
		}
		return nil, 0, 0, false
	}
	bind, found := w.imports[parts[0]]
	if !found {
		return nil, 0, 0, false
	}
	name := bind.name
	if len(parts) > 1 {
		name = last
	}
	return w.proj.lookup(bind.path, name, 0)
}

// lookup finds the definition of an exported name, through files that only pass it on.
func (p *Project) lookup(file, name string, depth int) (g *walker, a, b int, ok bool) {
	if g = p.outline(file); g == nil || depth > 3 {
		return nil, 0, 0, false
	}
	if g.lang == "js" && g.out == nil {
		g.out = &module{exports: map[string]string{}}
		if f, ok := p.Read(file); ok {
			p.readExports(f, g.out)
		}
	}
	in := name
	if g.out != nil {
		if x := g.out.exports[name]; x != "" {
			in = x
		} else if name == "*" {
			in = g.out.exports["default"]
		}
	}
	if a, b, ok = g.define(in); ok {
		return g, a, b, true
	}
	if x, found := g.imports[in]; found { // import { a } from "./a"; export { a }
		return p.lookup(x.path, x.name, depth+1)
	}
	if g.out != nil {
		for _, r := range g.out.from {
			if r.name == "*" || r.as == name {
				n := name
				if r.name != "*" {
					n = r.name
				}
				if h, a, b, ok := p.lookup(r.path, n, depth+1); ok {
					return h, a, b, true
				}
			}
		}
	}
	return nil, 0, 0, false
}

// outline reads a file without following any data through it. See enter.
func (p *Project) outline(file string) *walker {
	if w, ok := p.outlines[file]; ok {
		return w
	}
	var w *walker
	if f, found := p.Read(file); found && len(f.Content) < maxBytes {
		w = p.open(f)
	}
	if p.outlines == nil || p.outlined > maxOutlined { // they can be read again
		p.outlines, p.outlined = map[string]*walker{}, 0
	}
	p.outlines[file] = w
	if w != nil {
		p.outlined += len(w.ts)
	}
	return w
}

// maxOutlined is how many tokens are kept for a second look. A push can bring in
// a whole node_modules, and that must fit in the memory of a small machine.
const maxOutlined = 2_000_000

func (p *Project) open(f finding.File) *walker {
	lang := f.Lang
	if lang == "sfc" {
		lang = "js"
	}
	if specs[lang] == nil || f.IsBinary() {
		return nil
	}
	w := &walker{lang: lang, sp: specs[lang], path: f.Path, src: string(f.Content), needs: map[string]bool{}, kinds: map[string]nameKind{}, byPos: map[int]*fn{}, byNam: map[string][]*fn{},
		proj: p, imports: map[string]binding{}, holds: map[string]binding{}}
	w.ts, _ = tokens(f)
	switch lang {
	case "js":
		w.jsImports()
	case "python":
		w.pyImports()
	case "go":
		w.goImports()
	}
	return w
}

// ---- JavaScript and TypeScript ----

func (w *walker) jsEntries() (out []Entry) {
	ts := w.ts
	where := func(root string) string { // the address that a file stands for
		p := "/" + w.path
		if i := strings.LastIndex(p, "/"+root+"/"); i >= 0 {
			p = p[i+len(root)+1:]
		}
		if p = path.Dir(p); p == "." {
			p = "/"
		}
		return p
	}
	add := func(kind, what string, at, a, b int) {
		e := Entry{Kind: kind, What: what, Line: ts[at].line, Col: ts[at].col}
		w.handler(&e, a, b)
		e.Open = rePublicName.MatchString(what)
		out = append(out, e)
	}
	// exported functions, for frameworks where the file is the route
	exported := func(kind, address string, names func(string) bool) {
		for i := 0; i+2 < len(ts); i++ {
			if !ts[i].id("export") {
				continue
			}
			k := i + 1
			switch {
			case ts[k].id("async") || ts[k].id("function"):
				if ts[k].id("async") {
					k++
				}
				if k+1 < len(ts) && ts[k].id("function") {
					k++
				}
				if k+1 < len(ts) && ts[k].kind == lex.Ident && names(ts[k].text) && ts[k+1].is("(") {
					if e := w.bodyEnd(k + 1); e > 0 {
						add(kind, strings.TrimSpace(ts[k].text+" "+address), k, i+1, e)
					}
				}
			case ts[k].id("const") || ts[k].id("let"):
				if k++; k+1 < len(ts) && ts[k].kind == lex.Ident && names(ts[k].text) {
					if a, b, ok := w.define(ts[k].text); ok {
						add(kind, strings.TrimSpace(ts[k].text+" "+address), k, a, b)
					}
				}
			case ts[k].is("{"):
				for _, r := range w.args(k, len(ts)) {
					if n := w.idents(r); len(n) > 0 && names(n[len(n)-1]) {
						if s := w.skipNL(r[0], r[1]); s < r[1] {
							add(kind, strings.TrimSpace(n[len(n)-1]+" "+address), s, s, s+1)
						}
					}
				}
			}
		}
	}
	switch p := w.path; {
	case reNextApp.MatchString(p):
		exported("Next.js route", where("app"), func(n string) bool { return verbs[strings.ToLower(n)] && n == strings.ToUpper(n) })
		return out
	case reSvelte.MatchString(p):
		if strings.Contains(p, "+server.") {
			exported("SvelteKit route", where("routes"), func(n string) bool { return verbs[strings.ToLower(n)] && n == strings.ToUpper(n) })
		} else if a, b, ok := w.define("actions"); ok {
			if a = w.skipNL(a, b); a < b && ts[a].is("{") {
				for _, r := range w.args(a, b) {
					if s := w.skipNL(r[0], r[1]); s < r[1] && ts[s].kind == lex.Ident {
						k := s
						if ts[k].id("async") {
							k++
						}
						add("SvelteKit action", "action "+ts[k].text+" "+where("routes"), k, k+1, r[1])
					}
				}
			}
		}
		return out
	case reNextAPI.MatchString(p):
		for i := 0; i+2 < len(ts); i++ {
			if ts[i].id("export") && ts[i+1].id("default") {
				a := w.skipNL(i+2, len(ts))
				b := w.exprEnd(a, len(ts), true)
				if a < len(ts) && (ts[a].id("async") || ts[a].id("function")) {
					for k := a; k < len(ts) && k < a+5; k++ {
						if ts[k].is("(") {
							if e := w.bodyEnd(k); e > 0 {
								b = e
							}
							break
						}
					}
				}
				if a < len(ts) {
					add("Next.js API route", "/api"+strings.TrimSuffix(strings.TrimSuffix("/"+w.path[strings.LastIndex(w.path, "pages/api/")+len("pages/api/"):], path.Ext(w.path)), "/index"), a, a, b)
				}
				break
			}
		}
		return out
	}
	if i := w.skipNL(0, len(ts)); i < len(ts) && ts[i].kind == lex.String && ts[i].text == "use server" {
		exported("server action", "", func(n string) bool { return true })
		for k := range out {
			out[k].What = "action " + out[k].What
		}
		return out
	}

	// app.get("/x", check, handler), and what app.use(check) puts in front of all
	type front struct {
		on   string
		at   int
		uses Entry
	}
	var fronts []front
	for i := 0; i+3 < len(ts); i++ {
		if ts[i].kind != lex.Ident || i > 0 && ts[i-1].is(".") {
			continue
		}
		parts, n := w.chain(i, len(ts))
		if len(parts) < 2 {
			// tRPC: remove: protectedProcedure.input(…).mutation(…)
			continue
		}
		if ts[i].kind == lex.Ident && reProc.MatchString(parts[0]) && i > 1 && (ts[i-1].is(":") || ts[i-1].is("=")) && ts[i-2].kind == lex.Ident {
			if last := parts[len(parts)-1]; last == "mutation" || last == "query" || last == "input" || last == "use" || last == "action" || last == "schema" || last == "inputSchema" || last == "metadata" || last == "handler" {
				end := w.exprEnd(i, len(ts), true)
				e := Entry{Kind: "procedure", What: ts[i-2].text, Line: ts[i-2].line, Col: ts[i-2].col}
				if ts[i-1].is("=") {
					e.Kind = "server action"
				}
				w.look(&e, i, end)
				e.Calls = append([]Call{{Name: parts[0], Line: ts[i].line, Front: true}}, e.Calls...)
				e.Open = rePublicName.MatchString(e.What) || reOpenProc.MatchString(parts[0])
				if w.hasAny([2]int{i, end}, "mutation") || w.hasAny([2]int{i, end}, "query") || w.hasAny([2]int{i, end}, "action") || w.hasAny([2]int{i, end}, "handler") {
					out = append(out, e)
				}
				i = n
				continue
			}
		}
		if n >= len(ts) || !ts[n].is("(") {
			continue
		}
		meth, on := parts[len(parts)-1], strings.TrimSuffix(parts[len(parts)-2], "()")
		if !reRouter.MatchString(on) {
			continue
		}
		args := w.args(n, len(ts))
		switch {
		case (meth == "use" || meth == "addHook" || meth == "register") && len(args) > 0:
			f := front{on: on, at: i}
			limited := false
			for k, r := range args {
				s := w.skipNL(r[0], r[1])
				if s < r[1] && ts[s].kind == lex.String {
					limited = limited || k == 0 && meth == "use"
					continue
				}
				w.handler(&f.uses, r[0], r[1])
			}
			for k := range f.uses.Calls {
				f.uses.Calls[k].Front, f.uses.Calls[k].wide = true, true
			}
			if !limited {
				fronts = append(fronts, f)
			}
		case verbs[meth]:
			address, ok := "", false
			if on == "route" { // router.route("/x").get(check, handler)
				for k := n - 1; k > i && k > n-200; k-- {
					if ts[k].id("route") && ts[k+1].is("(") {
						if t, one := w.alone([2]int{k + 2, w.mate(k+1, len(ts))}); one && t.kind == lex.String {
							address, ok = t.text, true
						}
						break
					}
				}
			} else if len(args) >= 2 {
				if t, one := w.alone(args[0]); one && t.kind == lex.String {
					address, ok = t.text, true
					args = args[1:]
				}
			}
			if !ok || len(args) == 0 {
				continue
			}
			at := n - 1
			e := Entry{Kind: "route", What: strings.ToUpper(meth) + " " + address, Line: ts[at].line, Col: ts[at].col, Open: rePublicName.MatchString(address)}
			for k, r := range args {
				if k == len(args)-1 {
					w.handler(&e, r[0], r[1])
				} else {
					w.front(&e, r[0], r[1])
				}
			}
			for _, f := range fronts {
				if (f.on == on || f.on == "app" || f.on == "server" || f.on == "fastify") && f.at < i {
					e.Calls = append(append([]Call(nil), f.uses.Calls...), e.Calls...)
					e.Asks = e.Asks || f.uses.Asks
				}
			}
			out = append(out, e)
		}
	}
	return out
}

// ---- Python ----

func (w *walker) pyEntries() (out []Entry) {
	ts := w.ts
	var all Entry // what stands in front of every route in the file
	for i := 0; i+3 < len(ts); i++ {
		if ts[i].id("dependencies") && ts[i+1].is("=") {
			for k := i; k > 0 && k > i-200; k-- {
				if ts[k].is("(") && ts[k].mate > i {
					if ts[k-1].id("APIRouter") || ts[k-1].id("FastAPI") {
						w.front(&all, i+2, w.exprEnd(i+2, len(ts), true))
					}
					break
				}
			}
		}
	}
	django := reDjango.MatchString(w.path)
	for i := 0; i+2 < len(ts); i++ {
		if !ts[i].id("def") || ts[i+1].kind != lex.Ident || !ts[i+2].is("(") {
			continue
		}
		end := w.bodyEnd(i + 2)
		if end < 0 {
			continue
		}
		// its decorators
		from := i
		if from > 0 && ts[from-1].id("async") {
			from--
		}
		address, verb, at, first := "", "", -1, from
		for {
			k := from - 1
			for k >= 0 && (ts[k].is(";") || ts[k].kind == lex.Newline) {
				k--
			}
			if k >= 0 && ts[k].is(")") && ts[k].mate > 0 {
				k = ts[k].mate - 1
			}
			for k > 0 && ts[k].kind == lex.Ident && ts[k-1].is(".") {
				k -= 2
			}
			if k < 1 || ts[k].kind != lex.Ident || !ts[k-1].is("@") {
				break
			}
			first, from = k-1, k-1
			parts, n := w.chain(k, len(ts))
			m := parts[len(parts)-1]
			if len(parts) > 1 && n < len(ts) && ts[n].is("(") && (m == "route" || verbs[m] || m == "api_route" || m == "websocket") {
				if args := w.args(n, len(ts)); len(args) > 0 {
					if t, ok := w.alone(args[0]); ok && t.kind == lex.String {
						address, verb, at = t.text, strings.ToUpper(m), k
						if m == "route" {
							verb = "route"
						}
					}
				}
			}
			if m == "before_request" { // @bp.before_request
				w.look(&all, i, end)
			}
		}
		e := Entry{Kind: "route", What: verb + " " + address, Open: rePublicName.MatchString(address)}
		if at < 0 {
			ps := w.args(i+2, len(ts))
			if !django || len(ps) == 0 || strings.HasPrefix(ts[i+1].text, "_") {
				continue
			}
			if n := w.idents(ps[0]); len(n) == 0 || n[0] != "request" {
				continue
			}
			at = i + 1
			e.Kind, e.What, e.Open = "view", ts[i+1].text, rePublicName.MatchString(ts[i+1].text)
		}
		e.Line, e.Col = ts[at].line, ts[at].col
		w.front(&e, first, i)                  // the decorators
		w.front(&e, i+2, w.mate(i+2, len(ts))) // Depends(…) in the parameters
		w.look(&e, w.mate(i+2, len(ts)), end)
		out = append(out, e)
	}
	for i := range out {
		out[i].Calls = append(append([]Call(nil), all.Calls...), out[i].Calls...)
		out[i].Asks = out[i].Asks || all.Asks
	}
	return out
}

// ---- Go ----

func (w *walker) goEntries() (out []Entry) {
	ts := w.ts
	groups := map[string]*Entry{} // a router → what stands in front of it
	group := func(n string) *Entry {
		if groups[n] == nil {
			groups[n] = &Entry{}
		}
		return groups[n]
	}
	for i := 0; i+3 < len(ts); i++ {
		if ts[i].kind != lex.Ident || i > 0 && ts[i-1].is(".") {
			continue
		}
		parts, n := w.chain(i, len(ts))
		if len(parts) < 2 || n >= len(ts) || !ts[n].is("(") {
			continue
		}
		meth, on := parts[len(parts)-1], dotted(parts[:len(parts)-1])
		args := w.args(n, len(ts))
		if meth == "Use" {
			for _, r := range args {
				w.front(group(on), r[0], r[1])
			}
			continue
		}
		if meth == "Group" && i > 1 && (ts[i-1].is(":=") || ts[i-1].is("=")) && ts[i-2].kind == lex.Ident {
			g := group(ts[i-2].text)
			g.Calls = append(g.Calls, group(on).Calls...)
			for _, r := range args[min(1, len(args)):] {
				w.front(g, r[0], r[1])
			}
			continue
		}
		verb := strings.ToLower(meth)
		if !(verbs[verb] || meth == "HandleFunc" || meth == "Handle") || len(args) < 2 {
			continue
		}
		t, ok := w.alone(args[0])
		if !ok || t.kind != lex.String || !strings.Contains(t.text, "/") {
			continue
		}
		what := strings.ToUpper(verb) + " " + t.text
		if meth == "HandleFunc" || meth == "Handle" {
			what = t.text
		}
		e := Entry{Kind: "route", What: what, Line: ts[n-1].line, Col: ts[n-1].col, Open: rePublicName.MatchString(t.text)}
		for k, r := range args[1:] {
			if k == len(args)-2 {
				w.handler(&e, r[0], r[1])
			} else {
				w.front(&e, r[0], r[1])
			}
		}
		base := strings.TrimSuffix(parts[0], "()")
		for name, g := range groups {
			if name == on || name == base {
				e.Calls = append(append([]Call(nil), g.Calls...), e.Calls...)
				e.Asks = e.Asks || g.Asks
			}
		}
		for _, p := range parts[1 : len(parts)-1] { // r.With(auth).Get(…)
			if strings.HasSuffix(p, "()") {
				w.look(&e, i, n)
				break
			}
		}
		out = append(out, e)
	}
	return out
}

// ---- what the routes of a project have in common ----

// Names that are meant to be reached without a login.
var rePublicName = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:log-?in|log-?out|sign-?in|sign-?up|sign-?out|register|auth|oauth2?|sso|saml|oidc|callback|forgot|reset|verify|verification|confirm|unsubscribe|health\w*|ready|readyz|live|livez|ping|status|metrics|version|web-?hooks?|hooks?|cron|public|static|assets|robots|favicon|sitemap|manifest|docs|openapi|swagger|about|home|terms|privacy|csrf|token|contact|waitlist|newsletter|subscribe|embed|og|opengraph|feed|rss|well-known|trpc|graphql|revalidate|preview|draft|telemetry|analytics|share[ds]?|invite\w*)(?:$|[^a-z])|(?:login|logout|signin|signup|signout|register|webhook|public|callback|password)|^(?:[A-Z]+ )?/?$|\*`)

// reGuardName matches the usual names for a check on who is calling.
var reGuardName = regexp.MustCompile(`(?i)auth|login|logged|permission|require|ensure|protect|guard|session|admin|role|jwt|token|current_?user|verify|getuser|member|access|owner|policy|can[A-Z]|whoami|signature|secret|apikey|api_key`)

// reWideGuard is for app.use(…), where session() only reads who it is and turns nobody away.
var reWideGuard = regexp.MustCompile(`(?i)^(?:.*\.)?(?:auth\w*|\w*(?:require|ensure|check|verify|protect|guard|authenticate|authorize|login|logged)\w*|\w*jwt\w*)(?:\(\))?$`)

// house is what the routes of a project do before they answer. One goroutine
// at a time uses it, because the outlines it reads are shared.
type house struct {
	p     *Project
	files map[string][]Entry
	gates map[string]gate // file \x00 name → what is known about it
}

// gate is a function that may turn people away.
type gate struct {
	asks  bool
	name  string // what the function itself is called
	path  string
	line  int
	known bool
}

// enter gives the caller the house to itself, until leave is called.
func (p *Project) enter() (h *house, leave func()) {
	p.houseLock.Lock()
	if p.house == nil {
		p.house = &house{p: p, files: map[string][]Entry{}, gates: map[string]gate{}}
	}
	return p.house, p.houseLock.Unlock
}

// Entries finds where requests come in to a file.
func (p *Project) Entries(f finding.File) []Entry {
	h, leave := p.enter()
	defer leave()
	return h.entries(f.Path)
}

func (h *house) entries(file string) []Entry {
	es, ok := h.files[file]
	if ok {
		return es
	}
	if w := h.p.outline(file); w != nil {
		safely(func() { es = w.entries() })
	}
	h.files[file] = es
	return es
}

// safely gives up on code that is too tangled to read, instead of on the scan.
func safely(f func()) {
	defer func() { _ = recover() }()
	f()
}

// gateAt says whether the function that a file calls name turns people away.
func (h *house) gateAt(file, name string, depth int) (g gate) {
	key := file + "\x00" + name
	if g, ok := h.gates[key]; ok || depth > 3 {
		return g
	}
	h.gates[key] = gate{} // for names that go round in circles
	safely(func() { g = h.look(file, name, depth) })
	h.gates[key] = g
	return g
}

func (h *house) look(file, name string, depth int) (g gate) {
	w := h.p.outline(file)
	if w == nil {
		return g
	}
	parts := strings.Split(strings.ReplaceAll(name, "()", ""), ".")
	for ; len(parts) > 0; parts = parts[:len(parts)-1] { // db.query → db; protectedProcedure.input → protectedProcedure
		d, a, b, ok := w, 0, 0, false
		if len(parts) == 1 || parts[0] == "this" || parts[0] == "self" {
			a, b, ok = w.define(parts[len(parts)-1])
		}
		if !ok {
			d, a, b, ok = w.elsewhere(parts)
		}
		if ok {
			a = d.skipNL(a, b)
		}
		if !ok || a >= len(d.ts) || a >= b || d.ts[a].id("await") { // what a check gave back is no check
			continue
		}
		if t := d.ts[a]; d.lang != "js" && !(t.id("def") || t.id("async") || t.id("func") || t.id("class")) {
			continue
		}
		g = gate{asks: d.asks(a, b), name: parts[len(parts)-1], path: d.path, line: d.ts[a].line, known: true}
		if !g.asks { // it may leave that to another one
			var e Entry
			d.look(&e, a, b)
			for i, c := range e.Calls {
				if i > 12 {
					break
				}
				if h.gateAt(d.path, c.Name, depth+1).asks {
					g.asks = true
					break
				}
			}
		}
		return g
	}
	return g
}

// guarded finds the check that an entry makes, if it makes one. sure is false
// when only the name says so.
func (h *house) guarded(file string, e Entry) (c Call, g gate, ok bool) {
	var maybe *Call
	for i, x := range e.Calls {
		if x.Name == "" {
			continue
		}
		if g := h.gateAt(file, x.Name, 0); g.asks {
			return x, g, true
		} else if maybe == nil && !g.known && reGuardName.MatchString(x.Name) && (!x.wide || reWideGuard.MatchString(x.Name)) {
			maybe = &e.Calls[i]
		}
	}
	if maybe != nil {
		return *maybe, gate{}, true
	}
	return Call{}, gate{}, e.Asks
}

var openRoute = rule{"G308", "Route without the login check the others have", "", "", "CWE-862", "A01:2025", finding.Medium}

// OpenRoutes finds the routes of a file that let anyone in, in a project where
// nearly all others ask who is calling.
func (p *Project) OpenRoutes(f finding.File) []finding.Finding {
	if finding.IsTest(f.Path) {
		return nil
	}
	h, leave := p.enter()
	defer leave()
	var out []finding.Finding
	type sort struct { // routes without a check that differ in nothing else have the same peers
		kind   string
		hidden bool
	}
	near := map[sort]*crowd{}
	for _, e := range h.entries(f.Path) {
		if e.Open || e.Asks {
			continue
		}
		if _, _, ok := h.guarded(f.Path, e); ok {
			continue
		}
		peers, ok := near[sort{e.Kind, e.Hidden}]
		if !ok {
			peers = h.peers(f.Path, e)
			near[sort{e.Kind, e.Hidden}] = peers
		}
		if peers == nil {
			continue
		}
		if e.Hidden { // its own code may ask; the others in this file all do so in front of it
			front := 0
			for _, p := range peers.with {
				if p.file == f.Path && p.call.Front {
					front++
				}
			}
			if front < 3 || front < len(peers.with) {
				continue
			}
		}
		out = append(out, h.report(f, e, peers))
	}
	return out
}

// Unchecked lists the lines of the routes of a file that make no check.
func (p *Project) Unchecked(f finding.File) map[string]bool {
	h, leave := p.enter()
	defer leave()
	out := map[string]bool{}
	l := f.Lines()
	for _, e := range h.entries(f.Path) {
		if _, _, ok := h.guarded(f.Path, e); !ok && !e.Asks && e.Line > 0 && e.Line <= len(l) {
			out[strings.TrimSpace(l[e.Line-1])] = true
		}
	}
	return out
}

type peer struct {
	file string
	e    Entry
	call Call
	gate gate
}

// check is the name of the check that this route makes; "" when it asks by itself.
func (p peer) check() string {
	if p.gate.name != "" || p.call.Name == "" {
		return p.gate.name
	}
	return base(p.call.Name)
}

type crowd struct {
	where string
	with  []peer
	n     int
}

// peers finds the closest group of routes that nearly all make a check: those
// in the same file, or else in the same folder, or else in the whole project.
func (h *house) peers(file string, e Entry) *crowd {
	count := func(where string, files []string) *crowd {
		g := &crowd{where: where}
		for _, f := range files {
			for _, x := range h.entries(f) {
				if x.Kind != e.Kind || x.Open || f == file && x.Line == e.Line && x.What == e.What {
					continue
				}
				if c, d, ok := h.guarded(f, x); ok {
					g.with = append(g.with, peer{f, x, c, d})
				} else if x.Hidden {
					continue
				}
				g.n++
			}
		}
		return g
	}
	if g := count("in this file", []string{file}); g.n >= 3 {
		return g.enough(3)
	}
	files := h.p.routeFiles(e.Kind)
	for d := path.Dir(file); ; d = path.Dir(d) {
		if d == "." || d == "/" {
			return count("in this project", files).enough(5)
		}
		var in []string
		for _, f := range files {
			if strings.HasPrefix(f, d+"/") {
				in = append(in, f)
			}
		}
		if g := count("under "+d, in); g.n >= 5 {
			return g.enough(4)
		}
	}
}

// enough returns the group when at least least of it, and three in four, make a check.
func (g *crowd) enough(least int) *crowd {
	if len(g.with) < least || len(g.with)*4 < g.n*3 {
		return nil
	}
	return g
}

const maxRoutes = 3000 // files read to learn what the routes have in common

// routeFiles lists the files that may hold entries of a kind.
func (p *Project) routeFiles(kind string) []string {
	if p.Files == nil {
		return nil
	}
	if out, ok := p.routed[kind]; ok {
		return out
	}
	var out []string
	for _, f := range p.Files() {
		if finding.IsTest(f) || strings.Contains(f, "node_modules/") {
			continue
		}
		ok := false
		switch kind {
		case "Next.js route":
			ok = reNextApp.MatchString(f)
		case "Next.js API route":
			ok = reNextAPI.MatchString(f)
		case "SvelteKit route", "SvelteKit action":
			ok = reSvelte.MatchString(f)
		case "view":
			ok = reDjango.MatchString(f)
		default:
			switch finding.LangOf(f) {
			case "js":
				ok = !strings.HasSuffix(f, ".tsx") && !strings.HasSuffix(f, ".jsx") && !strings.HasSuffix(f, ".d.ts") && !strings.Contains(f, ".min.")
			case "python", "go":
				ok = true
			}
		}
		if ok {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	if len(out) > maxRoutes {
		out = out[:maxRoutes]
	}
	if p.routed == nil {
		p.routed = map[string][]string{}
	}
	p.routed[kind] = out
	return out
}

// report writes the finding, with the evidence for it.
func (h *house) report(f finding.File, e Entry, g *crowd) finding.Finding {
	// the check that most of them make
	n := map[string]int{}
	for _, p := range g.with {
		if c := p.check(); c != "" {
			n[c]++
		}
	}
	best := ""
	for k, c := range n {
		if c > n[best] || c == n[best] && (best == "" || k < best) {
			best = k
		}
	}
	r := openRoute
	many := itoa(len(g.with)) + " of the " + itoa(g.n) + " other " + plural(e.Kind) + " " + g.where
	r.msg = many + " check who is calling. This one does not, so anyone may be able to use it."
	r.fix = "Make the same check here, or say why it is meant to be open with an assay:ignore comment."
	var steps []finding.Step
	if best != "" && n[best]*2 >= len(g.with) {
		r.msg = itoa(n[best]) + " of the " + itoa(g.n) + " other " + plural(e.Kind) + " " + g.where + " call " + best + "(). This one does not, so anyone may be able to use it."
		r.fix = "Call " + best + "() here as well, or say why it is meant to be open with an assay:ignore comment."
		shown := 0
		for _, p := range g.with {
			if p.check() != best || shown == 2 {
				continue
			}
			if shown == 0 && p.gate.path != "" {
				steps = append(steps, finding.Step{Path: other(p.gate.path, f.Path), Line: p.gate.line, Note: best + "() turns people away here"})
			}
			line := p.call.Line
			if line == 0 {
				line = p.e.Line
			}
			steps = append(steps, finding.Step{Path: other(p.file, f.Path), Line: line, Note: p.e.What + " calls it"})
			shown++
		}
		if shown > 0 {
			steps = append(steps, finding.Step{Line: e.Line, Note: e.What + " does not"})
		}
	}
	x := finding.Finding{RuleID: r.id, Title: r.title, Message: r.msg, Fix: r.fix, Severity: r.sev, CWE: r.cwe, OWASP: r.owasp, Path: f.Path, Line: e.Line, Column: e.Col, Trace: steps}
	if l := f.Lines(); e.Line > 0 && e.Line <= len(l) {
		x.Snippet = clip(strings.TrimSpace(l[e.Line-1]), 200)
	}
	return x
}

func other(p, here string) string {
	if p == here {
		return ""
	}
	return p
}

// base is the name people know a check by: requireUser for auth.requireUser.
func base(name string) string {
	parts := strings.Split(strings.ReplaceAll(name, "()", ""), ".")
	if reProc.MatchString(parts[0]) {
		return parts[0]
	}
	return parts[len(parts)-1]
}

func plural(kind string) string { return kind + "s" }

// rePlainName matches names that say nothing about a check. A route often leaves
// all its work to a handler; that one asks, but it is not the check.
var rePlainName = regexp.MustCompile(`(?i:handler|router|service|repository|controller)$|^(?:handle|get|post|put|patch|delete|remove|create|update|save|load|fetch|find|list|run|exec|execute|main|default|init|send|set|add|next|then|catch|while|error|call|process|render|query|mutate|action|submit|build|make|parse|index|page|data|cache|wrap|with)(?:[A-Z_]\w*)?$`)

// Checks lists the names of the functions that turn people away for the routes
// of a file. Taking one of them out is taking out a login check.
func (p *Project) Checks(f finding.File) []string {
	h, leave := p.enter()
	defer leave()
	seen := map[string]bool{}
	var out []string
	for _, e := range h.entries(f.Path) {
		for _, c := range e.Calls {
			if g := h.gateAt(f.Path, c.Name, 0); g.asks {
				if n := g.name; !seen[n] && len(n) > 3 && !rePlainName.MatchString(n) {
					seen[n] = true
					out = append(out, n)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// Lost is a route that turned people away before a push and does not any more.
type Lost struct {
	What string // "DELETE /api/notes/[id]"
	By   string // the function that did it; "" when the route did it itself
	Was  int    // the line in the old file that did it
	Line int    // where the route is now
}

// Opened finds the routes of a changed file that lost their check. It says
// nothing about a route that hands the request to code it cannot see.
func Opened(before *Project, old finding.File, after *Project, now finding.File) (out []Lost) {
	if finding.IsTest(old.Path) || finding.IsTest(now.Path) {
		return nil
	}
	is, leave := after.enter()
	routes := map[string]Entry{}
	twice := map[string]bool{}
	for _, e := range is.entries(now.Path) {
		k := e.routeKey(old.Path != now.Path)
		if _, ok := routes[k]; ok {
			twice[k] = true
		}
		if _, _, ok := is.guarded(now.Path, e); ok || e.Hidden || is.unsure(now.Path, e) {
			e.Asks = true
		}
		routes[k] = e
	}
	leave()
	was, leave := before.enter()
	defer leave()
	for _, e := range was.entries(old.Path) {
		k := e.routeKey(old.Path != now.Path)
		n, there := routes[k]
		if !there || twice[k] || n.Asks {
			continue
		}
		l := Lost{What: n.What, Was: e.asked, Line: n.Line}
		if !e.Asks {
			c, g, ok := was.guarded(old.Path, e)
			if !ok || !g.asks { // only its name said so; the rules for names look at that
				continue
			}
			l.By, l.Was = g.name, c.Line
		}
		out = append(out, l)
	}
	return out
}

// routeKey finds the same route again. In a file with a new name, its address may be new too.
func (e Entry) routeKey(moved bool) string {
	if moved {
		verb, _, _ := strings.Cut(e.What, " ")
		return e.Kind + " " + verb
	}
	return e.Kind + " " + e.What
}

// unsure says that something which may do the asking cannot be read.
func (h *house) unsure(file string, e Entry) bool {
	for _, c := range e.Calls {
		if c.Name != "" && (c.whole || c.Front) && !h.gateAt(file, c.Name, 0).known {
			return true
		}
	}
	return false
}
