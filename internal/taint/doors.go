package taint

import (
	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

// Not every way into a program is a request object. What comes in can also be a
// plain parameter: of a server action, a resolver, a procedure, a controller
// method or the listener of a socket.

// door says which parameters of a function are filled from outside.
type door struct {
	note string
	all  bool   // every one of them
	n    int    // only this one, unless all is set
	key  string // and only this property of it
}

// skipDecorators finds the name of a parameter behind @Body() or @Param("id").
func (w *walker) skipDecorators(i, end int) int {
	for i < end && w.lang == "js" && w.ts[i].is("@") && i+1 < end {
		_, i = w.chain(i+1, end)
		if i < end && w.ts[i].is("(") {
			i = w.mate(i, end) + 1
		}
		i = w.skipNL(i, end)
	}
	return i
}

// Decorators that fill a parameter from the request, in NestJS, TypeGraphQL,
// routing-controllers and tsoa.
var fromRequest = map[string]bool{"Body": true, "Query": true, "Param": true, "Params": true, "Headers": true, "Header": true, "Cookies": true, "Arg": true, "Args": true,
	"QueryParam": true, "QueryParams": true, "BodyParam": true, "PathParam": true, "HeaderParam": true, "CookieParam": true, "RawBody": true, "BodyProp": true}

// decorated says whether a parameter in [a, b) is filled from the request.
func (w *walker) decorated(a, b int) (name string, ok bool) {
	for i := w.skipNL(a, b); i+1 < b && w.ts[i].is("@"); {
		n, e := w.ts[i+1].text, i+2
		if e < b && w.ts[e].is("(") {
			m := w.mate(e, b)
			for k := e; k < m; k++ {
				switch w.ts[k].text {
				case "ParseIntPipe", "ParseFloatPipe", "ParseBoolPipe", "ParseUUIDPipe", "ParseEnumPipe", "ParseDatePipe":
					return "", false
				}
			}
			e = m + 1
		}
		if fromRequest[n] {
			return n, true
		}
		i = w.skipNL(e, b)
	}
	return "", false
}

// doorAt works out how the function at a token, with its body from a, is called.
func (w *walker) doorAt(at, a int) (d door, ok bool) {
	if w.lang != "js" {
		return
	}
	ts := w.ts
	p := w.prevSig(at)
	if i := w.skipNL(a, len(ts)); i < len(ts) && ts[i].kind == lex.String && ts[i].text == "use server" {
		return door{note: "anyone can call a server action", all: true}, true
	}
	if i := w.skipNL(0, len(ts)); i < len(ts) && ts[i].kind == lex.String && ts[i].text == "use server" {
		for k := p; k >= 0 && k > p-6 && ts[k].line == ts[at].line; k-- {
			if ts[k].id("export") {
				return door{note: "anyone can call a server action", all: true}, true
			}
		}
	}
	if p >= 0 && ts[p].id("async") {
		p = w.prevSig(p)
	}
	if p < 3 {
		return
	}
	switch {
	case ts[p].is(",") && ts[p-1].kind == lex.String && ts[p-2].is("(") && (ts[p-3].id("on") || ts[p-3].id("once")) && p > 5 && ts[p-4].is("."): // socket.on("save", (data) => …)
		switch ts[p-5].text {
		case "socket", "ws", "client", "conn", "connection", "sock":
		default:
			return
		}
		switch ts[p-1].text {
		case "connection", "connect", "disconnect", "disconnecting", "error", "close", "open", "end", "timeout", "drain":
			return
		}
		if w.has(`WebSocketServer|\bwss\b|\bio\.on\(\s*['"]connect|net\.createServer`) {
			return door{note: "whoever is connected sends this"}, true
		}
	case w.callable(p): // onCall((request) => …), or as it was before: onCall((data, context) => …)
		open := at
		for open < a && !ts[open].is("(") && !ts[open].is("=>") {
			open++
		}
		d := door{note: "anyone can call this function", key: "data"}
		if list := w.args(open, a); open < a && ts[open].is("(") && len(list) > 1 || ts[min(open+1, a-1)].id("data") || ts[at].id("data") {
			d.key = ""
		}
		return d, true
	case ts[p].is("(") && (ts[p-1].id("mutation") || ts[p-1].id("query") || ts[p-1].id("subscription")) && ts[p-2].is(".") && w.has(`[pP]rocedure\b|initTRPC|@trpc/server`):
		return door{note: "anyone who may call this procedure sends its input", key: "input"}, true
	case w.has(`\b(Query|Mutation|Subscription)\s*:`):
		k := p // Query: { user: (parent, args) => … }
		for ; k > 1 && k > p-20000; k-- {
			w.tick()
			if m := ts[k].mate; m >= 0 && m < k {
				k = m
				continue
			}
			if ts[k].is("{") {
				break
			}
			if ts[k].is("(") || ts[k].is("[") {
				return
			}
		}
		if k > 2 && ts[k].is("{") && ts[k-1].is(":") && (ts[k-2].id("Query") || ts[k-2].id("Mutation") || ts[k-2].id("Subscription")) {
			return door{note: "whoever sends the query fills in the arguments", n: 1}, true
		}
	}
	return
}

// callable says whether the function right after token p is handed to Firebase's
// onCall, as its only argument or behind the options.
func (w *walker) callable(p int) bool {
	if w.ts[p].is(",") && w.ts[p-1].is("}") && w.ts[p-1].mate > 1 {
		p = w.ts[p-1].mate - 1
	}
	return w.ts[p].is("(") && w.ts[p-1].id("onCall") && w.has(`firebase|functions`)
}

// enter gives the parameter named at token s, the n-th, what comes in by a door.
func (w *walker) enter(sc *scope, d door, n, s int) bool {
	p := w.ts[s].text
	v, ok := d.through(n, w.ts[s].line, p, d.key)
	if ok && d.key != "" {
		p += "." + d.key
		for _, x := range w.plainFields() {
			sc.vars[p+"."+x] = val{}
		}
	}
	if ok {
		sc.vars[p] = v
	}
	return ok
}

// through is what comes in by a door as parameter n, or as its property key.
func (d door) through(n, line int, name, key string) (val, bool) {
	if !d.all && (n != d.n || d.key != "" && key != d.key) {
		return val{}, false
	}
	return val{from: []origin{{fn: -1, k: kAll &^ kOwn, steps: []finding.Step{{Line: line, Note: "user input enters here: " + name + " (" + d.note + ")"}}}}}, true
}

// Kinds of zod's that leave nothing a text could do harm with.
var plainKinds = map[string]bool{"number": true, "int": true, "boolean": true, "enum": true, "nativeEnum": true, "literal": true, "date": true, "bigint": true, "coerce": true, "uuid": true, "cuid": true, "cuid2": true, "ulid": true}

// plainFields lists the properties that a schema of this file keeps to numbers
// and the like: { id: z.number(), key: z.string().uuid() }.
func (w *walker) plainFields() []string {
	if w.plains != nil {
		return w.plains
	}
	out, seen := []string{}, map[string]bool{}
	ts := w.ts
	for i := 0; i+4 < len(ts) && len(out) < 200; i++ {
		if ts[i].kind != lex.Ident || !ts[i+1].is(":") || !ts[i+2].id("z") {
			continue
		}
		for k, e := i+3, w.exprEnd(i+2, len(ts), true); k+1 < e; k++ {
			if ts[k].is(".") && plainKinds[ts[k+1].text] {
				if !seen[ts[i].text] {
					seen[ts[i].text] = true
					out = append(out, ts[i].text)
				}
				break
			}
			if ts[k].is("(") {
				k = w.mate(k, e)
			}
		}
	}
	w.plains = out
	return out
}
