package taint

import (
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

// ---- redirects written as a header ----

var ownPath = rule{"T207", "Open redirect", "This sends people to the path that was asked for, with a slash added or taken off. For a link such as https://your-site//evil.com/ that path is //evil.com/, and a browser reads that as another website.",
	"Turn the slashes at the start into one first: path.replace(/^\\/+/, \"/\").", "CWE-601", "A01:2025", finding.Medium}

// headers looks for a Location header, and for redirects to the page's own path.
func (w *walker) headers(parts []string, open, end int, sc *scope) {
	if w.lang == "python" {
		return
	}
	meth := parts[len(parts)-1]
	args := w.args(open, end)
	at := w.ts[open-1]
	switch meth {
	case "setHeader", "set", "header", "append", "Set", "Header":
		if len(args) != 2 || len(parts) < 2 {
			return
		}
		n, ok := w.alone(args[0])
		if ok && n.kind == lex.String && strings.EqualFold(n.text, "access-control-allow-origin") && w.has(withCookies) {
			w.hit(w.eval(args[1][0], args[1][1], sc, 0), kOrigin, at, "the Access-Control-Allow-Origin header", sc)
		}
		if ok && n.kind == lex.String && strings.EqualFold(n.text, "location") {
			v := w.eval(args[1][0], args[1][1], sc, 0)
			w.hit(v, kRedirect, at, "the Location header", sc)
			w.turned(v, at, "the Location header")
		}
	case "writeHead", "Response":
		for i := open + 1; i+2 < w.mate(open, end); i++ {
			if t := w.ts[i]; (t.kind == lex.Ident || t.kind == lex.String) && strings.EqualFold(t.text, "location") && w.ts[i+1].is(":") {
				v := w.eval(i+2, w.exprEnd(i+2, end, true), sc, 0)
				w.hit(v, kRedirect, at, "the Location header", sc)
				w.turned(v, at, "the Location header")
			}
		}
	case "redirect", "permanentRedirect":
		if len(args) > 0 {
			for _, a := range [][2]int{args[0], args[len(args)-1]} {
				w.turned(w.eval(a[0], a[1], sc, 0), at, dotted(parts)+"()")
			}
		}
	}
}

// withCookies matches a file that lets other websites send the visitor's cookies along.
const withCookies = `(?i)access-control-allow-credentials|\bcredentials['"]?\s*:\s*true|allow_?credentials`

// turned reports a redirect to the address that was asked for, with a slash more or less.
func (w *walker) turned(v val, at tok, what string) {
	if !v.turn {
		return
	}
	for _, o := range v.from {
		if o.fn < 0 && o.k&kOwn != 0 {
			w.report(ownPath, at, append(o.steps[:len(o.steps):len(o.steps)], reaches(what, at.line)))
			return
		}
	}
}

// ---- errors that nobody catches ----

var crash = rule{"R123", "One bad request stops the server", "", "Put it in try { … } catch { … } and answer with an error.", "CWE-248", "A10:2025", finding.Medium}

// crashes looks at the call that opens at open: does it throw on bad input,
// with nobody there to catch it?
func (w *walker) crashes(parts []string, open, end int, sc *scope) {
	if w.lang != "js" || finding.IsTest(w.path) {
		return
	}
	what := ""
	switch name := dotted(parts); name {
	case "JSON.parse":
		what = "is not valid JSON"
	case "decodeURIComponent", "decodeURI":
		what = "holds a % that does not belong there, such as /%"
	default:
		return
	}
	args := w.args(open, end)
	if len(args) == 0 || w.has(`uncaughtException`) {
		return
	}
	where, needs, ok := w.unguarded(open)
	if !ok {
		return
	}
	v := w.eval(args[0][0], args[0][1], sc, 0)
	input := false
	for _, o := range v.from {
		input = input || o.fn < 0 && !o.page
	}
	if !input && needs != "" { // the message itself, or what was put together from the pieces
		for _, n := range w.idents(args[0]) {
			input = input || needs == "*" && n != "require" || n == needs
		}
	}
	if !input {
		return
	}
	r := crash
	r.msg = dotted(parts) + "() throws an error when the text " + what + ", and nothing here catches it. " + where + ", so the error does not become an error page: it ends the whole program, for everyone. Anyone can do that with one bad request."
	w.report(r, w.ts[open-1], nil)
}

// unguarded says whether an error thrown at i ends the program. needs is the
// name that holds the input there, "*" for any name, or "".
func (w *walker) unguarded(i int) (where, needs string, ok bool) {
	for k, n := i-1, 0; k >= 0 && n < 20000; k, n = k-1, n+1 {
		w.tick()
		t := w.ts[k]
		if (t.is("}") || t.is(")") || t.is("]")) && t.mate >= 0 && t.mate < k {
			k = t.mate
			continue
		}
		start := -1
		switch {
		case t.is("{"):
			p := w.prevSig(k)
			if p >= 0 && w.ts[p].id("try") {
				return "", "", false
			}
			start = w.startOf(k + 1)
		case t.is("=>"):
			start = w.startOf(k + 1)
		}
		if start < 0 {
			continue
		}
		f := w.byPos[start]
		if f.name != "" && w.serves[f.name] {
			return "This function answers the requests of a bare server", "", true
		}
		p := w.prevSig(start)
		for p >= 0 && (w.ts[p].id("async") || w.ts[p].id("function")) {
			p = w.prevSig(p)
		}
		if p < 0 {
			return "", "", false
		}
		open, first := p, w.ts[p].is("(")
		if !first {
			if !w.ts[p].is(",") {
				return "", "", false
			}
			for open = p - 1; open >= 0 && !w.ts[open].is("("); open-- {
				if t := w.ts[open]; (t.is("}") || t.is(")") || t.is("]")) && t.mate >= 0 {
					open = t.mate
				} else if t.is("{") || t.is(";") {
					return "", "", false
				}
			}
		}
		if open < 2 || w.ts[open-1].kind != lex.Ident {
			return "", "", false
		}
		switch meth := w.ts[open-1].text; meth {
		case "createServer":
			return "This function answers the requests of a bare server", "", true
		case "forEach", "map", "filter", "some", "every", "find", "reduce", "flatMap", "replace", "sort":
			k = open // it runs right here
		case "on", "once", "addListener":
			ev := w.ts[w.skipNL(open+1, len(w.ts)-1)]
			from := w.before(open - 2)
			if ev.kind != lex.String || first {
				return "", "", false
			}
			root := from
			if j := strings.LastIndexByte(root, '.'); j >= 0 {
				root = root[j+1:]
			}
			if r := w.roles[root]; r != "" {
				root = r
			}
			switch {
			case ev.text == "request" && w.has(`createServer`):
				return "This function answers the requests of a bare server", "", true
			case (ev.text == "end" || ev.text == "data" || ev.text == "close") && (root == "req" || root == "request"):
				return "It runs later, when the request has come in, and not while the handler runs", "*", true
			case ev.text == "message" && w.has(`WebSocketServer|WebSocket\.Server|\bws\.Server|\bwss\b`) && root != "process" && root != "parentPort" && root != "worker" && root != "self":
				name := ""
				if len(f.params) > 0 {
					name = f.params[0]
				}
				return "It runs when a message comes in over the socket", name, name != ""
			}
			return "", "", false
		default:
			return "", "", false
		}
	}
	return "", "", false
}

// startOf finds the function whose body begins at i.
func (w *walker) startOf(i int) int {
	if w.bodies == nil {
		w.bodies = map[int]int{}
	}
	if at, ok := w.bodies[i]; ok {
		return at
	}
	return -1
}
