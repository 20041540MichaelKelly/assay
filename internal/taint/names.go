package taint

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/lex"
)

// A file can call things what it likes. This part works out what they are:
// const { exec: run } = require("child_process") makes run() a shell, and in
// http.createServer((q, s) => …) q is the request.

// modules maps the name of a package to the name the rules use for it.
var modules = map[string]string{
	"child_process": "child_process", "mz/child_process": "child_process", "child-process-promise": "child_process", "cross-spawn": "child_process.spawn", "shell-exec": "child_process.exec",
	"async-execute": "child_process.exec", "async-exec": "child_process.exec", "await-exec": "child_process.exec", "then-exec": "child_process.exec", "sync-exec": "child_process.exec", "exec-sync": "child_process.exec", "execsync": "child_process.exec",
	"node-exec-promise": "child_process", "promisify-child-process": "child_process", "child-process-es6-promise": "child_process", "child_process_promise": "child_process",
	"fs": "fs", "fs/promises": "fs", "fs-extra": "fs", "graceful-fs": "fs", "mz/fs": "fs", "path": "path", "path/posix": "path", "url": "url", "vm": "vm", "util": "util",
	"http": "http", "https": "https", "http2": "http2", "node-fetch": "fetch", "cross-fetch": "fetch", "axios": "axios", "got": "got", "request": "request", "request-promise": "request", "request-promise-native": "request",
	"fstream": "fstream", "needle": "needle", "superagent": "superagent", "undici": "undici", "shelljs": "shelljs", "execa": "execa", "jquery": "$",
}

// reInterop matches the helpers that compilers put around a module.
var reInterop = regexp.MustCompile(`^(?:__importStar|__importDefault|__toESM|_*interop\w*)$`)

// expr reads a value that is a module or a part of one: require("x").y,
// promisify(cp.exec), or a name that is already known. It returns the index
// after it, or 0.
func (w *walker) module(i int) (string, int) {
	ts := w.ts
	if i >= len(ts) || ts[i].kind != lex.Ident {
		return "", 0
	}
	if ts[i].id("await") {
		i++
	}
	if i+3 < len(ts) && (ts[i].id("require") || ts[i].id("import") || reInterop.MatchString(ts[i].text)) && ts[i+1].is("(") {
		if ts[i+2].kind != lex.String {
			if ts[i].id("require") {
				return "", 0
			}
			name, n := w.module(i + 2) // __importStar(require("x"))
			if n == 0 || ts[i+1].mate < 0 || !ts[n].is(")") && !ts[n].is(",") {
				return "", 0
			}
			return w.members(name, ts[i+1].mate+1)
		}
		name := modules[strings.TrimPrefix(ts[i+2].text, "node:")]
		if name == "" || !ts[i+3].is(")") {
			return "", 0
		}
		return w.members(name, i+4)
	}
	if n, end := w.chain(i, len(ts)); n[len(n)-1] == "promisify" && end < len(ts) && ts[end].is("(") {
		name, n := w.module(end + 1)
		if n == 0 {
			return "", 0
		}
		return name, ts[end].mate + 1
	}
	if name := w.mods[ts[i].text]; name != "" {
		return w.members(name, i+1)
	}
	if w.asIs[ts[i].text] {
		return w.members(ts[i].text, i+1)
	}
	return "", 0
}

func (w *walker) members(name string, i int) (string, int) {
	for i+1 < len(w.ts) && w.ts[i].is(".") && w.ts[i+1].kind == lex.Ident {
		if m := w.ts[i+1].text; m != "promises" && m != "default" && m != "async" {
			name += "." + m
		}
		i += 2
	}
	return name, i
}

// findNames fills mods, selfs and roles for a JavaScript file.
func (w *walker) findNames() {
	w.mods, w.selfs, w.roles = map[string]string{}, map[string]bool{}, map[string]string{}
	w.protos, w.serves, w.asIs = map[string]bool{}, map[string]bool{}, map[string]bool{}
	ts := w.ts
	bind := func(local, name string) {
		if local != "" && name != local {
			w.mods[local] = name
		} else if local != "" {
			w.asIs[local] = true
		}
	}
	for i := 0; i+1 < len(ts); i++ {
		switch {
		case ts[i].id("prototype") && i > 1 && ts[i-1].is("."):
			w.protos[ts[i-2].text] = true
		case ts[i].id("createServer") && ts[i+1].is("("):
			for _, r := range w.args(i+1, len(ts)) {
				if t, ok := w.alone(r); ok && t.kind == lex.Ident {
					w.serves[t.text] = true
				} else if a := w.skipNL(r[0], r[1]); a < r[1] && ts[a].kind == lex.Ident { // this.handle, this.handle.bind(this)
					if p, _ := w.chain(a, r[1]); len(p) > 1 {
						if p[len(p)-1] == "bind" {
							p = p[:len(p)-1]
						}
						w.serves[p[len(p)-1]] = true
					}
				}
			}
		case ts[i].is("=") && i > 0:
			if ts[i+1].id("this") && ts[i-1].kind == lex.Ident && (i+2 >= len(ts) || ts[i+2].kind == lex.Newline || ts[i+2].is(";") || ts[i+2].is(",")) {
				if p := w.prevSig(i - 1); p < 0 || !ts[p].is(".") {
					w.selfs[ts[i-1].text] = true
				}
				continue
			}
			name, end := w.module(w.skipNL(i+1, len(ts)))
			if end == 0 {
				for k := i + 2; k+1 < len(ts) && k < i+8 && ts[k].kind != lex.Newline && !ts[k].is(";"); k++ {
					if ts[k].is("||") || ts[k].is("??") { // opts.fs || fs
						name, end = w.module(k + 1)
						break
					}
				}
			}
			if end == 0 {
				continue
			}
			if end < len(ts) && ts[end].is("(") {
				continue // the result of a call, not the thing itself
			}
			l := i - 1
			if ts[l].kind == lex.Ident {
				if p := w.prevSig(l); p < 0 || !ts[p].is(".") {
					bind(ts[l].text, name)
				}
			} else if ts[l].is("}") && ts[l].mate >= 0 {
				for _, r := range w.args(ts[l].mate, len(ts)) {
					if n := w.idents(r); len(n) > 0 && n[0] == "promises" {
						bind(n[len(n)-1], name)
					} else if len(n) > 0 {
						bind(n[len(n)-1], name+"."+n[0])
					}
				}
			}
		case ts[i].id("import") && !ts[i+1].is("(") && !ts[i+1].is("."):
			end := i + 1
			for end < len(ts) && end < i+400 && !ts[end].id("from") && !ts[end].is(";") {
				end++
			}
			if end+1 >= len(ts) || !ts[end].id("from") || ts[end+1].kind != lex.String {
				continue
			}
			name := modules[strings.TrimPrefix(ts[end+1].text, "node:")]
			if name == "" {
				i = end
				continue
			}
			k := i + 1
			if ts[k].kind == lex.Ident {
				bind(ts[k].text, name)
				if k++; ts[k].is(",") {
					k++
				}
			}
			if k = w.skipNL(k, end); ts[k].is("*") && k+2 <= end {
				bind(ts[k+2].text, name)
			} else if ts[k].is("{") {
				for _, r := range w.args(k, end) {
					if n := w.idents(r); len(n) > 0 && n[0] == "promises" {
						bind(n[len(n)-1], name)
					} else if len(n) > 0 {
						bind(n[len(n)-1], name+"."+n[0])
					}
				}
			}
			i = end
		case ts[i].is("("):
			w.findRoles(i)
		}
	}
}

// findRoles notes what a server's handler calls the request and the response.
func (w *walker) findRoles(open int) {
	ts := w.ts
	m := w.mate(open, len(ts))
	if m+1 >= len(ts) || !(ts[m+1].is("{") || ts[m+1].is("=>")) {
		return
	}
	list := w.args(open, len(ts))
	if len(list) < 2 || len(list) > 4 {
		return
	}
	a, b := w.skipNL(list[0][0], list[0][1]), w.skipNL(list[1][0], list[1][1])
	if a >= list[0][1] || b >= list[1][1] || ts[a].kind != lex.Ident || ts[b].kind != lex.Ident {
		return
	}
	p := w.prevSig(open)
	if p >= 0 && ts[p].id("function") {
		p = w.prevSig(p)
	}
	if p >= 0 && ts[p].id("async") {
		p = w.prevSig(p)
	}
	server := false
	if p >= 2 && ts[p].is("(") { // createServer(function (a, b) {
		server = ts[p-1].id("createServer")
	} else if p >= 3 && ts[p].is(",") { // server.on("request", (a, b) => {
		server = ts[p-1].kind == lex.String && ts[p-1].text == "request" && ts[p-2].is("(") && (ts[p-3].id("on") || ts[p-3].id("addListener"))
	}
	x, y := ts[a].text, ts[b].text
	if server && len(x) > 1 && len(y) > 1 || strings.EqualFold(strings.Trim(x, "_$"), "request") && strings.HasPrefix(strings.ToLower(strings.Trim(y, "_$")), "res") ||
		strings.EqualFold(strings.Trim(x, "_$"), "req") && strings.HasPrefix(strings.ToLower(strings.Trim(y, "_$")), "res") {
		if x != "request" {
			w.roles[x] = "req"
		}
		if y != "response" {
			w.roles[y] = "res"
		}
	}
}

// resChain are calls on a response that hand the response back.
var resChain = map[string]bool{"status()": true, "code()": true, "type()": true, "set()": true, "header()": true, "setHeader()": true, "append()": true, "cookie()": true, "vary()": true, "contentType()": true}

// real gives a chain of names the form that the rules know.
func (w *walker) real(parts []string) []string {
	if w.lang != "js" || len(parts) == 0 {
		return parts
	}
	head := parts[0]
	if name := w.mods[head]; name != "" {
		if len(parts) > 1 && parts[1] == "default" {
			parts = parts[1:]
		}
		return append(strings.Split(name, "."), parts[1:]...)
	}
	if w.selfs[head] {
		parts = append([]string{"this"}, parts[1:]...)
		head = "this"
	} else if name := w.roles[head]; name != "" {
		parts = append([]string{name}, parts[1:]...)
		head = name
	}
	if head == "this" && len(parts) > 2 && (parts[1] == "request" || parts[1] == "req") && (fieldSource[parts[2]] || parts[2] == "url" || parts[2] == "originalUrl") {
		return append([]string{"req"}, parts[2:]...)
	}
	if len(parts) > 2 && (head == "res" || head == "response" || head == "reply") {
		out := parts[:1:1]
		for i, p := range parts[1:] {
			if i+2 < len(parts) && resChain[p] {
				continue
			}
			out = append(out, p)
		}
		return out
	}
	return parts
}

// ---- objects that keep something ----

type class struct {
	name    string
	a, b    int // its body
	extends bool
}

func (w *walker) findClasses() {
	for i := 0; i+2 < len(w.ts); i++ {
		if !w.ts[i].id("class") {
			continue
		}
		if p := w.prevSig(i); p >= 0 && w.ts[p].is(".") {
			continue
		}
		name := ""
		if w.ts[i+1].kind == lex.Ident && !w.ts[i+1].id("extends") {
			name = w.ts[i+1].text
		} else {
			name = w.assigned(i)
		}
		for k := i + 1; k < len(w.ts) && k < i+80; k++ {
			if w.ts[k].is("(") {
				k = w.mate(k, len(w.ts))
				continue
			}
			if w.ts[k].is("{") {
				w.classes = append(w.classes, class{name: name, a: k, b: w.mate(k, len(w.ts)), extends: w.hasAny([2]int{i, k}, "extends")})
				break
			}
			if w.ts[k].is(";") || w.ts[k].is(")") {
				break
			}
		}
	}
}

func (w *walker) classAt(i int) (c class, ok bool) {
	for _, x := range w.classes {
		if i > x.a && i < x.b && (!ok || x.a > c.a) {
			c, ok = x, true
		}
	}
	return
}

// self is what an object calls itself.
func (w *walker) self() string {
	if w.lang == "python" {
		return "self"
	}
	return "this"
}

// owner says which object "this" is in the function that starts at i: a class,
// or the X of X.prototype.name = function, or of function X() { this… }.
func (w *walker) owner(i int, f *fn) string {
	if c, ok := w.classAt(i); ok {
		return "class " + c.name + itoa(c.a)
	}
	if w.lang == "python" {
		return ""
	}
	p := w.prevSig(i)
	if p >= 0 && w.ts[p].id("async") {
		p = w.prevSig(p)
	}
	if p >= 0 && w.ts[p].is("=") { // X.prototype.name = function
		var names []string
		for k := w.prevSig(p); k >= 0 && k > p-16; k -= 2 {
			if w.ts[k].kind != lex.Ident {
				break
			}
			names = append(names, w.ts[k].text)
			if k == 0 || !w.ts[k-1].is(".") {
				break
			}
		}
		for k, n := range names {
			if n == "prototype" && k+1 < len(names) {
				return names[k+1]
			}
		}
		if len(names) == 2 && names[1] == "this" { // this.name = function, in the function that makes the object
			return ""
		}
	}
	if p >= 0 && (w.ts[p].is(":") || w.ts[p].is("{") || w.ts[p].is(",") || w.ts[p].is("}")) { // X.prototype = { name: function
		for k, d := p, 0; k >= 0 && w.work < budget; k-- {
			w.work++
			if w.ts[k].is("}") && w.ts[k].mate >= 0 {
				k = w.ts[k].mate
				continue
			}
			if !w.ts[k].is("{") {
				continue
			}
			if d++; d > 1 {
				break
			}
			q := w.prevSig(k)
			if q > 2 && w.ts[q].is("=") && w.ts[q-1].id("prototype") && w.ts[q-2].is(".") {
				return w.ts[q-3].text
			}
			if q >= 0 && (w.ts[q].is("=") || w.ts[q].is("(") || w.ts[q].id("return") || w.ts[q].is(",") || w.ts[q].is(":") || w.ts[q].id("default")) {
				return "object " + itoa(k)
			}
		}
	}
	if f.name != "" && (f.name[0] >= 'A' && f.name[0] <= 'Z' || w.protos[f.name]) {
		return f.name
	}
	return ""
}

// keep remembers what a method leaves in this.name, for the other methods.
func (w *walker) keep(owner string, vars map[string]val) {
	for name, v := range vars {
		if len(v.from) == 0 {
			continue
		}
		key := owner + "\x00" + name
		if strings.HasPrefix(name, "req.") { // req.name, for the handlers after this one
			if v.from[0].fn >= 0 {
				continue
			}
			key = name
		} else if owner == "" || !strings.HasPrefix(name, w.self()+".") {
			continue
		}
		if w.inst == nil {
			w.inst = map[string]val{}
		}
		old, had := w.inst[key]
		now := v
		if had {
			now = join(old, v)
		}
		if !had || !same(old, now) {
			w.inst[key] = now
			w.dirty = true
		}
	}
}

func same(a, b val) bool {
	if len(a.from) != len(b.from) || a.sql != b.sql || a.html != b.html {
		return false
	}
	for i := range a.from {
		if a.from[i].k != b.from[i].k || a.from[i].part != b.from[i].part {
			return false
		}
	}
	return true
}

// kept finds what another method left in this.a.b.
func (w *walker) kept(parts []string, sc *scope) (val, bool) {
	if len(parts) < 2 || len(w.inst) == 0 {
		return val{}, false
	}
	if parts[0] == "req" {
		v, ok := w.inst["req."+parts[1]]
		return v, ok
	}
	if parts[0] != w.self() {
		return val{}, false
	}
	if sc.owner == "" {
		return val{}, false
	}
	for n := len(parts); n >= 2; n-- {
		if v, ok := w.inst[sc.owner+"\x00"+dotted(parts[:n])]; ok {
			return v, true
		}
	}
	return val{}, false
}

// ---- packages that are published ----

// published says whether a file belongs to a package made for others to
// install. What such a package exports is called by strangers.
func (p *Project) published(file string) bool {
	for d := path.Dir(file); ; d = path.Dir(d) {
		f, ok := p.Read(path.Join(d, "package.json"))
		if ok {
			var m struct {
				Private       bool
				Name          string
				Version       string
				Repository    any
				Files         any
				Exports       any
				PublishConfig any
				Keywords      []any
				Homepage      string
				Bugs          any
				Types         string
				Bin           any
			}
			if json.Unmarshal(f.Content, &m) != nil || m.Name == "" {
				return false
			}
			return !m.Private && m.Version != "" && (m.Repository != nil || m.Files != nil || m.Exports != nil || m.PublishConfig != nil || len(m.Keywords) > 0 || m.Homepage != "" || m.Bugs != nil || m.Types != "" || m.Bin != nil)
		}
		if d == "." || d == "/" {
			return false
		}
	}
}
