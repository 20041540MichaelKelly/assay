package taint

import (
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

// Project lets a scan follow a value into other files of the same tree: through
// imports in JavaScript, TypeScript and Python, and through packages in Go. It
// is safe for use by many goroutines.
type Project struct {
	// Read returns a file by its path from the root.
	Read func(path string) (finding.File, bool)
	// List returns the names of the files in a folder.
	List func(dir string) []string
	// Files returns the paths of all files; nil when there is only one.
	Files func() []string

	mu    sync.Mutex
	cache map[string]*module
	files int

	houseLock sync.Mutex // for what follows; see enter
	house     *house
	outlines  map[string]*walker
	outlined  int // tokens in them
	routed    map[string][]string
}

const (
	maxHops    = 2    // files followed beyond the first: route, service, repository
	maxProject = 6000 // files read for one tree
)

// module is what is known about another file, or about a Go package.
type module struct {
	funcs   map[string][]*fn
	exports map[string]string // name outside → name inside
	from    []reexport
}

type reexport struct {
	name, as string // "*" for all
	path     string
}

// binding is a name that stands for something in another file.
type binding struct {
	path string // a file, or a folder for Go
	name string // the name there; "*" for the whole file, "default" for its default
}

// Scan is like the function Scan, but follows values into other files.
func (p *Project) Scan(f finding.File) ([]finding.Finding, string) {
	out, _, note := scanFile(f, p, maxHops)
	return out, note
}

// Shape says what other files can notice about a file's functions: which
// parameters reach something dangerous, and what comes back. When it is the
// same before and after a push, the files that call it need no second look.
func (p *Project) Shape(f finding.File) string { return p.shape(f, 3) }

func (p *Project) shape(f finding.File, depth int) string {
	_, fns, _ := scanFile(f, p, maxHops)
	var b strings.Builder
	if depth > 0 && (f.Lang == "js" || f.Lang == "sfc") { // export { x } from "./y" passes y's functions on
		m := &module{exports: map[string]string{}}
		p.readExports(f, m)
		for _, r := range m.from {
			if g, ok := p.Read(r.path); ok {
				b.WriteString(r.name + "=" + r.as + "{" + p.shape(g, depth-1) + "}")
			}
		}
	}
	for _, x := range fns {
		if x.name == "" || len(x.sinks) == 0 && len(x.ret.from) == 0 {
			continue
		}
		b.WriteString(x.name)
		for _, s := range x.sinks {
			b.WriteString("|" + itoa(s.param) + ":" + itoa(int(s.k)))
		}
		for _, o := range x.ret.from {
			b.WriteString(">" + itoa(min(o.fn, 0)) + ":" + itoa(o.param) + ":" + itoa(int(o.k)))
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func itoa(n int) string {
	if n < 0 {
		return "-"
	}
	s := ""
	for {
		s = string(rune('0'+n%10)) + s
		if n /= 10; n == 0 {
			return s
		}
	}
}

// load reads and summarises a file (or a Go package) for a caller that is hops
// away from the limit. The result depends only on the path and hops, never on
// who asks first, so runs are repeatable even when files import each other.
func (p *Project) load(where, lang string, hops int) *module {
	key := itoa(hops) + lang + ":" + where
	p.mu.Lock()
	m, ok := p.cache[key]
	full := p.files >= maxProject
	p.mu.Unlock()
	if ok || full {
		return m
	}
	m = &module{funcs: map[string][]*fn{}, exports: map[string]string{}}
	var paths []string
	if lang == "go" {
		for _, n := range p.List(where) {
			if strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
				paths = append(paths, path.Join(where, n))
			}
		}
		if len(paths) > 60 {
			paths = paths[:60]
		}
	} else {
		paths = []string{where}
	}
	for _, x := range paths {
		f, ok := p.Read(x)
		if !ok || f.Lang != lang && !(lang == "js" && f.Lang == "sfc") || f.IsBundle() {
			continue
		}
		_, fns, _ := scanFile(f, p, hops)
		for _, g := range fns {
			g.path = x
			if g.name != "" {
				m.funcs[g.name] = append(m.funcs[g.name], g)
			}
			if g.class != "" {
				m.funcs[g.class] = append(m.funcs[g.class], g)
			}
		}
		if lang == "js" {
			p.readExports(f, m)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cache == nil {
		p.cache = map[string]*module{}
	}
	if old, ok := p.cache[key]; ok {
		return old
	}
	p.cache[key] = m
	p.files += len(paths)
	return m
}

// find looks a function up by the name other files use for it.
func (p *Project) find(b binding, member, lang string, hops, depth int) *fn {
	if depth > 4 {
		return nil
	}
	m := p.load(b.path, lang, hops)
	if m == nil {
		return nil
	}
	name := b.name
	if member != "" { // ns.find() or service.find()
		if fs := m.funcs[member]; len(fs) == 1 && (name != "*" || m.exports[member] == "") {
			return fs[0]
		}
		if name == "*" {
			name = member
		}
	}
	if in, ok := m.exports[name]; ok {
		name = in
	}
	if member == "" || b.name == "*" {
		if fs := m.funcs[name]; len(fs) == 1 {
			return fs[0]
		}
	}
	for _, r := range m.from {
		if r.name == "*" || r.as == b.name || b.name == "*" && r.as == member {
			next := binding{r.path, b.name}
			if r.name != "*" {
				next.name = r.name
			}
			mem := member
			if b.name == "*" {
				mem = ""
				if r.name == "*" {
					next.name = member
				}
			}
			if f := p.find(next, mem, lang, hops, depth+1); f != nil {
				return f
			}
		}
	}
	return nil
}

// Imports lists the files of the tree (for Go, the folders) that a file imports.
func (p *Project) Imports(f finding.File) []string {
	lang := f.Lang
	if lang == "sfc" {
		lang = "js"
	}
	w := &walker{lang: lang, path: f.Path, src: string(f.Content), proj: p, imports: map[string]binding{}, all: map[string]bool{}}
	switch lang {
	case "js", "python":
		w.ts, _ = tokens(f)
		if lang == "js" {
			w.jsImports()
			m := &module{exports: map[string]string{}}
			p.readExports(f, m)
			for _, r := range m.from {
				w.all[r.path] = true
			}
		} else {
			w.pyImports()
		}
	case "go":
		w.goImports()
		w.all[path.Dir(f.Path)] = true
	default:
		return nil
	}
	for _, b := range w.imports {
		w.all[b.path] = true
	}
	var out []string
	for x := range w.all {
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}

// ---- JavaScript and TypeScript ----

var jsExt = []string{".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte"}

func (p *Project) exists(x string) bool {
	_, ok := p.Read(x)
	return ok
}

func (p *Project) jsFile(base string) string {
	base = strings.TrimPrefix(path.Clean(base), "/")
	if base == ".." || strings.HasPrefix(base, "../") {
		return ""
	}
	switch ext := path.Ext(base); ext {
	case ".js", ".jsx", ".mjs", ".cjs": // TypeScript imports name the built file
		bare := strings.TrimSuffix(base, ext)
		for _, e := range []string{ext, ".ts", ".tsx", ".mts", ".cts"} {
			if p.exists(bare + e) {
				return bare + e
			}
		}
		return ""
	case ".ts", ".tsx", ".vue", ".svelte", ".mts", ".cts":
		if p.exists(base) {
			return base
		}
	case ".json", ".css", ".scss", ".svg", ".png":
		return ""
	}
	for _, e := range jsExt {
		if p.exists(base + e) {
			return base + e
		}
	}
	for _, e := range jsExt[:4] {
		if x := path.Join(base, "index"+e); p.exists(x) {
			return x
		}
	}
	return ""
}

// jsPath resolves an import. Besides relative paths it knows the usual aliases
// for the source folder and the usual folders of a monorepo.
func (p *Project) jsPath(from, spec string) string {
	if spec == "" || strings.HasPrefix(spec, "node:") {
		return ""
	}
	if spec[0] == '.' {
		return p.jsFile(path.Join(path.Dir(from), spec))
	}
	for _, a := range []string{"@/", "~/", "#/", "$lib/", "src/"} {
		rest, ok := strings.CutPrefix(spec, a)
		if !ok {
			continue
		}
		roots := []string{"", "src"}
		if a == "$lib/" {
			roots = []string{"src/lib"}
		} else if a == "src/" {
			roots = []string{"src"}
		}
		for d := path.Dir(from); ; d = path.Dir(d) {
			for _, r := range roots {
				if x := p.jsFile(path.Join(d, r, rest)); x != "" {
					return x
				}
			}
			if d == "." || d == "/" {
				return ""
			}
		}
	}
	if spec[0] == '@' { // @scope/name/rest
		if s := strings.SplitN(spec, "/", 3); len(s) >= 2 {
			rest := "index"
			if len(s) == 3 {
				rest = s[2]
			}
			for _, top := range []string{"packages", "libs", "apps"} {
				for _, mid := range []string{"", "src"} {
					if x := p.jsFile(path.Join(top, s[1], mid, rest)); x != "" {
						return x
					}
				}
			}
		}
	}
	return ""
}

// jsImports reads import and require statements.
func (w *walker) jsImports() {
	ts := w.ts
	bind := func(local, from, name string) {
		if x := w.proj.jsPath(w.path, from); x != "" && local != "" {
			w.imports[local] = binding{x, name}
		}
	}
	for i := 0; i < len(ts); i++ {
		if !ts[i].id("import") && !ts[i].id("require") {
			continue
		}
		if ts[i].id("require") { // const a = require("x"), const { a, b: c } = require("x")
			if i+2 >= len(ts) || !ts[i+1].is("(") || ts[i+2].kind != lex.String || i < 2 || !ts[i-1].is("=") {
				continue
			}
			from := ts[i+2].text
			switch l := i - 2; {
			case ts[l].kind == lex.Ident:
				bind(ts[l].text, from, "*")
				if b, ok := w.imports[ts[l].text]; ok { // module.exports = function
					w.imports[ts[l].text] = binding{b.path, "*"}
				}
			case ts[l].is("}") && ts[l].mate >= 0:
				for _, r := range w.args(ts[l].mate, len(ts)) {
					if n := w.idents(r); len(n) > 0 {
						bind(n[len(n)-1], from, n[0])
					}
				}
			}
			continue
		}
		// find "from 'x'" within the statement
		end, from := -1, ""
		for k := i + 1; k < len(ts) && k < i+600; k++ {
			if ts[k].is(";") || ts[k].is("(") {
				break
			}
			if ts[k].id("from") && k+1 < len(ts) && ts[k+1].kind == lex.String {
				end, from = k, ts[k+1].text
				break
			}
		}
		if end < 0 {
			continue
		}
		k := i + 1
		if ts[k].id("type") && k+1 < end {
			i = end
			continue
		}
		if ts[k].kind == lex.Ident {
			bind(ts[k].text, from, "default")
			k++
			if ts[k].is(",") {
				k++
			}
		}
		k = w.skipNL(k, end)
		if ts[k].is("*") && k+2 < end+1 && ts[k+1].id("as") {
			bind(ts[k+2].text, from, "*")
		} else if ts[k].is("{") {
			for _, r := range w.args(k, end) {
				if n := w.idents(r); len(n) > 0 && n[0] != "type" {
					bind(n[len(n)-1], from, n[0])
				} else if len(n) > 1 { // a class can be imported as a type and injected
					bind(n[len(n)-1], from, n[1])
				}
			}
		}
		i = end
	}
}

// readExports finds the names a file gives to others.
func (p *Project) readExports(f finding.File, m *module) {
	toks, _ := tokens(f)
	w := &walker{lang: "js", ts: toks, path: f.Path}
	ts := w.ts
	for i := 0; i+1 < len(ts); i++ {
		switch {
		case ts[i].id("export") && ts[i+1].id("default"):
			for k := i + 2; k < len(ts) && k < i+6; k++ {
				if ts[k].kind == lex.Ident {
					switch ts[k].text {
					case "async", "function", "new", "class", "abstract":
						continue
					}
					m.exports["default"] = ts[k].text
				}
				if !ts[k].is("*") {
					break
				}
			}
		case ts[i].id("export") && (ts[i+1].is("{") || ts[i+1].is("*")):
			from := ""
			e := i + 2
			if ts[i+1].is("{") && ts[i+1].mate > 0 {
				e = ts[i+1].mate + 1
			}
			for k := e; k+1 < len(ts) && k < e+4; k++ {
				if ts[k].id("from") && ts[k+1].kind == lex.String {
					from = p.jsPath(f.Path, ts[k+1].text)
					if from == "" {
						from = "?"
					}
				}
			}
			if ts[i+1].is("*") {
				if from != "" && from != "?" {
					m.from = append(m.from, reexport{"*", "*", from})
				}
				continue
			}
			for _, r := range w.args(i+1, len(ts)) {
				n := w.idents(r)
				if len(n) == 0 {
					continue
				}
				if from == "" {
					m.exports[n[len(n)-1]] = n[0]
				} else if from != "?" {
					m.from = append(m.from, reexport{n[0], n[len(n)-1], from})
				}
			}
		case ts[i].id("exports") && ts[i+1].is("="): // module.exports = …
			k := w.skipNL(i+2, len(ts))
			if k < len(ts) && ts[k].id("new") {
				k++
			}
			if k >= len(ts) {
				continue
			}
			if ts[k].id("async") && k+1 < len(ts) {
				k++
			}
			if ts[k].id("function") { // by its own name, or by the one that assigned gives it
				m.exports["default"] = "exports"
				if n := k + 1 + boolInt(ts[k+1].is("*")); n < len(ts) && ts[n].kind == lex.Ident {
					m.exports["default"] = ts[n].text
				}
			} else if ts[k].is("(") || ts[k].kind == lex.Ident && k+1 < len(ts) && ts[k+1].is("=>") {
				m.exports["default"] = "exports"
			} else if ts[k].kind == lex.Ident {
				m.exports["default"] = ts[k].text
			} else if ts[k].is("{") {
				for _, r := range w.args(k, len(ts)) {
					if n := w.idents(r); len(n) == 2 {
						m.exports[n[0]] = n[1]
					}
				}
			}
		case ts[i].id("exports") && ts[i+1].is(".") && i+4 < len(ts) && ts[i+3].is("=") && ts[i+4].kind == lex.Ident && ts[i+4].text != "async" && ts[i+4].text != "function":
			m.exports[ts[i+2].text] = ts[i+4].text
		}
	}
}

// ---- Python ----

func (p *Project) pyFile(base string) string {
	base = path.Clean(base)
	if base == ".." || strings.HasPrefix(base, "../") {
		return ""
	}
	for _, x := range []string{base + ".py", path.Join(base, "__init__.py")} {
		if p.exists(x) {
			return x
		}
	}
	return ""
}

func (p *Project) pyPath(from string, dots int, mod string) string {
	rel := strings.ReplaceAll(mod, ".", "/")
	if dots > 0 {
		d := path.Dir(from)
		for ; dots > 1; dots-- {
			d = path.Join(d, "..")
		}
		return p.pyFile(path.Join(d, rel))
	}
	for d := path.Dir(from); ; d = path.Dir(d) {
		if x := p.pyFile(path.Join(d, rel)); x != "" {
			return x
		}
		if d == "." || d == "/" {
			return p.pyFile(path.Join("src", rel))
		}
	}
}

func (w *walker) pyImports() {
	ts := w.ts
	for i := 0; i+1 < len(ts); i++ {
		if !(ts[i].id("from") || ts[i].id("import")) || !w.atStart(i) {
			continue
		}
		end := i
		for end < len(ts) && !ts[end].is(";") {
			end++
		}
		k, dots, mod := i+1, 0, ""
		read := func() {
			for ; k < end; k++ {
				switch {
				case ts[k].is("."):
					if mod == "" {
						dots++
					} else {
						mod += "."
					}
				case ts[k].is("..."):
					dots += 3
				case ts[k].kind == lex.Ident && !ts[k].id("import") && !ts[k].id("as"):
					mod += ts[k].text
				default:
					return
				}
			}
		}
		read()
		if ts[i].id("import") { // import a.b as c
			local := mod
			if k+1 < end && ts[k].id("as") {
				local = ts[k+1].text
			}
			if x := w.proj.pyPath(w.path, 0, mod); x != "" {
				w.imports[local] = binding{x, "*"}
			}
			i = end
			continue
		}
		if k >= end {
			i = end
			continue
		}
		file := w.proj.pyPath(w.path, dots, mod)
		if k++; k < end && ts[k].is("(") {
			k++
		}
		for _, r := range w.args2(k, end) {
			n := w.idents(r)
			if len(n) == 0 {
				continue
			}
			local := n[len(n)-1]
			sub := n[0]
			if mod != "" {
				sub = mod + "." + sub
			}
			if x := w.proj.pyPath(w.path, dots, sub); x != "" && x != file { // a module in a package
				w.imports[local] = binding{x, "*"}
			} else if file != "" {
				w.imports[local] = binding{file, n[0]}
			}
		}
		i = end
	}
}

// ---- Go ----

var reGoMod = regexp.MustCompile(`(?m)^module\s+(\S+)`)
var reGoImport = regexp.MustCompile(`(?m)^\s*(?:import\s+)?([\w.]+\s+)?"([\w./~-]+)"\s*(?://.*)?$`)

func (w *walker) goImports() {
	root, name := "", ""
	for d := path.Dir(w.path); ; d = path.Dir(d) {
		if f, ok := w.proj.Read(path.Join(d, "go.mod")); ok {
			if m := reGoMod.FindSubmatch(f.Content); m != nil {
				root, name = d, string(m[1])
			}
			break
		}
		if d == "." || d == "/" {
			break
		}
	}
	w.here = path.Dir(w.path)
	if name == "" {
		return
	}
	head := w.src[:min(len(w.src), 20000)]
	for _, m := range reGoImport.FindAllStringSubmatch(head, -1) {
		rest, ok := strings.CutPrefix(m[2], name)
		if !ok || rest != "" && rest[0] != '/' {
			continue
		}
		local := strings.TrimSpace(m[1])
		if local == "" {
			local = path.Base(m[2])
		}
		w.imports[local] = binding{path.Join(root, rest), "*"}
	}
}

// Method names too common to be matched to a package by name alone.
var goCommon = map[string]bool{"Get": true, "Set": true, "Query": true, "QueryRow": true, "Exec": true, "Close": true, "Read": true, "Write": true, "Do": true, "Run": true, "Scan": true, "String": true, "Error": true,
	"Open": true, "Start": true, "Stop": true, "Next": true, "Add": true, "Delete": true, "Put": true, "Post": true, "Find": true, "Print": true, "Printf": true, "Info": true, "Warn": true, "Debug": true, "Handle": true, "Encode": true, "Decode": true, "Send": true, "Load": true, "Store": true, "Prepare": true, "Begin": true, "Commit": true, "Where": true, "First": true, "Header": true, "Param": true}

// instances notes names that hold an object of an imported class:
// "repo = new UserRepo(…)", "private repo: UserRepo", "repo = UserRepo(…)".
func (w *walker) instances() {
	for i := 0; i+2 < len(w.ts); i++ {
		if w.ts[i].kind != lex.Ident || !(w.ts[i+1].is("=") || w.ts[i+1].is(":")) {
			continue
		}
		k := i + 2
		if w.ts[k].id("new") {
			k++
		}
		if k >= len(w.ts) || w.ts[k].kind != lex.Ident || w.ts[k].text[0] < 'A' || w.ts[k].text[0] > 'Z' {
			continue
		}
		if b, ok := w.imports[w.ts[k].text]; ok {
			if _, taken := w.imports[w.ts[i].text]; !taken {
				w.holds[w.ts[i].text] = b
			}
		}
	}
}

// outside finds the function in another file that a call refers to.
func (w *walker) outside(parts []string) *fn {
	if w.proj == nil || w.hops == 0 {
		return nil
	}
	n := len(parts)
	last := parts[n-1]
	hops := w.hops - 1
	if w.lang == "go" {
		if n == 2 {
			if b, ok := w.imports[parts[0]]; ok {
				return w.proj.find(b, last, "go", hops, 0)
			}
		}
		if n == 1 || !goCommon[last] {
			if m := w.proj.load(w.here, "go", hops); m != nil {
				var other []*fn
				for _, f := range m.funcs[last] {
					if f.path != w.path {
						other = append(other, f)
					}
				}
				if len(other) == 1 {
					return other[0]
				} else if len(other) > 1 {
					return nil
				}
			}
		}
		if n >= 2 && !goCommon[last] { // a method of a type from one of our packages
			var hit *fn
			for _, b := range w.imports {
				if m := w.proj.load(b.path, "go", hops); m != nil && len(m.funcs[last]) > 0 {
					if len(m.funcs[last]) > 1 || hit != nil {
						return nil
					}
					hit = m.funcs[last][0]
				}
			}
			return hit
		}
		return nil
	}
	if n == 1 {
		if b, ok := w.imports[last]; ok {
			if b.name == "*" && w.lang == "js" { // const f = require("./f")
				b.name = "default"
			}
			return w.proj.find(b, "", w.lang, hops, 0)
		}
		return nil
	}
	if b, ok := w.imports[dotted(parts[:n-1])]; ok {
		return w.proj.find(b, last, w.lang, hops, 0)
	}
	recv := strings.TrimSuffix(parts[n-2], "()")
	if b, ok := w.holds[recv]; ok {
		return w.proj.find(b, last, w.lang, hops, 0)
	}
	return nil
}
