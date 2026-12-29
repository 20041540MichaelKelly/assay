// Package fix writes the repair for a finding. It only proposes: the caller
// applies a patch to a copy, grades that copy again, and offers the patch when
// the problem is gone and nothing new came in.
package fix

import (
	"go/format"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

// Edit replaces the bytes [From, To) of a file with Text.
type Edit struct {
	From, To int
	Text     string
}

// Patch is a proposed change to one file.
type Patch struct {
	Edits []Edit
	Did   string // what it does, in a sentence
	Then  string // what the person still has to do or look at; "" when nothing
}

// Apply returns the file with the patch in it, or false when edits overlap.
func (p Patch) Apply(src []byte) ([]byte, bool) {
	es := append([]Edit(nil), p.Edits...)
	sort.SliceStable(es, func(i, j int) bool { return es[i].From < es[j].From })
	var out []byte
	at := 0
	for _, e := range es {
		if e.From < at || e.To < e.From || e.To > len(src) {
			return nil, false
		}
		out = append(append(out, src[at:e.From]...), e.Text...)
		at = e.To
	}
	return append(out, src[at:]...), len(es) > 0
}

// Project answers questions about the files around the one to repair.
type Project struct {
	// Uses says whether the project depends on a package.
	Uses func(name string) bool
}

// Propose lists ways to repair x, the best one first. It returns nothing when
// a person has to decide.
func Propose(f finding.File, x finding.Finding, p Project) []Patch {
	if p.Uses == nil {
		p.Uses = func(string) bool { return false }
	}
	d := open(f, p)
	if d == nil {
		return nil
	}
	defer func() { _ = recover() }() // a repair is an offer; no offer is fine
	return d.propose(x)
}

func (d *doc) propose(x finding.Finding) (out []Patch) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	switch x.RuleID {
	case "T201", "L201":
		return d.sql(x)
	case "T202", "L202":
		return d.command(x)
	case "T203":
		return d.code(x)
	case "T204", "L204", "T213":
		return d.html(x)
	case "T205":
		return d.path(x)
	case "T207":
		return d.redirect(x)
	case "T209":
		return d.nosql(x)
	case "T211", "L211":
		return d.pattern(x)
	case "R119", "T210", "L210":
		return d.slow(x)
	case "T212":
		return d.merge(x)
	case "L205":
		return d.selector(x)
	case "R104":
		return d.random(x)
	case "R110":
		return d.workflow(x)
	case "R120":
		return d.first(x)
	case "R123":
		return d.crash(x)
	case "R125":
		return d.log(x)
	case "R116":
		return d.hidden()
	}
	if strings.HasPrefix(x.RuleID, "S") {
		return d.secret(x)
	}
	return d.swap(x)
}

// Sound says whether src still reads as a program: for Go it parses it, and for
// the others it checks that every bracket and string still closes.
func Sound(lang string, before, after []byte) bool {
	switch lang {
	case "go":
		_, err := parser.ParseFile(token.NewFileSet(), "", after, parser.SkipObjectResolution)
		return err == nil
	case "js", "python":
		a, note := balance(lang, before)
		b, note2 := balance(lang, after)
		return b <= a && (note2 == "" || note != "")
	}
	return true
}

func balance(lang string, src []byte) (open int, note string) {
	ts, _, note := lex.LexNote(lang, src)
	var st []string
	for _, t := range ts {
		if t.Kind != lex.Punct {
			continue
		}
		switch t.Text {
		case "(", "[", "{":
			st = append(st, t.Text)
		case ")", "]", "}":
			want := map[string]string{")": "(", "]": "[", "}": "{"}[t.Text]
			if len(st) == 0 || st[len(st)-1] != want {
				open++
			} else {
				st = st[:len(st)-1]
			}
		}
	}
	return open + len(st), note
}

// Tidy formats a Go file after a repair. Others are left as they are.
func Tidy(lang string, src []byte) []byte {
	if lang == "go" {
		if out, err := format.Source(src); err == nil {
			return out
		}
	}
	return src
}

// ---- a file with its tokens ----

type doc struct {
	f    finding.File
	p    Project
	src  string
	lang string
	ts   []lex.Token
	mate []int
	q    byte // the quote to write; 0 for what most of the file uses
}

func open(f finding.File, p Project) *doc {
	d := &doc{f: f, p: p, src: string(f.Content), lang: f.Lang}
	if d.lang == "sfc" {
		d.lang = "js"
		s, _ := lex.Component(f.Path, f.Content)
		d.ts, _ = lex.Lex("js", s)
	} else if d.lang == "js" || d.lang == "python" || d.lang == "go" {
		d.ts, _ = lex.Lex(d.lang, f.Content)
	}
	d.mate = make([]int, len(d.ts))
	var st []int
	for i, t := range d.ts {
		d.mate[i] = -1
		if t.Kind != lex.Punct {
			continue
		}
		switch t.Text {
		case "(", "[", "{":
			st = append(st, i)
		case ")", "]", "}":
			if len(st) > 0 {
				d.mate[i], d.mate[st[len(st)-1]] = st[len(st)-1], i
				st = st[:len(st)-1]
			}
		}
	}
	return d
}

func (d *doc) is(i int, s string) bool {
	return i >= 0 && i < len(d.ts) && d.ts[i].Kind == lex.Punct && d.ts[i].Text == s
}

func (d *doc) id(i int, names ...string) bool {
	if i < 0 || i >= len(d.ts) || d.ts[i].Kind != lex.Ident {
		return false
	}
	for _, n := range names {
		if d.ts[i].Text == n {
			return true
		}
	}
	return len(names) == 0
}

func (d *doc) skip(i, end int) int {
	for i < end && d.ts[i].Kind == lex.Newline {
		i++
	}
	return i
}

func (d *doc) back(i int) int {
	for i > 0 && d.ts[i-1].Kind == lex.Newline {
		i--
	}
	return i
}

// span is a range of tokens.
type span struct{ a, b int }

func (d *doc) trim(s span) span {
	s.a = d.skip(s.a, s.b)
	for s.b > s.a && d.ts[s.b-1].Kind == lex.Newline {
		s.b--
	}
	return s
}

func (d *doc) text(s span) string {
	if s = d.trim(s); s.a >= s.b {
		return ""
	}
	return d.src[d.ts[s.a].Pos:d.ts[s.b-1].End]
}

func (d *doc) edit(s span, text string) Edit {
	s = d.trim(s)
	return Edit{d.ts[s.a].Pos, d.ts[s.b-1].End, text}
}

// args splits the brackets that open at i at their commas.
func (d *doc) args(i int) (out []span) {
	m := d.mate[i]
	if m < 0 {
		return nil
	}
	a := i + 1
	for k := i + 1; k < m; k++ {
		if d.mate[k] > k {
			k = d.mate[k]
			continue
		}
		if d.is(k, ",") {
			out = append(out, span{a, k})
			a = k + 1
		}
	}
	if s := d.trim(span{a, m}); s.a < s.b {
		out = append(out, span{a, m})
	}
	return out
}

// split divides a range at an operator that stands outside brackets.
func (d *doc) split(s span, op string) (out []span) {
	a := s.a
	for k := s.a; k < s.b; k++ {
		if d.mate[k] > k {
			k = d.mate[k]
			continue
		}
		if d.is(k, op) {
			out = append(out, span{a, k})
			a = k + 1
		}
	}
	return append(out, span{a, s.b})
}

// call finds the call that a finding points at: the "(" and the first token of
// the name in front of it.
func (d *doc) call(x finding.Finding) (open, name int, ok bool) {
	for i, t := range d.ts {
		if t.Line != x.Line || t.Kind != lex.Ident {
			continue
		}
		if t.Col == x.Column && d.is(i+1, "(") {
			return i + 1, d.first0(i), true
		}
	}
	return 0, 0, false
}

// first0 goes back to where a dotted name starts: a.b.c from c.
func (d *doc) first0(i int) int {
	for i > 1 && (d.is(i-1, ".") || d.is(i-1, "?.")) {
		k := i - 2
		if d.is(k, ")") || d.is(k, "]") {
			if d.mate[k] < 1 {
				return i
			}
			k = d.mate[k] - 1
		}
		if !d.id(k) {
			return i
		}
		i = k
	}
	return i
}

// exprEnd finds the end of the expression that starts at i.
func (d *doc) exprEnd(i int) int {
	start := i
	for i < len(d.ts) {
		t := d.ts[i]
		if d.mate[i] > i {
			i = d.mate[i] + 1
			continue
		}
		if t.Kind == lex.Punct && (t.Text == ";" || t.Text == "," || t.Text == ")" || t.Text == "]" || t.Text == "}") {
			return i
		}
		if t.Kind == lex.Newline && i > start {
			n := d.skip(i, len(d.ts))
			joined := d.ts[i-1].Kind == lex.Punct && strings.Contains(" + - * / && || ?? ? : = == === . => , ", " "+d.ts[i-1].Text+" ")
			if n < len(d.ts) && d.lang == "js" && d.ts[n].Kind == lex.Punct && strings.Contains(" + && || ?? ? : . ?. ", " "+d.ts[n].Text+" ") {
				joined = true
			}
			if !joined {
				return i
			}
		}
		i++
	}
	return i
}

// piece is a part of a text that a program puts together: written text, or a value.
type piece struct {
	lit  string // as it is, with escapes undone
	expr string // source of the value; "" for text
	at   span   // tokens of the value, when it stands outside a template
	in   []lex.Token
}

// pieces takes a text apart: "a" + b, `a${b}`, f"a{b}", "a %s" % b, fmt.Sprintf("a %s", b).
func (d *doc) pieces(s span) ([]piece, bool) {
	s = d.trim(s)
	if s.a >= s.b {
		return nil, false
	}
	if d.is(s.a, "(") && d.mate[s.a] == s.b-1 {
		return d.pieces(span{s.a + 1, s.b - 1})
	}
	if ps := d.split(s, "+"); len(ps) > 1 {
		var out []piece
		for _, p := range ps {
			x, ok := d.pieces(p)
			if !ok {
				return nil, false
			}
			out = append(out, x...)
		}
		return out, true
	}
	if d.lang == "python" {
		if ps := d.split(s, "%"); len(ps) == 2 && d.lone(ps[0], lex.String) {
			vals := []span{ps[1]}
			if v := d.trim(ps[1]); d.is(v.a, "(") && d.mate[v.a] == v.b-1 {
				vals = d.args(v.a)
			}
			return d.fill(d.ts[d.trim(ps[0]).a], vals, regexp.MustCompile(`%[sd]`))
		}
		if d.ts[s.a].Kind == lex.String && d.is(s.a+1, ".") && d.id(s.a+2, "format") && d.is(s.a+3, "(") && d.mate[s.a+3] == s.b-1 {
			return d.fill(d.ts[s.a], d.args(s.a+3), regexp.MustCompile(`\{\d?\}`))
		}
	}
	if d.lang == "go" && d.id(s.a, "fmt") && d.id(s.a+2, "Sprintf") && d.is(s.a+3, "(") && d.mate[s.a+3] == s.b-1 {
		if args := d.args(s.a + 3); len(args) > 0 && d.lone(args[0], lex.String) {
			return d.fill(d.ts[d.trim(args[0]).a], args[1:], regexp.MustCompile(`%[svdq]`))
		}
		return nil, false
	}
	if s.b == s.a+1 {
		switch t := d.ts[s.a]; t.Kind {
		case lex.String:
			return []piece{{lit: undo(t, d.src)}}, true
		case lex.Template:
			var out []piece
			for _, p := range t.Parts {
				if p.Expr == nil {
					out = append(out, piece{lit: unescape(p.Lit)})
				} else if len(p.Expr) > 0 {
					out = append(out, piece{expr: d.src[p.Expr[0].Pos:p.Expr[len(p.Expr)-1].End], in: p.Expr})
				}
			}
			return out, true
		}
	}
	if d.lang == "python" { // "a" "b" are one text
		all := true
		var out []piece
		for i := s.a; i < s.b; i++ {
			if d.ts[i].Kind == lex.Newline {
				continue
			}
			if d.ts[i].Kind != lex.String && d.ts[i].Kind != lex.Template {
				all = false
				break
			}
			x, _ := d.pieces(span{i, i + 1})
			out = append(out, x...)
		}
		if all {
			return out, true
		}
	}
	for _, op := range []string{"-", "*", "/", "?", "||", "&&", "??", "=", "if", ","} { // needs brackets, or says something else
		if len(d.split(s, op)) > 1 {
			return []piece{{expr: "(" + d.text(s) + ")", at: s}}, true
		}
	}
	return []piece{{expr: d.text(s), at: s}}, true
}

func (d *doc) lone(s span, k lex.Kind) bool {
	s = d.trim(s)
	return s.b == s.a+1 && d.ts[s.a].Kind == k
}

func (d *doc) fill(t lex.Token, vals []span, mark *regexp.Regexp) ([]piece, bool) {
	text := undo(t, d.src)
	at := mark.FindAllStringIndex(text, -1)
	if len(at) != len(vals) {
		return nil, false
	}
	var out []piece
	from := 0
	for i, m := range at {
		out = append(out, piece{lit: strings.ReplaceAll(text[from:m[0]], "%%", "%")}, piece{expr: d.text(vals[i]), at: d.trim(vals[i])})
		from = m[1]
	}
	return append(out, piece{lit: strings.ReplaceAll(text[from:], "%%", "%")}), true
}

// undo reads a string literal.
func undo(t lex.Token, src string) string {
	if raw := src[t.Pos:t.End]; len(raw) > 0 && (raw[0] == '`' || raw[0] == 'r' && len(raw) > 1 && (raw[1] == '"' || raw[1] == '\'')) {
		return t.Text
	}
	return unescape(t.Text)
}

func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '\n':
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// quote writes a string literal for the language, in the style the file uses.
func (d *doc) quote(s string) string {
	q := byte('"')
	if d.lang != "go" && (d.q == '\'' || d.q == 0 && strings.Count(d.src, "'") > strings.Count(d.src, `"`)) {
		q = '\''
	}
	if strings.IndexByte(s, q) >= 0 && d.lang != "go" {
		if o := byte('"' + '\'' - q); strings.IndexByte(s, o) < 0 {
			q = o
		}
	}
	if strings.Contains(s, "\n") {
		switch d.lang {
		case "python":
			if !strings.Contains(s, `"""`) && !strings.Contains(s, `\`) {
				return `"""` + s + `"""`
			}
		default:
			if !strings.ContainsAny(s, "`\\") && !strings.Contains(s, "${") {
				return "`" + s + "`"
			}
		}
	}
	r := strings.NewReplacer(`\`, `\\`, string(q), `\`+string(q), "\n", `\n`, "\t", `\t`, "\r", `\r`)
	return string(q) + r.Replace(s) + string(q)
}

// like makes quote write what the text in s is written with.
func (d *doc) like(s span) {
	for i := s.a; i < s.b; i++ {
		if d.ts[i].Kind != lex.String && !(d.ts[i].Kind == lex.Template && d.lang == "python") {
			continue
		}
		raw := strings.TrimLeft(d.src[d.ts[i].Pos:d.ts[i].End], "rRbBuUfF")
		if len(raw) > 0 && (raw[0] == '"' || raw[0] == '\'') {
			d.q = raw[0]
			return
		}
	}
}

// ---- imports ----

// imports returns the edits that make a name available, or false when the file
// already uses the name for something else.
func (d *doc) needPython(module string) []Edit {
	if regexp.MustCompile(`(?m)^\s*import\s+(?:[\w.]+\s*,\s*)*` + regexp.QuoteMeta(module) + `\s*(?:,|$|#)`).MatchString(d.src) {
		return nil
	}
	return []Edit{{d.top(), d.top(), "import " + module + "\n"}}
}

func (d *doc) needGo(module string) []Edit {
	if regexp.MustCompile(`(?m)^\s*(?:import\s+)?"` + regexp.QuoteMeta(module) + `"`).MatchString(d.src) {
		return nil
	}
	for i := 0; i+1 < len(d.ts); i++ {
		if !d.id(i, "import") {
			continue
		}
		if d.is(i+1, "(") {
			p := d.ts[i+1].End
			return []Edit{{p, p, "\n\t\"" + module + "\""}}
		}
		p := d.ts[i].Pos
		return []Edit{{p, p, "import \"" + module + "\"\n"}}
	}
	for i := 0; i+1 < len(d.ts); i++ {
		if d.id(i, "package") {
			p := d.ts[i+1].End
			return []Edit{{p, p, "\n\nimport \"" + module + "\""}}
		}
	}
	return nil
}

// top finds where a new line can go: after the imports, or else after the
// first comment, docstring and directives.
func (d *doc) top() int {
	last := -1
	for i := 0; i < len(d.ts); i++ {
		if i > 0 && d.ts[i-1].Kind != lex.Newline && !d.is(i-1, ";") {
			continue
		}
		t := d.ts[i]
		if t.Kind == lex.Newline {
			continue
		}
		start := d.id(i, "import", "from") || (d.id(i, "const", "var", "let") && d.requires(i))
		if !start {
			if (t.Kind == lex.String || t.Kind == lex.Template) && last < 0 { // a docstring, or "use strict"
				last = d.lineEnd(t.End)
				continue
			}
			if d.lang == "python" && last >= 0 {
				break
			}
			if last >= 0 && i > 0 {
				break
			}
			if last < 0 {
				return d.lineStart(t.Pos)
			}
			break
		}
		e := i
		for e < len(d.ts) && d.ts[e].Kind != lex.Newline {
			if d.mate[e] > e {
				e = d.mate[e]
			}
			e++
		}
		last = d.lineEnd(d.ts[e-1].End)
		i = e - 1
	}
	if last < 0 {
		return 0
	}
	return last
}

func (d *doc) requires(i int) bool {
	for k := i; k < len(d.ts) && d.ts[k].Kind != lex.Newline; k++ {
		if d.id(k, "require") {
			return true
		}
	}
	return false
}

func (d *doc) lineStart(p int) int { return strings.LastIndexByte(d.src[:p], '\n') + 1 }

func (d *doc) lineEnd(p int) int {
	if i := strings.IndexByte(d.src[p:], '\n'); i >= 0 {
		return p + i + 1
	}
	return len(d.src)
}

func (d *doc) indentAt(p int) string {
	s := d.lineStart(p)
	e := s
	for e < len(d.src) && (d.src[e] == ' ' || d.src[e] == '\t') {
		e++
	}
	return d.src[s:e]
}

// helper adds a small function at the top of a JavaScript file.
func (d *doc) helper(name, code string) []Edit {
	if regexp.MustCompile(`\b` + name + `\b`).MatchString(d.src) {
		return nil
	}
	semi := ";"
	if strings.Count(d.src, ";\n") < strings.Count(d.src, "\n")/8 {
		semi = ""
	}
	p := d.top()
	if d.f.Lang == "sfc" {
		return nil
	}
	return []Edit{{p, p, code + semi + "\n"}}
}

// line returns the start and end of a line, without its newline.
func (d *doc) line(n int) (int, int) {
	p := 0
	for ; n > 1; n-- {
		i := strings.IndexByte(d.src[p:], '\n')
		if i < 0 {
			return len(d.src), len(d.src)
		}
		p += i + 1
	}
	e := strings.IndexByte(d.src[p:], '\n')
	if e < 0 {
		return p, len(d.src)
	}
	return p, p + e
}
