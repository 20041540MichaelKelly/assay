// Package lex splits source into tokens well enough to tell code from comments
// and strings, for JavaScript/TypeScript, Python and Go. It is forgiving: on
// broken input it recovers at the end of the line instead of failing.
package lex

import (
	"bytes"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

// Kind is the type of a token.
type Kind uint8

const (
	Ident Kind = iota
	Number
	String   // a plain string; Text holds the body without quotes
	Template // JS template or Python f-string; Parts holds the pieces
	Regex
	Punct
	Newline
	Comment // only from Comments
)

// Part is a piece of a template: literal text or a nested expression.
type Part struct {
	Lit  string
	Pos  int     // where Lit starts
	Expr []Token // nil for literal text
}

// Token is one lexical element.
type Token struct {
	Kind      Kind
	Text      string
	Line, Col int // 1-based
	Pos, End  int // byte offsets
	Parts     []Part
}

const (
	maxDepth = 40   // nested templates
	maxRegex = 1000 // a longer "regex" is a misread slash
)

type lexer struct {
	src      []byte
	str      string // the same text, so that tokens share it instead of copying
	lang     string
	pos      int
	line     int
	bol      int
	toks     []Token
	comments []Token
	depth    int

	parens []bool         // open "(": does it belong to if, while, for or with?
	ctl    bool           // the last ")" closed such a one
	shut   map[string]int // JSX: where the last "</name" is, or -1
	tries  int
	jdepth int
	note   string // why the file could not be read to the end as intended

	lastEnd, lastTick int // where the last "*/" and the last backtick are, plus one
}

// Lex returns the code tokens and the comments of src. lang is "js", "python" or "go".
func Lex(lang string, src []byte) (code, comments []Token) {
	code, comments, _ = LexNote(lang, src)
	return
}

// LexNote is like Lex and also says when a comment or string never ends. What
// follows it may have been misread.
func LexNote(lang string, src []byte) (code, comments []Token, note string) {
	l := &lexer{src: src, str: string(src), lang: lang, line: 1, toks: make([]Token, 0, len(src)/4+8)}
	l.run(0)
	return l.toks, l.comments, l.note
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (l *lexer) at(i int) byte {
	if l.pos+i < len(l.src) {
		return l.src[l.pos+i]
	}
	return 0
}

func (l *lexer) emit(k Kind, text string, start, line, bol int) *Token {
	l.toks = append(l.toks, Token{Kind: k, Text: text, Line: line, Col: start - bol + 1, Pos: start, End: l.pos})
	return &l.toks[len(l.toks)-1]
}

func (l *lexer) nl() { l.line++; l.bol = l.pos }

// run lexes until the end, or until closer appears unbalanced (used inside templates).
func (l *lexer) run(closer byte) {
	bal := 0
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		start, line, bol := l.pos, l.line, l.bol
		switch {
		case c == '\n':
			l.pos++
			l.emit(Newline, "\n", start, line, bol)
			l.nl()
		case c == ' ' || c == '\t' || c == '\r' || c == '\f':
			l.pos++
		case c == '\\' && l.at(1) == '\n':
			l.pos += 2
			l.nl()
		case l.lang != "python" && c == '/' && l.at(1) == '/', l.lang == "python" && c == '#':
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
			l.comment(start, line, bol)
		case l.lang != "python" && c == '/' && l.at(1) == '*':
			if l.lastEnd == 0 {
				l.lastEnd = strings.LastIndex(l.str, "*/") + 1
			}
			if l.pos+2 >= l.lastEnd { // no end anywhere: it cannot be a comment
				l.note = "has a comment that never ends"
				l.pos++
				l.emit(Punct, "/", start, line, bol)
				continue
			}
			l.pos += 2
			for l.pos < len(l.src) && !(l.src[l.pos] == '*' && l.at(1) == '/') {
				l.pos++
				if l.src[l.pos-1] == '\n' {
					l.nl()
				}
			}
			l.pos = min(l.pos+2, len(l.src))
			l.comment(start, line, bol)
		case l.lang == "python" && l.pyString():
		case c == '"' || c == '\'':
			l.quoted(c, start)
		case c == '`' && l.lang != "python" && l.lone(start):
			l.pos++
			l.emit(Punct, "`", start, line, bol)
		case c == '`':
			if l.lang == "go" {
				l.pos++
				b := l.pos
				for l.pos < len(l.src) && l.src[l.pos] != '`' {
					l.pos++
					if l.src[l.pos-1] == '\n' {
						l.nl()
					}
				}
				body := l.str[b:l.pos]
				l.pos = min(l.pos+1, len(l.src))
				l.emit(String, body, start, line, bol)
			} else {
				l.template(start, line, bol)
			}
		case l.lang == "js" && c == '<' && l.jsx():
		case l.lang == "js" && c == '/' && l.regexOK():
			if !l.regex(start, line, bol) {
				l.pos = start + 1
				l.emit(Punct, "/", start, line, bol)
			}
		case isIdentStart(c):
			for l.pos < len(l.src) && (isIdentStart(l.src[l.pos]) || isDigit(l.src[l.pos])) {
				l.pos++
			}
			l.emit(Ident, l.str[start:l.pos], start, line, bol)
		case isDigit(c):
			for l.pos < len(l.src) && (isIdentStart(l.src[l.pos]) || isDigit(l.src[l.pos]) || l.src[l.pos] == '.' && isDigit(l.at(1))) {
				l.pos++
			}
			l.emit(Number, l.str[start:l.pos], start, line, bol)
		default:
			if closer != 0 {
				switch c {
				case '{', '(', '[':
					bal++
				case '}', ')', ']':
					if bal == 0 && c == closer {
						return
					}
					bal--
				}
				// Python: ":" or "!r" at depth 0 starts the format spec
				if l.lang == "python" && bal == 0 && (c == ':' || c == '!' && l.at(1) != '=') {
					for l.pos < len(l.src) && l.src[l.pos] != closer && l.src[l.pos] != '\n' {
						l.pos++
					}
					return
				}
			}
			if l.lang == "js" {
				l.bracket(c)
			}
			l.pos += l.punctLen()
			l.emit(Punct, l.str[start:l.pos], start, line, bol)
		}
	}
}

func (l *lexer) comment(start, line, bol int) {
	l.comments = append(l.comments, Token{Kind: Comment, Text: l.str[start:l.pos], Line: line, Col: start - bol + 1, Pos: start, End: l.pos})
}

var puncts = []string{
	">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=", "//=",
	"=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "**", "<<", ">>", ":=", "<-", "->", "//",
}

func (l *lexer) punctLen() int {
	switch l.at(1) { // every longer one has one of these second
	case '=', '>', '<', '.', '&', '|', '?', '+', '-', '*', '/':
	default:
		return 1
	}
	rest := l.src[l.pos:min(l.pos+4, len(l.src))]
	for _, p := range puncts {
		if len(p) <= len(rest) && string(rest[:len(p)]) == p {
			if p == "?." && isDigit(l.at(2)) {
				return 1
			}
			return len(p)
		}
	}
	return 1
}

// quoted reads a one-line string. An unclosed quote (an apostrophe in JSX text)
// is dropped and reading resumes right after it.
func (l *lexer) quoted(q byte, start int) {
	line, bol := l.line, l.bol
	i := start + 1
	if l.lang == "js" && q == '\'' && l.apostrophe(start) {
		l.pos = i
		return
	}
	for i < len(l.src) && l.src[i] != q {
		if l.src[i] == '\n' {
			l.pos, l.line, l.bol = start+1, line, bol
			return
		}
		if l.src[i] == '\\' && i+1 < len(l.src) {
			i++
			if l.src[i] == '\n' {
				l.line++
				l.bol = i + 1
			}
		}
		i++
	}
	if i >= len(l.src) {
		l.pos, l.line, l.bol = start+1, line, bol
		return
	}
	l.pos = i + 1
	l.emit(String, l.str[start+1:i], start, line, bol)
}

// apostrophe spots the one in JSX text such as <p>don't</p>: it touches a letter
// on both sides and the word before it is not a keyword (minified: from'x').
func (l *lexer) apostrophe(at int) bool {
	if at == 0 || at+1 >= len(l.src) || !isIdentStart(l.src[at-1]) || !isIdentStart(l.src[at+1]) || len(l.toks) == 0 {
		return false
	}
	switch l.toks[len(l.toks)-1].Text {
	case "from", "import", "case", "return", "typeof", "in", "of", "else", "default", "throw", "export", "await", "yield", "as":
		return false
	}
	return true
}

func (l *lexer) sub(closer byte) []Token {
	keep := l.toks
	l.toks = nil
	l.depth++
	l.run(closer)
	l.depth--
	out := l.toks
	l.toks = keep
	return out
}

func (l *lexer) template(start, line, bol int) {
	l.pos++
	var parts []Part
	b := l.pos
	flush := func() {
		if l.pos > b {
			parts = append(parts, Part{Lit: l.str[b:l.pos], Pos: b})
		}
	}
	for l.pos < len(l.src) && l.src[l.pos] != '`' {
		switch {
		case l.src[l.pos] == '\\':
			l.pos = min(l.pos+2, len(l.src))
			if l.src[l.pos-1] == '\n' {
				l.nl()
			}
		case l.src[l.pos] == '$' && l.at(1) == '{' && l.depth < maxDepth:
			flush()
			l.pos += 2
			parts = append(parts, Part{Expr: nonNil(l.sub('}'))})
			l.pos = min(l.pos+1, len(l.src))
			b = l.pos
		default:
			l.pos++
			if l.src[l.pos-1] == '\n' {
				l.nl()
			}
		}
	}
	flush()
	if l.pos >= len(l.src) {
		l.note = "has a string that never ends"
	}
	l.pos = min(l.pos+1, len(l.src))
	t := l.emit(Template, "", start, line, bol)
	t.Parts = parts
}

func nonNil(t []Token) []Token {
	if t == nil {
		return []Token{}
	}
	return t
}

// pyString reads a Python string if one starts here, prefixes and triple quotes included.
func (l *lexer) pyString() bool {
	i := l.pos
	pre := ""
	for i < len(l.src) && len(pre) < 3 && strings.IndexByte("rbfuRBFU", l.src[i]) >= 0 {
		pre += strings.ToLower(l.str[i : i+1])
		i++
	}
	if len(pre) > 2 || i >= len(l.src) || l.src[i] != '"' && l.src[i] != '\'' {
		return false
	}
	start, line, bol := l.pos, l.line, l.bol
	q := l.src[i]
	triple := i+2 < len(l.src) && l.src[i+1] == q && l.src[i+2] == q
	n := 1
	if triple {
		n = 3
	}
	isF, raw := strings.Contains(pre, "f"), strings.Contains(pre, "r")
	l.pos = i + n
	b := l.pos
	body := b
	var parts []Part
	closed := func() bool {
		if l.src[l.pos] != q {
			return false
		}
		return !triple || l.at(1) == q && l.at(2) == q
	}
	for l.pos < len(l.src) && !closed() {
		c := l.src[l.pos]
		switch {
		case c == '\n' && !triple:
			if isF && len(parts) > 0 {
				goto done
			}
			l.pos, l.line, l.bol = i+1, line, bol // unclosed: step past the quote
			return true
		case c == '\\' && l.pos+1 < len(l.src):
			_ = raw
			l.pos += 2
			if l.src[l.pos-1] == '\n' {
				l.nl()
			}
		case isF && c == '{' && l.at(1) == '{', isF && c == '}' && l.at(1) == '}':
			l.pos += 2
		case isF && c == '{' && l.depth < maxDepth:
			if l.pos > b {
				parts = append(parts, Part{Lit: l.str[b:l.pos], Pos: b})
			}
			l.pos++
			parts = append(parts, Part{Expr: nonNil(l.sub('}'))})
			l.pos = min(l.pos+1, len(l.src))
			b = l.pos
		default:
			l.pos++
			if c == '\n' {
				l.nl()
			}
		}
	}
	// Start over only when nothing nested was read, or the work doubles at each level.
	if l.pos >= len(l.src) && triple {
		l.note = "has a string that never ends"
	}
	if l.pos >= len(l.src) && !triple && len(parts) == 0 {
		l.pos, l.line, l.bol = i+1, line, bol
		return true
	}
done:
	end := l.pos
	if l.pos < len(l.src) && l.src[l.pos] == q {
		l.pos = min(l.pos+n, len(l.src))
	}
	if isF {
		if end > b {
			parts = append(parts, Part{Lit: l.str[b:end], Pos: b})
		}
		t := l.emit(Template, "", start, line, bol)
		t.Parts = parts
		return true
	}
	l.emit(String, l.str[body:end], start, line, bol)
	return true
}

// regexOK decides whether a slash starts a regular expression or is a division.
func (l *lexer) regexOK() bool {
	for i := len(l.toks) - 1; i >= 0; i-- {
		t := l.toks[i]
		if t.Kind == Newline {
			continue
		}
		switch t.Kind {
		case Ident:
			switch t.Text {
			case "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do", "await", "yield":
				return true
			}
			return false
		case Number, String, Template, Regex:
			return false
		}
		if t.Text == ")" { // if (x) /re/.test(y)
			return l.ctl
		}
		return t.Text != "]" && t.Text != "<" // after "}" a statement begins, far more often than a division
	}
	return true
}

// bracket notes which "(" belong to a statement such as if (…).
func (l *lexer) bracket(c byte) {
	switch c {
	case '(':
		kw := false
		for i := len(l.toks) - 1; i >= 0; i-- {
			if l.toks[i].Kind == Newline {
				continue
			}
			if l.toks[i].Kind == Ident {
				switch l.toks[i].Text {
				case "if", "while", "for", "with":
					kw = true
				}
			}
			break
		}
		l.parens = append(l.parens, kw)
	case ')':
		l.ctl = false
		if n := len(l.parens); n > 0 {
			l.ctl = l.parens[n-1]
			l.parens = l.parens[:n-1]
		}
	}
}

// lone spots a backtick with no other after it.
func (l *lexer) lone(at int) bool {
	if l.lastTick == 0 {
		l.lastTick = strings.LastIndexByte(l.str, '`') + 1
	}
	if at+1 < l.lastTick {
		return false
	}
	l.note = "has a string that never ends"
	return true
}

// ---- JSX ----

// jsx reads an element such as <p>don't use /* here</p>. The text between tags
// is not code: quotes, backticks and slashes in it mean nothing. It returns
// false when "<" is something else, such as a comparison or a type.
func (l *lexer) jsx() bool {
	if l.jdepth > 100 || !l.regexOK() {
		return false
	}
	for i := len(l.toks) - 1; i >= 0; i-- {
		if l.toks[i].Kind != Newline {
			if l.toks[i].Kind == Punct && (l.toks[i].Text == "}" || l.toks[i].Text == ")") {
				return false
			}
			break
		}
	}
	if !l.element() {
		return false
	}
	return true
}

func isTagChar(c byte) bool { return isIdentStart(c) || isDigit(c) || c == '.' || c == '-' || c == ':' }

// element reads one element at "<", if it is one.
func (l *lexer) element() bool {
	name := l.pos + 1
	e := name
	for e < len(l.src) && isTagChar(l.src[e]) {
		e++
	}
	if e >= len(l.src) || e > name && !isIdentStart(l.src[name]) || e == name && l.src[e] != '>' {
		return false
	}
	if c := l.src[e]; c != '>' && c != '/' && c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '{' {
		return false
	}
	if !l.closesLater(l.str[name:e]) && !l.selfClosing(e) {
		return false
	}
	l.jdepth++
	defer func() { l.jdepth-- }()
	one := func() { // the byte at pos as punctuation
		s, line, bol := l.pos, l.line, l.bol
		l.pos++
		l.emit(Punct, l.str[s:s+1], s, line, bol)
	}
	one()
	if e > name {
		l.pos = e
		l.emit(Ident, l.str[name:e], name, l.line, l.bol)
	}
	// attributes
	for {
		if l.pos >= len(l.src) {
			return true
		}
		s, line, bol := l.pos, l.line, l.bol
		switch c := l.src[s]; {
		case c == '\n':
			l.pos++
			l.nl()
		case c == ' ' || c == '\t' || c == '\r':
			l.pos++
		case c == '{':
			l.braces(one)
		case c == '"' || c == '\'':
			q := strings.IndexByte(l.str[s+1:], c)
			if q < 0 {
				one()
				continue
			}
			l.pos = s + 1 + q + 1
			l.emit(String, l.str[s+1:s+1+q], s, line, bol)
			for i := s; i < l.pos; i++ {
				if l.src[i] == '\n' {
					l.line++
					l.bol = i + 1
				}
			}
		case c == '/' && l.at(1) == '>':
			one()
			one()
			return true
		case c == '/' && l.at(1) == '*':
			q := strings.Index(l.str[s+2:], "*/")
			if q < 0 {
				one()
				continue
			}
			l.pos = s + 2 + q + 2
			l.comment(s, line, bol)
			for i := s; i < l.pos; i++ {
				if l.src[i] == '\n' {
					l.line++
					l.bol = i + 1
				}
			}
		case c == '/' && l.at(1) == '/':
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
			l.comment(s, line, bol)
		case c == '>':
			one()
			l.children(one)
			return true
		case isIdentStart(c):
			for l.pos < len(l.src) && isTagChar(l.src[l.pos]) {
				l.pos++
			}
			l.emit(Ident, l.str[s:l.pos], s, line, bol)
		default:
			one()
		}
	}
}

// children reads what is between an element's tags, and its closing tag.
func (l *lexer) children(one func()) {
	for l.pos < len(l.src) {
		switch c := l.src[l.pos]; {
		case c == '\n':
			l.pos++
			l.nl()
		case c == '{':
			l.braces(one)
		case c == '<' && l.at(1) == '/':
			one()
			one()
			s, line, bol := l.pos, l.line, l.bol
			for l.pos < len(l.src) && isTagChar(l.src[l.pos]) {
				l.pos++
			}
			if l.pos > s {
				l.emit(Ident, l.str[s:l.pos], s, line, bol)
			}
			for l.pos < len(l.src) && l.src[l.pos] != '>' && l.src[l.pos] != '\n' {
				l.pos++
			}
			if l.pos < len(l.src) && l.src[l.pos] == '>' {
				one()
			}
			return
		case c == '<' && l.jdepth <= 100 && l.element():
		default:
			l.pos++
		}
	}
}

// braces reads { code } inside an element.
func (l *lexer) braces(one func()) {
	one()
	l.run('}')
	if l.pos < len(l.src) {
		one()
	}
}

// closesLater says whether "</name" comes after this point. Each name is
// looked up once, from the end, so hostile input cannot make this slow.
func (l *lexer) closesLater(name string) bool {
	at, ok := l.shut[name]
	if !ok {
		if l.shut == nil {
			l.shut = map[string]int{}
		}
		if len(l.shut) > 5000 {
			return false
		}
		at = strings.LastIndex(l.str, "</"+name)
		l.shut[name] = at
	}
	return at > l.pos
}

// selfClosing says whether the tag that is open at i ends in "/>".
func (l *lexer) selfClosing(i int) bool {
	const most = 20 << 20 // bytes looked at in one file, so that hostile input cannot make this slow
	from, depth := i, 0
	defer func() { l.tries += i - from }()
	for end := min(len(l.src), i+most-l.tries); i < end; i++ {
		switch c := l.src[i]; c {
		case '/':
			if depth > 0 || i+1 >= end {
				continue
			}
			stop := ""
			if l.src[i+1] == '/' {
				stop = "\n"
			} else if l.src[i+1] == '*' {
				stop = "*/"
			} else {
				continue
			}
			q := strings.Index(l.str[i+2:end], stop)
			if q < 0 {
				return false
			}
			i += q + 1 + len(stop)
		case '{':
			depth++
		case '}':
			depth--
		case '"', '\'', '`':
			if depth == 0 {
				q := strings.IndexByte(l.str[i+1:end], c)
				if q < 0 {
					return false
				}
				i += q + 1
			}
		case '>':
			if depth == 0 {
				return l.src[i-1] == '/'
			}
		}
	}
	return false
}

func (l *lexer) regex(start, line, bol int) bool {
	i, class := start+1, false
	for ; i < min(len(l.src), start+maxRegex); i++ {
		switch l.src[i] {
		case '\n':
			return false
		case '\\':
			i++
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if class {
				continue
			}
			i++
			for i < len(l.src) && isIdentStart(l.src[i]) {
				i++
			}
			l.pos = i
			l.emit(Regex, l.str[start:i], start, line, bol)
			return true
		}
	}
	return false
}

// Comments returns only the comments of a file, whatever its language.
// "js", "python" and "go" are lexed properly. In "yaml", "shell", "docker" and
// "env" a "#" at the start of a line or after a space begins a comment, unless
// it is inside quotes. In "sql" it is "--" and "/* */"; in "prisma" "//".
func Comments(f finding.File) []Token {
	if f.Lang == "js" || f.Lang == "python" || f.Lang == "go" {
		_, c := Lex(f.Lang, f.Content)
		return c
	}
	var out []Token
	src := f.Content
	line, bol := 1, 0
	var q byte
	add := func(a, b, ln, bl int) {
		out = append(out, Token{Kind: Comment, Text: string(src[a:b]), Line: ln, Col: a - bl + 1, Pos: a, End: b})
	}
	eol := func(i int) int {
		for i < len(src) && src[i] != '\n' {
			i++
		}
		return i
	}
	for i := 0; i < len(src); i++ {
		c := src[i]
		if c == '\n' {
			line++
			bol = i + 1
			q = 0
			continue
		}
		if q != 0 {
			if c == '\\' && q == '"' && i+1 < len(src) && src[i+1] != '\n' {
				i++
			} else if c == q {
				q = 0
			}
			continue
		}
		next := byte(0)
		if i+1 < len(src) {
			next = src[i+1]
		}
		switch f.Lang {
		case "yaml", "shell", "docker", "env":
			if (c == '"' || c == '\'') && (i == bol || strings.IndexByte(" \t=:[{(,", src[i-1]) >= 0) {
				q = c
			} else if c == '#' && (i == bol || src[i-1] == ' ' || src[i-1] == '\t') {
				e := eol(i)
				add(i, e, line, bol)
				i = e - 1
			}
		case "sql", "prisma":
			switch {
			case c == '\'' || c == '"':
				q = c
			case f.Lang == "sql" && c == '-' && next == '-', f.Lang == "prisma" && c == '/' && next == '/':
				e := eol(i)
				add(i, e, line, bol)
				i = e - 1
			case f.Lang == "sql" && c == '/' && next == '*':
				a, ln, bl := i, line, bol
				i += 2
				for i < len(src) && !(src[i] == '*' && i+1 < len(src) && src[i+1] == '/') {
					if src[i] == '\n' {
						line++
						bol = i + 1
					}
					i++
				}
				e := min(i+2, len(src))
				add(a, e, ln, bl)
				i = e - 1
			}
		}
	}
	return out
}

// Code returns the content with every comment blanked out by spaces. Newlines
// and byte offsets are unchanged, so lines and columns still match the original.
func Code(f finding.File) []byte {
	out := append([]byte(nil), f.Content...)
	for _, c := range Comments(f) {
		for i := c.Pos; i < c.End; i++ {
			if out[i] != '\n' && out[i] != '\r' {
				out[i] = ' '
			}
		}
	}
	return out
}

// Mask returns Code(f) and, for js, python and go, where the insides of strings
// and regular expressions are, in order. Code inside a template's ${ } is not
// part of a string.
func Mask(f finding.File) (code []byte, bodies [][2]int) {
	if f.Lang != "js" && f.Lang != "python" && f.Lang != "go" {
		return Code(f), nil
	}
	toks, comments := Lex(f.Lang, f.Content)
	code = append([]byte(nil), f.Content...)
	for _, c := range comments {
		for i := c.Pos; i < c.End; i++ {
			if code[i] != '\n' && code[i] != '\r' {
				code[i] = ' '
			}
		}
	}
	var walk func([]Token)
	walk = func(ts []Token) {
		for _, t := range ts {
			switch t.Kind {
			case String:
				a := t.Pos
				for a < t.End && f.Content[a] != '"' && f.Content[a] != '\'' && f.Content[a] != '`' {
					a++
				}
				if t.End-a >= len(t.Text)+6 && f.Lang == "python" {
					a += 3 // triple quotes
				} else {
					a++
				}
				bodies = append(bodies, [2]int{a, min(a+len(t.Text), t.End)})
			case Regex:
				bodies = append(bodies, [2]int{t.Pos + 1, t.End})
			case Template:
				for _, p := range t.Parts {
					if p.Expr != nil {
						walk(p.Expr)
					} else {
						bodies = append(bodies, [2]int{p.Pos, p.Pos + len(p.Lit)})
					}
				}
			}
		}
	}
	walk(toks)
	return code, bodies
}

// Component splits a Vue, Svelte or Astro file. script is the file with all but
// its code blanked out. template holds only what the page prints as raw HTML,
// written as "__html: expression ;". Both keep every offset and line.
func Component(path string, src []byte) (script, template []byte) {
	script, template = blankAll(src), blankAll(src)
	low := bytes.ToLower(src)
	inScript := make([]bool, len(src))
	keep := func(a, b int) {
		copy(script[a:b], src[a:b])
		for i := a; i < b; i++ {
			inScript[i] = true
		}
	}
	if strings.HasSuffix(strings.ToLower(path), ".astro") && bytes.HasPrefix(src, []byte("---")) {
		if e := bytes.Index(src[3:], []byte("\n---")); e >= 0 {
			keep(3, 3+e)
		}
	}
	for i := 0; ; {
		a := bytes.Index(low[i:], []byte("<script"))
		if a < 0 {
			break
		}
		a += i
		open := bytes.IndexByte(src[a:], '>')
		if open < 0 {
			break
		}
		from := a + open + 1
		to := len(src)
		if e := bytes.Index(low[from:], []byte("</script")); e >= 0 {
			to = from + e
		}
		keep(from, to)
		i = to
	}
	// each opener is as long as the text put in its place, so nothing shifts
	for _, d := range []struct {
		open, put string
		close     byte
	}{{`v-html="`, " __html:", '"'}, {`v-html='`, " __html:", '\''}, {"{@html ", "__html:", '}'}, {"set:html={", "   __html:", '}'}} {
		for i := 0; ; {
			a := bytes.Index(src[i:], []byte(d.open))
			if a < 0 {
				break
			}
			a += i
			i = a + len(d.open)
			if inScript[a] {
				continue
			}
			depth, e := 0, i
			for ; e < len(src); e++ {
				if d.close == '}' && src[e] == '{' {
					depth++
				}
				if src[e] == d.close {
					if depth == 0 {
						break
					}
					depth--
				}
			}
			if e >= len(src) {
				break
			}
			copy(template[a:], d.put)
			copy(template[i:e], src[i:e])
			template[e] = ';'
			i = e
		}
	}
	return script, template
}

func blankAll(src []byte) []byte {
	out := make([]byte, len(src))
	for i, c := range src {
		if out[i] = ' '; c == '\n' || c == '\r' {
			out[i] = c
		}
	}
	return out
}
