package taint

import (
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/lex"
)

// tok is a token in the one simple form the walker understands:
//   - templates and f-strings are flattened to ( "a" + ( x ) + "b" ), with tpl set
//   - Python blocks are written with { and }
//   - TypeScript call generics, as in query<User>(…), are removed
type tok struct {
	kind lex.Kind
	text string
	line int
	col  int
	tpl  bool // the "(" of a flattened template
	mate int  // index of the matching bracket, or -1
}

func (t tok) is(s string) bool { return t.kind == lex.Punct && t.text == s }
func (t tok) id(s string) bool { return t.kind == lex.Ident && t.text == s }

func prep(lang string, src []lex.Token) []tok {
	if lang == "js" {
		src = direct(dropGenerics(src))
	}
	if lang == "python" {
		src = pyBlocks(src)
	}
	out := make([]tok, 0, len(src))
	out = flatten(out, src)
	pair(out)
	return out
}

func flatten(out []tok, src []lex.Token) []tok {
	for _, t := range src {
		if t.Kind != lex.Template {
			out = append(out, tok{kind: t.Kind, text: t.Text, line: t.Line, col: t.Col, mate: -1})
			continue
		}
		p := func(s string, tpl bool) {
			out = append(out, tok{kind: lex.Punct, text: s, line: t.Line, col: t.Col, tpl: tpl, mate: -1})
		}
		p("(", true)
		for i, part := range t.Parts {
			if i > 0 {
				p("+", false)
			}
			if part.Expr == nil {
				out = append(out, tok{kind: lex.String, text: part.Lit, line: t.Line, col: t.Col, mate: -1})
				continue
			}
			p("(", false)
			out = flatten(out, part.Expr)
			p(")", false)
		}
		if len(t.Parts) == 0 {
			out = append(out, tok{kind: lex.String, line: t.Line, col: t.Col, mate: -1})
		}
		p(")", false)
	}
	return out
}

func pair(ts []tok) {
	var st []int
	for i := range ts {
		if ts[i].kind != lex.Punct {
			continue
		}
		var open string
		switch ts[i].text {
		case "(", "[", "{":
			st = append(st, i)
			continue
		case ")":
			open = "("
		case "]":
			open = "["
		case "}":
			open = "{"
		default:
			continue
		}
		// a closer that does not match closes the nearest opener of its kind
		for k := len(st) - 1; k >= 0 && k >= len(st)-8; k-- {
			if ts[st[k]].text == open {
				ts[st[k]].mate, ts[i].mate = i, st[k]
				st = st[:k]
				break
			}
		}
	}
}

func dropGenerics(ts []lex.Token) []lex.Token {
	out := make([]lex.Token, 0, len(ts))
	for i := 0; i < len(ts); i++ {
		if ts[i].Kind == lex.Punct && ts[i].Text == "<" && i > 0 && ts[i-1].Kind == lex.Ident && ts[i-1].End == ts[i].Pos {
			if j := genericEnd(ts, i); j > 0 {
				i = j
				continue
			}
		}
		out = append(out, ts[i])
	}
	return out
}

// direct writes (0, fs_1.readFile)(x), which is what compilers make of an
// imported function, as fs_1.readFile(x).
func direct(ts []lex.Token) []lex.Token {
	punct := func(i int, s string) bool { return i < len(ts) && ts[i].Kind == lex.Punct && ts[i].Text == s }
	var out []lex.Token
	from := 0
	for i := 0; i+5 < len(ts); i++ {
		if !punct(i, "(") || ts[i+1].Kind != lex.Number || ts[i+1].Text != "0" || !punct(i+2, ",") || ts[i+3].Kind != lex.Ident {
			continue
		}
		e := i + 4
		for punct(e, ".") && e+1 < len(ts) && ts[e+1].Kind == lex.Ident {
			e += 2
		}
		if !punct(e, ")") || !punct(e+1, "(") {
			continue
		}
		out = append(append(out, ts[from:i]...), ts[i+3:e]...)
		from = e + 1
		i = e
	}
	if from == 0 {
		return ts
	}
	return append(out, ts[from:]...)
}

// genericEnd finds the token closing a type argument list that is followed by "(".
func genericEnd(ts []lex.Token, i int) int {
	d := 0
	for j := i; j < len(ts) && j < i+80; j++ {
		t := ts[j]
		if t.Kind == lex.Ident || t.Kind == lex.String || t.Kind == lex.Newline || t.Kind == lex.Number {
			continue
		}
		if t.Kind != lex.Punct {
			return -1
		}
		switch t.Text {
		case "<":
			d++
		case ">":
			d--
		case ">>":
			d -= 2
		case ">>>":
			d -= 3
		case ".", ",", "|", "&", "[", "]", "{", "}", ":", ";", "?":
		default:
			return -1
		}
		if d <= 0 {
			if d == 0 && j+1 < len(ts) && ts[j+1].Kind == lex.Punct && ts[j+1].Text == "(" {
				return j
			}
			return -1
		}
	}
	return -1
}

var pyBlock = map[string]bool{"def": true, "class": true, "if": true, "elif": true, "else": true, "for": true, "while": true,
	"try": true, "except": true, "finally": true, "with": true, "async": true, "match": true, "case": true}

// pyBlocks turns indentation into braces and drops newlines inside brackets.
func pyBlocks(ts []lex.Token) []lex.Token {
	out := make([]lex.Token, 0, len(ts)+len(ts)/8)
	var indents []int
	punct := func(s string, at lex.Token) {
		out = append(out, lex.Token{Kind: lex.Punct, Text: s, Line: at.Line, Col: at.Col, Pos: at.Pos, End: at.End})
	}
	for i := 0; i < len(ts); {
		// one logical line: [i, e)
		d, e := 0, i
		for ; e < len(ts); e++ {
			if ts[e].Kind == lex.Newline && d <= 0 {
				break
			}
			if ts[e].Kind == lex.Punct {
				switch ts[e].Text {
				case "(", "[", "{":
					d++
				case ")", "]", "}":
					d--
				}
			}
		}
		if e == i {
			i++
			continue
		}
		first := ts[i]
		for len(indents) > 0 && first.Col <= indents[len(indents)-1] {
			punct("}", first)
			punct(";", first)
			indents = indents[:len(indents)-1]
		}
		opened, d, lam := false, 0, 0
		block := first.Kind == lex.Ident && pyBlock[first.Text]
		var last lex.Token
		for k := i; k < e; k++ {
			t := ts[k]
			if t.Kind == lex.Newline {
				continue
			}
			last = t
			if t.Kind == lex.Ident && t.Text == "lambda" {
				lam++
			}
			if t.Kind == lex.Punct {
				switch t.Text {
				case "(", "[", "{":
					d++
				case ")", "]", "}":
					d--
				case ":":
					if lam > 0 {
						lam--
					} else if block && d == 0 && !opened {
						opened = true
						punct("{", t)
						continue
					}
				}
			}
			out = append(out, t)
		}
		if opened {
			if n := len(out); n > 0 && out[n-1].Kind == lex.Punct && out[n-1].Text == "{" && last.Text == ":" {
				indents = append(indents, first.Col)
			} else {
				punct("}", last)
			}
		}
		if e < len(ts) {
			out = append(out, lex.Token{Kind: lex.Punct, Text: ";", Line: ts[e].Line, Col: ts[e].Col, Pos: ts[e].Pos, End: ts[e].End})
		}
		i = e + 1
	}
	for range indents {
		out = append(out, lex.Token{Kind: lex.Punct, Text: "}"})
	}
	return out
}

func dotted(parts []string) string { return strings.Join(parts, ".") }
