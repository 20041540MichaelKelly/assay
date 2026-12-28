package lex

import (
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

func text(ts []Token) string {
	var b []string
	for _, t := range ts {
		switch t.Kind {
		case Newline:
		case String:
			b = append(b, "S("+t.Text+")")
		case Regex:
			b = append(b, "R("+t.Text+")")
		case Template:
			s := "T("
			for _, p := range t.Parts {
				if p.Expr != nil {
					s += "{" + text(p.Expr) + "}"
				} else {
					s += p.Lit
				}
			}
			b = append(b, s+")")
		default:
			b = append(b, t.Text)
		}
	}
	return strings.Join(b, " ")
}

func TestLex(t *testing.T) {
	for _, c := range []struct{ lang, in, want string }{
		{"js", "a = b / c / d", "a = b / c / d"},
		{"js", "a = /x\\/[/]y/gi.test(b)", "a = R(/x\\/[/]y/gi) . test ( b )"},
		{"js", "`a${b + `c${d}`}e` // no", "T(a{b + T(c{d})}e)"},
		{"js", "`${ {a:1}.a }`", "T({{ a : 1 } . a})"},
		{"js", "<p>don't</p>; x = 'y'", "< p > < / p > ; x = S(y)"},
		{"js", "x = <p>Drop image/* files `here</p>; y", "x = < p > < / p > ; y"},
		{"js", "(<A b='c\\' d={e} {...f}>// {g} /* <br/> {'}'} </A>)", "( < A b = S(c\\) d = { e } { ... f } > { g } < br / > { S(}) } < / A > )"},
		{"js", "f(<><B/>it's</>, h)", "f ( < > < B / > < / > , h )"},
		{"js", "a = <T>(x: T) => x; b < c; d<e>(f)", "a = < T > ( x : T ) => x ; b < c ; d < e > ( f )"},
		{"js", "if (s) /[/*]/.test(s); a", "if ( s ) R(/[/*]/) . test ( s ) ; a"},
		{"js", "f() / 2 / g; {}\n/x*/.test(y)", "f ( ) / 2 / g ; { } R(/x*/) . test ( y )"},
		{"js", "a /* b", "a / * b"},
		{"js", "'a//b' /* c\n */ d", "S(a//b) d"},
		{"js", "a?.b ?? c", "a ?. b ?? c"},
		{"python", "f'a{b!r:>3}c{{d}}' # x", "T(a{b}c{{d}})"},
		{"python", "x = \"\"\"a\n# no\n\"\"\"", "x = S(a\n# no\n)"},
		{"python", "rb'x' + fr'{y}'", "S(x) + T({y})"},
		{"go", "a := `x//y` + \"z\"", "a := S(x//y) + S(z)"},
	} {
		got, _ := Lex(c.lang, []byte(c.in))
		if text(got) != c.want {
			t.Errorf("%s %q\n got %s\nwant %s", c.lang, c.in, text(got), c.want)
		}
	}
}

func TestLinesAndCode(t *testing.T) {
	src := "a /* x\ny */ b\n`t\n${c}` d // e"
	toks, _ := Lex("js", []byte(src))
	want := map[string]int{"a": 1, "b": 2, "d": 4}
	for _, k := range toks {
		if w, ok := want[k.Text]; ok && k.Line != w {
			t.Errorf("%s on line %d, want %d", k.Text, k.Line, w)
		}
	}
	got := string(Code(finding.File{Lang: "js", Content: []byte(src)}))
	if len(got) != len(src) || strings.Contains(got, "x") || strings.Contains(got, "e") {
		t.Errorf("Code = %q", got)
	}
	y := string(Code(finding.File{Lang: "yaml", Content: []byte("a: \"#b\" # c\nd: e#f\n")}))
	if y != "a: \"#b\"    \nd: e#f\n" {
		t.Errorf("yaml Code = %q", y)
	}
}

func FuzzLex(f *testing.F) {
	for _, s := range []string{"`${`${", "f'{", "'''", "/[", "f\"{a:{b}}\"", "/*", "\\", "f'{x\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, l := range []string{"js", "python", "go", "yaml", "sql", "prisma", "shell"} {
			c := Code(finding.File{Lang: l, Content: []byte(s)})
			if len(c) != len(s) || strings.Count(string(c), "\n") != strings.Count(s, "\n") {
				t.Fatalf("%s: length or lines changed for %q", l, s)
			}
		}
	})
}

// Nested unclosed strings once made the lexer start over at every level.
func TestNoBlowUp(t *testing.T) {
	for _, c := range []struct{ lang, unit string }{
		{"python", "f'{"}, {"python", "f\"{f'{"}, {"js", "`${"}, {"js", "/["}, {"js", "'\\\n"}, {"python", "f'''{"}, {"js", "/*"}, {"js", "a'"}, {"go", "`"}, {"js", "=<a "}, {"js", "(<a>"}, {"js", "=<a b={"}, {"js", "=<a>{"}, {"js", "=<a b='"}, {"js", "`;"}, {"js", "(<a/><b "},
	} {
		start := time.Now()
		Lex(c.lang, []byte(strings.Repeat(c.unit, 200000/len(c.unit))))
		if d := time.Since(start); d > time.Second {
			t.Errorf("%s %q took %v", c.lang, c.unit, d)
		}
	}
}

func TestMask(t *testing.T) {
	for _, c := range []struct{ lang, in, want string }{
		{"js", "a = 'x' + \"yz\" + `p${q}r` + /s/g // c", "x|yz|p|r|s/g"},
		{"python", "a = 'x' + f\"p{q}r\" + '''t''' + rb'u' + '' # c", "x|p|r|t|u|"},
		{"go", "a := `x` + \"\" + 'y'", "x||y"},
	} {
		code, bodies := Mask(finding.File{Lang: c.lang, Content: []byte(c.in)})
		var got []string
		for _, b := range bodies {
			got = append(got, string(code[b[0]:b[1]]))
		}
		if strings.Join(got, "|") != c.want || strings.Contains(string(code), " c") {
			t.Errorf("%s: %q got %q", c.lang, c.in, got)
		}
	}
}
func TestLineAfterOpenQuote(t *testing.T) {
	for _, l := range []string{"js", "go"} {
		ts, _ := Lex(l, []byte("a 'b\\\nc\nd"))
		for _, k := range ts {
			if k.Text == "d" && k.Line != 3 {
				t.Errorf("%s: d on line %d, want 3", l, k.Line)
			}
		}
	}
}

func TestNote(t *testing.T) {
	for _, c := range []struct {
		lang, src string
		bad       bool
	}{{"js", "a /* b", true}, {"js", "a ` b", true}, {"js", "`a` + ` b", true}, {"python", "'''a", true}, {"go", "a := `x", true}, {"js", "`a` /* b */ <p>it's `</p>", true},
		{"js", "x = <p>it's ` /* </p>", false}, {"js", "a /* b */ `c`", false}, {"python", "\"\"\"a\"\"\"", false}} {
		if _, _, n := LexNote(c.lang, []byte(c.src)); (n != "") != c.bad {
			t.Errorf("%s %q: %q", c.lang, c.src, n)
		}
	}
}

// Taken from real code: comments between a tag's attributes, and a type that
// starts like a tag.
func TestCommentsInTags(t *testing.T) {
	for _, src := range []string{
		"const a = <Script\n  id='x'\n  // don't worry, a > b here\n  src={u}\n/>;\nf();",
		"const a = <Script /* don't */ // it's\n  src={u}>\n  can't /* text\n</Script>;\nf();",
		"const a: <\n  T extends X,\n>(\n  p: T\n) => void = g;\n// don't\nf();",
	} {
		toks, _, note := LexNote("js", []byte(src))
		n := len(toks)
		if note != "" || n < 4 || toks[n-4].Text != "f" || !strings.HasPrefix(src[toks[n-4].Pos:], "f();") {
			t.Errorf("%q: %s %+v", src, note, toks)
		}
		for _, x := range toks {
			if strings.Contains(x.Text, "don") || x.Text == "worry" {
				t.Errorf("%q: comment read as code", src)
			}
		}
	}
}
