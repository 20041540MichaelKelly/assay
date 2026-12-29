package redos

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

// Rule is the one rule of this package, without a place.
func Rule() finding.Finding {
	return finding.Finding{RuleID: "R119", Title: "Pattern that can hang", Severity: finding.Medium, CWE: "CWE-1333", OWASP: "A06:2025",
		Fix: "Rewrite it so that only one part can match each piece of text: no repeat inside a repeat, and no two choices that start the same way. Until then, turn down long input before it gets here."}
}

// Literal is a pattern written out in the code.
type Literal struct {
	Pattern, Flags string
	Token          lex.Token
}

// Literals lists the patterns in a file, in order: /…/ and new RegExp("…") in
// JavaScript, re.compile(r"…") and its relatives in Python.
func Literals(lang string, src []byte) []Literal {
	toks, _ := lex.Lex(lang, src)
	var out []Literal
	var walk func(ts []lex.Token)
	walk = func(ts []lex.Token) {
		for i, t := range ts {
			for _, p := range t.Parts {
				walk(p.Expr)
			}
			is := func(k int, s string) bool { return k >= 0 && k < len(ts) && ts[k].Text == s }
			switch {
			case lang == "js" && t.Kind == lex.Regex:
				if p, f, ok := Split(t.Text); ok {
					out = append(out, Literal{p, f, t})
				}
			case t.Kind != lex.String || i < 2 || !is(i-1, "("):
			case lang == "js" && is(i-3, ".") && (is(i-2, "match") || is(i-2, "search")): // text.match("^a+$") makes a pattern of it
				out = append(out, Literal{Pattern: unquote(t.Text), Token: t})
			case lang == "js" && is(i-2, "RegExp"):
				l := Literal{Pattern: unquote(t.Text), Token: t}
				if is(i+1, ",") && i+2 < len(ts) && ts[i+2].Kind == lex.String {
					l.Flags = ts[i+2].Text
				}
				out = append(out, l)
			case lang == "python" && i >= 4 && is(i-3, ".") && (is(i-4, "re") || is(i-4, "regex")) && pyCalls[ts[i-2].Text]:
				p := t.Text
				if !raw(src, t.Pos) {
					p = unquote(p)
				}
				out = append(out, Literal{Pattern: p, Token: t})
			}
		}
	}
	walk(toks)
	return out
}

var pyCalls = map[string]bool{"compile": true, "match": true, "search": true, "fullmatch": true, "findall": true, "finditer": true, "sub": true, "subn": true, "split": true}

// Split takes /pattern/flags apart.
func Split(text string) (pattern, flags string, ok bool) {
	e := strings.LastIndexByte(text, '/')
	if e < 2 || text[0] != '/' {
		return "", "", false
	}
	return text[1:e], text[e+1:], true
}

func raw(src []byte, pos int) bool {
	for i := pos; i < len(src) && i < pos+3; i++ {
		switch src[i] {
		case 'r', 'R':
			return true
		case '"', '\'':
			return false
		}
	}
	return false
}

// unquote undoes the escapes of a string. One it does not know, such as \d in
// Python, stays as it is.
func unquote(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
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
		case '\\', '"', '\'', '/':
			b.WriteByte(s[i])
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// Most is how many slow patterns are looked for in one file. Showing that one is
// slow takes a tenth of a second, and a file with this many has made its point.
const Most = 30

// Scan reports the patterns in a file that can hang.
func Scan(f finding.File) []finding.Finding {
	if f.Lang != "js" && f.Lang != "python" || f.IsBinary() {
		return nil
	}
	var out []finding.Finding
	lines := f.Lines()
	last := 0
	for _, l := range Literals(f.Lang, f.Content) {
		if l.Token.Line == last {
			continue // one for each line is enough
		}
		if len(out) == Most {
			break
		}
		v, ok := Hangs(l.Pattern, l.Flags, f.Lang == "python")
		if !ok {
			continue
		}
		last = l.Token.Line
		x := Rule()
		x.Path, x.Line, x.Column = f.Path, l.Token.Line, l.Token.Col
		x.Message = "There is text that this pattern tries to match in every possible way before it gives up. " + v.Explain()
		if n := l.Token.Line; n >= 1 && n <= len(lines) {
			x.Snippet = short(strings.TrimSpace(lines[n-1]), 200)
		}
		out = append(out, x)
	}
	return out
}

func short(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// Explain gives the evidence in words: what was tried and what it took.
func (v Verdict) Explain() string {
	size := len([]rune(v.Pump))
	if !v.Exponential {
		word := map[int]string{2: "four", 3: "eight"}[v.Degree]
		if word == "" {
			word = "sixteen or more"
		}
		return fmt.Sprintf("Turning down %d characters took %s steps, and text twice as long takes %s times the work. Try it with %s.", v.Length, group(v.Steps), word, v.recipe(20000/size))
	}
	// how long until it is stuck for good: a hundred billion steps
	more := math.Log(1e11/float64(v.Steps)) / math.Log(v.Growth) * float64(size)
	each := math.Pow(v.Growth, 1/float64(size))
	rate := fmt.Sprintf("every %s more multiplies that by %.1f", plural(size, "character"), v.Growth)
	switch {
	case each > 1.9 && each < 2.1:
		rate = "every character more doubles that"
	case v.Growth > 1.9 && v.Growth < 2.1:
		rate = fmt.Sprintf("every %s more double that", plural(size, "character"))
	}
	return fmt.Sprintf("Turning down %d characters took %s steps, and %s, so about %d characters stop the program for minutes. Try it with %s.",
		v.Length, group(v.Steps), rate, v.Length+int(more), v.recipe((v.Length+int(more))/size))
}

// recipe writes the input down in a way that works in JavaScript and reads
// well anywhere: "x" + "a".repeat(30) + "!".
func (v Verdict) recipe(n int) string {
	s := ""
	if v.Prefix != "" {
		s = strconv.Quote(v.Prefix) + " + "
	}
	s += strconv.Quote(v.Pump) + ".repeat(" + strconv.Itoa(n) + ")"
	if v.Suffix != "" {
		s += " + " + strconv.Quote(v.Suffix)
	}
	return s
}

func plural(n int, what string) string {
	if n == 1 {
		return what
	}
	return strconv.Itoa(n) + " " + what + "s"
}

// group writes 1234567 as 1,234,567.
func group(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
