package taint

import (
	"regexp"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
	"github.com/20041540MichaelKelly/assay/internal/redos"
)

// Escaping by hand goes wrong in the same few ways again and again. These
// checks need no user in sight: the code says itself what it is for.

var (
	firstOnly = rule{"R120", "Only the first one is escaped", "", "Use a pattern with the g flag, such as /</g, or replaceAll().", "CWE-116", "A05:2025", finding.Medium}
	comesBack = rule{"R121", "Removing it once is not enough", "", "Do not try to clean the text. Turn it down when it contains the unwanted part, or repeat until nothing changes. For a path, check that the resolved path is still inside the folder.", "CWE-184", "A05:2025", finding.Medium}
	halfBlock = rule{"R122", "Dangerous links are only half blocked", "This turns down javascript: links, but data: and vbscript: links can run scripts as well in some browsers.",
		"Allow what you want instead: accept only addresses that start with https:, http: or mailto:.", "CWE-184", "A05:2025", finding.Low}
)

// special are the characters that mean something in HTML, SQL, a shell or a pattern.
const special = "<>&\"'`\\.$|[](){}^?;#+"

var reCovered = regexp.MustCompile(`(?i)vbscript|data\\?:|['"\x60]data['"\x60]`)

func (w *walker) escaping() {
	ts := w.ts
	for i := 1; i+2 < len(ts); i++ {
		t := ts[i]
		if t.kind == lex.String || t.kind == lex.Regex {
			if w.lang == "js" && strings.Contains(strings.ToLower(t.text), "javascript") && w.schemeCheck(i) && !reCovered.MatchString(w.src) {
				w.report(halfBlock, t, nil)
			}
			continue
		}
		if t.kind != lex.Ident || !ts[i-1].is(".") || !ts[i+1].is("(") {
			continue
		}
		args := w.args(i+1, len(ts))
		switch {
		case w.lang == "go" && i > 1 && ts[i-2].id("strings") && (t.text == "ReplaceAll" && len(args) == 3 || t.text == "Replace" && len(args) == 4):
			from, ok := w.alone(args[1])
			to, ok2 := w.alone(args[2])
			if ok && ok2 && from.kind == lex.String && to.kind == lex.String && to.text == "" {
				w.removed(redos.Plain(from.text, true), t, i)
			}
		case w.lang == "python" && t.text == "replace" && len(args) == 2:
			from, ok := w.alone(args[0])
			to, ok2 := w.alone(args[1])
			if ok && ok2 && from.kind == lex.String && to.kind == lex.String && to.text == "" && !strings.Contains(from.text, `\`) {
				w.removed(redos.Plain(from.text, true), t, i)
			}
		case w.lang == "python" && t.text == "sub" && len(args) >= 3 && i > 1 && ts[i-2].id("re"):
			to, ok := w.alone(args[1])
			if p, ok2 := w.patternAt(args[0][0], args[0][1]); ok && ok2 && to.kind == lex.String && to.text == "" {
				w.removed(redos.Pattern(p.re, p.flags, true, true), t, i)
			}
		case w.lang == "js" && (t.text == "replace" || t.text == "replaceAll") && len(args) == 2:
			w.replaced(i, t, args)
		}
	}
}

// alone returns the one token a range is made of.
func (w *walker) alone(r [2]int) (tok, bool) {
	i := w.skipNL(r[0], r[1])
	if i >= r[1] || w.skipNL(i+1, r[1]) < r[1] || w.ts[i].tpl {
		return tok{}, false
	}
	return w.ts[i], true
}

func (w *walker) replaced(i int, t tok, args [][2]int) {
	to, ok := w.alone(args[1])
	if !ok || to.kind != lex.String {
		return
	}
	from, ok := w.alone(args[0])
	all := t.text == "replaceAll"
	one := "" // the single character that is looked for
	if ok && from.kind == lex.String {
		what := undo(from.text)
		if to.text == "" {
			w.removed(redos.Plain(what, all), t, i)
			return
		}
		if undo(to.text) == what && strings.ContainsAny(what, special) {
			w.itself(t, what)
			return
		}
		if len(what) == 1 {
			one = what
		}
	} else {
		p, ok := w.patternAt(args[0][0], args[0][1])
		if !ok {
			return
		}
		all = all || strings.Contains(p.flags, "g")
		if to.text == "" {
			if !strings.HasPrefix(p.re, "^") { // only the start is wanted off
				w.removed(redos.Pattern(p.re, p.flags, false, all), t, i)
			}
			return
		}
		re := p.re
		if len(re) == 2 && re[0] == '\\' && strings.IndexByte(special+"/*-", re[1]) >= 0 {
			re = re[1:]
		}
		if len(re) == 1 && (len(p.re) == 2 || strings.IndexByte(".$|()^?+", re[0]) < 0) {
			if one = re; undo(to.text) == one && strings.Contains(special, one) {
				w.itself(t, one)
				return
			}
		}
	}
	if all || one == "" || !strings.Contains(special, one) || !escapes(one, to.text) {
		return
	}
	r := firstOnly
	r.msg = "replace() with " + quoted(from) + " changes the first " + one + " and leaves the rest, so “" + strings.Repeat(one, 2) + "” still gets through as “" + sample(one, undo(to.text)) + "”. Whoever writes the text puts one more in front."
	w.report(r, t, nil)
}

func (w *walker) itself(t tok, what string) {
	r := firstOnly
	r.title = "Replaces a character with itself"
	r.msg = "This puts " + what + " back in the place of " + what + ", so nothing is escaped."
	r.fix = "Write what the character should become, such as ]] for a closing bracket in SQL Server or \\\\" + what + " in a pattern."
	w.report(r, t, nil)
}

func quoted(t tok) string {
	if t.kind == lex.Regex {
		return t.text
	}
	return `"` + undo(t.text) + `"`
}

func sample(one, to string) string { return strings.ReplaceAll(to, "$&", one) + one }

// escapes says whether to is a harmless way to write the character one.
func escapes(one, to string) bool {
	u := undo(to)
	switch {
	case strings.HasPrefix(u, "&") && strings.HasSuffix(u, ";"):
		return true
	case u == `\`+one, u == `\$&`, u == `\\`+one:
		return true
	case (one == "'" || one == `"`) && u == one+one:
		return true
	case strings.HasPrefix(u, `\u`) || strings.HasPrefix(u, `\x`):
		return true
	}
	return false
}

// undo reads the escapes in a string literal.
func undo(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
				continue
			case 't':
				b.WriteByte('\t')
				continue
			case 'r':
				b.WriteByte('\r')
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// removed looks at a call that takes something out of a text.
func (w *walker) removed(r redos.Remover, t tok, i int) {
	in, out, ok := r.ComesBack()
	if !ok || w.repeated(i) || r("ab/") == "" || r("<b>") == "" { // the last two: it takes out any folder or any tag
		return
	}
	if s := "<script>x</script>"; strings.HasPrefix(out, "<script") && r(s) == s { // only empty ones, to tidy up
		return
	}
	x := comesBack
	x.msg = "This takes out “" + out + "” once. What is left can hold it again: “" + in + "” comes out as “" + out + "”."
	w.report(x, t, nil)
}

// repeated says whether the call at i sits in a loop that runs until nothing changes.
func (w *walker) repeated(i int) bool {
	for k, n := i, 0; k >= 0 && n < 4000; k, n = k-1, n+1 {
		t := w.ts[k]
		if (t.is("}") || t.is(")") || t.is("]")) && t.mate >= 0 && t.mate < k {
			k = t.mate
			continue
		}
		if t.id("while") || t.id("do") {
			return true
		}
		if t.id("function") || t.id("def") || t.id("func") || t.is("=>") {
			return false
		}
	}
	return false
}

// schemeCheck says whether the text at i, which names javascript:, is used to
// ask what a link starts with.
func (w *walker) schemeCheck(i int) bool {
	t := w.ts[i]
	low := strings.ToLower(t.text)
	at := func(k int) tok {
		if k < 0 || k >= len(w.ts) {
			return tok{}
		}
		return w.ts[k]
	}
	if t.kind == lex.Regex {
		if !strings.Contains(low, "javascript:") && !strings.Contains(low, `javascript\:`) || strings.Contains(low, "|") && !strings.Contains(low, "(") {
			return false
		}
		return at(i+1).is(".") && (at(i+2).id("test") || at(i+2).id("exec")) || at(i-1).is("(") && at(i-2).id("match")
	}
	if low != "javascript:" && low != "javascript" {
		return false
	}
	if at(i - 1).is("(") {
		switch at(i - 2).text {
		case "indexOf", "startsWith", "includes", "search":
			return low == "javascript:"
		}
	}
	return low == "javascript:" && (at(i-1).is("===") || at(i-1).is("==") || at(i-1).is("!==") || at(i-1).is("!="))
}
