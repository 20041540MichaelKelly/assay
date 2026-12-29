package taint

import (
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
	"github.com/20041540MichaelKelly/assay/internal/redos"
)

// pattern is a regular expression written out in the file.
type pattern struct {
	re, flags string
	line      int // where it is written
	also      int // where the other one of a ? b : c is, when it is slow too
}

// findPatterns notes the names that stand for a pattern: const DATE = /…/,
// { em: /…/ }, P = re.compile(r"…"). A name used for two of them is left out.
func (w *walker) findPatterns() {
	if w.lang == "go" { // its engine never goes back, so nothing gets slow
		return
	}
	for i := 2; i < len(w.ts); i++ {
		if w.ts[i-2].kind != lex.Ident || !(w.ts[i-1].is("=") || w.ts[i-1].is(":")) {
			continue
		}
		if q := w.prevSig(i - 2); w.ts[i-1].is(":") && q >= 0 && w.ts[q].is("?") { // strict ? A : B
			continue
		}
		p, ok := w.patternAt(i, w.exprEnd(i, len(w.ts), true))
		if !ok {
			continue
		}
		name := w.ts[i-2].text
		if w.pats == nil {
			w.pats = map[string]*pattern{}
		}
		if old, taken := w.pats[name]; taken && (old == nil || old.re != p.re || old.flags != p.flags) {
			w.pats[name] = nil
			continue
		}
		w.pats[name] = &p
	}
}

// patternAt reads the pattern that starts at i, or the one a name stands for.
func (w *walker) patternAt(i, end int) (pattern, bool) {
	if i = w.skipNL(i, end); i >= end {
		return pattern{}, false
	}
	t := w.ts[i]
	if t.kind == lex.Regex {
		re, flags, ok := redos.Split(t.text)
		return pattern{re: re, flags: flags, line: t.line}, ok
	}
	if t.id("new") && i+1 < end {
		i++
		t = w.ts[i]
	}
	if t.kind != lex.Ident {
		if t.kind == lex.String && w.lang == "python" {
			return w.written(t)
		}
		return pattern{}, false
	}
	if q := w.splitAt(i, end, "?"); len(q) == 2 && w.lang == "js" { // c ? /a/ : /b/
		if r := w.splitAt(q[1][0], end, ":"); len(r) == 2 {
			x, ok := w.patternAt(r[0][0], r[0][1])
			y, ok2 := w.patternAt(r[1][0], r[1][1])
			if ok && ok2 {
				_, slow := redos.Check(x.re, x.flags, false)
				if !slow {
					return y, true
				}
				if _, slow := redos.Check(y.re, y.flags, false); slow {
					x.also = y.line
				}
				return x, true
			}
		}
	}
	parts, n := w.chain(i, end)
	last := parts[len(parts)-1]
	if n+1 < end && w.ts[n].is("(") && w.ts[n+1].kind == lex.String && (last == "RegExp" || w.lang == "python" && dotted(parts) == "re.compile") {
		return w.written(w.ts[n+1])
	}
	if p := w.pats[last]; p != nil && !(n < end && w.ts[n].is("(")) {
		return *p, true
	}
	return pattern{}, false
}

// written finds a pattern given as a string, with its escapes undone.
func (w *walker) written(t tok) (pattern, bool) {
	if w.lits == nil {
		w.lits = map[[2]int]pattern{}
		for _, l := range redos.Literals(w.lang, []byte(w.src)) {
			w.lits[[2]int{l.Token.Line, l.Token.Col}] = pattern{re: l.Pattern, flags: l.Flags, line: l.Token.Line}
		}
	}
	p, ok := w.lits[[2]int{t.line, t.col}]
	return p, ok
}

// Calls that go on after the first match, whatever the pattern says.
var every = map[string]bool{"split": true, "matchAll": true, "findall": true, "finditer": true, "sub": true, "subn": true}

var pyMatch = map[string]int{"match": 1, "search": 1, "fullmatch": 1, "findall": 1, "finditer": 1, "split": 1, "sub": 2, "subn": 2}

// PatternHere marks the step of a trace that shows the pattern itself.
const PatternHere = "the pattern is written here"

// slow looks at a call that puts text through a pattern.
func (w *walker) slow(parts []string, start, name, open, end int, sc *scope) {
	if w.lang == "go" {
		return
	}
	args := w.args(open, end)
	if len(args) == 0 {
		return
	}
	var p pattern
	var ok bool
	var v val
	meth := parts[len(parts)-1]
	receiver := func() val {
		if name-2 > start {
			return w.eval(start, name-2, sc, 0)
		}
		return val{}
	}
	arg := func(k int) val {
		if k >= len(args) {
			return val{}
		}
		return w.eval(w.kwarg(args[k]), args[k][1], sc, 0)
	}
	if w.lang == "js" {
		switch meth {
		case "test", "exec":
			if v = arg(0); len(v.from) == 0 {
				return
			}
			if start >= 2 && w.ts[start-1].is(".") && w.ts[start-2].kind == lex.Regex {
				p, ok = w.patternAt(start-2, start-1)
			} else if name-2 > start {
				p, ok = w.patternAt(start, name-2)
			}
		case "match", "matchAll", "search", "split", "replace", "replaceAll":
			if p, ok = w.patternAt(args[0][0], args[0][1]); ok {
				v = receiver()
			} else if t, alone := w.alone(args[0]); alone && t.kind == lex.String && (meth == "match" || meth == "search") { // text.search("^a") makes a pattern of it
				if p, ok = w.written(t); ok {
					v = receiver()
				}
			}
		}
	} else if n := pyMatch[meth]; n > 0 && len(parts) == 2 {
		if parts[0] == "re" {
			if p, ok = w.patternAt(args[0][0], args[0][1]); ok {
				v = arg(n)
			}
		} else if v = arg(n - 1); len(v.from) > 0 {
			p, ok = w.patternAt(start, name-2)
		}
	}
	if !ok || !v.bad(kSlow|kHang) {
		return
	}
	flags := p.flags
	if every[meth] && !strings.Contains(flags, "g") {
		flags += "g"
	}
	if !w.slows[p.re] && len(w.slows) >= redos.Most {
		return
	}
	bad, ok := redos.Check(p.re, flags, w.lang == "python")
	if !ok {
		return
	}
	if w.slows == nil {
		w.slows = map[string]bool{}
	}
	w.slows[p.re] = true
	// text that went through replace(/-+/g, "-") holds no long run of dashes
	long := strings.Repeat(bad.Pump, 40)
	need := kSlow
	if bad.Exponential {
		need = kHang
	}
	var left []origin
next:
	for _, o := range v.from {
		if o.k&need == 0 {
			continue
		}
		o.k |= kSlow
		for _, f := range o.filters {
			if r := redos.Replacer(f.p.re, f.p.flags, false, true, f.to); r != nil && len(r(long)) < len(long)/2 {
				continue next
			}
		}
		left = append(left, o)
	}
	if v.from = left; len(left) == 0 {
		return
	}
	hard := bad.Degree
	if bad.Exponential {
		hard = 0
	}
	for _, l := range []int{p.line, p.also} {
		if l > 0 && l != w.ts[open-1].line {
			v = v.step(l, PatternHere)
		}
	}
	w.slowHit(v, bad.Explain(), hard, w.ts[open-1], "the pattern /"+clip(p.re, 40)+"/")
}

// slowHit records text that reaches a pattern that cannot cope with it.
func (w *walker) slowHit(v val, why string, hard int, at tok, what string) {
	for _, o := range v.from {
		if o.k&kSlow == 0 {
			continue
		}
		if o.fn >= 0 {
			w.paramHit(o, kSlow, at, what)
			f := w.fns[o.fn]
			for i := range f.sinks {
				if s := &f.sinks[i]; s.param == o.param && s.k == kSlow && s.line == at.line {
					s.why, s.hard = why, hard
				}
			}
			continue
		}
		if o.small && hard == 2 {
			continue // an address or a header is too short for this to matter
		}
		r := rules[kSlow]
		if hard == 2 {
			r.sev = finding.Medium
		}
		r.msg = "Text a user controls is put through a pattern that gets slower and slower with length, so one request can keep the server busy. " + why
		w.report(r, at, append(o.steps[:len(o.steps):len(o.steps)], reaches(what, at.line)))
	}
}

// number says whether a range is just a number.
func (w *walker) number(r [2]int) bool {
	i := w.skipNL(r[0], r[1])
	return i < r[1] && w.ts[i].kind == lex.Number && w.skipNL(i+1, r[1]) >= r[1]
}

// before reads the dotted name that ends right before i.
func (w *walker) before(i int) string {
	k := i - 1
	if k < 0 || w.ts[k].kind != lex.Ident {
		return ""
	}
	s := w.ts[k].text
	for k >= 2 && w.ts[k-1].is(".") && w.ts[k-2].kind == lex.Ident {
		k -= 2
		s = w.ts[k].text + "." + s
	}
	return s
}
