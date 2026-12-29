package redos

import "strings"

// Remover is what x.replace(pattern, "") does to a text.
type Remover func(text string) string

// Replacer is what x.replace(pattern, with) does to a text. It is nil for a
// pattern this package cannot read.
func Replacer(pattern, flags string, python, all bool, with string) Remover {
	return replacer(pattern, flags, python, all, with)
}

// Plain removes a fixed text: the first one, or all of them.
func Plain(what string, all bool) Remover {
	n := 1
	if all {
		n = -1
	}
	return func(s string) string { return strings.Replace(s, what, "", n) }
}

// Pattern removes what a pattern matches: the first match, or all of them. It
// is nil for a pattern this package cannot read.
func Pattern(pattern, flags string, python, all bool) Remover {
	return replacer(pattern, flags, python, all, "")
}

func replacer(pattern, flags string, python, all bool, with string) Remover {
	if len(pattern) > 1000 {
		return nil
	}
	root, groups, err := parse(pattern, flags, python)
	if err != nil {
		return nil
	}
	p, err := compile(root, groups, python)
	if err != nil {
		return nil
	}
	to := []rune(with)
	return func(s string) string { return p.replace(s, all, to) }
}

func (p *program) replace(text string, all bool, with []rune) string {
	m := &machine{program: p, in: []rune(text), mem: make([]int, p.slots), limit: 100_000}
	var out []rune
	done := false
	for at := 0; at <= len(m.in); {
		end, ok := at, false
		if !done {
			for i := range m.mem {
				m.mem[i] = -1
			}
			m.stack = m.stack[:0]
			end, ok = m.run(0, at, -1)
		}
		if m.over {
			return text
		}
		if ok {
			done = !all
		}
		if ok {
			out = append(out, with...)
		}
		if ok && end > at {
			at = end
			continue
		}
		if at < len(m.in) {
			out = append(out, m.in[at])
		}
		at++
	}
	return string(out)
}

// What people try to take out of a text, and what to hide it in.
var (
	unwanted = []string{"../", "..\\", "<script>", "<script></script>", "<script", "<!--", "<iframe>", "<iframe", "javascript:", "onerror="}
	covers   = []string{"../", "..\\", "<script>", "<script></script>", "<script", "<!---->", "<!--", "-->", "<iframe></iframe>", "<iframe>", "<iframe", "javascript:", "onx="}
)

// ComesBack looks for a text that still holds the thing to be removed after it
// has been removed once: "....//" without its "../" is "../" again.
func (r Remover) ComesBack() (in, out string, ok bool) {
	if r == nil {
		return "", "", false
	}
	for _, o := range unwanted {
		if r(o) != "" {
			continue // it is not there to remove this
		}
		for _, c := range covers {
			if r(c) != "" {
				continue
			}
			if s := c + o; r(s) == o { // only the first one is removed
				return s, o, true
			}
			for i := range len(o) - 1 { // from the middle on, then the rest
				k := (len(o)+1)/2 + i
				if k >= len(o) {
					k = len(o) - 1 - i
				}
				if s := o[:k] + c + o[k:]; r(s) == o {
					return s, o, true
				}
			}
		}
	}
	return "", "", false
}

// Agree runs two patterns on many texts and says whether they always find the
// same part of the text. The texts are made of the characters that matter to
// the patterns. n is how many were tried.
func Agree(a, b, flags string, python bool) (n int, same bool) {
	pa, pb := build(a, flags, python), build(b, flags, python)
	if pa == nil || pb == nil {
		return 0, false
	}
	letters := []rune("aA0_ -.@/x\n")
	seen := map[rune]bool{}
	for _, r := range letters {
		seen[r] = true
	}
	for _, r := range a + b {
		if !seen[r] {
			seen[r] = true
			letters = append(letters, r)
		}
	}
	x := uint32(2463534242) // always the same texts
	next := func(n int) int {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		return int(x % uint32(n))
	}
	const tries = 20000
	buf := make([]rune, 0, 14)
	for n = 0; n < tries; n++ {
		buf = buf[:0]
		few := 2 + next(4) // a few characters again and again, to get long matches
		from := next(len(letters))
		for k := next(13); k > 0; k-- {
			if next(5) == 0 {
				buf = append(buf, letters[next(len(letters))])
			} else {
				buf = append(buf, letters[(from+next(few))%len(letters)])
			}
		}
		s, e, ok := pa.first(buf)
		s2, e2, ok2 := pb.first(buf)
		if !ok || !ok2 || s != s2 || e != e2 {
			return n, false
		}
	}
	return n, true
}

func build(pattern, flags string, python bool) *program {
	root, groups, err := parse(pattern, flags, python)
	if err != nil {
		return nil
	}
	p, err := compile(root, groups, python)
	if err != nil {
		return nil
	}
	return p
}

// first finds the first match: from s up to e, or -1, -1. ok is false when it took too long.
func (p *program) first(in []rune) (s, e int, ok bool) {
	m := &machine{program: p, in: in, mem: make([]int, p.slots), limit: 200_000}
	for at := 0; at <= len(in); at++ {
		for i := range m.mem {
			m.mem[i] = -1
		}
		m.stack = m.stack[:0]
		end, found := m.run(0, at, -1)
		if m.over {
			return 0, 0, false
		}
		if found {
			return at, end, true
		}
	}
	return -1, -1, true
}

// Try is one run of a pattern on its worst input.
type Try struct{ Length, Steps int }

// Climb runs a pattern on longer and longer worst inputs, and counts the steps
// each one takes. It stops at limit steps.
func (v Verdict) Climb(pattern, flags string, python bool, limit int) (out []Try) {
	p := build(pattern, flags, python)
	if p == nil || v.Pump == "" {
		return nil
	}
	for n := 1; len(out) < 60; n = max(n+1, n*9/8) {
		in := []rune(v.Input(n))
		m := &machine{program: p, in: in, mem: make([]int, p.slots), limit: limit}
		for at := 0; at <= len(in) && !m.over; at++ {
			for i := range m.mem {
				m.mem[i] = -1
			}
			m.stack = m.stack[:0]
			if _, ok := m.run(0, at, -1); ok {
				break
			}
		}
		out = append(out, Try{len(in), min(m.steps, limit)})
		if m.over {
			break
		}
	}
	return out
}
