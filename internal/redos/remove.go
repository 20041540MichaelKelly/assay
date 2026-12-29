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
