// Package redos finds regular expressions that can be made to hang. JavaScript
// and Python try every way a pattern can match before they give up, and for some
// patterns that number doubles with every character of input.
//
// It does not guess from the look of a pattern. It works out what input would
// be the worst, runs the pattern on it with a matcher that works the way those
// languages do, and counts the steps.
package redos

import (
	"errors"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type op uint8

const (
	opEmpty op = iota
	opChar
	opSeq
	opAlt
	opRepeat
	opGroup // remembers what it matched
	opBack  // \1
	opBegin
	opEnd
	opWord
	opNotWord
	opLook
	opAtomic // Python's (?>...) and x*+: no way back into it
)

type node struct {
	op          op
	set         set
	subs        []*node
	min, max    int // opRepeat; max < 0 has no limit
	lazy        bool
	n           int  // which group
	neg, behind bool // opLook
	line        bool // opBegin and opEnd: at every line
}

const maxRune = utf8.MaxRune

// set is a set of characters: pairs of first and last, sorted, not touching.
type set []rune

func ranges(rs ...rune) set {
	type pair struct{ a, b rune }
	var ps []pair
	for i := 0; i+1 < len(rs); i += 2 {
		if rs[i] <= rs[i+1] {
			ps = append(ps, pair{rs[i], rs[i+1]})
		}
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].a < ps[j].a })
	var out set
	for _, p := range ps {
		if n := len(out); n > 0 && p.a <= out[n-1]+1 {
			out[n-1] = max(out[n-1], p.b)
			continue
		}
		out = append(out, p.a, p.b)
	}
	return out
}

func (s set) has(r rune) bool {
	if len(s) < 16 {
		for i := 0; i < len(s); i += 2 {
			if r < s[i] {
				return false
			}
			if r <= s[i+1] {
				return true
			}
		}
		return false
	}
	i := sort.Search(len(s)/2, func(i int) bool { return s[2*i+1] >= r })
	return 2*i < len(s) && s[2*i] <= r
}

func (s set) not() set {
	var out set
	from := rune(0)
	for i := 0; i < len(s); i += 2 {
		if s[i] > from {
			out = append(out, from, s[i]-1)
		}
		from = s[i+1] + 1
	}
	if from <= maxRune {
		out = append(out, from, maxRune)
	}
	return out
}

func (s set) and(t set) set {
	var out set
	for i, j := 0, 0; i < len(s) && j < len(t); {
		a, b := max(s[i], t[j]), min(s[i+1], t[j+1])
		if a <= b {
			out = append(out, a, b)
		}
		if s[i+1] < t[j+1] {
			i += 2
		} else {
			j += 2
		}
	}
	return out
}

// pick chooses one character, a readable one if there is one.
func (s set) pick() (rune, bool) {
	for _, r := range "a0 -_/.,:;=\"'<(AZz19\t\n" {
		if s.has(r) {
			return r, true
		}
	}
	for i := 0; i < len(s); i += 2 {
		if s[i+1] > ' ' && s[i] < 0x7f {
			return max(s[i], '!'), true
		}
	}
	if len(s) == 0 {
		return 0, false
	}
	return s[0], true
}

// fold adds the other case of every ASCII letter.
func (s set) fold() set {
	out := append(set{}, s...)
	for i := 0; i < len(s); i += 2 {
		if a, b := max(s[i], 'a'), min(s[i+1], 'z'); a <= b {
			out = append(out, a-32, b-32)
		}
		if a, b := max(s[i], 'A'), min(s[i+1], 'Z'); a <= b {
			out = append(out, a+32, b+32)
		}
	}
	return ranges(out...)
}

var (
	digit   = set{'0', '9'}
	word    = set{'0', '9', 'A', 'Z', '_', '_', 'a', 'z'}
	space   = ranges('\t', '\r', ' ', ' ', 0xa0, 0xa0, 0x1680, 0x1680, 0x2000, 0x200a, 0x2028, 0x2029, 0x202f, 0x202f, 0x205f, 0x205f, 0x3000, 0x3000, 0xfeff, 0xfeff)
	newline = set{'\n', '\n', '\r', '\r', 0x2028, 0x2029}
	any     = set{0, maxRune}
)

var (
	errSyntax = errors.New("not a pattern this can read")
	errBig    = errors.New("too large to check")
)

type parser struct {
	s      string
	i      int
	python bool
	fold   bool
	multi  bool
	dotAll bool
	groups int
	names  map[string]int
	depth  int
}

// parse reads a pattern the way JavaScript or Python would.
func parse(pattern, flags string, python bool) (*node, int, error) {
	p := &parser{s: pattern, python: python, names: map[string]int{},
		fold: strings.Contains(flags, "i"), multi: strings.Contains(flags, "m"), dotAll: strings.Contains(flags, "s")}
	n, err := p.alt()
	if err == nil && p.i < len(p.s) {
		err = errSyntax // a ")" too many
	}
	return n, p.groups, err
}

func (p *parser) more() bool { return p.i < len(p.s) }

func (p *parser) eat(s string) bool {
	if strings.HasPrefix(p.s[p.i:], s) {
		p.i += len(s)
		return true
	}
	return false
}

func (p *parser) next() rune {
	r, n := utf8.DecodeRuneInString(p.s[p.i:])
	p.i += n
	return r
}

func (p *parser) alt() (*node, error) {
	if p.depth++; p.depth > 60 {
		return nil, errBig
	}
	defer func() { p.depth-- }()
	var alts []*node
	var seq []*node
	end := func() {
		switch len(seq) {
		case 0:
			alts = append(alts, &node{op: opEmpty})
		case 1:
			alts = append(alts, seq[0])
		default:
			alts = append(alts, &node{op: opSeq, subs: seq})
		}
		seq = nil
	}
	for p.more() && p.s[p.i] != ')' {
		if p.eat("|") {
			end()
			continue
		}
		n, err := p.piece()
		if err != nil {
			return nil, err
		}
		if n != nil {
			seq = append(seq, n)
		}
	}
	end()
	if len(alts) == 1 {
		return alts[0], nil
	}
	return &node{op: opAlt, subs: alts}, nil
}

// piece reads one atom and the quantifiers after it.
func (p *parser) piece() (*node, error) {
	n, err := p.atom()
	if err != nil || n == nil {
		return n, err
	}
	for p.more() {
		lo, hi, ok := p.count()
		if !ok {
			break
		}
		r := &node{op: opRepeat, subs: []*node{n}, min: lo, max: hi}
		if p.eat("?") {
			r.lazy = true
		} else if p.python && p.eat("+") {
			r = &node{op: opAtomic, subs: []*node{r}}
		}
		n = r
		if !p.python {
			break
		}
	}
	return n, nil
}

func (p *parser) count() (lo, hi int, ok bool) {
	switch p.s[p.i] {
	case '*':
		p.i++
		return 0, -1, true
	case '+':
		p.i++
		return 1, -1, true
	case '?':
		p.i++
		return 0, 1, true
	case '{':
		e := strings.IndexByte(p.s[p.i:], '}')
		if e < 2 {
			return 0, 0, false
		}
		a, b, two := strings.Cut(p.s[p.i+1:p.i+e], ",")
		x, err := strconv.Atoi(a)
		if a == "" && p.python && two {
			x, err = 0, nil
		}
		if err != nil || x < 0 {
			return 0, 0, false // a plain "{"
		}
		y := x
		if two {
			y = -1
			if b != "" {
				if y, err = strconv.Atoi(b); err != nil || y < x {
					return 0, 0, false
				}
			}
		}
		p.i += e + 1
		return x, y, true
	}
	return 0, 0, false
}

func (p *parser) char(s set) *node {
	if p.fold {
		s = s.fold()
	}
	return &node{op: opChar, set: s}
}

func (p *parser) atom() (*node, error) {
	switch c := p.s[p.i]; c {
	case '(':
		return p.group()
	case '[':
		p.i++
		return p.class()
	case '^':
		p.i++
		return &node{op: opBegin, line: p.multi}, nil
	case '$':
		p.i++
		return &node{op: opEnd, line: p.multi, neg: p.python}, nil // Python's $ also stands before a last newline
	case '.':
		p.i++
		if p.dotAll {
			return &node{op: opChar, set: any}, nil
		}
		if p.python {
			return &node{op: opChar, set: set{'\n', '\n'}.not()}, nil
		}
		return &node{op: opChar, set: newline.not()}, nil
	case '\\':
		return p.escape()
	case '*', '+', '?':
		return nil, errSyntax
	}
	return p.char(one(p.next())), nil
}

func one(r rune) set { return set{r, r} }

func (p *parser) group() (*node, error) {
	p.i++ // "("
	wrap := func(n node) (*node, error) {
		sub, err := p.alt()
		if err != nil {
			return nil, err
		}
		if !p.eat(")") {
			return nil, errSyntax
		}
		if n.op == opEmpty {
			return sub, nil
		}
		n.subs = []*node{sub}
		return &n, nil
	}
	named := func(until string) (string, error) {
		e := strings.Index(p.s[p.i:], until)
		if e < 1 {
			return "", errSyntax
		}
		name := p.s[p.i : p.i+e]
		p.i += e + len(until)
		return name, nil
	}
	switch {
	case p.eat("?:"):
		return wrap(node{})
	case p.eat("?="):
		return wrap(node{op: opLook})
	case p.eat("?!"):
		return wrap(node{op: opLook, neg: true})
	case p.eat("?<="):
		return wrap(node{op: opLook, behind: true})
	case p.eat("?<!"):
		return wrap(node{op: opLook, behind: true, neg: true})
	case p.python && p.eat("?>"):
		return wrap(node{op: opAtomic})
	case p.python && p.eat("?P="):
		name, err := named(")")
		if err != nil || p.names[name] == 0 {
			return nil, errSyntax
		}
		return &node{op: opBack, n: p.names[name]}, nil
	case p.python && p.eat("?#"):
		_, err := named(")")
		return nil, err
	case !p.python && p.eat("?<") || p.python && p.eat("?P<"):
		name, err := named(">")
		if err != nil {
			return nil, err
		}
		p.groups++
		p.names[name] = p.groups
		return wrap(node{op: opGroup, n: p.groups})
	case p.eat("?"): // (?i) for the rest of the group, or (?i:...) for this one
		fold, multi, dotAll, on := p.fold, p.multi, p.dotAll, true
		for p.more() {
			switch c := p.next(); c {
			case '-':
				on = false
			case 'i':
				p.fold = on
			case 'm':
				p.multi = on
			case 's':
				p.dotAll = on
			case 'a', 'u', 'L':
			case ')':
				if !p.python {
					return nil, errSyntax
				}
				return nil, nil
			case ':':
				n, err := wrap(node{})
				p.fold, p.multi, p.dotAll = fold, multi, dotAll
				return n, err
			default:
				return nil, errSyntax
			}
		}
		return nil, errSyntax
	}
	p.groups++
	return wrap(node{op: opGroup, n: p.groups})
}

// shorthand reads the letter of \d, \w and the like.
func shorthand(c byte) (set, bool) {
	switch c {
	case 'd':
		return digit, true
	case 'D':
		return digit.not(), true
	case 'w':
		return word, true
	case 'W':
		return word.not(), true
	case 's':
		return space, true
	case 'S':
		return space.not(), true
	}
	return nil, false
}

func (p *parser) escape() (*node, error) {
	p.i++ // "\"
	if !p.more() {
		return nil, errSyntax
	}
	c := p.s[p.i]
	if s, ok := shorthand(c); ok {
		p.i++
		return &node{op: opChar, set: s}, nil
	}
	switch {
	case c == 'b':
		p.i++
		return &node{op: opWord}, nil
	case c == 'B':
		p.i++
		return &node{op: opNotWord}, nil
	case p.python && c == 'A':
		p.i++
		return &node{op: opBegin}, nil
	case p.python && (c == 'Z' || c == 'z'):
		p.i++
		return &node{op: opEnd}, nil
	case c >= '1' && c <= '9':
		j := p.i
		for j < len(p.s) && p.s[j] >= '0' && p.s[j] <= '9' && j < p.i+3 {
			j++
		}
		n, _ := strconv.Atoi(p.s[p.i:j])
		p.i = j
		if n > strings.Count(p.s, "(") {
			return p.char(one(rune(n))), nil // an old octal escape
		}
		return &node{op: opBack, n: n}, nil
	case !p.python && p.eat("k<"):
		e := strings.IndexByte(p.s[p.i:], '>')
		if e < 0 {
			return nil, errSyntax
		}
		name := p.s[p.i : p.i+e]
		p.i += e + 1
		return &node{op: opBack, n: p.names[name]}, nil
	case !p.python && (p.eat("p{") || p.eat("P{")):
		e := strings.IndexByte(p.s[p.i:], '}')
		if e < 0 {
			return nil, errSyntax
		}
		p.i += e + 1
		// a Unicode property: letters stand in for all of them
		return &node{op: opChar, set: ranges('A', 'Z', 'a', 'z', 0xc0, 0x2fff)}, nil
	}
	r, err := p.literal()
	if err != nil {
		return nil, err
	}
	return p.char(one(r)), nil
}

// literal reads the rest of an escape that stands for one character.
func (p *parser) literal() (rune, error) {
	hex := func(n int) (rune, bool) {
		if p.i+n > len(p.s) {
			return 0, false
		}
		v, err := strconv.ParseUint(p.s[p.i:p.i+n], 16, 32)
		if err != nil {
			return 0, false
		}
		p.i += n
		return rune(v), true
	}
	switch r := p.next(); r {
	case 'n':
		return '\n', nil
	case 'r':
		return '\r', nil
	case 't':
		return '\t', nil
	case 'v':
		return '\v', nil
	case 'f':
		return '\f', nil
	case 'a':
		if p.python {
			return 7, nil
		}
		return 'a', nil
	case '0':
		return 0, nil
	case 'x':
		if v, ok := hex(2); ok {
			return v, nil
		}
		return 'x', nil
	case 'u':
		if p.eat("{") {
			e := strings.IndexByte(p.s[p.i:], '}')
			if e < 1 || e > 6 {
				return 0, errSyntax
			}
			v, ok := hex(e)
			if !ok || v > maxRune {
				return 0, errSyntax
			}
			p.i++
			return v, nil
		}
		if v, ok := hex(4); ok {
			if v >= 0xd800 && v < 0xdc00 && p.eat(`\u`) { // two halves of one character
				if lo, ok := hex(4); ok && lo >= 0xdc00 && lo < 0xe000 {
					return (v-0xd800)<<10 + (lo - 0xdc00) + 0x10000, nil
				}
			}
			return v, nil
		}
		return 'u', nil
	case 'c':
		if p.more() {
			return p.next() % 32, nil
		}
		return 'c', nil
	default:
		return r, nil
	}
}

func (p *parser) class() (*node, error) {
	neg := p.eat("^")
	var rs []rune
	first := true
	item := func() (r rune, s set, err error) {
		if p.s[p.i] != '\\' {
			return p.next(), nil, nil
		}
		p.i++
		if !p.more() {
			return 0, nil, errSyntax
		}
		if s, ok := shorthand(p.s[p.i]); ok {
			p.i++
			return 0, s, nil
		}
		if p.s[p.i] == 'b' {
			p.i++
			return '\b', nil, nil
		}
		if !p.python && (strings.HasPrefix(p.s[p.i:], "p{") || strings.HasPrefix(p.s[p.i:], "P{")) {
			n, err := func() (*node, error) { p.i--; return p.escape() }()
			if err != nil {
				return 0, nil, err
			}
			return 0, n.set, nil
		}
		r, err = p.literal()
		return r, nil, err
	}
	for {
		if !p.more() {
			return nil, errSyntax
		}
		if p.s[p.i] == ']' && !(p.python && first) {
			p.i++
			break
		}
		first = false
		a, s, err := item()
		if err != nil {
			return nil, err
		}
		if s != nil {
			rs = append(rs, s...)
			continue
		}
		b := a
		if p.i+1 < len(p.s) && p.s[p.i] == '-' && p.s[p.i+1] != ']' {
			p.i++
			hi, s, err := item()
			if err != nil {
				return nil, err
			}
			if s != nil {
				rs = append(append(rs, '-', '-'), s...)
			} else if hi < a {
				return nil, errSyntax
			} else {
				b = hi
			}
		}
		rs = append(rs, a, b)
		if len(rs) > 4000 {
			return nil, errBig
		}
	}
	s := ranges(rs...)
	if p.fold {
		s = s.fold()
	}
	if neg {
		s = s.not()
	}
	return &node{op: opChar, set: s}, nil
}
