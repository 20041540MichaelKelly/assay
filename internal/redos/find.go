package redos

import (
	"math"
	"sort"
	"strings"
	"sync"
)

// Verdict says how bad a pattern can get, and on what input.
type Verdict struct {
	Exponential bool
	Degree      int     // otherwise: the work grows with length to this power
	Growth      float64 // Exponential: by how much one more pump multiplies the work
	Prefix      string  // the worst input is Prefix, then Pump many times, then Suffix
	Pump        string
	Suffix      string
	Length      int // characters in the input that was tried
	Steps       int // what it took to turn that input down
}

// Input is the worst input with the pump repeated n times.
func (v Verdict) Input(n int) string { return v.Prefix + strings.Repeat(v.Pump, n) + v.Suffix }

const (
	maxStates = 1500
	maxTotal  = 60_000_000 // steps spent on one pattern in all
	enough    = 400_000    // steps that settle it
)

type question struct {
	pattern, flags string
	python, all    bool
}

type answer struct {
	v  Verdict
	ok bool
}

// The same pattern turns up in both versions of a file, and in many files.
var asked = struct {
	sync.Mutex
	m map[question]answer
}{m: map[question]answer{}}

func ask(q question) (Verdict, bool) {
	asked.Lock()
	a, ok := asked.m[q]
	asked.Unlock()
	if ok {
		return a.v, a.ok
	}
	a.v, a.ok = q.answer()
	asked.Lock()
	if len(asked.m) > 20000 {
		clear(asked.m)
	}
	asked.m[q] = a
	asked.Unlock()
	return a.v, a.ok
}

// Hangs says whether there is an input on which the work doubles again and
// again, and which. It is false for a pattern this package cannot read.
func Hangs(pattern, flags string, python bool) (Verdict, bool) {
	return ask(question{pattern, flags, python, false})
}

// Check is like Hangs, and also finds patterns that only get slow on long
// input: twice the length, and four or more times the work.
func Check(pattern, flags string, python bool) (Verdict, bool) {
	return ask(question{pattern, flags, python, true})
}

func (q question) answer() (Verdict, bool) {
	if strings.IndexAny(q.pattern, "*+{") < 0 || len(q.pattern) > 3000 {
		return Verdict{}, false
	}
	root, groups, err := parse(q.pattern, q.flags, q.python)
	if err != nil {
		return Verdict{}, false
	}
	prog, err := compile(root, groups, q.python)
	if err != nil {
		return Verdict{}, false
	}
	prog.every = strings.Contains(q.flags, "g")
	g, ok := graphOf(root)
	if !ok || len(g.loops) == 0 {
		return Verdict{}, false
	}
	t := &trial{prog: prog, left: maxTotal, chars: g.chars}
	for _, c := range g.doubles() {
		if v, ok := t.exponential(c); ok {
			return v, true
		}
	}
	best := Verdict{}
	if !q.all {
		return best, false
	}
	for _, c := range g.repeats() {
		if v, ok := t.polynomial(c); ok && (v.Degree > best.Degree || v.Degree == best.Degree && v.Steps > best.Steps) {
			best = v
		}
	}
	return best, best.Degree > 1
}

// ---- the pattern as a graph ----

type state struct {
	eps []int
	set set // a character moves on to the state "to"
	to  int
}

type edge struct {
	to    int
	twice bool // there are two ways to get there
}

// graph has a node for every place in the pattern that takes a character. An
// edge says which place can come next.
type graph struct {
	st    []state
	at    []int    // node → its state
	next  [][]edge // node → what can follow it
	first []edge
	loops []int  // nodes that can be reached again from themselves
	chars []rune // one character for each kind the pattern tells apart
	comp  []int  // node → its loop, or -1
	from  []int  // for prefix: the node before it on a shortest way in
}

type builder struct {
	st     []state
	groups map[int]*node
}

func (b *builder) new() int {
	b.st = append(b.st, state{to: -1})
	return len(b.st) - 1
}

func (b *builder) link(from, to int) { b.st[from].eps = append(b.st[from].eps, to) }

// add builds n after the state "in" and returns the state behind it.
func (b *builder) add(n *node, in int) int {
	if len(b.st) > maxStates {
		return in
	}
	switch n.op {
	case opChar:
		s, out := b.new(), b.new()
		b.link(in, s)
		b.st[s].set, b.st[s].to = n.set, out
		return out
	case opSeq:
		for _, s := range n.subs {
			in = b.add(s, in)
		}
		return in
	case opAlt:
		out := b.new()
		for _, s := range n.subs {
			b.link(b.add(s, in), out)
		}
		return out
	case opGroup:
		if b.groups == nil {
			b.groups = map[int]*node{}
		}
		b.groups[n.n] = n.subs[0]
		return b.add(n.subs[0], in)
	case opAtomic:
		return b.add(n.subs[0], in)
	case opBack: // reads what the group read
		if g := b.groups[n.n]; g != nil && g.op == opChar {
			return b.add(g, in)
		}
		return in
	case opLook:
		b.add(n.subs[0], in) // goes nowhere, but it can still hang
		return in
	case opRepeat:
		most := 4 // copies of what has to be there; more than that is rare
		if n.subs[0].op == opChar {
			most = 20
		}
		for range min(n.min, most) {
			in = b.add(n.subs[0], in)
		}
		if n.max < 0 || n.max-n.min > 25 { // {1,8} is no loop: it runs out before it hangs
			loop, out := b.new(), b.new()
			b.link(in, loop)
			b.link(b.add(n.subs[0], loop), loop)
			b.link(loop, out)
			return out
		}
		out := b.new()
		for range min(n.max-n.min, 6) {
			b.link(in, out)
			in = b.add(n.subs[0], in)
		}
		b.link(in, out)
		return out
	}
	return in
}

func graphOf(root *node) (*graph, bool) {
	b := &builder{}
	start := b.new()
	b.add(root, start)
	if len(b.st) > maxStates {
		return nil, false
	}
	g := &graph{st: b.st}
	node := map[int]int{}
	for i, s := range g.st {
		if s.to >= 0 && len(s.set) > 0 {
			node[i] = len(g.at)
			g.at = append(g.at, i)
		}
	}
	g.first = g.reach(start, node)
	for _, s := range g.at {
		g.next = append(g.next, g.reach(g.st[s].to, node))
	}
	g.findLoops()
	g.findWays()
	g.findChars()
	return g, true
}

// reach lists the characters that can come next, and whether there are two ways
// to each. A state may be passed twice, because leaving an inner loop and
// starting it again in the next round of the outer one is a second way.
func (g *graph) reach(from int, node map[int]int) []edge {
	seen := make(map[int]int)
	count := map[int]int{}
	var order []int
	work := 0
	var walk func(s int)
	walk = func(s int) {
		if work++; work > 4000 || seen[s] >= 2 {
			return
		}
		if n, ok := node[s]; ok {
			if count[n] == 0 {
				order = append(order, n)
			}
			count[n]++
			return
		}
		seen[s]++
		for _, e := range g.st[s].eps {
			walk(e)
		}
		seen[s]--
	}
	walk(from)
	out := make([]edge, 0, len(order))
	for _, n := range order {
		out = append(out, edge{n, count[n] > 1})
	}
	return out
}

func (g *graph) set(n int) set { return g.st[g.at[n]].set }

// findLoops finds the strongly connected parts (Tarjan).
func (g *graph) findLoops() {
	n := len(g.at)
	g.comp = make([]int, n)
	index, low, on := make([]int, n), make([]int, n), make([]bool, n)
	for i := range g.comp {
		g.comp[i] = -1
	}
	var stack []int
	clock, parts := 0, 0
	var visit func(v int)
	visit = func(v int) {
		clock++
		index[v], low[v] = clock, clock
		stack = append(stack, v)
		on[v] = true
		for _, e := range g.next[v] {
			if index[e.to] == 0 {
				visit(e.to)
				low[v] = min(low[v], low[e.to])
			} else if on[e.to] {
				low[v] = min(low[v], index[e.to])
			}
		}
		if low[v] != index[v] {
			return
		}
		var part []int
		for {
			w := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			on[w] = false
			part = append(part, w)
			if w == v {
				break
			}
		}
		self := false
		for _, e := range g.next[v] {
			self = self || e.to == v
		}
		if len(part) > 1 || self {
			for _, w := range part {
				g.comp[w] = parts
			}
			parts++
		}
	}
	for v := range n {
		if index[v] == 0 {
			visit(v)
		}
	}
	for v := range n {
		if g.comp[v] >= 0 {
			g.loops = append(g.loops, v)
		}
	}
}

func (g *graph) findWays() {
	g.from = make([]int, len(g.at))
	for i := range g.from {
		g.from[i] = -2
	}
	var queue []int
	for _, e := range g.first {
		if g.from[e.to] == -2 {
			g.from[e.to] = -1
			queue = append(queue, e.to)
		}
	}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		for _, e := range g.next[v] {
			if g.from[e.to] == -2 {
				g.from[e.to] = v
				queue = append(queue, e.to)
			}
		}
	}
}

// findChars picks characters that the pattern treats differently, to build an
// ending that it turns down.
func (g *graph) findChars() {
	var sets []set
	seen := map[string]bool{}
	for n := range g.at {
		if k := string(g.set(n)); !seen[k] && len(sets) < 14 {
			seen[k] = true
			sets = append(sets, g.set(n))
		}
	}
	have := map[rune]bool{}
	add := func(s set) {
		if r, ok := s.pick(); ok && !have[r] && len(g.chars) < 12 {
			have[r] = true
			g.chars = append(g.chars, r)
		}
	}
	for _, s := range sets {
		add(s.not())
	}
	for _, s := range sets {
		add(s)
	}
	for _, s := range sets {
		for _, t := range sets {
			add(s.and(t.not()))
		}
	}
}

// prefix is a short text that leads to node n, with n's own character last.
func (g *graph) prefix(n int) string {
	var rs []rune
	for ; n >= 0; n = g.from[n] {
		r, _ := g.set(n).pick()
		rs = append(rs, r)
	}
	for i, j := 0, len(rs)-1; i < j; i, j = i+1, j-1 {
		rs[i], rs[j] = rs[j], rs[i]
	}
	return string(rs)
}

type candidate struct{ prefix, pump string }

type two struct{ a, b int } // two places at once, a <= b

func pair(a, b int) two {
	if a > b {
		a, b = b, a
	}
	return two{a, b}
}

// doubles finds texts that lead from a place back to itself in two ways. Every
// repeat of such a text doubles the number of ways, so the work is exponential.
func (g *graph) doubles() []candidate {
	var out []candidate
	add := func(q int, word []rune) {
		if len(word) > 0 && len(out) < 12 {
			c := candidate{g.prefix(q), string(word)}
			for _, o := range out {
				if o == c {
					return
				}
			}
			out = append(out, c)
		}
	}
	work := 0
	seenPart := map[int]int{}
	for _, q := range g.loops {
		if g.from[q] == -2 || seenPart[g.comp[q]] >= 4 {
			continue
		}
		// one edge with two ways is enough
		for _, e := range g.next[q] {
			if e.twice && g.comp[e.to] == g.comp[q] {
				if back, ok := g.path(e.to, q); ok {
					r, _ := g.set(e.to).pick()
					add(q, append([]rune{r}, back...))
					seenPart[g.comp[q]]++
				}
			}
		}
		// or two different ways round, reading the same text
		type step struct {
			from two
			r    rune
		}
		begin := pair(q, q)
		walk := func(start two, stop func(two) bool) (two, []rune, bool) {
			prev := map[two]step{}
			queue := []two{start}
			for len(queue) > 0 {
				p := queue[0]
				queue = queue[1:]
				for _, x := range g.next[p.a] {
					if g.comp[x.to] != g.comp[q] {
						continue
					}
					for _, y := range g.next[p.b] {
						if work++; work > 3_000_000 {
							return two{}, nil, false
						}
						if g.comp[y.to] != g.comp[q] {
							continue
						}
						n := pair(x.to, y.to)
						if _, ok := prev[n]; ok {
							continue
						}
						s := g.set(n.a)
						if n.a != n.b {
							s = s.and(g.set(n.b))
						}
						r, ok := s.pick()
						if !ok {
							continue
						}
						prev[n] = step{p, r}
						if stop(n) {
							var word []rune
							for at := n; ; {
								st := prev[at]
								word = append(word, st.r)
								if at = st.from; at == start {
									break
								}
							}
							for i, j := 0, len(word)-1; i < j; i, j = i+1, j-1 {
								word[i], word[j] = word[j], word[i]
							}
							return n, word, true
						}
						queue = append(queue, n)
					}
				}
			}
			return two{}, nil, false
		}
		tried := map[two]bool{}
		for range 6 {
			off, there, ok := walk(begin, func(p two) bool { return p.a != p.b && !tried[p] })
			if !ok {
				break
			}
			tried[off] = true
			if _, back, ok := walk(off, func(p two) bool { return p == begin }); ok {
				add(q, append(there, back...))
				seenPart[g.comp[q]]++
				break
			}
		}
	}
	return out
}

// path is a short text that leads from a (not counting its own character) to b.
func (g *graph) path(a, b int) ([]rune, bool) {
	if a == b {
		return nil, true
	}
	prev := map[int]int{a: -1}
	queue := []int{a}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		for _, e := range g.next[v] {
			if _, ok := prev[e.to]; ok || g.comp[e.to] != g.comp[a] {
				continue
			}
			prev[e.to] = v
			if e.to == b {
				var rs []rune
				for n := b; n != a; n = prev[n] {
					r, _ := g.set(n).pick()
					rs = append([]rune{r}, rs...)
				}
				return rs, true
			}
			queue = append(queue, e.to)
		}
	}
	return nil, false
}

// repeats lists texts that keep the pattern in a loop. The work grows with the
// square of the length when two loops can share such a text, or when every place
// in it is a new place to start from.
func (g *graph) repeats() []candidate {
	var out []candidate
	seen := map[candidate]bool{}
	add := func(prefix, pump string) {
		c := candidate{prefix, pump}
		if pump != "" && !seen[c] && len(out) < 70 {
			seen[c] = true
			out = append(out, c)
		}
	}
	other := ""
	if len(g.chars) > 0 {
		other = string(g.chars[0])
	}
	both := func(p int, pump string) {
		pre := g.prefix(p)
		add(pre, pump)
		add(other+pre, pump)
		add("", pump)
	}
	for _, p := range g.loops {
		if g.from[p] == -2 {
			continue
		}
		self := false
		for _, e := range g.next[p] {
			self = self || e.to == p
		}
		if self {
			r, _ := g.set(p).pick()
			both(p, string(r))
			add("", g.prefix(p)) // a new start with every round
			continue
		}
		for _, e := range g.next[p] {
			if g.comp[e.to] != g.comp[p] {
				continue
			}
			if back, ok := g.path(e.to, p); ok {
				r, _ := g.set(e.to).pick()
				both(p, string(append([]rune{r}, back...)))
				add("", g.prefix(p))
			}
		}
	}
	work := 0
	for _, p := range g.loops {
		for _, q := range g.loops {
			if p == q || g.from[p] == -2 || work > 1_500_000 {
				continue
			}
			if w, ok := g.shared(p, q, &work); ok {
				both(p, w)
			}
		}
	}
	return out
}

// shared finds a text that leads from p back to p, from q back to q, and also
// from p to q. However often it is repeated, any of the repeats can be the one
// where the first loop hands over to the second.
func (g *graph) shared(p, q int, work *int) (string, bool) {
	type three struct{ a, b, c int }
	type step struct {
		from three
		r    rune
	}
	start, goal := three{p, p, q}, three{p, q, q}
	prev := map[three]step{}
	queue := []three{start}
	for n := 0; n < len(queue) && len(queue) < 1200; n++ {
		at := queue[n]
		for _, x := range g.next[at.a] {
			if g.comp[x.to] != g.comp[p] {
				continue
			}
			for _, z := range g.next[at.c] {
				if g.comp[z.to] != g.comp[q] {
					continue
				}
				xz := g.set(x.to).and(g.set(z.to))
				if len(xz) == 0 {
					*work++
					continue
				}
				for _, y := range g.next[at.b] {
					if *work++; *work > 1_500_000 {
						return "", false
					}
					to := three{x.to, y.to, z.to}
					if _, ok := prev[to]; ok {
						continue
					}
					r, ok := xz.and(g.set(y.to)).pick()
					if !ok {
						continue
					}
					prev[to] = step{at, r}
					if to == goal {
						var word []rune
						for t := to; ; {
							st := prev[t]
							word = append([]rune{st.r}, word...)
							if t = st.from; t == start {
								return string(word), true
							}
						}
					}
					queue = append(queue, to)
				}
			}
		}
	}
	return "", false
}

// ---- trying it ----

type trial struct {
	prog  *program
	left  int
	chars []rune
}

// endings lists what to put behind the pumps, the most work first. Mostly that
// is something the pattern turns down, but a pattern that gives in at the very
// end has done the work as well.
func (t *trial) endings(c candidate) []string {
	type try struct {
		s     string
		steps int
	}
	var all []try
	fails := false
	base := Verdict{Prefix: c.prefix, Pump: c.pump}.Input(6)
	add := func(s string) {
		for _, a := range all {
			if a.s == s {
				return
			}
		}
		n, found, _ := t.search(base+s, enough)
		fails = fails || !found
		all = append(all, try{s, n})
	}
	for _, s := range suffixes {
		add(s)
	}
	for _, r := range t.chars {
		add(string(r))
	}
	if !fails {
		for _, a := range t.chars {
			for _, b := range t.chars {
				add(string([]rune{a, b}))
			}
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].steps > all[j].steps })
	var out []string
	for _, a := range all[:min(len(all), 3)] {
		out = append(out, a.s)
	}
	return out
}

func (t *trial) search(text string, limit int) (n int, found, over bool) {
	limit = min(limit, t.left)
	if limit <= 0 {
		return 0, true, false
	}
	n, found, over = t.prog.search(text, limit)
	t.left -= n
	return
}

var suffixes = []string{"", "\x00", "!", "\n", "x", "0", "~", " ", "\"", "\n\n"}

// exponential tries a pump that should double the work.
func (t *trial) exponential(c candidate) (Verdict, bool) {
	var best Verdict
	for _, suffix := range t.endings(c) {
		v := Verdict{Prefix: c.prefix, Pump: c.pump, Suffix: suffix}
		var counts []int
		for n := 1; n <= 64; n++ {
			s, _, _ := t.search(v.Input(n), 2*enough)
			if s == 0 {
				break
			}
			counts = append(counts, s)
			if n == 14 && float64(s) < 1.6*float64(counts[7]) {
				break // not going anywhere with this ending
			}
			if s < enough {
				continue
			}
			if n < 5 {
				break
			}
			// the limit may have cut the last one short, so look at those before it
			k := len(counts) - 1
			grow := math.Pow(float64(counts[k-1])/float64(counts[k-4]), 1.0/3)
			if grow > 1.15 && t.goesOn(v, n, grow) {
				v.Exponential, v.Growth = true, grow
				v.Length, v.Steps = len([]rune(v.Input(n-1))), counts[k-1]
				if best.Pump == "" || v.Growth > best.Growth {
					best = v
				}
			}
			break
		}
		if best.Exponential {
			return best, true
		}
	}
	return Verdict{}, false
}

// goesOn checks that the work keeps growing. A pattern such as (a+b?){1,8}
// starts out the same way, but it runs out of rounds.
func (t *trial) goesOn(v Verdict, n int, grow float64) bool {
	const far = 40 * enough
	more := int(math.Ceil(math.Log(200) / math.Log(grow)))
	got, _, _ := t.search(v.Input(n+more), far)
	return got >= far
}

// polynomial measures how the work grows when the input gets longer.
func (t *trial) polynomial(c candidate) (Verdict, bool) {
	var best Verdict
	for _, suffix := range t.endings(c) {
		v := Verdict{Prefix: c.prefix, Pump: c.pump, Suffix: suffix}
		size := len([]rune(c.pump))
		n := 4 * max(60/size, 4)
		a, _, _ := t.search(v.Input(n/4), 4*enough)
		b, _, _ := t.search(v.Input(n/2), 4*enough)
		if a == 0 || float64(b) < 2.7*float64(a) {
			continue
		}
		d, _, _ := t.search(v.Input(n), 8*enough)
		if d == 0 {
			continue
		}
		r := float64(d) / float64(b)
		if d >= 8*enough { // cut short: go by the two before it
			d, r, n = b, float64(b)/float64(a), n/2
		}
		if r < 3.1 {
			continue
		}
		v.Degree = int(math.Round(math.Log2(r)))
		v.Length, v.Steps = len([]rune(v.Input(n))), d
		if v.Degree > best.Degree || v.Degree == best.Degree && v.Steps > best.Steps {
			best = v
		}
	}
	return best, best.Degree > 1
}
