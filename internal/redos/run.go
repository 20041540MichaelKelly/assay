package redos

// A matcher that tries things in the same order as the engines in JavaScript
// and Python, and counts what it does.

type iop uint8

const (
	iChar iop = iota
	iSplit
	iJump
	iSave
	iBegin
	iEnd
	iWord
	iNotWord
	iBack
	iMark  // remember where a round of a loop began
	iMoved // give up when the round matched nothing
	iLook  // the pattern from the next instruction up to x-1
	iAtomic
	iMatch
)

type inst struct {
	op   iop
	set  set
	x, y int
	z    int // iLook behind: y to z characters back
	n    *node
}

const maxProg = 6000

type program struct {
	code   []inst
	slots  int
	python bool
	every  bool // look for all matches
}

func compile(root *node, groups int, python bool) (*program, error) {
	p := &program{slots: 2 * (groups + 1), python: python}
	if !p.add(root) || !p.emit(inst{op: iMatch}) {
		return nil, errBig
	}
	return p, nil
}

func (p *program) emit(i inst) bool {
	p.code = append(p.code, i)
	return len(p.code) < maxProg
}

func (p *program) add(n *node) bool {
	switch n.op {
	case opEmpty:
		return true
	case opChar:
		return p.emit(inst{op: iChar, set: n.set})
	case opSeq:
		for _, s := range n.subs {
			if !p.add(s) {
				return false
			}
		}
		return true
	case opAlt:
		var ends []int
		for i, s := range n.subs {
			if i == len(n.subs)-1 {
				if !p.add(s) {
					return false
				}
				break
			}
			at := len(p.code)
			p.emit(inst{op: iSplit, x: at + 1})
			if !p.add(s) {
				return false
			}
			ends = append(ends, len(p.code))
			p.emit(inst{op: iJump})
			p.code[at].y = len(p.code)
		}
		for _, e := range ends {
			p.code[e].x = len(p.code)
		}
		return true
	case opGroup:
		return p.emit(inst{op: iSave, x: 2 * n.n}) && p.add(n.subs[0]) && p.emit(inst{op: iSave, x: 2*n.n + 1})
	case opBack:
		return p.emit(inst{op: iBack, x: n.n})
	case opBegin:
		return p.emit(inst{op: iBegin, n: n})
	case opEnd:
		return p.emit(inst{op: iEnd, n: n})
	case opWord:
		return p.emit(inst{op: iWord})
	case opNotWord:
		return p.emit(inst{op: iNotWord})
	case opLook, opAtomic:
		at := len(p.code)
		op := iLook
		if n.op == opAtomic {
			op = iAtomic
		}
		short, long := n.subs[0].width()
		p.emit(inst{op: op, n: n, y: short, z: long})
		if !p.add(n.subs[0]) {
			return false
		}
		ok := p.emit(inst{op: iMatch})
		p.code[at].x = len(p.code)
		return ok
	case opRepeat:
		for range n.min {
			if !p.add(n.subs[0]) {
				return false
			}
		}
		split := func(at, in, out int) {
			if n.lazy {
				in, out = out, in
			}
			p.code[at].x, p.code[at].y = in, out
		}
		if n.max < 0 {
			at := len(p.code)
			mark := p.slots
			p.slots++
			p.emit(inst{op: iSplit})
			p.emit(inst{op: iMark, x: mark})
			if !p.add(n.subs[0]) {
				return false
			}
			p.emit(inst{op: iMoved, x: mark})
			ok := p.emit(inst{op: iJump, x: at})
			split(at, at+1, len(p.code))
			return ok
		}
		var outs []int
		for range n.max - n.min {
			outs = append(outs, len(p.code))
			if !p.emit(inst{op: iSplit}) || !p.add(n.subs[0]) {
				return false
			}
		}
		for _, at := range outs {
			split(at, at+1, len(p.code))
		}
		return true
	}
	return false
}

// width is the shortest and the longest text n can match, up to a limit.
func (n *node) width() (short, long int) {
	const most = 300
	switch n.op {
	case opChar:
		return 1, 1
	case opSeq:
		for _, s := range n.subs {
			a, b := s.width()
			short, long = short+a, long+b
		}
	case opAlt:
		short = most
		for _, s := range n.subs {
			a, b := s.width()
			short, long = min(short, a), max(long, b)
		}
	case opGroup, opAtomic:
		return n.subs[0].width()
	case opBack:
		return 0, most
	case opRepeat:
		a, b := n.subs[0].width()
		short, long = a*min(n.min, most), b*min(n.max, most)
		if n.max < 0 && b > 0 {
			long = most
		}
	}
	return min(short, most), min(long, most)
}

type frame struct {
	pc, pos int
	slot    int // when pc < 0: put pos back into this slot
}

type machine struct {
	*program
	in    []rune
	mem   []int
	stack []frame
	steps int
	limit int
	over  bool
}

func (m *machine) set(slot, v int) {
	m.stack = append(m.stack, frame{pc: -1, pos: m.mem[slot], slot: slot})
	m.mem[slot] = v
}

func (m *machine) word(i int) bool { return i >= 0 && i < len(m.in) && word.has(m.in[i]) }

// run tries to match from pos. want is where the match has to end, or -1.
func (m *machine) run(pc, pos, want int) (int, bool) {
	base := len(m.stack)
	for {
		if m.steps++; m.steps > m.limit {
			m.over = true
			m.stack = m.stack[:base]
			return 0, false
		}
		in := &m.code[pc]
		ok := true
		switch in.op {
		case iChar:
			if ok = pos < len(m.in) && in.set.has(m.in[pos]); ok {
				pos++
			}
		case iSplit:
			m.stack = append(m.stack, frame{pc: in.y, pos: pos})
			pc = in.x
			continue
		case iJump:
			pc = in.x
			continue
		case iSave, iMark:
			m.set(in.x, pos)
		case iMoved:
			ok = pos != m.mem[in.x]
		case iBegin:
			ok = pos == 0 || in.n.line && newline.has(m.in[pos-1])
		case iEnd:
			ok = pos == len(m.in) || in.n.line && newline.has(m.in[pos]) || in.n.neg && pos == len(m.in)-1 && m.in[pos] == '\n'
		case iWord:
			ok = m.word(pos-1) != m.word(pos)
		case iNotWord:
			ok = m.word(pos-1) == m.word(pos)
		case iBack:
			a, b := -1, -1
			if 2*in.x+1 < len(m.mem) {
				a, b = m.mem[2*in.x], m.mem[2*in.x+1]
			}
			if a < 0 || b < a {
				ok = !m.python // JavaScript: a group that has not matched yet is empty
				break
			}
			for k := a; k < b && ok; k++ {
				m.steps++
				if ok = pos < len(m.in) && m.in[pos] == m.in[k]; ok {
					pos++
				}
			}
		case iLook, iAtomic:
			end, found := 0, false
			if in.n.behind {
				for from := pos - in.y; from >= max(pos-in.z, 0) && !found && !m.over; from-- {
					_, found = m.run(pc+1, from, pos)
				}
			} else {
				end, found = m.run(pc+1, pos, -1)
			}
			if m.over {
				m.stack = m.stack[:base]
				return 0, false
			}
			if ok = found != in.n.neg; ok {
				if in.op == iAtomic {
					pos = end
				}
				pc = in.x
				continue
			}
		case iMatch:
			if ok = want < 0 || pos == want; ok {
				// what is left on the stack may still have to be undone, but not tried
				keep := m.stack[:base]
				for _, f := range m.stack[base:] {
					if f.pc < 0 {
						keep = append(keep, f)
					}
				}
				m.stack = keep
				return pos, true
			}
		}
		if ok {
			pc++
			continue
		}
		for {
			if len(m.stack) == base {
				return 0, false
			}
			f := m.stack[len(m.stack)-1]
			m.stack = m.stack[:len(m.stack)-1]
			if f.pc < 0 {
				m.mem[f.slot] = f.pos
				continue
			}
			pc, pos = f.pc, f.pos
			break
		}
	}
}

// search looks for a match anywhere in the text, or for all of them when every
// is set. It says how many steps that took, and stops at the limit.
func (p *program) search(text string, limit int) (steps int, found, over bool) {
	m := &machine{program: p, in: []rune(text), mem: make([]int, p.slots), limit: limit}
	for start := 0; start <= len(m.in); start++ {
		for i := range m.mem {
			m.mem[i] = -1
		}
		m.stack = m.stack[:0]
		if end, ok := m.run(0, start, -1); ok {
			if !p.every {
				return m.steps, true, false
			}
			start = max(start, end-1) // go on behind it
		}
		if m.over {
			return m.steps, false, true
		}
	}
	return m.steps, false, false
}
