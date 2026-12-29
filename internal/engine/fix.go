package engine

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/fix"
	"github.com/20041540MichaelKelly/assay/internal/taint"
)

// Repair is a change that was tried on a copy and does away with a problem.
type Repair struct {
	Finding finding.Finding `json:"finding"`
	Did     string          `json:"did"`
	Then    string          `json:"then,omitempty"`
	Before  string          `json:"-"` // the file before this repair
	After   string          `json:"-"`
	Diff    string          `json:"diff"`
}

// Repairs is what assay fix found out about a folder.
type Repairs struct {
	Done   []Repair          `json:"repairs"`
	Left   []finding.Finding `json:"left"` // a person has to decide
	Files  map[string][]byte `json:"-"`    // the changed files, by path
	Before finding.Result    `json:"-"`
	After  finding.Result    `json:"-"`
}

// Patch returns all repairs as one patch that git apply takes.
func (r Repairs) Patch() string {
	first := map[string]string{}
	var paths []string
	for _, x := range r.Done {
		if _, ok := first[x.Finding.Path]; !ok {
			first[x.Finding.Path] = x.Before
			paths = append(paths, x.Finding.Path)
		}
	}
	var b strings.Builder
	for _, p := range paths {
		b.WriteString(Diff(p, []byte(first[p]), r.Files[p], 3))
	}
	return b.String()
}

// overlay is a tree with some files replaced.
type overlay struct {
	*tree
	over map[string]finding.File
}

func (o *overlay) project() *taint.Project {
	return &taint.Project{Read: func(p string) (finding.File, bool) {
		if f, ok := o.over[p]; ok {
			return f, true
		}
		return o.tree.file(p)
	}, List: func(d string) []string { return o.tree.dirs[d] }, Files: o.tree.paths}
}

// repairer tries repairs on one file at a time and keeps those that work.
type repairer struct {
	o    *overlay
	uses func(string) bool
}

func newRepairer(t *tree) *repairer {
	return &repairer{o: &overlay{tree: t, over: map[string]finding.File{}}, uses: dependencies(t)}
}

// one repairs the problems of a file that want accepts, one after the other.
// Each repair is applied to a copy and the copy is graded again. It counts only
// when the problem is gone, nothing new came in, and the file still reads as a
// program.
func (r *repairer) one(p string, want func(finding.Finding) bool, keep func(before, after []byte) bool) (done []Repair, left []finding.Finding) {
	f, ok := r.o.project().Read(p)
	if !ok {
		return nil, nil
	}
	tried := map[string]bool{}
	for range 200 {
		now := scan(f, r.o.project()).fs
		next := -1
		for i, x := range now {
			if want(x) && !tried[key(x)] {
				next = i
				break
			}
		}
		if next < 0 {
			break
		}
		x := now[next]
		tried[key(x)] = true
		found := false
		for _, patch := range fix.Propose(f, x, fix.Project{Uses: r.uses}) {
			src, ok := patch.Apply(f.Content)
			if !ok {
				continue
			}
			src = fix.Tidy(f.Lang, src)
			if bytes.Equal(src, f.Content) || !fix.Sound(f.Lang, f.Content, src) {
				continue
			}
			g := f
			g.Content = src
			r.o.over[p] = g
			if !better(now, scan(g, r.o.project()).fs, x) || keep != nil && !keep(f.Content, src) {
				r.o.over[p] = f
				continue
			}
			x.Raw = ""
			done = append(done, Repair{Finding: x, Did: patch.Did, Then: patch.Then, Before: string(f.Content), After: string(src), Diff: Diff(p, f.Content, src, 1)})
			f, found = g, true
			break
		}
		if !found {
			left = append(left, x)
		}
	}
	return done, left
}

// better says whether x is gone, or at least less bad, and nothing came in for it.
func better(was, now []finding.Finding, x finding.Finding) bool {
	type sum struct{ n, weight int }
	a, b := map[string]sum{}, map[string]sum{}
	add := func(m map[string]sum, fs []finding.Finding) {
		for _, f := range fs {
			s := m[f.RuleID]
			m[f.RuleID] = sum{s.n + 1, s.weight + 1<<(3*max(f.Severity, 0))}
		}
	}
	add(a, was)
	add(b, now)
	for id, s := range b {
		if s.n > a[id].n || s.weight > a[id].weight {
			return false
		}
	}
	return b[x.RuleID].weight < a[x.RuleID].weight
}

// FixFolder looks for repairs to the problems in a folder. only narrows them
// down; nil takes all. keep is asked before a repair is accepted, with the
// path and the new text of the file, and can run the project's own tests.
func FixFolder(dir string, now time.Time, only func(finding.Finding) bool, keep func(path string, src []byte) bool) (Repairs, error) {
	out := Repairs{Files: map[string][]byte{}}
	res, _, err := gradeFolder(dir, "", now)
	if err != nil {
		return out, err
	}
	out.Before = res
	paths, err := list(dir)
	if err != nil {
		return out, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return out, err
	}
	defer root.Close()
	blobs := map[string]string{}
	for _, p := range paths {
		blobs[p] = p
	}
	r := newRepairer(newTree(blobs, func(p, _ string) ([]byte, bool) {
		b, big, link, err := folder{root}.read(p)
		return b, err == nil && !big && !link
	}))
	reported := map[string]map[string]bool{} // path → what counts there: not what was accepted or ignored
	for _, x := range res.Findings {
		if only != nil && !only(x) {
			continue
		}
		if reported[x.Path] == nil {
			reported[x.Path] = map[string]bool{}
		}
		reported[x.Path][x.RuleID+"\x00"+x.LineText()] = true
	}
	var files []string
	for p := range reported {
		files = append(files, p)
	}
	sort.Strings(files)
	for _, p := range files {
		var ask func(_, src []byte) bool
		if keep != nil {
			ask = func(_, src []byte) bool { return keep(p, src) }
		}
		done, left := r.one(p, func(x finding.Finding) bool { return reported[p][x.RuleID+"\x00"+x.LineText()] }, ask)
		out.Done = append(out.Done, done...)
		out.Left = append(out.Left, left...)
		if len(done) > 0 {
			out.Files[p] = r.o.over[p].Content
		}
	}
	if out.After = res; len(out.Files) > 0 {
		out.After, _, err = gradeWith(dir, "", now, out.Files)
	}
	return out, err
}

// dependencies answers whether the project uses a package, by its manifests.
func dependencies(t *tree) func(string) bool {
	var text []byte
	for p := range t.blobs {
		switch path.Base(p) {
		case "package.json", "requirements.txt", "pyproject.toml", "Pipfile", "go.mod", "requirements-dev.txt":
			if !strings.Contains(p, "node_modules/") {
				if f, ok := t.file(p); ok {
					text = append(append(text, f.Content...), '\n')
				}
			}
		}
	}
	return func(name string) bool {
		return regexp.MustCompile(`(?im)["'\s]` + regexp.QuoteMeta(name) + `(?:["'\s=<>~!\[@/]|$)|^` + regexp.QuoteMeta(name) + `(?:[\s=<>~!\[]|$)`).Match(text)
	}
}

// Diff writes the change to a file the way git does, with n lines around it.
func Diff(p string, a, b []byte, n int) string {
	x, y := strings.Split(string(a), "\n"), strings.Split(string(b), "\n")
	var out strings.Builder
	ops := lineDiff(x, y)
	for i := 0; i < len(ops); {
		if ops[i].op == ' ' {
			i++
			continue
		}
		from := max(0, i-n)
		to := i
		for k := i; k < len(ops); k++ { // join changes that are close together
			if ops[k].op != ' ' {
				to = k
			} else if k-to > 2*n {
				break
			}
		}
		to = min(len(ops)-1, to+n)
		la, lb, ca, cb := ops[from].a+1, ops[from].b+1, 0, 0
		for _, o := range ops[from : to+1] {
			if o.op != '+' {
				ca++
			}
			if o.op != '-' {
				cb++
			}
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", la, ca, lb, cb)
		for _, o := range ops[from : to+1] {
			out.WriteByte(o.op)
			if o.op == '+' {
				out.WriteString(y[o.b])
			} else {
				out.WriteString(x[o.a])
			}
			out.WriteByte('\n')
		}
		i = to + 1
	}
	if out.Len() == 0 {
		return ""
	}
	return "--- a/" + p + "\n+++ b/" + p + "\n" + out.String()
}

type lineOp struct {
	op   byte
	a, b int
}

// lineDiff compares two files that are mostly the same: what they share at the
// start and the end is skipped, and the rest goes through a plain table.
func lineDiff(x, y []string) (out []lineOp) {
	s := 0
	for s < len(x) && s < len(y) && x[s] == y[s] {
		out = append(out, lineOp{' ', s, s})
		s++
	}
	e := 0
	for e < len(x)-s && e < len(y)-s && x[len(x)-1-e] == y[len(y)-1-e] {
		e++
	}
	a, b := x[s:len(x)-e], y[s:len(y)-e]
	if len(a)*len(b) > 4_000_000 { // no need to be neat
		for i := range a {
			out = append(out, lineOp{'-', s + i, s})
		}
		for i := range b {
			out = append(out, lineOp{'+', s + len(a), s + i})
		}
	} else {
		t := make([][]int32, len(a)+1)
		for i := range t {
			t[i] = make([]int32, len(b)+1)
		}
		for i := len(a) - 1; i >= 0; i-- {
			for j := len(b) - 1; j >= 0; j-- {
				if a[i] == b[j] {
					t[i][j] = t[i+1][j+1] + 1
				} else {
					t[i][j] = max(t[i+1][j], t[i][j+1])
				}
			}
		}
		for i, j := 0, 0; i < len(a) || j < len(b); {
			switch {
			case i < len(a) && j < len(b) && a[i] == b[j]:
				out = append(out, lineOp{' ', s + i, s + j})
				i, j = i+1, j+1
			case j == len(b) || i < len(a) && t[i+1][j] >= t[i][j+1]:
				out = append(out, lineOp{'-', s + i, s + j})
				i++
			default:
				out = append(out, lineOp{'+', s + i, s + j})
				j++
			}
		}
	}
	for k := e; k > 0; k-- {
		out = append(out, lineOp{' ', len(x) - k, len(y) - k})
	}
	return out
}
