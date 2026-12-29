package engine

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/fix"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
	"github.com/20041540MichaelKelly/assay/internal/secrets"
	"github.com/20041540MichaelKelly/assay/internal/taint"
)

// Repair is a change that was tried on a copy and does away with a problem.
type Repair struct {
	Finding finding.Finding `json:"finding"`
	File    string          `json:"file"` // the file that changes; where the problem is, or where it ends up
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
		if _, ok := first[x.File]; !ok {
			first[x.File] = x.Before
			paths = append(paths, x.File)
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
func (r *repairer) one(p string, want func(finding.Finding) bool, keep func(path string, src []byte) bool) (done []Repair, left []finding.Finding) {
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
			if !better(now, scan(g, r.o.project()).fs, x) || keep != nil && !keep(p, src) {
				r.o.over[p] = f
				continue
			}
			x.Raw = ""
			done = append(done, Repair{Finding: x, File: p, Did: patch.Did, Then: patch.Then, Before: string(f.Content), After: string(src), Diff: Diff(p, f.Content, src, 1)})
			f, found = g, true
			break
		}
		if !found {
			if y, ok := r.whereItEnds(f, x, now, keep); ok {
				done = append(done, y)
				continue
			}
			left = append(left, x)
		}
	}
	return done, left
}

var reCall = regexp.MustCompile(`[\w$]+\s*\(`)

// whereItEnds repairs a problem in the file that the input ends up in, when it
// comes in through f and does its damage in another one.
func (r *repairer) whereItEnds(f finding.File, x finding.Finding, now []finding.Finding, keep func(string, []byte) bool) (Repair, bool) {
	if len(x.Trace) == 0 {
		return Repair{}, false
	}
	end := x.Trace[len(x.Trace)-1]
	g, ok := r.o.project().Read(end.Path)
	if !ok || end.Path == f.Path || finding.IsTest(end.Path) {
		return Repair{}, false
	}
	lines := g.Lines()
	if end.Line < 1 || end.Line > len(lines) {
		return Repair{}, false
	}
	there := scan(g, r.o.project()).fs
	for _, at := range reCall.FindAllStringIndex(lines[end.Line-1], 20) {
		y := x
		y.Path, y.Line, y.Column, y.Trace, y.Snippet = end.Path, end.Line, at[0]+1, nil, strings.TrimSpace(lines[end.Line-1])
		for _, patch := range fix.Propose(g, y, fix.Project{Uses: r.uses}) {
			src, ok := patch.Apply(g.Content)
			if !ok {
				continue
			}
			src = fix.Tidy(g.Lang, src)
			if bytes.Equal(src, g.Content) || !fix.Sound(g.Lang, g.Content, src) {
				continue
			}
			h := g
			h.Content = src
			r.o.over[end.Path] = h
			if !better(now, scan(f, r.o.project()).fs, x) || worse(there, scan(h, r.o.project()).fs) || keep != nil && !keep(end.Path, src) {
				r.o.over[end.Path] = g
				continue
			}
			x.Raw = ""
			return Repair{Finding: x, File: end.Path, Did: patch.Did, Then: patch.Then, Before: string(g.Content), After: string(src), Diff: Diff(end.Path, g.Content, src, 1)}, true
		}
	}
	return Repair{}, false
}

// sum is how much of one kind there is.
type sum struct{ n, weight int }

func sums(fs []finding.Finding) map[string]sum {
	m := map[string]sum{}
	for _, f := range fs {
		s := m[f.RuleID]
		m[f.RuleID] = sum{s.n + 1, s.weight + 1<<(3*max(f.Severity, 0))}
	}
	return m
}

// better says whether x is gone, or at least less bad, and nothing came in for it.
func better(was, now []finding.Finding, x finding.Finding) bool {
	return !worse(was, now) && sums(now)[x.RuleID].weight < sums(was)[x.RuleID].weight
}

// worse says whether there is more of anything than before.
func worse(was, now []finding.Finding) bool {
	a := sums(was)
	for id, s := range sums(now) {
		if s.n > a[id].n || s.weight > a[id].weight {
			return true
		}
	}
	return false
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
		done, left := r.one(p, func(x finding.Finding) bool { return reported[p][x.RuleID+"\x00"+x.LineText()] }, keep)
		out.Done = append(out.Done, done...)
		out.Left = append(out.Left, left...)
		for _, x := range done {
			out.Files[x.File] = r.o.over[x.File].Content
		}
	}
	if out.After = res; len(out.Files) > 0 {
		out.After, _, err = gradeWith(dir, "", now, out.Files)
	}
	return out, err
}

const (
	maxSuggested = 20               // problems that a report looks for a repair for
	suggestTime  = 20 * time.Second // and how long it may take
)

// Suggest adds a repair to the problems of a push that have one. It works on
// the commit, not on the files on disk, and leaves out lines with a secret.
func Suggest(repo gitx.Repo, head string, res *finding.Result) error {
	if len(res.Findings) == 0 {
		return nil
	}
	blobs, err := repo.OpenBlobs()
	if err != nil {
		return err
	}
	defer blobs.Close()
	var lock sync.Mutex
	t, err := commitTree(repo, blobs, &lock, head)
	if err != nil {
		return err
	}
	suggest(newRepairer(t), res.Findings)
	return nil
}

func suggest(r *repairer, fs []finding.Finding) {
	from := time.Now()
	for i := range fs[:min(len(fs), maxSuggested)] {
		x := &fs[i]
		if x.Commit != "" || strings.HasPrefix(x.RuleID, "S") || time.Since(from) > suggestTime {
			continue
		}
		r.o.over = map[string]finding.File{} // each on its own
		did := false
		done, _ := r.one(x.Path, func(y finding.Finding) bool {
			return !did && y.RuleID == x.RuleID && y.LineText() == x.LineText()
		}, func(string, []byte) bool { did = true; return true })
		if len(done) == 0 {
			continue
		}
		d := done[0]
		if len(secrets.New().Scan(finding.File{Path: d.File, Lang: finding.LangOf(d.File), Content: []byte(d.Before)})) > 0 {
			d.Diff = Diff(d.File, []byte(d.Before), []byte(d.After), 0) // no lines around it: they may hold a secret
			if len(secrets.New().Scan(finding.File{Path: d.File, Lang: finding.LangOf(d.File), Content: []byte(reDiffSign.ReplaceAllString(d.Diff, ""))})) > 0 {
				continue
			}
		}
		x.Repair = &finding.Repair{File: d.File, Did: d.Did, Then: d.Then, Diff: d.Diff}
	}
}

var reDiffSign = regexp.MustCompile(`(?m)^(?:[-+ ]|@@.*$)`)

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
	x, y := diffLines(string(a)), diffLines(string(b))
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

// diffLines splits a file for Diff. A last line that does not end is followed by
// the words that git uses for it.
func diffLines(s string) []string {
	l := splitLines(s)
	if len(l) > 0 && !strings.HasSuffix(s, "\n") {
		l[len(l)-1] += "\n\\ No newline at end of file"
	}
	return l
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
