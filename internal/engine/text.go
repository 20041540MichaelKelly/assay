package engine

import (
	"path"
	"sort"
	"strings"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
	"github.com/20041540MichaelKelly/assay/internal/grade"
	"github.com/20041540MichaelKelly/assay/internal/suppress"
	"github.com/20041540MichaelKelly/assay/internal/taint"
)

// GradeText grades a change that is only in memory: the files before it and the
// files after it, by path. It runs the same checks as GradePush, without git.
// The playground uses it, where there is no disk and no git either.
func GradeText(before, after map[string]string, now time.Time) finding.Result {
	res := finding.Result{Tool: "assay", Version: Version, Scope: "this change", Findings: []finding.Finding{}, Ignored: []finding.Ignored{}, Skipped: []finding.Skipped{}, Notes: []string{}}
	was, is := textTree(before), textTree(after)
	var files []changed
	for _, p := range names(before, after) {
		a, old := before[p]
		b, now := after[p]
		if old && now && a == b {
			continue
		}
		c := changed{change: gitx.Change{Status: 'M', Old: p, New: p}}
		if old {
			c.old = file(p, []byte(a))
			c.change.OldBlob = "old"
		} else {
			c.change.Status = 'A'
		}
		if now {
			c.new = file(p, []byte(b))
			c.change.NewBlob = "new"
		} else {
			c.change.Status = 'D'
		}
		c.change.Added, c.change.Removed = Changed(a, b)
		files = append(files, c)
	}
	in := make([]finding.File, 0, 2*len(files))
	for _, f := range files {
		in = append(in, f.old, f.new)
	}
	pa, pb := was.project(), is.project()
	all := scanAll(in, func(i int) *taint.Project {
		if i%2 == 0 {
			return pa
		}
		return pb
	})
	g := grade.Input{}
	var found, fixed []finding.Finding
	var comments []suppress.Comment
	for i, f := range files {
		have := pool{}
		for _, x := range all[2*i].fs {
			have.add(x)
		}
		open := map[string]bool{}
		if len(f.old.Content) > 0 {
			open = pa.Unchecked(f.old)
		}
		for _, x := range all[2*i+1].fs {
			if x.RuleID == "G308" && open[strings.TrimSpace(x.Snippet)] {
				continue
			}
			if !have.take(x) {
				found = append(found, x)
			}
		}
		for _, x := range all[2*i].fs {
			if have.take(x) {
				fixed = append(fixed, x)
			}
		}
		if f.change.NewBlob == "" {
			continue
		}
		res.Files++
		res.Lines += len(f.change.Added)
		if graded(f.new.Lang) {
			g.Graded++
		}
		if n := all[2*i+1].note; n != "" {
			res.Skipped = append(res.Skipped, finding.Skipped{Path: f.new.Path, Reason: n + "; the other checks ran"})
			g.Unchecked++
		}
		comments = append(comments, suppress.Parse(code(f.new))...)
	}
	found = append(found, removed(files, pa, pb, is.file)...)
	res.Fixed, _ = really(fixed, found)
	cfg, _ := suppress.ReadConfig(nil)
	finish(&res, found, comments, func(finding.Ignored) bool { return true }, cfg, suppress.Baseline{}, now, g)
	return res
}

// Changed says which lines of b are new, and which lines of a are gone and
// where in b they were.
func Changed(a, b string) (added map[int]bool, cut []gitx.Removed) {
	added = map[int]bool{}
	x, y := splitLines(a), splitLines(b)
	ops := lineDiff(x, y)
	for i := 0; i < len(ops); i++ {
		if ops[i].op == ' ' {
			continue
		}
		from := i
		news := 0
		for i < len(ops) && ops[i].op != ' ' {
			if ops[i].op == '+' {
				added[ops[i].b+1] = true
				news++
			}
			i++
		}
		near := ops[from].b + 1 // the first line that came in for them
		if news == 0 {
			near-- // or the line in front, as git counts
		}
		for _, o := range ops[from:i] {
			if o.op == '-' {
				cut = append(cut, gitx.Removed{Text: x[o.a], Near: max(near, 1)})
			}
		}
	}
	return added, cut
}

// Follow says which lines of b line n of a became: the same one when it did not
// change, those that came in for it when it did, or 0, 0 when it is gone.
func Follow(a, b string, n int) (from, to int) {
	ops := lineDiff(splitLines(a), splitLines(b))
	for i, o := range ops {
		if o.op == '+' || o.a != n-1 {
			continue
		}
		if o.op == ' ' {
			return o.b + 1, o.b + 1
		}
		for i > 0 && ops[i-1].op != ' ' {
			i--
		}
		for ; i < len(ops) && ops[i].op != ' '; i++ {
			if ops[i].op == '+' {
				if from == 0 {
					from = ops[i].b + 1
				}
				to = ops[i].b + 1
			}
		}
		return from, to
	}
	return 0, 0
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// FixText looks for a repair of one problem, given by its fingerprint, in files
// that are only in memory.
func FixText(files map[string]string, fingerprint string) (Repair, bool) {
	t := textTree(files)
	r := newRepairer(t)
	for _, p := range names(files, nil) {
		f, ok := t.file(p)
		if !ok {
			continue
		}
		want := ""
		for _, x := range scan(f, r.o.project()).fs {
			if x.Fingerprint == fingerprint {
				want = key(x)
			}
		}
		if want == "" {
			continue
		}
		did := false
		done, _ := r.one(p, func(x finding.Finding) bool { return !did && key(x) == want }, func(string, []byte) bool { did = true; return true })
		if len(done) > 0 {
			return done[0], true
		}
		return Repair{}, false
	}
	return Repair{}, false
}

func textTree(files map[string]string) *tree {
	ids := map[string]string{}
	for p := range files {
		ids[path.Clean(p)] = p
	}
	return newTree(ids, func(_, id string) ([]byte, bool) { s, ok := files[id]; return []byte(s), ok })
}

func names(a, b map[string]string) []string {
	var out []string
	for p := range a {
		out = append(out, p)
	}
	for p := range b {
		if _, ok := a[p]; !ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}
