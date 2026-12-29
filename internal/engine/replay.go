package engine

import (
	"math"
	"regexp"
	"runtime"
	"sort"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
	"github.com/20041540MichaelKelly/assay/internal/grade"
)

// Hole is one problem, from the commit that brought it in to the commit that
// took it out.
type Hole struct {
	Finding finding.Finding
	In      gitx.Moment
	Out     *gitx.Moment // nil while it is open
	Before  bool         // it was there before the first commit that was looked at
}

// Days says how long the hole was open, up to now when it still is.
func (h Hole) Days(now time.Time) float64 {
	end := now
	if h.Out != nil {
		end = h.Out.Time
	}
	return max(0, end.Sub(h.In.Time).Hours()/24)
}

// Point is the state of the project after one commit.
type Point struct {
	gitx.Moment
	Score      int
	Grade      string
	Open       int
	New, Fixed int
}

// Timeline is the past of a project, one commit after the other.
type Timeline struct {
	Holes  []Hole
	Points []Point
	More   bool // there are older commits that were not looked at
	Failed int  // commits that could not be read
}

// Replay grades the last most commits one by one and follows every problem from
// the commit that brought it in to the one that took it out. step is called
// after each commit.
func Replay(repo gitx.Repo, head string, most int, step func(done, all int)) (Timeline, error) {
	var t Timeline
	line, more, err := repo.Line(head, most)
	if err != nil {
		return t, err
	}
	t.More = more
	var open []Hole
	same := func(a, b finding.Finding) bool { return a.RuleID == b.RuleID && a.LineText() == b.LineText() }
	take := func(x finding.Finding) (Hole, bool) {
		at := -1
		for i, h := range open {
			if same(h.Finding, x) && (at < 0 || h.Finding.Path == x.Path && open[at].Finding.Path != x.Path) {
				at = i
			}
		}
		if at < 0 {
			return Hole{}, false
		}
		h := open[at]
		open = append(open[:at:at], open[at+1:]...)
		return h, true
	}
	// Each commit can be graded on its own; only the bookkeeping has to go in order.
	type graded struct {
		r   finding.Result
		err error
	}
	results := make([]chan graded, len(line))
	for i := range results {
		results[i] = make(chan graded, 1)
	}
	next := make(chan int, len(line))
	for i := range line {
		next <- i
	}
	close(next)
	for range max(1, runtime.GOMAXPROCS(0)) {
		go func() {
			var from *readers
			defer func() {
				if from != nil {
					from.Close()
				}
			}()
			for i := range next {
				if from != nil && from.stopped() {
					from.Close()
					from = nil
				}
				if from == nil {
					from, _ = openReaders(repo) // without them, the push opens its own
				}
				base := line[i].Parent
				if i == 0 { // everything that is there to begin with
					base = gitx.EmptyTree
				}
				r, err := GradePush(repo, Push{Base: base, Head: line[i].Commit, Exact: true, Ends: true, Remote: "-", Now: line[i].Time, open: from})
				results[i] <- graded{r, err}
			}
		}()
	}
	for i, m := range line {
		first := i == 0 && m.Parent != ""
		g := <-results[i]
		r := g.r
		if g.err != nil {
			t.Failed++
			continue
		}
		p := Point{Moment: m}
		for _, x := range r.Fixed {
			if h, ok := take(x); ok {
				h.Out = &line[i]
				t.Holes = append(t.Holes, h)
				p.Fixed++
			}
		}
		was := map[string]Hole{}
		for _, e := range r.Edited {
			h, ok := take(e.Was)
			if !ok {
				continue
			}
			if e.Was.LineText() == e.Now.LineText() { // it only moved to another file
				h.Finding = e.Now
				open = append(open, h)
			} else {
				was[e.Now.Fingerprint] = h
			}
		}
		for _, x := range r.Findings {
			if finding.IsTest(x.Path) || reOthers.MatchString(x.Path) || x.Commit != "" || lostCheck[x.RuleID] {
				continue
			}
			if h, ok := was[x.Fingerprint]; ok { // the same problem, on an edited line
				h.Finding = x
				open = append(open, h)
				continue
			}
			open = append(open, Hole{Finding: x, In: m, Before: first})
			if !first {
				p.New++
			}
		}
		var fs []finding.Finding
		for _, h := range open {
			fs = append(fs, h.Finding)
		}
		p.Open = len(open)
		p.Score, p.Grade, _ = grade.Of(grade.Input{Findings: fs, Graded: 1, Whole: true})
		t.Points = append(t.Points, p)
		if step != nil {
			step(i+1, len(line))
		}
	}
	t.Holes = append(t.Holes, open...)
	sort.SliceStable(t.Holes, func(i, j int) bool {
		a, b := t.Holes[i], t.Holes[j]
		if (a.Out == nil) != (b.Out == nil) {
			return a.Out == nil
		}
		if a.Finding.Severity != b.Finding.Severity {
			return a.Finding.Severity > b.Finding.Severity
		}
		return a.In.Time.Before(b.In.Time)
	})
	return t, nil
}

// reOthers matches copies of other people's code. Their past is not here.
var reOthers = regexp.MustCompile(`(?:^|/)(?:node_modules|bower_components|jspm_packages|vendor|third_party|site-packages)/`)

// Rules about something that was taken away. They are about a push, not about
// the state of the code.
var lostCheck = map[string]bool{"G301": true, "G302": true, "G303": true, "G304": true, "G305": true, "G306": true, "G307": true}

// Middle returns the middle value of a list, or NaN for an empty one.
func Middle(v []float64) float64 {
	if len(v) == 0 {
		return math.NaN()
	}
	v = append([]float64(nil), v...)
	sort.Float64s(v)
	if n := len(v); n%2 == 0 {
		return (v[n/2-1] + v[n/2]) / 2
	}
	return v[len(v)/2]
}
