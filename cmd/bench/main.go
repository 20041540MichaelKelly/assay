// Command bench measures Assay on security holes that were found in real code:
// the OpenSSF CVE Benchmark, with the commits before and after each repair, and
// SecBench.js, with the versions on npm that had the hole.
//
//	go run ./cmd/bench                     fetch the code, grade it, print the tables
//	go run ./cmd/bench -set packages       only one of the two collections
//	go run ./cmd/bench -data DIR           keep the code there (it takes about 2 GB)
//	go run ./cmd/bench -results FILE       score an earlier run again
//	go run ./cmd/bench CVE-2017-16042      only this hole
//
// The holes are split in two by the hash of their name. While the rules were
// written only the "seen" half was ever looked at. What counts is the other one.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
)

// unseen says whether a hole was kept out of sight.
func unseen(id string) bool {
	h := sha256.Sum256([]byte(id))
	return h[len(h)-1]%2 == 1
}

// result is what Assay did with one hole.
type result struct {
	ID     string  `json:"id"`
	Before []alert `json:"before"` // in the files with the hole
	After  []alert `json:"after"`  // the same after the repair
	Undo   string  `json:"undo"`   // the grade of a push that brings the hole back
	Fix    string  `json:"fix"`    // the grade of the push that repaired it
	Lines  int     `json:"lines"`  // in the whole project
	All    int     `json:"all"`    // alerts in the whole project
	Secs   float64 `json:"secs"`
	Err    string  `json:"err,omitempty"`
}

func main() {
	data := flag.String("data", "", "folder for the code; the default is in your cache")
	only := flag.String("set", "", "only this collection: projects or packages")
	out := flag.String("out", "", "also write the results to this file, one hole on each line")
	old := flag.String("results", "", "score this file instead of grading again")
	flag.Parse()
	if err := run(*data, *only, *out, *old, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}

func run(data, only, out, old string, ids []string) error {
	if data == "" {
		d, err := os.UserCacheDir()
		if err != nil {
			return err
		}
		data = filepath.Join(d, "assay-bench")
	}
	earlier := map[string]result{}
	if old != "" {
		b, err := os.ReadFile(old)
		if err != nil {
			return err
		}
		for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
			var r result
			if err := json.Unmarshal(l, &r); err != nil {
				return fmt.Errorf("%s: %w", old, err)
			}
			earlier[r.ID] = r
		}
	}
	var all bytes.Buffer
	found := false
	for _, s := range sets {
		holes, err := s.open(data)
		if err != nil {
			return err
		}
		if len(ids) > 0 {
			holes = slices.DeleteFunc(holes, func(h hole) bool { return !slices.Contains(ids, h.id) })
		}
		if len(holes) == 0 || only != "" && only != s.name {
			continue
		}
		found = true
		get(data, s, holes)
		results := earlier
		if old == "" {
			results = gradeAll(data, holes)
		}
		for _, h := range holes {
			if r, ok := results[h.id]; ok {
				l, err := json.Marshal(r)
				if err != nil {
					return err
				}
				all.Write(append(l, '\n'))
			}
		}
		if err := s.tables(os.Stdout, data, holes, results); err != nil {
			return err
		}
	}
	if !found {
		return fmt.Errorf("there is no such hole or collection")
	}
	if out != "" {
		return os.WriteFile(out, all.Bytes(), 0o644)
	}
	return nil
}

func (h hole) dir(data string) string {
	return filepath.Join(data, "src", strings.NewReplacer(":", "_", "/", "_").Replace(h.id)+".git")
}

// commit is where the version with the hole or without it is in the repository.
func (h hole) commit(version string) string {
	switch {
	case version == "after" && h.after == "":
		return ""
	case h.pkg != "":
		return "refs/heads/" + version
	case version == "after":
		return h.after
	}
	return h.before
}

// get fetches what is not there yet. A few projects and packages are gone; they
// are named, and left out.
func get(data string, s set, holes []hole) {
	each(6, len(holes), func(i int) {
		h := holes[i]
		dir := h.dir(data)
		ok := strings.TrimSuffix(dir, ".git") + ".ok"
		if _, err := os.Stat(ok); err != nil {
			err := os.MkdirAll(dir, 0o755)
			if err == nil {
				err = git(dir, "init", "-q", "--bare")
			}
			if err == nil {
				err = s.fetch(h, dir)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s could not be fetched: %v\n", h.id, err)
				return
			}
			os.WriteFile(ok, nil, 0o644)
		}
		if h.pkg != "" {
			holes[i].places = inPackage(h, dir)
			if _, err := (gitx.Repo{Dir: dir}).Commit("refs/heads/after"); err != nil {
				holes[i].after = ""
			}
		}
	})
}

// inPackage finds the file that a place means. Some entries put the name of the
// package in front of the path, and some give only the name of the file.
func inPackage(h hole, dir string) []place {
	files, err := gitx.Repo{Dir: dir}.Tree(h.commit("before"))
	if err != nil {
		return h.places
	}
	out := slices.Clone(h.places)
next:
	for i, p := range out {
		for rest, more := p.Path, true; more; _, rest, more = strings.Cut(rest, "/") {
			if _, ok := files[rest]; ok {
				out[i].Path = rest
				continue next
			}
		}
		var named []string
		for f := range files {
			if strings.HasSuffix(f, "/"+p.Path) && !finding.IsOthers(f) && !finding.IsTest(f) {
				named = append(named, f)
			}
		}
		if len(named) == 1 {
			out[i].Path = named[0]
		}
	}
	return out
}

// each runs f for 0 to n-1 on some goroutines.
func each(many, n int, f func(int)) {
	var wg sync.WaitGroup
	next := make(chan int)
	for range many {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				f(i)
			}
		}()
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
}

func gradeAll(data string, holes []hole) map[string]result {
	out := map[string]result{}
	var mu sync.Mutex
	each(max(1, runtime.GOMAXPROCS(0)), len(holes), func(i int) {
		r := gradeOne(data, holes[i])
		mu.Lock()
		out[r.ID] = r
		fmt.Fprintf(os.Stderr, "\r%d of %d ", len(out), len(holes))
		mu.Unlock()
	})
	fmt.Fprintln(os.Stderr)
	return out
}

func gradeOne(data string, h hole) result {
	r := result{ID: h.id, Before: []alert{}, After: []alert{}}
	dir := h.dir(data)
	if _, err := os.Stat(strings.TrimSuffix(dir, ".git") + ".ok"); err != nil {
		r.Err = "not fetched"
		return r
	}
	repo := gitx.Repo{Dir: dir}
	files := map[string]bool{}
	for _, p := range h.places {
		files[p.Path] = true
	}
	push := func(base, head string) (finding.Result, []alert) {
		g, err := engine.GradePush(repo, engine.Push{Base: base, Head: head, Exact: base != "", ToMain: true, Remote: "none", Now: time.Now()})
		if err != nil && r.Err == "" {
			r.Err = err.Error()
		}
		as := []alert{}
		for _, f := range g.Findings {
			if !files[f.Path] { // it may end in one of these files all the same
				for _, s := range f.Trace {
					if files[s.Path] {
						as = append(as, alert{Path: s.Path, From: s.Line, To: s.Line, Rule: f.RuleID})
					}
				}
				continue
			}
			a := alert{Path: f.Path, From: f.Line, To: f.Line, Rule: f.RuleID}
			for _, s := range f.Trace {
				if s.Path == "" || s.Path == f.Path {
					a.Steps = append(a.Steps, s.Line)
				}
			}
			as = append(as, a)
		}
		return g, as
	}
	before, after := h.commit("before"), h.commit("after")
	from := time.Now()
	g, as := push("", before)
	r.Secs, r.Lines, r.All, r.Before = time.Since(from).Seconds(), g.Lines, len(g.Findings), as
	if after == "" {
		return r
	}
	_, r.After = push("", after)
	g, _ = push(after, before)
	r.Undo = g.Grade
	g, _ = push(before, after)
	r.Fix = g.Grade
	return r
}
