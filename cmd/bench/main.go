// Command bench measures Assay on security holes that were found in real
// projects: the OpenSSF CVE Benchmark, 223 holes in JavaScript and TypeScript
// packages, with the commit before each fix and the fix itself.
//
//	go run ./cmd/bench                     fetch the projects, grade them, print the tables
//	go run ./cmd/bench -data DIR           keep the projects there (they take about 1 GB)
//	go run ./cmd/bench -results FILE       score an earlier run again
//	go run ./cmd/bench CVE-2017-16042      only this one
//
// The holes are split in two by the hash of their number. While the rules were
// written only the "seen" half was ever looked at. What counts is the other one.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
)

const (
	source = "https://github.com/ossf-cve-benchmark/ossf-cve-benchmark"
	commit = "91c59fd54b2b768c0f310bb0027d2ac59cdf74d4"
)

// The alerts of three other tools on the same files, as "version, hole/path,
// first line, last line, rule". docs/BENCHMARK.md says how they were made.
//
//go:embed others/*.tsv.gz
var others embed.FS

// hole is one entry of the benchmark.
type hole struct {
	CVE        string
	Repository string
	PrePatch   struct {
		Commit     string
		Weaknesses []struct {
			Location struct {
				File string
				Line int
			}
		}
	}
	PostPatch struct{ Commit string }
}

// unseen says whether the hole was kept out of sight.
func unseen(cve string) bool {
	h := sha256.Sum256([]byte(cve))
	return h[len(h)-1]%2 == 1
}

// place is a line that has a hole in it.
type place struct {
	Path string `json:"path"`
	Line int    `json:"line"`
}

func (h hole) places() (out []place) {
	for _, w := range h.PrePatch.Weaknesses {
		out = append(out, place{strings.TrimPrefix(w.Location.File, "/"), w.Location.Line})
	}
	return
}

// alert is one thing a tool said about a file that has a hole in it.
type alert struct {
	Path  string `json:"path"`
	From  int    `json:"from"`
	To    int    `json:"to"`
	Steps []int  `json:"steps,omitempty"` // other lines that it shows on the way
	Rule  string `json:"rule"`
}

func (a alert) on(line, slack int) bool {
	if a.From-slack <= line && line <= a.To+slack {
		return true
	}
	for _, s := range a.Steps {
		if s == line {
			return true
		}
	}
	return false
}

// result is what Assay did with one hole.
type result struct {
	CVE    string  `json:"cve"`
	Before []alert `json:"before"` // in the files with the hole
	After  []alert `json:"after"`  // the same after the fix
	Undo   string  `json:"undo"`   // the grade of a push that brings the hole back
	Fix    string  `json:"fix"`    // the grade of the push that repaired it
	Lines  int     `json:"lines"`  // in the whole project
	All    int     `json:"all"`    // alerts in the whole project
	Secs   float64 `json:"secs"`
	Err    string  `json:"err,omitempty"`
}

func main() {
	data := flag.String("data", "", "folder for the projects; the default is in your cache")
	out := flag.String("out", "", "also write the results to this file, one hole on each line")
	old := flag.String("results", "", "score this file instead of grading again")
	flag.Parse()
	if err := run(*data, *out, *old, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}

func run(data, out, old string, only []string) error {
	if data == "" {
		d, err := os.UserCacheDir()
		if err != nil {
			return err
		}
		data = filepath.Join(d, "assay-bench")
	}
	holes, err := list(data, only)
	if err != nil {
		return err
	}
	fetch(data, holes)
	results := map[string]result{}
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
			results[r.CVE] = r
		}
	} else {
		for _, r := range gradeAll(data, holes) {
			results[r.CVE] = r
		}
	}
	if out != "" {
		var b bytes.Buffer
		for _, h := range holes {
			if r, ok := results[h.CVE]; ok {
				l, err := json.Marshal(r)
				if err != nil {
					return err
				}
				b.Write(append(l, '\n'))
			}
		}
		if err := os.WriteFile(out, b.Bytes(), 0o644); err != nil {
			return err
		}
	}
	return tables(os.Stdout, data, holes, results)
}

// list reads the benchmark, and fetches it first when it is not there yet.
func list(data string, only []string) ([]hole, error) {
	dir := filepath.Join(data, "ossf-cve-benchmark")
	if _, err := os.Stat(filepath.Join(dir, "CVEs")); err != nil {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
		for _, a := range [][]string{{"init", "-q"}, {"fetch", "-q", "--depth", "1", source, commit}, {"checkout", "-q", commit}} {
			if err := git(dir, a...); err != nil {
				return nil, err
			}
		}
	}
	paths, err := filepath.Glob(filepath.Join(dir, "CVEs", "*.json"))
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, c := range only {
		want[c] = true
	}
	var out []hole
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var h hole
		if err := json.Unmarshal(b, &h); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if len(only) == 0 || want[h.CVE] {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("there is no such hole in %s", dir)
	}
	return out, nil
}

func git(dir string, args ...string) error {
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1")
	if b, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("git %s: %w: %s", args[0], err, bytes.TrimSpace(b))
	}
	return nil
}

func repoOf(data, cve string) string { return filepath.Join(data, "src", cve+".git") }

// fetch gets the two commits of every project. A few projects are gone from
// GitHub; they are named, and left out.
func fetch(data string, holes []hole) {
	each(6, len(holes), func(i int) {
		h := holes[i]
		dir := repoOf(data, h.CVE)
		if _, err := os.Stat(strings.TrimSuffix(dir, ".git") + ".ok"); err == nil {
			return
		}
		err := os.MkdirAll(dir, 0o755)
		if err == nil {
			err = git(dir, "init", "-q", "--bare")
		}
		for _, c := range []string{h.PrePatch.Commit, h.PostPatch.Commit} {
			if err == nil {
				err = git(dir, "fetch", "-q", "--depth", "1", h.Repository, c)
			}
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s could not be fetched: %v\n", h.CVE, err)
			return
		}
		os.WriteFile(strings.TrimSuffix(dir, ".git")+".ok", []byte(h.Repository), 0o644)
	})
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

func gradeAll(data string, holes []hole) []result {
	out := make([]result, len(holes))
	var mu sync.Mutex
	done := 0
	each(max(1, runtime.GOMAXPROCS(0)), len(holes), func(i int) {
		out[i] = gradeOne(data, holes[i])
		mu.Lock()
		done++
		fmt.Fprintf(os.Stderr, "\r%d of %d ", done, len(holes))
		mu.Unlock()
	})
	fmt.Fprintln(os.Stderr)
	return out
}

func gradeOne(data string, h hole) result {
	r := result{CVE: h.CVE, Before: []alert{}, After: []alert{}}
	dir := repoOf(data, h.CVE)
	if _, err := os.Stat(strings.TrimSuffix(dir, ".git") + ".ok"); err != nil {
		r.Err = "not fetched"
		return r
	}
	repo := gitx.Repo{Dir: dir}
	files := map[string]bool{}
	for _, p := range h.places() {
		files[p.Path] = true
	}
	push := func(base, head string) (finding.Result, []alert) {
		g, err := engine.GradePush(repo, engine.Push{Base: base, Head: head, Exact: base != "", ToMain: true, Remote: "none", Now: time.Now()})
		if err != nil && r.Err == "" {
			r.Err = err.Error()
		}
		as := []alert{}
		for _, f := range g.Findings {
			if !files[f.Path] {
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
	from := time.Now()
	g, as := push("", h.PrePatch.Commit)
	r.Secs, r.Lines, r.All, r.Before = time.Since(from).Seconds(), g.Lines, len(g.Findings), as
	_, r.After = push("", h.PostPatch.Commit)
	g, _ = push(h.PostPatch.Commit, h.PrePatch.Commit)
	r.Undo = g.Grade
	g, _ = push(h.PrePatch.Commit, h.PostPatch.Commit)
	r.Fix = g.Grade
	return r
}

// ---- the score, the same for every tool ----

type score struct {
	n, line, near, quiet, alerts, code int
}

func (s score) row(name string) string {
	p := func(n int) string { return fmt.Sprintf("%d (%.0f%%)", n, 100*float64(n)/float64(max(s.n, 1))) }
	return fmt.Sprintf("| %s | %s | %s | %s | %.1f |", name, p(s.line), p(s.near), p(s.quiet), 1000*float64(s.alerts)/float64(max(s.code, 1)))
}

// count scores one tool. Any alert on the line with the hole counts, whatever
// it says. quiet is for the holes where that alert is gone after the fix: the
// tool saw the hole, and not just the line.
func count(holes []hole, text func(cve, version, path string) string, get func(cve, version string) []alert) (s score) {
	for _, h := range holes {
		s.n++
		before, after := get(h.CVE, "before"), get(h.CVE, "after")
		files := map[string]bool{}
		for _, p := range h.places() {
			files[p.Path] = true
		}
		for f := range files {
			s.code += len(strings.Split(text(h.CVE, "before", f), "\n"))
		}
		for _, a := range before {
			if files[a.Path] {
				s.alerts++
			}
		}
		line, near, quiet := false, false, false
		for _, p := range h.places() {
			for _, a := range before {
				if a.Path != p.Path {
					continue
				}
				near = near || a.on(p.Line, 5)
				if !a.on(p.Line, 0) {
					continue
				}
				line = true
				from, to := engine.Follow(text(h.CVE, "before", p.Path), text(h.CVE, "after", p.Path), p.Line)
				still := false
				for _, b := range after {
					if from > 0 && b.Path == p.Path && b.Rule == a.Rule && (b.From-1 <= to && from <= b.To+1 || slicesAny(b.Steps, from, to)) {
						still = true
					}
				}
				quiet = quiet || !still
			}
		}
		s.line += b2i(line)
		s.near += b2i(near)
		s.quiet += b2i(quiet)
	}
	return s
}

func slicesAny(steps []int, from, to int) bool {
	for _, s := range steps {
		if s >= from && s <= to {
			return true
		}
	}
	return false
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func tables(w io.Writer, data string, holes []hole, results map[string]result) error {
	var ok []hole
	for _, h := range holes {
		if r, there := results[h.CVE]; there && r.Err == "" {
			ok = append(ok, h)
		}
	}
	texts := map[string]string{}
	text := func(cve, version, path string) string {
		k := cve + "\x00" + version + "\x00" + path
		if s, there := texts[k]; there {
			return s
		}
		for _, h := range ok {
			if h.CVE == cve {
				c := h.PrePatch.Commit
				if version == "after" {
					c = h.PostPatch.Commit
				}
				b, _ := gitx.Repo{Dir: repoOf(data, cve)}.Show(c, path)
				texts[k] = string(b)
			}
		}
		return texts[k]
	}
	assay := func(cve, version string) []alert {
		if version == "after" {
			return results[cve].After
		}
		return results[cve].Before
	}
	names, tools := []string{"Assay"}, map[string]func(string, string) []alert{"Assay": assay}
	files, err := others.ReadDir("others")
	if err != nil {
		return err
	}
	for _, f := range files {
		name, _, _ := strings.Cut(f.Name(), ".")
		get, err := readAlerts(f.Name())
		if err != nil {
			return err
		}
		names, tools[name] = append(names, name), get
	}
	for _, half := range []string{"unseen", "seen"} {
		var part []hole
		for _, h := range ok {
			if unseen(h.CVE) == (half == "unseen") {
				part = append(part, h)
			}
		}
		if len(part) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%d holes, the %s half\n\n| Tool | On the line | Within 5 lines | Quiet after the fix | Alerts per 1,000 lines |\n| --- | --- | --- | --- | --- |\n", len(part), half)
		for _, n := range names {
			fmt.Fprintln(w, count(part, text, tools[n]).row(n))
		}
		undo, fix := map[string]int{}, map[string]int{}
		var secs []float64
		lines := 0
		for _, h := range part {
			r := results[h.CVE]
			undo[r.Undo]++
			fix[r.Fix]++
			secs = append(secs, r.Secs)
			lines += r.Lines
		}
		sort.Float64s(secs)
		fmt.Fprintf(w, "\nA push that brings the hole back gets %s. The push that repaired it gets %s.\n", grades(undo), grades(fix))
		fmt.Fprintf(w, "Whole projects, %d lines in all: %.1f seconds for the middle one, %.0f for the slowest.\n", lines, secs[len(secs)/2], secs[len(secs)-1])
	}
	return nil
}

func grades(m map[string]int) string {
	var out []string
	for _, g := range []string{"A", "B", "C", "D", "F", "-"} {
		if m[g] > 0 {
			out = append(out, fmt.Sprintf("%s %d times", g, m[g]))
		}
	}
	return strings.Join(out, ", ")
}

// readAlerts reads what another tool said.
func readAlerts(name string) (func(cve, version string) []alert, error) {
	f, err := others.Open("others/" + name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	all := map[string][]alert{}
	in := bufio.NewScanner(z)
	for in.Scan() {
		c := strings.Split(in.Text(), "\t")
		if len(c) != 5 {
			return nil, fmt.Errorf("%s: a line without five fields", name)
		}
		cve, path, _ := strings.Cut(c[1], "/")
		from, err1 := strconv.Atoi(c[2])
		to, err2 := strconv.Atoi(c[3])
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("%s: a line without its numbers", name)
		}
		k := cve + map[string]string{"pre": "before", "post": "after"}[c[0]]
		all[k] = append(all[k], alert{Path: path, From: from, To: to, Rule: c[4]})
	}
	return func(cve, version string) []alert { return all[cve+version] }, in.Err()
}
