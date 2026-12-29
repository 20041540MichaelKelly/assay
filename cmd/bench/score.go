package main

import (
	"bufio"
	"compress/gzip"
	"embed"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
)

// The alerts of three other tools on the same files, as "version, hole/path,
// first line, last line, rule". docs/BENCHMARK.md says how they were made.
//
//go:embed others/*/*.tsv.gz
var others embed.FS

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

// score is the same for every tool.
type score struct {
	n, line, near, repaired, quiet, alerts, code int
}

func (s score) row(name string) string {
	p := func(n, of int) string { return fmt.Sprintf("%d (%.0f%%)", n, 100*float64(n)/float64(max(of, 1))) }
	return fmt.Sprintf("| %s | %s | %s | %s | %.1f |", name, p(s.line, s.n), p(s.near, s.n), p(s.quiet, s.repaired), 1000*float64(s.alerts)/float64(max(s.code, 1)))
}

// count scores one tool. Any alert on the line with the hole counts, whatever
// it says. quiet is for the holes where that alert is gone after the repair: the
// tool saw the hole, and not just the line.
func count(holes []hole, text func(h hole, version, path string) string, get func(id, version string) []alert) (s score) {
	for _, h := range holes {
		s.n++
		s.repaired += b2i(h.after != "")
		before, after := get(h.id, "before"), get(h.id, "after")
		files := map[string]bool{}
		for _, p := range h.places {
			files[p.Path] = true
		}
		for f := range files {
			s.code += len(strings.Split(text(h, "before", f), "\n"))
		}
		for _, a := range before {
			if files[a.Path] {
				s.alerts++
			}
		}
		line, near, quiet := false, false, false
		for _, p := range h.places {
			for _, a := range before {
				if a.Path != p.Path {
					continue
				}
				near = near || a.on(p.Line, 5)
				if !a.on(p.Line, 0) {
					continue
				}
				line = true
				if h.after == "" {
					continue
				}
				from, to := engine.Follow(text(h, "before", p.Path), text(h, "after", p.Path), p.Line)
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

func (s set) tables(w io.Writer, data string, holes []hole, results map[string]result) error {
	var ok []hole
	for _, h := range holes {
		if r, there := results[h.id]; there && r.Err == "" {
			ok = append(ok, h)
		}
	}
	texts := map[string]string{}
	text := func(h hole, version, path string) string {
		k := h.id + "\x00" + version + "\x00" + path
		if t, there := texts[k]; there {
			return t
		}
		if c := h.commit(version); c != "" {
			b, _ := gitx.Repo{Dir: h.dir(data)}.Show(c, path)
			texts[k] = string(b)
		}
		return texts[k]
	}
	assay := func(id, version string) []alert {
		if version == "after" {
			return results[id].After
		}
		return results[id].Before
	}
	names, tools := []string{"Assay"}, map[string]func(string, string) []alert{"Assay": assay}
	files, _ := others.ReadDir("others/" + s.name)
	for _, f := range files {
		name, _, _ := strings.Cut(f.Name(), ".")
		get, err := readAlerts("others/" + s.name + "/" + f.Name())
		if err != nil {
			return err
		}
		names, tools[name] = append(names, name), get
	}
	for _, half := range []string{"unseen", "seen"} {
		var part []hole
		for _, h := range ok {
			if unseen(h.id) == (half == "unseen") {
				part = append(part, h)
			}
		}
		if len(part) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s, %d holes, the %s half\n\n| Tool | On the line | Within 5 lines | Quiet after the fix | Alerts per 1,000 lines |\n| --- | --- | --- | --- | --- |\n", s.title, len(part), half)
		for _, n := range names {
			fmt.Fprintln(w, count(part, text, tools[n]).row(n))
		}
		undo, fix := map[string]int{}, map[string]int{}
		var secs []float64
		lines := 0
		for _, h := range part {
			r := results[h.id]
			undo[r.Undo]++
			fix[r.Fix]++
			secs = append(secs, r.Secs)
			lines += r.Lines
		}
		sort.Float64s(secs)
		fmt.Fprintf(w, "\nA push that brings the hole back gets %s. The push that repaired it gets %s.\n", grades(undo), grades(fix))
		fmt.Fprintf(w, "All the code, %d lines: %.1f seconds for the middle one, %.0f for the slowest.\n", lines, secs[len(secs)/2], secs[len(secs)-1])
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
func readAlerts(name string) (func(id, version string) []alert, error) {
	f, err := others.Open(name)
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
		id, path, _ := strings.Cut(c[1], "/")
		from, err1 := strconv.Atoi(c[2])
		to, err2 := strconv.Atoi(c[3])
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("%s: a line without its numbers", name)
		}
		k := id + map[string]string{"pre": "before", "post": "after"}[c[0]]
		all[k] = append(all[k], alert{Path: path, From: from, To: to, Rule: c[4]})
	}
	return func(id, version string) []alert { return all[id+version] }, in.Err()
}
