package report

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
)

//go:embed history.html
var historyPage []byte

// Stamp is the script that draws the mark, as a module. The playground uses it too.
//
//go:embed stamp.js
var Stamp []byte

type moment struct {
	Commit  string `json:"c"`
	Time    int64  `json:"t"`
	Subject string `json:"s"`
}

func at1(m gitx.Moment) moment {
	return moment{m.Commit, m.Time.Unix(), cut(clean(m.Subject), 120)}
}

type hole struct {
	Rule   string  `json:"rule"`
	Title  string  `json:"title"`
	Sev    string  `json:"sev"`
	Path   string  `json:"path"`
	Line   int     `json:"line"`
	Code   string  `json:"code,omitempty"`
	Msg    string  `json:"msg"`
	Fix    string  `json:"fix"`
	In     moment  `json:"in"`
	Out    *moment `json:"out,omitempty"`
	Before bool    `json:"before,omitempty"`
}

type point struct {
	moment
	Score int    `json:"score"`
	Grade string `json:"grade"`
	Open  int    `json:"open"`
	New   int    `json:"new,omitempty"`
	Fixed int    `json:"fixed,omitempty"`
}

type past struct {
	Tool    string  `json:"tool"`
	Version string  `json:"version"`
	Name    string  `json:"name"`
	Now     int64   `json:"now"`
	More    bool    `json:"more"`
	Points  []point `json:"points"`
	Holes   []hole  `json:"holes"`
}

func pastOf(t engine.Timeline, name string, now time.Time) past {
	p := past{Tool: "assay", Version: engine.Version, Name: clean(name), Now: now.Unix(), More: t.More, Points: []point{}, Holes: []hole{}}
	for _, x := range t.Points {
		p.Points = append(p.Points, point{at1(x.Moment), x.Score, x.Grade, x.Open, x.New, x.Fixed})
	}
	for _, h := range t.Holes {
		f := h.Finding
		y := hole{Rule: f.RuleID, Title: clean(f.Title), Sev: f.Severity.String(), Path: clean(f.Path), Line: f.Line, Code: clean(f.Snippet), Msg: clean(f.Message), Fix: clean(f.Fix), In: at1(h.In), Before: h.Before}
		if h.Out != nil {
			o := at1(*h.Out)
			y.Out = &o
		}
		p.Holes = append(p.Holes, y)
	}
	return p
}

// HistoryJSON writes the past of a project for a program.
func HistoryJSON(w io.Writer, t engine.Timeline, name string, now time.Time) error {
	return writeJSON(w, pastOf(t, name, now))
}

// HistoryHTML writes it as one page that needs nothing else.
func HistoryHTML(w io.Writer, t engine.Timeline, name string, now time.Time) error {
	b, err := json.Marshal(pastOf(t, name, now)) // it escapes <, > and &, so nothing can close the script
	if err != nil {
		return err
	}
	page := bytes.Replace(historyPage, []byte("/*STAMP*/"), bytes.ReplaceAll(Stamp, []byte("\nexport "), []byte("\n")), 1)
	_, err = w.Write(bytes.Replace(page, []byte("/*DATA*/"), b, 1))
	return err
}

// History writes it for a person at a terminal.
func History(w io.Writer, t engine.Timeline, name string, now time.Time, color bool) error {
	var b bytes.Buffer
	paint := func(code, s string) string {
		if !color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	if len(t.Points) == 0 {
		b.WriteString("Assay history  no commits to look at\n")
		_, err := b.WriteTo(w)
		return err
	}
	open, came := 0, 0
	var took []float64
	for _, h := range t.Holes {
		if h.Out == nil {
			open++
		} else if !h.Before {
			took = append(took, h.Days(now))
		}
		if !h.Before {
			came++
		}
	}
	first, last := t.Points[0], t.Points[len(t.Points)-1]
	fmt.Fprintf(&b, "Assay history  %s, %s to %s\n", paint("1", term(name)), date(first.Time), date(last.Time))
	fmt.Fprintf(&b, "%s: %d came in, %d repaired, %s\n", many(len(t.Points), "commit"), came, len(t.Holes)-open, paint("1", fmt.Sprintf("%d open", open)))
	if m := engine.Middle(took); !math.IsNaN(m) {
		fmt.Fprintf(&b, "Usual time to repair: %s\n", span(m))
	}
	fmt.Fprintf(&b, "Grade %s → %s\n", paint("1", pointMark(first)), paint("1", pointMark(last)))
	if t.More {
		b.WriteString("Older commits were not looked at; --max takes more.\n")
	}
	section := func(title string, want func(engine.Hole) bool, limit int) {
		n := 0
		for _, h := range t.Holes {
			if !want(h) {
				continue
			}
			if n == 0 {
				fmt.Fprintf(&b, "\n%s\n", paint("1", title))
			}
			if n++; n > limit {
				continue
			}
			f := h.Finding
			fmt.Fprintf(&b, "  %s  %s  %s\n", paint(sevColor(f.Severity), fmt.Sprintf("%-8s", f.Severity)), paint("1", term(f.Title)), span(h.Days(now)))
			fmt.Fprintf(&b, "    at %s:%d\n", term(f.Path), f.Line)
			if h.Before {
				fmt.Fprintf(&b, "    in: before %s\n", date(h.In.Time))
			} else {
				fmt.Fprintf(&b, "    in: %s %s %s\n", date(h.In.Time), h.In.Commit[:min(7, len(h.In.Commit))], term(cut(h.In.Subject, 80)))
			}
			if h.Out != nil {
				fmt.Fprintf(&b, "    out: %s %s %s%s\n", date(h.Out.Time), h.Out.Commit[:min(7, len(h.Out.Commit))], term(cut(h.Out.Subject, 80)), still(f))
			}
		}
		if n > limit {
			fmt.Fprintf(&b, "  … and %d more; --format html shows them all\n", n-limit)
		}
	}
	section("Still open", func(h engine.Hole) bool { return h.Out == nil }, 30)
	section("Repaired", func(h engine.Hole) bool { return h.Out != nil }, 10)
	_, err := b.WriteTo(w)
	return err
}

func pointMark(p engine.Point) string {
	if p.Grade == "-" {
		return "-"
	}
	return fmt.Sprintf("%s %d/100", p.Grade, p.Score)
}

func date(t time.Time) string { return t.Format("2 Jan 2006") }

func span(d float64) string {
	switch {
	case d < 1:
		return "under a day"
	case d < 60:
		return many(int(math.Round(d)), "day")
	case d < 730:
		return many(int(math.Round(d/30.4)), "month")
	}
	return fmt.Sprintf("%.1f years", d/365.25)
}
