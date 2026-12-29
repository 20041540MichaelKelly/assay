package report

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/finding"
)

// Repairs writes what assay fix found, for a person at a terminal. written says
// whether the files were changed.
func Repairs(w io.Writer, r engine.Repairs, written, color bool) error {
	var b bytes.Buffer
	paint := func(code, s string) string {
		if !color || s == "" {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	n := len(r.Done)
	switch {
	case n == 0 && len(r.Left) == 0:
		b.WriteString("Assay fix  nothing to repair\n")
	case written:
		fmt.Fprintf(&b, "Assay fix  %s made, %s for you\n", many(n, "repair"), paint("1", many(len(r.Left), "problem")))
	default:
		fmt.Fprintf(&b, "Assay fix  %s ready, %s for you\n", many(n, "repair"), paint("1", many(len(r.Left), "problem")))
	}
	for _, x := range r.Done {
		f := x.Finding
		fmt.Fprintf(&b, "\n%s  %s  %s\n", paint(sevColor(f.Severity), f.Severity.String()), term(f.RuleID), paint("1", term(f.Title)))
		fmt.Fprintf(&b, "  at %s:%d\n", term(f.Path), f.Line)
		if x.File != f.Path {
			fmt.Fprintf(&b, "  in %s\n", term(x.File))
		}
		for _, l := range strings.Split(strings.TrimSuffix(x.Diff, "\n"), "\n") {
			if strings.HasPrefix(l, "--- ") || strings.HasPrefix(l, "+++ ") || strings.HasPrefix(l, "@@ ") || l == "" {
				continue
			}
			s := "  " + string(l[0]) + " " + cut(code(l[1:]), 300)
			switch l[0] {
			case '-':
				s = paint("31", s)
			case '+':
				s = paint("32", s)
			}
			b.WriteString(strings.TrimRight(s, " ") + "\n")
		}
		fmt.Fprintf(&b, "  does: %s.\n", term(x.Did))
		if x.Then != "" {
			fmt.Fprintf(&b, "  you: %s\n", term(x.Then))
		}
	}
	if len(r.Left) > 0 {
		fmt.Fprintf(&b, "\n%s\n", paint("1", fmt.Sprintf("For you to decide (%d)", len(r.Left))))
		for i, f := range r.Left {
			if i == 40 {
				fmt.Fprintf(&b, "  … and %d more\n", len(r.Left)-i)
				break
			}
			fmt.Fprintf(&b, "  - %s  %s  %s  %s:%d\n", f.Severity, term(f.RuleID), term(f.Title), term(f.Path), f.Line)
			fmt.Fprintf(&b, "    fix: %s\n", term(f.Fix))
		}
	}
	if n > 0 {
		fmt.Fprintf(&b, "\nGrade %s → %s\n", paint("1", mark(r.Before)), paint("1", mark(r.After)))
		b.WriteString("Every repair was made on a copy and graded again: the problem is gone and nothing new came in.\n")
		if !written {
			b.WriteString("Nothing has been changed yet. Run it again with --write to change the files.\n")
		}
	}
	_, err := b.WriteTo(w)
	return err
}

func many(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func mark(r finding.Result) string {
	g, scored := grade(r)
	if !scored {
		return g
	}
	return fmt.Sprintf("%s %d/100", g, r.Score)
}

// code is clean for a line of a program: it keeps the spaces in front.
func code(s string) string {
	t := strings.TrimLeft(s, " \t")
	in := strings.ReplaceAll(s[:len(s)-len(t)], "\t", "    ")
	return in + strings.ReplaceAll(clean(t), "##[", "## [")
}

// RepairsJSON writes the same for a program.
func RepairsJSON(w io.Writer, r engine.Repairs, written bool) error {
	type out struct {
		Tool    string            `json:"tool"`
		Version string            `json:"version"`
		Written bool              `json:"written"`
		Before  any               `json:"before"`
		After   any               `json:"after"`
		Repairs []engine.Repair   `json:"repairs"`
		Left    []finding.Finding `json:"left"`
	}
	type g struct {
		Grade string `json:"grade"`
		Score int    `json:"score"`
	}
	return writeJSON(w, out{"assay", engine.Version, written, g{r.Before.Grade, r.Before.Score}, g{r.After.Grade, r.After.Score}, append([]engine.Repair{}, r.Done...), append([]finding.Finding{}, r.Left...)})
}
