// Package report writes a finding.Result for people and for other tools.
//
// The code being reported on is hostile: every string in a Result may have been
// chosen by an attacker. Text for a screen goes through clean, text for Markdown
// through md or fence, and everything else through an encoder.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

const maxAnnotations = 10

// sorted returns the findings in report order without touching the input.
func sorted(fs []finding.Finding) []finding.Finding {
	c := append([]finding.Finding{}, fs...)
	finding.Sort(c)
	return c
}

// isControl reports whether c is a control character or one that reorders the text around it.
func isControl(c rune) bool {
	return c < 0x20 || c >= 0x7F && c <= 0x9F ||
		c >= 0x202A && c <= 0x202E || c >= 0x2066 && c <= 0x2069 ||
		c == 0x061C || c == 0x200E || c == 0x200F
}

// clean makes s one line of valid UTF-8 with no control characters. Whatever
// could break a line becomes a space; the rest is dropped.
func clean(s string) string {
	return strings.TrimSpace(strings.Map(func(c rune) rune {
		switch {
		case c >= '\t' && c <= '\r' || c == 0x85 || c == 0x2028 || c == 0x2029:
			return ' '
		case isControl(c):
			return -1
		}
		return c
	}, s))
}

// cut shortens s to about limit bytes without splitting a character.
func cut(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + "…"
}

// first returns the first string that is not blank.
func first(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func verdict(pass bool) string {
	if pass {
		return "PASS"
	}
	return "FAIL"
}

// JSON writes the whole result as indented JSON.
func JSON(w io.Writer, r finding.Result) error {
	r.Findings = sorted(r.Findings)
	r.Ignored = append([]finding.Ignored{}, r.Ignored...)
	r.Skipped = append([]finding.Skipped{}, r.Skipped...)
	r.Notes = append([]string{}, r.Notes...)
	return writeJSON(w, r)
}

func writeJSON(w io.Writer, v any) error {
	var raw, out bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	// The encoder leaves DEL, C1 and bidirectional controls as they are. They can
	// only be inside strings, so escape them: the value is the same, but the file
	// is safe to print.
	for _, c := range raw.String() {
		if c >= 0x7F && isControl(c) {
			fmt.Fprintf(&out, `\u%04x`, c)
		} else {
			out.WriteRune(c)
		}
	}
	_, err := out.WriteTo(w)
	return err
}

// Terminal writes the result for a person at a terminal or reading a CI log.
//
// Every line starts with text of our own, never with input, so that input can
// never put a workflow command at the start of a line.
func Terminal(w io.Writer, r finding.Result, color bool) error {
	var b bytes.Buffer
	paint := func(code, s string) string {
		if !color || s == "" {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	line := func(label, s string) {
		if s = term(s); s != "" {
			fmt.Fprintf(&b, "%s %s\n", label, s)
		}
	}
	heading := func(name string, n int) {
		fmt.Fprintf(&b, "\n%s\n", paint("1", fmt.Sprintf("%s (%d)", name, n)))
	}

	verdictColor := "1;31"
	if r.Pass {
		verdictColor = "1;32"
	}
	g, scored := grade(r)
	b.WriteString("Assay  grade " + paint("1", term(g)))
	if scored {
		fmt.Fprintf(&b, "  %d/100", r.Score)
	}
	b.WriteString("  " + paint(verdictColor, verdict(r.Pass)) + "\n")
	line("Why:", r.Why)

	for _, f := range sorted(r.Findings) {
		fmt.Fprintf(&b, "\n%s  %s  %s\n", paint(sevColor(f.Severity), f.Severity.String()), term(f.RuleID), paint("1", term(f.Title)))
		fmt.Fprintf(&b, "  at %s:%d\n", term(f.Path), f.Line)
		line("  code:", f.Snippet)
		line("  problem:", f.Message)
		line("  fix:", f.Fix)
		if len(f.Trace) > 0 {
			b.WriteString("  trace:\n")
		}
		for _, s := range f.Trace {
			fmt.Fprintf(&b, "    %s: %s\n", term(at(s)), term(s.Note))
		}
		if f.Repair != nil {
			line("  repair: assay fix", f.Repair.Did)
		}
	}

	if len(r.Fixed) > 0 {
		heading("Repaired by this push", len(r.Fixed))
	}
	for i, f := range sorted(r.Fixed) {
		if i == 40 {
			fmt.Fprintf(&b, "  … and %d more\n", len(r.Fixed)-i)
			break
		}
		fmt.Fprintf(&b, "  - %s  %s  %s  %s:%d%s\n", f.Severity, term(f.RuleID), term(f.Title), term(f.Path), f.Line, still(f))
	}

	if len(r.Ignored) > 0 {
		heading("Ignored", len(r.Ignored))
	}
	for _, ig := range r.Ignored {
		f := ig.Finding
		fmt.Fprintf(&b, "  - %s  %s  %s  %s:%d\n", f.Severity, term(f.RuleID), term(f.Title), term(f.Path), f.Line)
		line("    reason:", ig.Reason)
	}
	if len(r.Skipped) > 0 {
		heading("Skipped, not checked", len(r.Skipped))
	}
	for _, s := range r.Skipped {
		fmt.Fprintf(&b, "  - %s: %s\n", term(s.Path), term(s.Reason))
	}
	if len(r.Notes) > 0 {
		heading("Notes", len(r.Notes))
	}
	for _, n := range r.Notes {
		line("  -", n)
	}
	_, err := b.WriteTo(w)
	return err
}

// term is clean for a log that GitHub reads. The runner looks for the older
// "##[command]" form anywhere in a line, not just at the start, so break it up.
func term(s string) string { return strings.ReplaceAll(clean(s), "##[", "## [") }

// grade returns the grade, and whether there is a score to go with it.
func grade(r finding.Result) (g string, scored bool) {
	g = first(clean(r.Grade), "-")
	return g, g != "-"
}

// still says what is left to do after a problem went out of the files. A secret
// stays in every older commit.
func still(f finding.Finding) string {
	if strings.HasPrefix(f.RuleID, "S") {
		return " (still in git's history, so it has to be revoked)"
	}
	return ""
}

func sevColor(s finding.Severity) string {
	switch s {
	case finding.Critical:
		return "1;31"
	case finding.High:
		return "31"
	case finding.Medium:
		return "33"
	}
	return "36"
}

var (
	escMessage  = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	escProperty = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")
)

// Annotations writes GitHub workflow commands that mark the worst findings on the changed lines.
func Annotations(w io.Writer, r finding.Result) error {
	var b bytes.Buffer
	fs := sorted(r.Findings)
	for _, f := range fs[:min(len(fs), maxAnnotations)] {
		cmd := "notice"
		switch f.Severity {
		case finding.Critical, finding.High:
			cmd = "error"
		case finding.Medium:
			cmd = "warning"
		}
		fmt.Fprintf(&b, "::%s file=%s,line=%d,col=%d,title=%s::%s\n", cmd,
			escProperty.Replace(visible(f.Path)), max(1, f.Line), max(1, f.Column),
			escProperty.Replace(visible(first(f.Title, f.RuleID))),
			escMessage.Replace(visible(first(f.Message, f.Title, f.RuleID))))
	}
	_, err := b.WriteTo(w)
	return err
}

// visible drops control characters but keeps line endings, which the caller escapes.
func visible(s string) string {
	return strings.Map(func(c rune) rune {
		switch {
		case c == '\r' || c == '\n':
			return c
		case c == '\t' || c == 0x2028 || c == 0x2029:
			return ' '
		case isControl(c):
			return -1
		}
		return c
	}, s)
}

// at says where a step of a trace is.
func at(s finding.Step) string {
	if s.Path == "" {
		return fmt.Sprintf("line %d", s.Line)
	}
	return fmt.Sprintf("%s:%d", s.Path, s.Line)
}
