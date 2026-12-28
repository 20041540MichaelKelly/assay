// Package suppress decides which findings are silenced, and by what: an ignore
// comment next to the code, the baseline of old findings, or the settings file.
// Whatever is unclear silences nothing, so a mistake shows a finding too many
// and never one too few.
package suppress

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

const (
	directive = "assay:ignore"
	minReason = 10 // characters
	dateForm  = "2006-01-02"
)

// Comment is one ignore comment, such as "assay:ignore R101,S100
// until=2027-03-01 -- test key, rotated monthly".
type Comment struct {
	Path    string
	Line    int       // the line the comment starts on
	Target  int       // the line it applies to
	Rules   []string  // e.g. ["R101", "S100"]; upper case
	Reason  string    // the text after "--"
	Until   time.Time // zero when there is no end date
	Problem string    // why the comment is not valid, or ""
}

// Parse finds the ignore comments of a file, the invalid ones included.
func Parse(f finding.File) []Comment {
	switch f.Lang {
	case "", "json", "html":
		return nil
	}
	if !bytes.Contains(f.Content, []byte(directive)) {
		return nil
	}
	var out []Comment
	var next []int
	var newlines []int
	for _, tok := range lex.Comments(f) {
		for _, text := range strings.Split(body(tok.Text), "\n") {
			rest, ok := cutDirective(text)
			if !ok {
				continue
			}
			if next == nil {
				next, newlines = codeLines(f), offsets(f.Content)
			}
			// Counted from the offset: tok.Line runs ahead after an unclosed
			// quote that spans an escaped newline, and a wrong line here would
			// silence the wrong code.
			line := 1 + sort.SearchInts(newlines, tok.Pos)
			c := read(rest)
			c.Path, c.Line, c.Target = f.Path, line, next[line]
			if c.Target == 0 {
				c.Problem = join(c.Problem, "no code line follows it")
			}
			out = append(out, c)
		}
	}
	return out
}

// body drops the closing mark of a block comment, "**/" included.
func body(s string) string {
	if strings.HasPrefix(s, "/*") && len(s) >= 4 && strings.HasSuffix(s, "*/") {
		return s[:2] + strings.TrimRight(s[2:len(s)-2], "*")
	}
	return s
}

// cutDirective returns what follows "assay:ignore" when it is the first thing
// on a line of a comment. A sentence that only mentions it is not an instruction.
func cutDirective(line string) (rest string, ok bool) {
	rest, ok = strings.CutPrefix(strings.TrimLeft(line, " \t/*#-!"), directive)
	return rest, ok && endsWord(rest)
}

func endsWord(after string) bool {
	if strings.HasPrefix(after, "--") {
		return true
	}
	r, _ := utf8.DecodeRuneInString(after)
	return after == "" || r != '-' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
}

// read takes apart what follows "assay:ignore". Every problem is named, so that
// one round of fixing is enough.
func read(s string) Comment {
	var c Comment
	var wrong, date string
	head, reason, hasReason := strings.Cut(s, "--")
	c.Reason = strings.TrimSpace(reason)

	words := strings.FieldsFunc(head, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	for _, w := range words {
		if v, ok := strings.CutPrefix(w, "until="); ok {
			t, err := time.Parse(dateForm, v)
			switch {
			// Year 1 is the zero time, which would read as "no end date".
			case err != nil || len(v) != len(dateForm) || t.IsZero():
				date = join(date, fmt.Sprintf("until=%s is not a real date (want YYYY-MM-DD)", short(v)))
			case !c.Until.IsZero():
				date = join(date, "it has more than one end date")
			default:
				c.Until = t
			}
		} else if id, ok := ruleID(w); ok {
			c.Rules = append(c.Rules, id)
		} else if wrong == "" {
			wrong = fmt.Sprintf("%s is not a rule (want a letter and 3 digits, such as R101)", short(w))
		}
	}

	switch {
	case wrong != "" && (hasReason || len(c.Rules) == 0):
		c.Problem = wrong
	case len(c.Rules) == 0:
		c.Problem = "no rule is named"
	}
	c.Problem = join(c.Problem, date)
	switch {
	case !hasReason || c.Reason == "":
		c.Problem = join(c.Problem, `there is no reason (add "-- " and say why)`)
	case utf8.RuneCountInString(c.Reason) < minReason:
		c.Problem = join(c.Problem, fmt.Sprintf("the reason is too short (want at least %d characters)", minReason))
	}
	return c
}

// ruleID accepts a letter and 3 digits, and returns it in upper case.
func ruleID(s string) (string, bool) {
	if len(s) != 4 || !(s[0] >= 'A' && s[0] <= 'Z' || s[0] >= 'a' && s[0] <= 'z') {
		return "", false
	}
	for _, d := range []byte(s[1:]) {
		if d < '0' || d > '9' {
			return "", false
		}
	}
	return strings.ToUpper(s), true
}

func join(a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	return a + "; " + b
}

// short quotes text for a message, cut to a sensible length.
func short(s string) string {
	if r := []rune(s); len(r) > 40 {
		s = string(r[:40]) + "..."
	}
	return fmt.Sprintf("%q", s)
}

// codeLines says, for each 1-based line, which line at or after it is the first
// to hold code: 0 when there is none.
var reOnlyBraces = regexp.MustCompile(`^\s*\{\s*\}\s*$`)

func codeLines(f finding.File) []int {
	code := strings.TrimPrefix(string(lex.Code(f)), "\ufeff")
	lines := strings.Split(code, "\n")
	if f.Lang == "js" { // {/* … */} alone on a line of JSX is only a comment
		for i, was := range f.Lines() {
			if i < len(lines) && strings.Contains(was, "{/*") && reOnlyBraces.MatchString(lines[i]) {
				lines[i] = ""
			}
		}
	}
	next := make([]int, len(lines)+2)
	for n := len(lines); n >= 1; n-- {
		next[n] = next[n+1]
		if strings.TrimSpace(lines[n-1]) != "" {
			next[n] = n
		}
	}
	return next
}

func offsets(src []byte) []int {
	var out []int
	for i, c := range src {
		if c == '\n' {
			out = append(out, i)
		}
	}
	return out
}

// Applied is what the ignore comments did.
type Applied struct {
	Kept     []finding.Finding
	Ignored  []finding.Ignored
	Problems []string // one sentence each, naming path:line
}

// Apply splits findings into kept and ignored. Each finding comes out exactly
// once, in the order given.
func Apply(fs []finding.Finding, cs []Comment, now time.Time) Applied {
	type place struct {
		path string
		line int
	}
	live := map[place][]int{}
	for i, c := range cs {
		if c.Problem == "" && c.Target > 0 && !expired(c, now) {
			p := place{c.Path, c.Target}
			live[p] = append(live[p], i)
		}
	}

	out := Applied{Kept: []finding.Finding{}, Ignored: []finding.Ignored{}}
	used := make([]bool, len(cs))
	for _, f := range fs {
		by := -1
		for _, i := range live[place{f.Path, f.Line}] {
			if slices.Contains(cs[i].Rules, f.RuleID) {
				used[i] = true
				if by < 0 {
					by = i
				}
			}
		}
		if by < 0 {
			out.Kept = append(out.Kept, f)
		} else {
			out.Ignored = append(out.Ignored, finding.Ignored{Finding: f, Reason: cs[by].Reason, Source: "comment"})
		}
	}

	for i, c := range cs {
		var why string
		switch {
		case c.Problem != "":
			why = "is not valid: " + c.Problem
		case expired(c, now):
			why = "has expired: its last day was " + c.Until.UTC().Format(dateForm)
		case !used[i]:
			why = fmt.Sprintf("is unused: line %d has no finding for %s", c.Target, strings.Join(c.Rules, " or "))
		default:
			continue
		}
		out.Problems = append(out.Problems, fmt.Sprintf("%s:%d: this ignore comment %s.", c.Path, c.Line, why))
	}
	return out
}

// expired reports whether the end date, which still counts, is over in UTC.
func expired(c Comment, now time.Time) bool {
	if c.Until.IsZero() {
		return false
	}
	y, m, d := c.Until.UTC().Date()
	return !now.Before(time.Date(y, m, d+1, 0, 0, 0, 0, time.UTC))
}
