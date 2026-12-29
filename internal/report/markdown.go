package report

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

const (
	maxMarkdown         = 200_000 // bytes; the output is always shorter than this
	maxMarkdownFindings = 50
	maxShortField       = 500 // bytes for a rule, title or path, which are shown twice
)

// limits says how much of a result to show: bytes in one field, lines in one
// list, and steps in one trace.
type limits struct{ field, items, steps int }

// markdownLimits is tried in order until the report fits. The last one fits
// whatever the input: about 2,300 bytes for each of 50 findings and 1,000 for
// each of 50 lines in the other lists.
var markdownLimits = []limits{{4000, 500, 100}, {1000, 200, 50}, {400, 100, 20}, {100, 50, 8}}

// Markdown writes the result for a GitHub job summary or pull request comment.
func Markdown(w io.Writer, r finding.Result) error {
	r.Findings = sorted(r.Findings)
	var b *bytes.Buffer
	for _, l := range markdownLimits {
		if b = markdown(r, l); b.Len() < maxMarkdown {
			break
		}
	}
	_, err := b.WriteTo(w)
	return err
}

// markdown writes the report within l. It gives up part way once the report is
// already too long, and the caller tries again with less.
func markdown(r finding.Result, l limits) *bytes.Buffer {
	b := &bytes.Buffer{}
	short := func(s string) string { return md(s, min(l.field, maxShortField)) }
	where := func(f finding.Finding) string { return fmt.Sprintf("%s:%d", short(f.Path), f.Line) }
	field := func(label, s string) {
		if s = md(s, l.field); s != "" {
			fmt.Fprintf(b, "**%s:** %s\n\n", label, s)
		}
	}
	more := func(total, shown int, what string) {
		if total > shown {
			fmt.Fprintf(b, "\n%d more %s not shown.\n", total-shown, what)
		}
	}

	g, scored := grade(r)
	if scored {
		g = fmt.Sprintf("%s (%d/100)", short(g), r.Score)
	}
	fmt.Fprintf(b, "# Assay: grade %s, %s\n\n", g, verdict(r.Pass))
	field("Why", r.Why)

	fs := r.Findings[:min(len(r.Findings), maxMarkdownFindings)]
	if len(fs) > 0 {
		b.WriteString("| Severity | Rule | Title | Where |\n| --- | --- | --- | --- |\n")
		for _, f := range fs {
			fmt.Fprintf(b, "| %s | %s | %s | %s |\n", f.Severity, short(f.RuleID), short(f.Title), where(f))
		}
		more(len(r.Findings), len(fs), "findings are")
		b.WriteString("\n")
	}
	for _, f := range fs {
		if b.Len() >= maxMarkdown {
			return b
		}
		fmt.Fprintf(b, "<details>\n<summary>%s: %s (%s)</summary>\n\n", f.Severity, short(first(f.Title, f.RuleID)), where(f))
		field("Problem", f.Message)
		b.WriteString(fence(f.Snippet, l.field))
		if len(f.Trace) > 0 {
			b.WriteString("**Trace:**\n\n")
			steps := f.Trace[:min(len(f.Trace), l.steps)]
			for i, s := range steps {
				fmt.Fprintf(b, "%d. %s: %s\n", i+1, md(at(s), l.field), md(s.Note, l.field))
			}
			more(len(f.Trace), len(steps), "steps are")
			b.WriteString("\n")
		}
		field("Fix", f.Fix)
		if x := f.Repair; x != nil {
			fmt.Fprintf(b, "**Repair, graded again on a copy:** in %s, it %s.\n\n", short(x.File), md(x.Did, l.field))
			if len(x.Diff) <= l.field {
				var lines []string
				for _, s := range strings.Split(patch(x.Diff), "\n") {
					if s != "" {
						lines = append(lines, s[:1]+code(s[1:]))
					}
				}
				b.WriteString(fenced("diff", strings.Join(lines, "\n")))
			}
			field("For you to check", x.Then)
		}
		b.WriteString("</details>\n\n")
	}
	if n := min(len(r.Fixed), l.items); n > 0 {
		fmt.Fprintf(b, "## Repaired by this push (%d)\n\n", len(r.Fixed))
		for _, f := range sorted(r.Fixed)[:n] {
			fmt.Fprintf(b, "- %s, %s, %s, %s%s\n", f.Severity, short(f.RuleID), short(f.Title), where(f), still(f))
		}
		more(len(r.Fixed), n, "repaired problems are")
		b.WriteString("\n")
	}

	if n := min(len(r.Ignored), l.items); n > 0 {
		fmt.Fprintf(b, "## Ignored (%d)\n\n", len(r.Ignored))
		for _, ig := range r.Ignored[:n] {
			if b.Len() >= maxMarkdown {
				return b
			}
			f := ig.Finding
			fmt.Fprintf(b, "- %s, %s, %s, %s: %s\n", f.Severity, short(f.RuleID), short(f.Title), where(f), md(ig.Reason, l.field))
		}
		more(len(r.Ignored), n, "ignored findings are")
		b.WriteString("\n")
	}
	if n := min(len(r.Skipped), l.items); n > 0 {
		fmt.Fprintf(b, "## Skipped, not checked (%d)\n\n", len(r.Skipped))
		for _, s := range r.Skipped[:n] {
			fmt.Fprintf(b, "- %s: %s\n", short(s.Path), md(s.Reason, l.field))
		}
		more(len(r.Skipped), n, "skipped files are")
		b.WriteString("\n")
	}
	if n := min(len(r.Notes), l.items); n > 0 {
		fmt.Fprintf(b, "## Notes (%d)\n\n", len(r.Notes))
		for _, note := range r.Notes[:n] {
			fmt.Fprintf(b, "- %s\n", md(note, l.field))
		}
		more(len(r.Notes), n, "notes are")
	}
	return b
}

// patch is a diff without its first two lines, which name the file.
func patch(diff string) string {
	l := strings.SplitN(strings.TrimSuffix(diff, "\n"), "\n", 3)
	return l[len(l)-1]
}

// md makes s safe in Markdown prose, a table cell or a <summary>, in about
// limit bytes. It works on whole characters, so an escape is never cut in half.
func md(s string, limit int) string {
	s = head(s, limit)
	var b strings.Builder
	for i, c := range s {
		t := mdChar(s, i, c)
		if b.Len()+len(t) > limit {
			b.WriteString("…")
			break
		}
		b.WriteString(t)
	}
	return b.String()
}

// head is clean for a field that will be cut to limit, so that a huge one is not
// read to the end. It leaves plenty of room for characters that clean drops.
func head(s string, limit int) string { return clean(cut(s, 16*limit)) }

// zwsp is a zero-width space. GitHub looks for mentions and issue numbers in
// the finished page, after entities are decoded, so an entity alone does not
// stop them: something has to stand between "@" and the name.
const zwsp = "&#8203;"

// mdChar escapes the character c at s[i]. Entities are used and not backslashes
// because an entity can never be part of Markdown's own syntax.
func mdChar(s string, i int, c rune) string {
	before, after := s[:i], s[i+utf8.RuneLen(c):]
	digitNext := after != "" && isDigit(after[0])
	switch c {
	case '&', '<', '>', '|', '`', '[', ']', '*', '_', '!', '\\', '~', '$':
		return entity(c)
	case '@':
		return entity(c) + zwsp
	case '#': // a heading, or a link to an issue
		if digitNext {
			return entity(c) + zwsp
		}
		return entity(c)
	case ':': // GitHub turns a bare https://... into a link
		if strings.HasPrefix(after, "//") {
			return entity(c) + zwsp
		}
	case '.', ')':
		if c == '.' && foldSuffix(before, "www") { // and a bare www.
			return entity(c) + zwsp
		}
		if before != "" && len(before) < 10 && strings.Trim(before, "0123456789") == "" { // "1." starts a list
			return entity(c)
		}
	case '-', '+', '=': // a list, a rule or an underlined heading
		if i == 0 {
			return entity(c)
		}
		if c == '-' && digitNext && foldSuffix(before, "gh") { // GH-12 is a link to an issue
			return entity(c) + zwsp
		}
	}
	return string(c)
}

func entity(c rune) string { return "&#" + strconv.Itoa(int(c)) + ";" }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func foldSuffix(s, suffix string) bool {
	return len(s) >= len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix)
}

// fence puts code in a block whose fence is longer than any run of backticks in it.
func fence(code string, limit int) string {
	return fenced("", cut(head(code, limit), limit))
}

// fenced puts a fence around text that is clean already.
func fenced(lang, text string) string {
	if text == "" {
		return ""
	}
	longest, run := 0, 0
	for _, c := range text {
		if c != '`' {
			run = 0
			continue
		}
		run++
		longest = max(longest, run)
	}
	ticks := strings.Repeat("`", max(3, longest+1))
	return ticks + lang + "\n" + text + "\n" + ticks + "\n\n"
}
