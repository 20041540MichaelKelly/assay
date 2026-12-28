package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"math/rand"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

var writers = map[string]func(io.Writer, finding.Result) error{
	"terminal":       func(w io.Writer, r finding.Result) error { return Terminal(w, r, false) },
	"terminal-color": func(w io.Writer, r finding.Result) error { return Terminal(w, r, true) },
	"json":           JSON,
	"sarif":          SARIF,
	"markdown":       Markdown,
	"annotations":    Annotations,
}

func render(t *testing.T, name string, r finding.Result) string {
	t.Helper()
	var b bytes.Buffer
	if err := writers[name](&b, r); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return b.String()
}

func sample() finding.Result {
	return finding.Result{
		Tool: "assay", Version: "0.1.0", Scope: "push 1a2b3c4..5d6e7f8", Grade: "D", Score: 41, Why: "One critical finding.",
		Files: 3, Lines: 120,
		Findings: []finding.Finding{
			{RuleID: "js/xss", Title: "HTML built from input", Message: "Input reaches the page.", Fix: "Use textContent.", Severity: finding.Medium,
				CWE: "CWE-79", Path: "web/page.ts", Line: 9, Column: 3, Snippet: "el.innerHTML = q", Fingerprint: "f1"},
			{RuleID: "js/sqli", Title: "SQL built from input", Message: "Input reaches a query.", Fix: "Use parameters.", Severity: finding.Critical,
				CWE: "CWE-89", Path: "src/db.ts", Line: 12, Column: 5, Snippet: "db.query(`x${id}`)", Fingerprint: "f2",
				Trace: []finding.Step{{Line: 3, Note: "id comes from the request"}, {Line: 12, Note: "id reaches the query"}}},
		},
		Ignored: []finding.Ignored{
			{Finding: finding.Finding{RuleID: "go/exec", Title: "Command from input", Message: "m", Fix: "f", Severity: finding.High, CWE: "CWE-78", Path: "run.go", Line: 4, Column: 1, Fingerprint: "f3"}, Reason: "only run by hand", Source: "comment"},
			{Finding: finding.Finding{RuleID: "js/xss", Title: "HTML built from input", Severity: finding.High, CWE: "CWE-79", Path: "old.ts", Line: 1, Column: 1, Fingerprint: "f4"}, Reason: "known", Source: "baseline"},
		},
		Skipped: []finding.Skipped{{Path: "dist/app.js", Reason: "too big"}},
		Notes:   []string{"the old settings were used"},
	}
}

// payloads are things an attacker might put in any field.
var payloads = []string{
	"\n::error::owned", "\r\n  ::stop-commands::x", "::set-output name=a::b", "##[error]owned", "\n##[group]x", "a ##[add-path]/tmp b", "#\x00#[add-path]/tmp",
	"\x1b[31mred\x1b]0;title\x07", "\u009b31m\u0085::x::", "\x9b31m\xff\xfe", "a\u202eb\u2066c\u2069\u200f", "\u2028::x::y\u2029::x::y", "\u00a0::x::y", "\x00\x7f\b\v\f\t",
	"a | b | c |", `\| \` + "`", "```\n</details>\n# owned\n```", "``` ```` `````", "</summary></details><script>alert(1)</script>", "<!-- ", "<img src=x onerror=y>",
	"[click](https://evil.example)", "![x](//evil.example/x.png)", "https://evil.example", "WWW.evil.example", "@everyone hello", "a@b.example", "x #12 GH-34",
	"# heading", "1. item", "- item", "---", "===", "+ x", "> quote", "***bold*** __b__", "~~~", "&lt;b&gt; &#64;x", "$a$", "%0A::error::x", "a,line=1,title=x::y", "é日本🙂",
}

// everywhere puts s in every string field, and keeps the number of entries fixed.
func everywhere(s string) finding.Result {
	f := finding.Finding{RuleID: s, Title: s, Message: s, Fix: s, Severity: finding.High, CWE: s, OWASP: s, Path: s, Line: 7, Column: 2, Snippet: s,
		Trace: []finding.Step{{Line: 1, Note: s}, {Line: 7, Note: s}}, Fingerprint: s, Commit: s}
	return finding.Result{Tool: s, Version: s, Scope: s, Grade: "F", Score: 3, Why: s, Findings: []finding.Finding{f, f},
		Ignored: []finding.Ignored{{Finding: f, Reason: s, Source: s}}, Skipped: []finding.Skipped{{Path: s, Reason: s}}, Notes: []string{s}}
}

func hostile() []finding.Result {
	rs := []finding.Result{everywhere(strings.Join(payloads, "")), everywhere(strings.Join(payloads, "\n"))}
	for _, p := range payloads {
		rs = append(rs, everywhere(p), everywhere("x"+p+"x"))
	}
	rng := rand.New(rand.NewSource(1))
	for range 500 {
		var s string
		for range 1 + rng.Intn(6) {
			p := payloads[rng.Intn(len(payloads))]
			i := rng.Intn(len(p))
			s += p[i : i+1+rng.Intn(len(p)-i)]
		}
		rs = append(rs, everywhere(s))
	}
	return rs
}

func isBad(c rune) bool {
	return c < 0x20 && c != '\n' || c >= 0x7F && c <= 0x9F || c >= 0x202A && c <= 0x202E || c >= 0x2066 && c <= 0x2069
}

func TestAllWriters(t *testing.T) {
	for name, write := range writers {
		t.Run(name, func(t *testing.T) {
			r := sample()
			a := render(t, name, r)
			if !reflect.DeepEqual(r, sample()) {
				t.Error("the input was changed")
			}
			for range 5 {
				if render(t, name, sample()) != a {
					t.Fatal("output differs between runs")
				}
			}
			if strings.Index(a, "Input reaches a query") > strings.Index(a, "Input reaches the page") {
				t.Error("worst finding is not first")
			}
			if err := write(failing{}, r); !errors.Is(err, errFull) {
				t.Errorf("writer's error not returned: %v", err)
			}
			render(t, name, finding.Result{})
			for _, r := range hostile() {
				out := render(t, name, r)
				if !utf8.ValidString(out) {
					t.Fatalf("not UTF-8: %q", out)
				}
				if name == "terminal-color" {
					out = regexp.MustCompile("\x1b\\[[0-9;]+m").ReplaceAllString(out, "")
				}
				if i := strings.IndexFunc(out, isBad); i >= 0 {
					t.Fatalf("control character in output: %q", out[i:min(len(out), i+20)])
				}
			}
		})
	}
}

var errFull = errors.New("full")

type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, errFull }

func TestTerminal(t *testing.T) {
	out := render(t, "terminal", sample())
	lines := strings.Split(out, "\n")
	for _, want := range []string{"grade D", "41/100", "FAIL"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("first line %q has no %q", lines[0], want)
		}
	}
	at := 0
	for _, want := range []string{"One critical finding.", "critical", "js/sqli", "SQL built from input", "src/db.ts:12", "db.query(`x${id}`)", "Input reaches a query.", "Use parameters.",
		"line 3: id comes", "line 12: id reaches", "medium", "web/page.ts:9", "Ignored (2)", "run.go:4", "only run by hand", "Skipped", "dist/app.js: too big", "Notes", "the old settings were used"} {
		i := strings.Index(out[at:], want)
		if i < 0 {
			t.Fatalf("%q is missing or out of order in:\n%s", want, out)
		}
		at += i
	}
	color := render(t, "terminal-color", sample())
	if !strings.Contains(color, "\x1b[") || regexp.MustCompile("\x1b\\[[0-9;]+m").ReplaceAllString(color, "") != out {
		t.Error("color must add escapes and nothing else")
	}

	out = render(t, "terminal", finding.Result{Grade: "-", Pass: true, Score: 100})
	if !strings.Contains(out, "PASS") || strings.Contains(out, "100") {
		t.Errorf("grade - must show no score: %q", out)
	}
	for _, s := range []string{"Ignored", "Skipped", "Notes", "Why"} {
		if strings.Contains(out, s) {
			t.Errorf("empty section %s is shown", s)
		}
	}
}

func TestTerminalHostile(t *testing.T) {
	want := strings.Count(render(t, "terminal", everywhere("x")), "\n")
	for _, r := range hostile() {
		for _, name := range []string{"terminal", "terminal-color"} {
			out := render(t, name, r)
			if n := strings.Count(out, "\n"); n > want {
				t.Fatalf("input made %d lines, want at most %d:\n%s", n, want, out)
			}
			for _, l := range strings.FieldsFunc(out, func(c rune) bool { return c == '\n' || c == 0x2028 || c == 0x2029 }) {
				if l = strings.TrimSpace(l); strings.HasPrefix(l, "::") || strings.Contains(l, "##[") {
					t.Fatalf("workflow command: %q", l)
				}
			}
		}
	}
}

func TestJSON(t *testing.T) {
	round := func(r finding.Result) {
		t.Helper()
		var got finding.Result
		out := render(t, "json", r)
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		finding.Sort(r.Findings)
		if !reflect.DeepEqual(got, r) {
			t.Errorf("changed on the way:\n%+v\n%+v", got, r)
		}
		if !strings.HasSuffix(out, "}\n") || !strings.HasPrefix(out, "{\n  \"tool\"") {
			t.Errorf("bad layout: %q", out)
		}
	}
	round(sample())
	for _, p := range payloads {
		if utf8.ValidString(p) { // JSON cannot hold anything else
			round(everywhere(p))
		}
	}
	out := render(t, "json", finding.Result{})
	if strings.Contains(out, "null") || strings.Count(out, "[]") != 4 {
		t.Errorf("empty lists must be []: %s", out)
	}
	if out := render(t, "json", everywhere("<a> & b")); !strings.Contains(out, `"<a> & b"`) {
		t.Errorf("HTML characters were escaped: %s", out)
	}
}

func decodeSARIF(t *testing.T, r finding.Result) sarifRun {
	t.Helper()
	var log sarifLog
	if err := json.Unmarshal([]byte(render(t, "sarif", r)), &log); err != nil {
		t.Fatal(err)
	}
	if log.Schema != "https://json.schemastore.org/sarif-2.1.0.json" || log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("bad envelope: %+v", log)
	}
	return log.Runs[0]
}

func TestSARIF(t *testing.T) {
	run := decodeSARIF(t, sample())
	d := run.Tool.Driver
	if d.Name != "Assay" || d.Version != "0.1.0" || len(d.Rules) != 3 || len(run.Results) != 4 {
		t.Fatalf("bad run: %+v", run)
	}
	for i, want := range []struct{ id, sev, tag, help string }{
		{"go/exec", "8.0", "external/cwe/cwe-78", "f"},
		{"js/sqli", "9.5", "external/cwe/cwe-89", "Use parameters."},
		{"js/xss", "8.0", "external/cwe/cwe-79", "HTML built from input"}, // the ignored finding is worse, and has no fix
	} {
		r := d.Rules[i]
		if r.ID != want.id || r.Properties.SecuritySeverity != want.sev || r.Help.Text != want.help || !slices.Equal(r.Properties.Tags, []string{"security", want.tag}) ||
			r.Name == "" || r.ShortDescription.Text == "" || r.FullDescription.Text == "" {
			t.Errorf("rule %d: %+v", i, r)
		}
	}
	levels := []string{"error", "warning", "error", "error"}
	for i, res := range run.Results {
		if d.Rules[res.RuleIndex].ID != res.RuleID || res.Level != levels[i] || res.Message.Text == "" || len(res.Locations) != 1 || res.PartialFingerprints["assay/v1"] == "" {
			t.Errorf("result %d: %+v", i, res)
		}
	}
	first := run.Results[0]
	if loc := first.Locations[0].PhysicalLocation; loc.ArtifactLocation.URI != "src/db.ts" || loc.Region != (sarifRegion{12, 5}) {
		t.Errorf("location: %+v", loc)
	}
	steps := first.CodeFlows[0].ThreadFlows[0].Locations
	if len(steps) != 2 || steps[0].Location.PhysicalLocation.Region.StartLine != 3 || steps[0].Location.Message.Text != "id comes from the request" {
		t.Errorf("trace: %+v", steps)
	}
	if run.Results[1].CodeFlows != nil || run.Results[1].Suppressions != nil {
		t.Error("a plain finding has a trace or a suppression")
	}
	if !slices.Equal(run.Results[2].Suppressions, []sarifSuppression{{"inSource", "only run by hand"}}) ||
		!slices.Equal(run.Results[3].Suppressions, []sarifSuppression{{"external", "known"}}) {
		t.Error("bad suppressions")
	}

	out := render(t, "sarif", finding.Result{})
	if strings.Contains(out, "null") || !strings.Contains(out, `"results": []`) || !strings.Contains(out, `"rules": []`) {
		t.Errorf("empty lists must be []: %s", out)
	}
	run = decodeSARIF(t, finding.Result{Findings: []finding.Finding{{Line: -4, Trace: []finding.Step{{}}}}})
	if run.Results[0].Locations[0].PhysicalLocation.Region != (sarifRegion{1, 1}) || run.Results[0].CodeFlows[0].ThreadFlows[0].Locations[0].Location.PhysicalLocation.Region.StartLine != 1 {
		t.Error("line or column below 1")
	}
}

func TestURI(t *testing.T) {
	for in, want := range map[string]string{
		"a b/c#d?e%f.ts": "a%20b/c%23d%3Fe%25f.ts", "/etc/x": "etc/x", "//evil.example/x": "evil.example/x",
		"javascript:x": "javascript%3Ax", "é": "%C3%A9", "\xff\n": "%FF%0A", "app/[id]/page.tsx": "app/%5Bid%5D/page.tsx",
	} {
		if got := relativeURI(in); got != want {
			t.Errorf("relativeURI(%q) = %q, want %q", in, got, want)
		}
	}
	for _, p := range payloads {
		u, err := url.Parse(relativeURI(p))
		if err != nil || u.IsAbs() || u.Host != "" || u.RawQuery != "" || u.Fragment != "" || u.Path != strings.TrimLeft(p, "/") {
			t.Errorf("%q does not survive: %+v %v", p, u, err)
		}
	}
}

func TestMarkdown(t *testing.T) {
	out := render(t, "markdown", sample())
	at := 0
	for _, want := range []string{"# Assay: grade D (41/100), FAIL\n", "One critical finding.", "| critical | js/sqli | SQL built from input | src/db.ts:12 |\n| medium | js/xss |",
		"<details>\n<summary>", "Input reaches a query.", "```\ndb.query(`x${id}`)\n```\n", "1. line 3: id comes from the request", "Use parameters.", "</details>",
		"## Ignored (2)", "run.go:4: only run by hand", "## Skipped", "dist/app.js: too big", "## Notes", "the old settings were used"} {
		i := strings.Index(out[at:], want)
		if i < 0 {
			t.Fatalf("%q is missing or out of order in:\n%s", want, out)
		}
		at += i
	}
	if out := render(t, "markdown", finding.Result{Grade: "-", Pass: true, Score: 100}); out != "# Assay: grade -, PASS\n\n" {
		t.Errorf("empty result: %q", out)
	}
}

// outside returns the Markdown with its code blocks removed, and fails if one is left open.
func outside(t *testing.T, out string) string {
	t.Helper()
	var keep []string
	ticks := ""
	for _, l := range strings.Split(out, "\n") {
		switch {
		case ticks == "" && strings.HasPrefix(l, "```"):
			ticks = l
			if strings.Trim(l, "`") != "" {
				t.Fatalf("text after a fence: %q", l)
			}
		case ticks == "":
			keep = append(keep, l)
		case len(l) >= len(ticks) && strings.Trim(l, "`") == "":
			ticks = ""
		case strings.Contains(l, ticks):
			t.Fatalf("a fence of %d is too short for %q", len(ticks), l)
		}
	}
	if ticks != "" {
		t.Fatal("a code fence is left open")
	}
	return strings.Join(keep, "\n")
}

var (
	ourHTML = regexp.MustCompile(`(?m)^(<details>|</details>|<summary>(.*)</summary>)$`)
	ourBold = regexp.MustCompile(`(?m)^\*\*(Why|Problem|Trace|Fix):\*\*`)
	escape  = regexp.MustCompile(`&(#[0-9]+|amp);`)
	block   = regexp.MustCompile(`^\s*([-+=>~#]|[0-9]+[.)])`)
)

func TestMarkdownHostile(t *testing.T) {
	for _, r := range hostile() {
		out := outside(t, render(t, "markdown", r))
		if strings.Count(out, "<details>") != 2 || strings.Count(out, "</details>") != 2 {
			t.Fatalf("details do not balance:\n%s", out)
		}
		rows := 0
		text := ourBold.ReplaceAllString(ourHTML.ReplaceAllString(out, "$2"), "")
		for i, l := range strings.Split(text, "\n") {
			if strings.HasPrefix(l, "| ") {
				rows++
				if strings.Count(l, "|") != 5 {
					t.Fatalf("a table cell was split: %q", l)
				}
				l = strings.ReplaceAll(l, "|", "")
			}
			if i > 0 && strings.HasPrefix(l, "#") && !regexp.MustCompile(`^## (Ignored|Skipped, not checked|Notes) \(\d+\)$`).MatchString(l) {
				t.Fatalf("a heading: %q", l)
			}
			if item, ok := strings.CutPrefix(l, "- "); ok && block.MatchString(item) {
				t.Fatalf("a block inside a list item: %q", l)
			}
			bare := escape.ReplaceAllString(l, "")
			if strings.ContainsAny(bare, "|`<>[]*_@!\\~$&") {
				t.Fatalf("live Markdown in %q", l)
			}
			// What GitHub sees once entities are decoded.
			seen := html.UnescapeString(l)
			if m := regexp.MustCompile(`(?i)@\w|#\d|\bgh-\d|://|www\.\w`).FindString(seen); m != "" {
				t.Fatalf("%q would become a link or a mention in %q", m, l)
			}
		}
		if rows != 4 {
			t.Fatalf("%d table rows, want 4:\n%s", rows, out)
		}
	}
}

func TestMarkdownLimits(t *testing.T) {
	r := sample()
	r.Findings = nil
	for i := range 63 {
		r.Findings = append(r.Findings, finding.Finding{RuleID: "r", Title: "t", Path: "p", Line: i + 1})
	}
	out := render(t, "markdown", r)
	if strings.Count(out, "<details>") != 50 || !strings.Contains(out, "13 more findings are not shown") {
		t.Errorf("want 50 findings and a count of the rest:\n%s", out)
	}

	for _, s := range []string{"@", "`", "x", "🙂", "#1", "www.", "</details>", "\x00", "|`"} {
		for _, n := range []int{100, 1000, 100_000} {
			big := everywhere(strings.Repeat(s, n))
			big.Grade = strings.Repeat(s, n)
			f := big.Findings[0]
			f.Severity, f.Line = finding.Critical, -1<<62
			for range 60 {
				f.Trace = append(f.Trace, finding.Step{Line: -1 << 62, Note: f.Title})
			}
			for range 700 {
				big.Findings = append(big.Findings, f)
				big.Ignored = append(big.Ignored, finding.Ignored{Finding: f, Reason: f.Title})
				big.Skipped = append(big.Skipped, big.Skipped[0])
				big.Notes = append(big.Notes, big.Notes[0])
			}
			out := render(t, "markdown", big)
			if len(out) >= 200_000 {
				t.Errorf("%d bytes for %d x %q", len(out), n, s)
			}
			if !utf8.ValidString(out) {
				t.Errorf("a character was cut in half for %q", s)
			}
			text := outside(t, out)
			if strings.Count(text, "<details>") != 50 || strings.Count(text, "</details>") != 50 || strings.Contains(escape.ReplaceAllString(text, ""), "&") {
				t.Errorf("something is cut off for %q", s)
			}
		}
	}
}

func TestAnnotations(t *testing.T) {
	want := "::error file=src/db.ts,line=12,col=5,title=SQL built from input::Input reaches a query.\n" +
		"::warning file=web/page.ts,line=9,col=3,title=HTML built from input::Input reaches the page.\n"
	if got := render(t, "annotations", sample()); got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
	r := finding.Result{Findings: []finding.Finding{{Severity: finding.Low, Path: "a:b,c%\r\n.go", Line: 1, Column: 1, Title: "t,:\n%", Message: "a:b,c 100%\r\n::error::x"}}}
	if got, want := render(t, "annotations", r), "::notice file=a%3Ab%2Cc%25%0D%0A.go,line=1,col=1,title=t%2C%3A%0A%25::a:b,c 100%25%0D%0A::error::x\n"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	for _, r := range hostile() {
		for range 20 {
			r.Findings = append(r.Findings, r.Findings[0])
		}
		out := render(t, "annotations", r)
		if n := strings.Count(out, "\n"); n != 10 || strings.Contains(out, "\r") {
			t.Fatalf("%d lines, want 10: %q", n, out)
		}
		for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			if !regexp.MustCompile(`^::error file=[^:,]*,line=7,col=2,title=[^:,]*::`).MatchString(l) {
				t.Fatalf("bad command: %q", l)
			}
		}
	}
}

func ExampleTerminal() {
	r := sample()
	r.Findings, r.Ignored = r.Findings[1:], nil
	var b bytes.Buffer
	if err := Terminal(&b, r, false); err != nil {
		panic(err)
	}
	fmt.Print(b.String())
	// Output:
	// Assay  grade D  41/100  FAIL
	// Why: One critical finding.
	//
	// critical  js/sqli  SQL built from input
	//   at src/db.ts:12
	//   code: db.query(`x${id}`)
	//   problem: Input reaches a query.
	//   fix: Use parameters.
	//   trace:
	//     line 3: id comes from the request
	//     line 12: id reaches the query
	//
	// Skipped, not checked (1)
	//   - dist/app.js: too big
	//
	// Notes (1)
	//   - the old settings were used
}
