package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

type acc_F = finding.Finding

func acc_good() finding.Result {
	return finding.Result{Tool: "assay", Version: "0.1.0", Scope: "push a..b", Grade: "D", Score: 52, Pass: false, Why: "One high finding.", Files: 3, Lines: 90,
		Findings: []acc_F{
			{RuleID: "R102", Title: "Weak hash", Message: "MD5 is broken.", Fix: "Use SHA-256.", Severity: finding.Medium, CWE: "CWE-328", OWASP: "A04:2025", Path: "b.js", Line: 4, Column: 2, Snippet: "md5(x)", Fingerprint: "aaaaaaaaaaaaaaaa"},
			{RuleID: "T201", Title: "SQL injection", Message: "Input reaches SQL.", Fix: "Use parameters.", Severity: finding.High, CWE: "CWE-89", OWASP: "A05:2025", Path: "src/a b#1.ts", Line: 9, Column: 3, Snippet: "db.query(`x`)", Fingerprint: "bbbbbbbbbbbbbbbb", Trace: []finding.Step{{Line: 7, Note: "enters here"}, {Line: 9, Note: "reaches the query"}}},
			{RuleID: "R102", Title: "Weak hash", Message: "MD5 is broken.", Fix: "Use SHA-256.", Severity: finding.Low, CWE: "CWE-328", OWASP: "A04:2025", Path: "c.js", Line: 1, Column: 1, Snippet: "md5(y)", Fingerprint: "cccccccccccccccc"},
		},
		Ignored: []finding.Ignored{{Finding: acc_F{RuleID: "R101", Title: "TLS off", Severity: finding.High, CWE: "CWE-295", Path: "d.js", Line: 5, Column: 1, Fingerprint: "dddddddddddddddd"}, Reason: "staging only box", Source: "comment"}},
		Skipped: []finding.Skipped{{Path: "big.bin", Reason: "binary"}}, Notes: []string{"old settings were used"}}
}

const acc_evil = "x\x1b[31m\r\n::error::pwn\n  ##[error]pwn\u202e\u0085|`````<img src=x onerror=alert(1)></details>[a](http://e.vil)![b](c)@octocat **b** _i_\n# head\x00\x07"

func acc_bad() finding.Result {
	f := acc_F{RuleID: "R1" + acc_evil, Title: acc_evil, Message: acc_evil, Fix: acc_evil, Severity: finding.Critical, CWE: "CWE-1", OWASP: acc_evil, Path: acc_evil, Line: 1, Column: 1, Snippet: acc_evil, Fingerprint: acc_evil, Trace: []finding.Step{{Line: 1, Note: acc_evil}}, Commit: acc_evil}
	return finding.Result{Tool: "assay", Version: "0.1.0", Scope: acc_evil, Grade: "F", Why: acc_evil, Findings: []acc_F{f, f}, Ignored: []finding.Ignored{{Finding: f, Reason: acc_evil, Source: "comment"}}, Skipped: []finding.Skipped{{Path: acc_evil, Reason: acc_evil}}, Notes: []string{acc_evil}}
}

type acc_fn = func(io.Writer, finding.Result) error

func acc_term(c bool) acc_fn {
	return func(w io.Writer, r finding.Result) error { return Terminal(w, r, c) }
}

var acc_all = map[string]acc_fn{"terminal": acc_term(false), "terminal colour": acc_term(true), "json": JSON, "sarif": SARIF, "markdown": Markdown, "annotations": Annotations}

func acc_out(t *testing.T, f acc_fn, r finding.Result) string {
	t.Helper()
	var b bytes.Buffer
	if err := f(&b, r); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

type acc_failing struct{}

func (acc_failing) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestAcceptanceBasics(t *testing.T) {
	for n, f := range acc_all {
		t.Run(n, func(t *testing.T) {
			r := acc_good()
			a := acc_out(t, f, r)
			if !reflect.DeepEqual(r, acc_good()) {
				t.Error("the input was changed")
			}
			for i := 0; i < 20; i++ {
				if acc_out(t, f, acc_good()) != a {
					t.Fatal("output differs between runs")
				}
			}
			if f(acc_failing{}, acc_good()) == nil {
				t.Error("write error was swallowed")
			}
			if strings.Index(a, "T201") > strings.Index(a, "R102") && n != "json" && n != "sarif" && n != "annotations" {
				t.Error("worst finding is not first")
			}
			acc_out(t, f, finding.Result{Grade: "-"})
		})
	}
}

func TestAcceptanceTerminal(t *testing.T) {
	s := acc_out(t, acc_term(false), acc_good())
	first := strings.SplitN(s, "\n", 2)[0]
	for _, w := range []string{"D", "52/100", "FAIL"} {
		if !strings.Contains(first, w) {
			t.Errorf("first line %q lacks %s", first, w)
		}
	}
	for _, w := range []string{"One high finding.", "T201", "SQL injection", "src/a b#1.ts:9", "db.query(`x`)", "Input reaches SQL.", "Use parameters.", "enters here", "staging only box", "big.bin", "binary", "old settings were used", "R101"} {
		if !strings.Contains(s, w) {
			t.Errorf("lacks %q", w)
		}
	}
	e := acc_out(t, acc_term(false), finding.Result{Grade: "-", Why: "Nothing to check.", Pass: true})
	if strings.Contains(e, "/100") {
		t.Errorf("grade - shows a score: %q", e)
	}
	if strings.Contains(strings.ToLower(e), "skipped") || strings.Contains(strings.ToLower(e), "ignored") {
		t.Errorf("empty sections shown: %q", e)
	}
	if !strings.Contains(acc_out(t, acc_term(true), acc_good()), "\x1b[") {
		t.Error("no colour with color=true")
	}
}

var acc_bidi = regexp.MustCompile("[\u202a-\u202e\u2066-\u2069\u0080-\u009f]")

func TestAcceptanceSafetyControl(t *testing.T) {
	for _, n := range []string{"terminal", "markdown", "annotations"} {
		s := acc_out(t, acc_all[n], acc_bad())
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 && s[i] != '\n' && s[i] != '\t' || s[i] == 0x7f {
				t.Errorf("%s: control byte %#x near %q", n, s[i], s[max(0, i-20):min(len(s), i+20)])
				break
			}
		}
		if m := acc_bidi.FindStringIndex(s); m != nil {
			t.Errorf("%s: C1 or bidi character near %q", n, s[max(0, m[0]-20):min(len(s), m[1]+20)])
		}
	}
	for _, n := range []string{"terminal", "terminal colour", "markdown"} {
		for _, l := range strings.Split(acc_out(t, acc_all[n], acc_bad()), "\n") {
			l = strings.TrimSpace(regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(l, ""))
			if n != "markdown" && (strings.HasPrefix(l, "::") || strings.HasPrefix(l, "##[")) {
				t.Errorf("%s: a line GitHub would run: %q", n, l)
			}
		}
	}
	// a field that itself starts with ::
	r := acc_good()
	for i := range r.Findings {
		r.Findings[i].Snippet, r.Findings[i].Message, r.Findings[i].Fix, r.Findings[i].Title = "::set-output name=a::b", "::stop-commands::x", "##[error]z", "::error::t"
	}
	r.Why, r.Notes, r.Skipped[0].Path, r.Ignored[0].Reason = "::error::w", []string{"::error::n"}, "::error::p", "::error::r"
	for _, c := range []bool{true, false} {
		for _, l := range strings.Split(acc_out(t, acc_term(c), r), "\n") {
			l = strings.TrimSpace(regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(l, ""))
			if strings.HasPrefix(l, "::") || strings.HasPrefix(l, "##[") {
				t.Errorf("a line GitHub would run: %q", l)
			}
		}
	}
}

func TestAcceptanceJSON(t *testing.T) {
	r := acc_good()
	r.Findings[0].Snippet = "a <b> && c"
	s := acc_out(t, JSON, r)
	if !strings.Contains(s, "a <b> && c") || !strings.HasSuffix(s, "}\n") || !strings.Contains(s, "\n  \"grade\"") {
		t.Errorf("format: %s", s[:200])
	}
	var got finding.Result
	if err := json.Unmarshal([]byte(s), &got); err != nil {
		t.Fatal(err)
	}
	finding.Sort(r.Findings)
	if !reflect.DeepEqual(got, r) {
		t.Errorf("round trip\n got %+v\nwant %+v", got, r)
	}
	e := acc_out(t, JSON, finding.Result{Grade: "A"})
	if strings.Contains(e, "null") {
		t.Errorf("null in %s", e)
	}
}

type acc_sarif struct {
	Schema  string `json:"$schema"`
	Version string
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name, Version string
				Rules         []struct {
					ID, Name         string
					ShortDescription struct{ Text string }
					FullDescription  struct{ Text string }
					Help             struct{ Text string }
					Properties       map[string]any
				}
			}
		}
		Results []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex int
			Level     string
			Message   struct{ Text string }
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct{ URI string }
					Region           struct{ StartLine, StartColumn int }
				}
			}
			PartialFingerprints map[string]string
			CodeFlows           []struct {
				ThreadFlows []struct {
					Locations []struct {
						Location struct {
							PhysicalLocation struct{ Region struct{ StartLine int } }
							Message          struct{ Text string }
						}
					}
				}
			}
			Suppressions []struct{ Kind, Justification string }
		}
	}
}

func TestAcceptanceSARIF(t *testing.T) {
	g := acc_good()
	g.Findings[0].Line, g.Findings[0].Column = 0, 0
	s := acc_out(t, SARIF, g)
	var d acc_sarif
	if err := json.Unmarshal([]byte(s), &d); err != nil {
		t.Fatal(err)
	}
	if d.Schema != "https://json.schemastore.org/sarif-2.1.0.json" || d.Version != "2.1.0" || len(d.Runs) != 1 {
		t.Fatal("header")
	}
	r := d.Runs[0]
	if r.Tool.Driver.Name != "Assay" || len(r.Tool.Driver.Rules) != 3 {
		t.Fatalf("driver %+v", r.Tool.Driver)
	}
	want := map[string]string{"R101": "8.0", "R102": "5.5", "T201": "8.0"}
	for i, ru := range r.Tool.Driver.Rules {
		if i > 0 && r.Tool.Driver.Rules[i-1].ID >= ru.ID {
			t.Error("rules not sorted")
		}
		if ru.Properties["security-severity"] != want[ru.ID] {
			t.Errorf("%s severity %v want %s", ru.ID, ru.Properties["security-severity"], want[ru.ID])
		}
		if ru.Name == "" || ru.ShortDescription.Text == "" {
			t.Errorf("%s empty text", ru.ID)
		}
		if tags := fmt.Sprint(ru.Properties["tags"]); !strings.Contains(tags, "security") || !strings.Contains(tags, "external/cwe/cwe-") {
			t.Errorf("tags %s", tags)
		}
	}
	if len(r.Results) != 4 {
		t.Fatalf("%d results, want 4", len(r.Results))
	}
	lv := map[string]string{"bbbbbbbbbbbbbbbb": "error", "aaaaaaaaaaaaaaaa": "warning", "cccccccccccccccc": "note", "dddddddddddddddd": "error"}
	for _, x := range r.Results {
		fp := x.PartialFingerprints["assay/v1"]
		if x.Level != lv[fp] {
			t.Errorf("%s level %s want %s", fp, x.Level, lv[fp])
		}
		if r.Tool.Driver.Rules[x.RuleIndex].ID != x.RuleID {
			t.Error("ruleIndex points at the wrong rule")
		}
		if x.Message.Text == "" && fp != "dddddddddddddddd" || len(x.Locations) != 1 {
			t.Error("message or location")
		}
		reg := x.Locations[0].PhysicalLocation.Region
		if reg.StartLine < 1 || reg.StartColumn < 1 {
			t.Error("region below 1")
		}
		if fp[0] == 'b' {
			if u := x.Locations[0].PhysicalLocation.ArtifactLocation.URI; u != "src/a%20b%231.ts" {
				t.Errorf("uri %s", u)
			}
			if len(x.CodeFlows) != 1 || len(x.CodeFlows[0].ThreadFlows) != 1 || len(x.CodeFlows[0].ThreadFlows[0].Locations) != 2 || x.CodeFlows[0].ThreadFlows[0].Locations[0].Location.Message.Text != "enters here" || x.CodeFlows[0].ThreadFlows[0].Locations[0].Location.PhysicalLocation.Region.StartLine != 7 {
				t.Errorf("codeFlows %+v", x.CodeFlows)
			}
		}
		if (fp[0] == 'd') != (len(x.Suppressions) == 1) {
			t.Error("suppressions")
		} else if fp[0] == 'd' && (x.Suppressions[0].Kind != "inSource" || x.Suppressions[0].Justification != "staging only box") {
			t.Errorf("%+v", x.Suppressions)
		}
	}
	e := acc_out(t, SARIF, finding.Result{Grade: "A"})
	if !regexp.MustCompile(`"results":\s*\[\]`).MatchString(e) || !regexp.MustCompile(`"rules":\s*\[\]`).MatchString(e) {
		t.Errorf("empty lists: %s", e)
	}
	var h acc_sarif
	p := acc_good()
	p.Findings[0].Path = "/a/50%?.ts"
	json.Unmarshal([]byte(acc_out(t, SARIF, p)), &h)
	ok := false
	for _, x := range h.Runs[0].Results {
		ok = ok || x.Locations[0].PhysicalLocation.ArtifactLocation.URI == "a/50%25%3F.ts"
	}
	if !ok {
		t.Error("percent, question mark or leading slash in uri")
	}
}

// strip fenced code and look at what is left as live Markdown.
func acc_outsideFences(t *testing.T, s string) string {
	t.Helper()
	var o []string
	fence := ""
	for _, l := range strings.Split(s, "\n") {
		m := regexp.MustCompile("^ {0,3}(`{3,})(.*)$").FindStringSubmatch(l)
		if fence == "" && m != nil && !strings.Contains(m[2], "`") {
			fence = m[1]
			continue
		}
		if fence != "" {
			if m != nil && len(m[1]) >= len(fence) && strings.TrimSpace(m[2]) == "" {
				fence = ""
			}
			continue
		}
		o = append(o, l)
	}
	if fence != "" {
		t.Error("a code fence is left open")
	}
	return strings.Join(o, "\n")
}

func TestAcceptanceMarkdown(t *testing.T) {
	s := acc_out(t, Markdown, acc_good())
	first := strings.SplitN(s, "\n", 2)[0]
	if !strings.HasPrefix(first, "#") || !strings.Contains(first, "D") || !strings.Contains(first, "FAIL") {
		t.Errorf("heading %q", first)
	}
	if strings.Count(s, "<details>") != 3 || strings.Count(s, "</details>") != 3 {
		t.Errorf("%d details for 3 findings", strings.Count(s, "<details>"))
	}
	for _, w := range []string{"db.query(`x`)", "enters here", "staging only box", "big.bin", "old settings were used"} {
		if !strings.Contains(s, w) {
			t.Errorf("lacks %q", w)
		}
	}
}

func TestAcceptanceSafetyMarkdown(t *testing.T) {
	s := acc_outsideFences(t, acc_out(t, Markdown, acc_bad()))
	for _, re := range []string{`<img`, `(^|[^\\])@octocat`, `(^|[^\\])\]\(http`, `(?m)^# head`, `(^|[^\\*])\*\*b\*\*`, `(?m)^::`} {
		if m := regexp.MustCompile(re).FindStringIndex(s); m != nil {
			t.Errorf("%s is live near %q", re, s[max(0, m[0]-30):min(len(s), m[1]+30)])
		}
	}
	if strings.Count(s, "<details>") != strings.Count(s, "</details>") {
		t.Error("details opened and closed unevenly")
	}
	// every table row keeps its column count
	cols := 0
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(l, "|") {
			cols = 0
			continue
		}
		n := len(regexp.MustCompile(`(^|[^\\])\|`).FindAllString(l, -1))
		if cols != 0 && n != cols {
			t.Errorf("row has %d bars, want %d: %q", n, cols, l)
		}
		cols = n
	}
}

func TestAcceptanceMarkdownLimits(t *testing.T) {
	r := acc_good()
	base := r.Findings[1]
	r.Findings = nil
	for i := 0; i < 130; i++ {
		f := base
		f.Line = i + 1
		r.Findings = append(r.Findings, f)
	}
	s := acc_out(t, Markdown, r)
	if n := strings.Count(s, "<details>"); n != 50 {
		t.Errorf("%d findings shown, want 50", n)
	}
	if !strings.Contains(s, "80") {
		t.Error("does not say that 80 are not shown")
	}
	big := strings.Repeat("`|<b>é", 100000)
	for i := range r.Findings {
		r.Findings[i].Snippet, r.Findings[i].Message, r.Findings[i].Fix, r.Findings[i].Title, r.Findings[i].Path = big, big, big, big, big
		r.Findings[i].Trace = []finding.Step{{Line: 1, Note: big}, {Line: 2, Note: big}}
	}
	for i := 0; i < 3000; i++ {
		r.Skipped = append(r.Skipped, finding.Skipped{Path: big[:600], Reason: "x"})
		r.Notes = append(r.Notes, big[:600])
		r.Ignored = append(r.Ignored, finding.Ignored{Finding: base, Reason: big[:600], Source: "comment"})
	}
	s = acc_out(t, Markdown, r)
	if len(s) >= 200000 {
		t.Errorf("%d bytes", len(s))
	}
	o := acc_outsideFences(t, s)
	if strings.Count(o, "<details>") != strings.Count(o, "</details>") {
		t.Error("details left open after cutting")
	}
}

func TestAcceptanceAnnotations(t *testing.T) {
	s := acc_out(t, Annotations, acc_good())
	ls := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(ls) != 3 || !strings.HasPrefix(ls[0], "::error file=src/a b#1.ts,line=9,col=3,title=") || !strings.HasPrefix(ls[1], "::warning ") || !strings.HasPrefix(ls[2], "::notice ") {
		t.Errorf("%q", ls)
	}
	r := acc_bad()
	r.Findings[0].Path = "a:b,c%.ts"
	b := acc_out(t, Annotations, r)
	for _, l := range strings.Split(strings.TrimRight(b, "\n"), "\n") {
		if !strings.HasPrefix(l, "::error file=") {
			t.Errorf("stray line %q", l)
		}
	}
	if !strings.Contains(b, "file=a%3Ab%2Cc%25.ts,line=") {
		t.Errorf("property escaping: %q", b)
	}
	m := acc_good()
	for i := 0; i < 20; i++ {
		m.Findings = append(m.Findings, m.Findings[0])
	}
	if n := strings.Count(acc_out(t, Annotations, m), "\n"); n != 10 {
		t.Errorf("%d annotations, want 10", n)
	}
}
