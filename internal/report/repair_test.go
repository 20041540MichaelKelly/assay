package report

import (
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
)

func repaired() finding.Result {
	bad := finding.Finding{RuleID: "T201", Title: "SQL injection", Message: "m", Fix: "f", Severity: finding.Critical, Path: "a.js", Line: 3,
		Repair: &finding.Repair{File: "db.js", Did: "sends the value as a parameter", Then: "look at @me", Diff: "--- a/db.js\n+++ b/db.js\n@@ -1,2 +1,2 @@\n--- a comment in SQL\n-  q(`x ${n}`)\n+  q(\"x $1\", [n])\n"}}
	return finding.Result{Grade: "F", Score: 39, Why: "w", Findings: []finding.Finding{bad},
		Fixed: []finding.Finding{{RuleID: "S100", Title: "Hard-coded password", Severity: finding.High, Path: "b.js", Line: 1}, {RuleID: "T202", Title: "Command injection", Severity: finding.Critical, Path: "c|d.js", Line: 9}}}
}

func TestRepairInReports(t *testing.T) {
	var b strings.Builder
	if err := Markdown(&b, repaired()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"**Repair, graded again on a copy:** in db.js, it sends the value as a parameter.",
		"```diff\n@@ -1,2 +1,2 @@\n--- a comment in SQL\n-  q(`x ${n}`)\n+  q(\"x $1\", [n])\n```\n",
		"## Repaired by this push (2)\n\n- critical, T202, Command injection, c&#124;d.js:9\n- high, S100, Hard-coded password, b.js:1 (still in git's history",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), "look at @me") {
		t.Error("a mention got through")
	}
	b.Reset()
	if err := Terminal(&b, repaired(), false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"  repair: assay fix sends the value as a parameter\n", "Repaired by this push (2)\n  - critical  T202", "(still in git's history, so it has to be revoked)"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in\n%s", want, b.String())
		}
	}
}

// Names, commit messages and code in the timeline come from outside.
func TestHistoryReports(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2026, 1, n, 12, 0, 0, 0, time.UTC) }
	at := func(n int, s string) gitx.Moment {
		return gitx.Moment{Commit: strings.Repeat("a", 40), Time: day(n), Subject: s}
	}
	out := at(9, "repair </script><script>alert(1)</script>")
	line := engine.Timeline{More: true,
		Holes: []engine.Hole{
			{Finding: finding.Finding{RuleID: "T201", Title: "SQL injection", Severity: finding.Critical, Path: "a\x1b[31m.js", Line: 3, Snippet: "q(`${x}`) // </script>"}, In: at(2, "::error::added")},
			{Finding: finding.Finding{RuleID: "S100", Title: "Hard-coded password", Severity: finding.High, Path: "b.js", Line: 1}, In: at(3, "b"), Out: &out},
		},
		Points: []engine.Point{{Moment: at(1, "a"), Score: 100, Grade: "A"}, {Moment: at(2, "b"), Score: 39, Grade: "F", Open: 1, New: 1}, {Moment: out, Score: 39, Grade: "F", Open: 1, Fixed: 1}}}
	var b strings.Builder
	if err := History(&b, line, "shop\n::warning::x", day(20), false); err != nil {
		t.Fatal(err)
	}
	s := b.String()
	for _, want := range []string{"3 commits: 2 came in, 1 repaired, 1 open", "Usual time to repair: 6 days", "A 100/100 → F 39/100", "Older commits were not looked at", "18 days", "still in git's history"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "::") || strings.Contains(l, "\x1b") {
			t.Errorf("a line that a log could obey: %q", l)
		}
	}
	b.Reset()
	if err := HistoryHTML(&b, line, "</title><script>", day(20)); err != nil {
		t.Fatal(err)
	}
	if strings.Count(b.String(), "</script>") != 2 || strings.Contains(b.String(), "</title><script>") {
		t.Error("text from the project can end the script")
	}
	b.Reset()
	if err := HistoryJSON(&b, line, "shop", day(20)); err != nil || !strings.Contains(b.String(), `"rule": "T201"`) {
		t.Errorf("%v\n%s", err, b.String())
	}
	b.Reset()
	if err := History(&b, engine.Timeline{}, "x", day(1), false); err != nil || !strings.Contains(b.String(), "no commits") {
		t.Errorf("%v %s", err, b.String())
	}
}
