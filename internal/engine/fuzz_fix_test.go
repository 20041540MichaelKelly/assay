package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

// Whatever is in the files, grading and repairing them ends, does not crash,
// gives the same answer twice, and a repair that is offered holds up.
func FuzzGradeAndRepair(f *testing.F) {
	for _, c := range repairs() {
		f.Add(c.path, c.src, c.want)
	}
	paths, _ := filepath.Glob("../../cmd/playground/examples/*.txtar")
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil {
			f.Add("a.ts", string(b), "")
		}
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	f.Fuzz(func(t *testing.T, path, a, b string) {
		if len(a)+len(b) > 6000 || len(path) > 60 || strings.ContainsAny(path, "\x00\n") || path == "" {
			return
		}
		from := time.Now()
		r := GradeText(map[string]string{path: a}, map[string]string{path: b}, now)
		if again := GradeText(map[string]string{path: a}, map[string]string{path: b}, now); again.Grade != r.Grade || ruleIDs(again.Findings) != ruleIDs(r.Findings) {
			t.Fatalf("two answers: %s [%s] and %s [%s]", r.Grade, ruleIDs(r.Findings), again.Grade, ruleIDs(again.Findings))
		}
		for _, s := range r.Skipped {
			if strings.Contains(s.Reason, "could not be read all the way") {
				t.Errorf("it crashed: %s", s.Reason)
			}
		}
		was := GradeText(nil, map[string]string{path: b}, now)
		for i, x := range was.Findings {
			if i == 3 {
				break
			}
			y, ok := FixText(map[string]string{path: b}, x.Fingerprint)
			if !ok {
				continue
			}
			after := GradeText(nil, map[string]string{path: y.After}, now)
			if n, m := weight(after.Findings), weight(was.Findings); n >= m {
				t.Errorf("a repair for %s that helps nothing: %d, was %d\n%s", x.RuleID, n, m, y.Diff)
			}
		}
		if d := time.Since(from); d > 20*time.Second {
			t.Errorf("it took %s", d)
		}
	})
}

func weight(fs []finding.Finding) (n int) {
	for _, f := range fs {
		n += 1 << (3 * max(f.Severity, 0))
	}
	return
}
