package grade

import (
	"strings"
	"testing"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

func TestOf(t *testing.T) {
	const L, M, H, C = finding.Low, finding.Medium, finding.High, finding.Critical
	for _, c := range []struct {
		sev       []finding.Severity
		graded    int
		unchecked int
		score     int
		letter    string
		why       string
	}{
		{nil, 0, 0, 0, "-", "Nothing to grade"},
		{nil, 3, 0, 100, "A", "No problems found"},
		{nil, 3, 1, 89, "B", "Held at B because 1 file"},
		{[]finding.Severity{L}, 3, 0, 98, "A", "One low problem decides it."},
		{[]finding.Severity{L, L, L, L, L, L, L, L, L, L, L, L, L, L, L, L, L, L, L, L}, 3, 0, 84, "B", "20 low problems decide it."},
		{[]finding.Severity{M}, 3, 0, 89, "B", "One medium"},
		{[]finding.Severity{M, M, M}, 3, 0, 76, "B", "3 medium problems decide it."},
		{[]finding.Severity{M, M, M, M}, 3, 0, 68, "C", ""},
		{[]finding.Severity{H, L}, 3, 0, 59, "D", "One high problem decides it, out of 2 in all."},
		{[]finding.Severity{H, H, H}, 3, 0, 40, "D", ""},
		{[]finding.Severity{H, H, H, H}, 3, 0, 20, "F", ""},
		{[]finding.Severity{C}, 3, 0, 39, "F", ""},
		{[]finding.Severity{C, C, C}, 0, 0, 0, "F", ""},
	} {
		var fs []finding.Finding
		for _, s := range c.sev {
			fs = append(fs, finding.Finding{Severity: s})
		}
		score, letter, why := Of(Input{Findings: fs, Graded: c.graded, Unchecked: c.unchecked})
		if score != c.score || letter != c.letter || !strings.Contains(why, c.why) {
			t.Errorf("%v: %d %s %q, want %d %s", c.sev, score, letter, why, c.score, c.letter)
		}
	}
	if !Passes("-", "A") || !Passes("B", "B") || Passes("C", "B") || !Passes("A", "D") {
		t.Error("Passes")
	}
}
