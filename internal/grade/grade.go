// Package grade turns findings into a grade.
package grade

import (
	"fmt"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

var cost = [...]int{finding.Info: 0, finding.Low: 2, finding.Medium: 8, finding.High: 20, finding.Critical: 45}

// ceiling is the best score possible with a finding this bad, so that a large
// clean push cannot water one down.
var ceiling = [...]int{finding.Info: 100, finding.Low: 100, finding.Medium: 89, finding.High: 59, finding.Critical: 39}

// Letter turns a score into a grade.
func Letter(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	}
	return "F"
}

// Passes says whether a grade meets the pass mark. "-" always does: there was nothing to judge.
func Passes(grade, mark string) bool {
	return grade == "-" || grade <= mark
}

// Input is what the grade is worked out from.
type Input struct {
	Findings  []finding.Finding
	Graded    int  // files Assay has rules for
	Unchecked int  // of those, files it could not check fully
	Whole     bool // the whole repo rather than a push
}

// Of works out the score, the grade and one sentence that explains them.
func Of(in Input) (score int, letter, why string) {
	what := "this push"
	if in.Whole {
		what = "this repo"
	}
	if len(in.Findings) == 0 && in.Graded == 0 {
		return 0, "-", "Nothing to grade: " + what + " has no code that Assay has rules for."
	}
	score = 100
	lowCost := 0
	count := [finding.Critical + 1]int{}
	worst := finding.Info
	for _, f := range in.Findings {
		s := min(max(f.Severity, finding.Info), finding.Critical)
		if s == finding.Low { // many small things never cost more than one letter
			if lowCost >= 15 {
				count[s]++
				worst = max(worst, s)
				continue
			}
			lowCost += cost[s]
		}
		score -= cost[s]
		count[s]++
		worst = max(worst, s)
	}
	score = max(min(score, ceiling[worst]), 0)
	letter = Letter(score)
	switch {
	case len(in.Findings) == 0:
		why = "No problems found in " + what + "."
	case count[worst] == 1 && len(in.Findings) == 1:
		why = fmt.Sprintf("One %s problem decides it.", worst)
	case count[worst] == 1:
		why = fmt.Sprintf("One %s problem decides it, out of %d in all.", worst, len(in.Findings))
	case count[worst] == len(in.Findings):
		why = fmt.Sprintf("%d %s problems decide it.", count[worst], worst)
	default:
		why = fmt.Sprintf("%d %s problems decide it, out of %d in all.", count[worst], worst, len(in.Findings))
	}
	if in.Unchecked > 0 {
		files := "1 file"
		if in.Unchecked > 1 {
			files = fmt.Sprintf("%d files", in.Unchecked)
		}
		if score > 89 {
			score, letter = 89, "B"
			why += " Held at B because " + files + " could not be fully checked."
		} else {
			why += " " + files + " could not be fully checked."
		}
	}
	return
}
