//go:build !js

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/engine"
)

// The page promises what each example shows, so each one is graded here.
func TestExamples(t *testing.T) {
	list, err := examples(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) < 7 {
		t.Fatalf("only %d examples", len(list))
	}
	for _, e := range list {
		var got []string
		for _, f := range e.Result.Findings {
			got = append(got, f.RuleID)
		}
		if strings.Join(got, " ") != e.want {
			t.Errorf("%s: found %v, want %s", e.Name, got, e.want)
		}
		if r := engine.GradeText(nil, e.Before, time.Now()); len(r.Findings) > 0 {
			t.Errorf("%s: there is a problem before the push: %s", e.Name, r.Findings[0].RuleID)
		}
		if len(e.Result.Added)+len(e.Result.Cut) == 0 {
			t.Errorf("%s: no change to draw", e.Name)
		}
		for p, s := range e.After { // so that most lines fit on a phone
			for i, l := range strings.Split(s, "\n") {
				if len(l) > 56 {
					t.Errorf("%s: %s:%d has %d characters", e.Name, p, i+1, len(l))
				}
			}
		}
	}
}
