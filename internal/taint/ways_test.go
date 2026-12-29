package taint

import (
	_ "embed"
	"regexp"
	"strings"
	"testing"
)

//go:embed testdata/ways-in.txtar
var waysIn string

// Every way in of every framework that the README names, and the same programs
// again with nothing coming in.
func TestWaysIn(t *testing.T) {
	input := regexp.MustCompile("(\"ping \" ?\\+ ?)[^;\n]*(\\))|`ping \\$\\{h\\}`")
	n := 0
	for _, part := range strings.Split("\n"+waysIn, "\n-- ")[1:] {
		name, src, ok := strings.Cut(part, " --\n")
		if !ok {
			t.Fatalf("no name: %.40q", part)
		}
		n++
		src += "\n"
		if fs, note := scan(name, src); len(fs) == 0 || !strings.HasPrefix(fs[0].RuleID, "T2") {
			t.Errorf("%s: got [%s] %s", name, ids(fs), note)
		}
		if quiet := input.ReplaceAllString(src, `$1"localhost"$2`); quiet != src {
			if fs, _ := scan(name, quiet); len(fs) > 0 {
				t.Errorf("%s, with nothing coming in: got [%s]", name, ids(fs))
			}
		}
	}
	if n < 70 {
		t.Errorf("only %d programs", n)
	}
}
