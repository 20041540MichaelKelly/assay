package engine

import (
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A patch is only worth something when git takes it.
func TestDiffApplies(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	words := []string{"a", "b", "c", "", "\t{", "-- x", "++ y", "@@ z", "é"}
	text := func() string {
		var l []string
		for range r.Intn(14) {
			l = append(l, words[r.Intn(len(words))])
		}
		s := strings.Join(l, "\n")
		if r.Intn(3) > 0 && s != "" {
			s += "\n"
		}
		return s
	}
	for i := range 150 {
		a, b := text(), text()
		if i%3 == 0 { // or a small change
			l := strings.Split(a, "\n")
			l[r.Intn(len(l))] = "new"
			b = strings.Join(l, "\n")
		}
		if a == b || a == "" || b == "" {
			continue
		}
		dir := t.TempDir()
		p := filepath.Join(dir, "f")
		if err := os.WriteFile(p, []byte(a), 0o644); err != nil {
			t.Fatal(err)
		}
		c := exec.Command("git", "apply", "--unidiff-zero", "--whitespace=nowarn", "-")
		c.Dir = dir
		d := Diff("f", []byte(a), []byte(b), i%4)
		c.Stdin = strings.NewReader(d)
		out, err := c.CombinedOutput()
		if got, _ := os.ReadFile(p); err != nil || string(got) != b {
			t.Fatalf("from %q to %q: %v %s\n%s", a, b, err, out, d)
		}
	}
}
