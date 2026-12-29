package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/gitx"
)

func TestReplay(t *testing.T) {
	bad := "app.get('/a', (req, res) => {\n  db.query('SELECT * FROM a WHERE n = ' + req.query.n);\n});\n"
	w := newWorld(t, map[string]string{"old.js": "const a = new https.Agent({ rejectUnauthorized: false });\n"})
	w.commit("add search", map[string]string{"a.js": bad})
	w.commit("rename a variable", map[string]string{"a.js": strings.ReplaceAll(bad, "'SELECT * FROM a", "'SELECT id FROM a")})
	w.git("mv", "a.js", "b.js")
	w.git("commit", "-qm", "move it")
	w.commit("repair search", map[string]string{"b.js": strings.ReplaceAll(bad, "= ' + req.query.n", "= $1', [req.query.n]")})
	w.commit("debug", map[string]string{"c.py": "app.run(debug=True)\n"})
	n := 0
	tl, err := Replay(gitx.Repo{Dir: w.dir}, "HEAD", 100, func(int, int) { n++ })
	if err != nil {
		t.Fatal(err)
	}
	if len(tl.Points) != 6 || n != 6 || tl.More || len(tl.Holes) != 3 {
		t.Fatalf("%d points, %d steps, %d holes: %+v", len(tl.Points), n, len(tl.Holes), tl.Holes)
	}
	want := []struct{ rule, in, out, path string }{
		{"R101", "", "", "old.js"}, {"R108", "debug", "", "c.py"}, {"T201", "add search", "repair search", "b.js"},
	}
	for i, c := range want {
		h := tl.Holes[i]
		out := ""
		if h.Out != nil {
			out = h.Out.Subject
		}
		if h.Finding.RuleID != c.rule || c.in != "" && h.In.Subject != c.in || out != c.out || h.Finding.Path != c.path {
			t.Errorf("hole %d: %s in %q out %q at %s, want %+v", i, h.Finding.RuleID, h.In.Subject, out, h.Finding.Path, c)
		}
	}
	var open []int
	for _, p := range tl.Points {
		open = append(open, p.Open)
	}
	if got := strings.Trim(fmt.Sprint(open), "[]"); got != "1 2 2 2 1 2" {
		t.Errorf("open: %s", got)
	}
	// only the last three commits: what is there already did not come in with them
	tl, err = Replay(gitx.Repo{Dir: w.dir}, "HEAD", 3, nil)
	if err != nil || !tl.More || len(tl.Holes) != 3 || !tl.Holes[0].Before {
		t.Fatalf("%v %+v", err, tl)
	}
	if d := tl.Holes[0].Days(time.Now().Add(48 * time.Hour)); d < 1.9 || d > 2.1 {
		t.Error(d)
	}
}

// Copies of other people's code are not this project's past.
func TestReplayLeavesOutCopies(t *testing.T) {
	bad := "app.get('/a', (req, res) => {\n  db.query('SELECT * FROM a WHERE n = ' + req.query.n);\n});\n"
	w := newWorld(t, map[string]string{"a.js": "let a;\n"})
	w.commit("install", map[string]string{"node_modules/x/i.js": bad, "web/vendor/y.js": bad, "vendored.js": bad})
	tl, err := Replay(gitx.Repo{Dir: w.dir}, "HEAD", 100, nil)
	if err != nil || len(tl.Holes) != 1 || tl.Holes[0].Finding.Path != "vendored.js" {
		t.Errorf("%v %+v", err, tl.Holes)
	}
}
