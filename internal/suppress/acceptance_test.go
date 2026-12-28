package suppress

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

func acc_parse(p, src string) []Comment {
	return Parse(finding.File{Path: p, Lang: finding.LangOf(p), Content: []byte(src)})
}

const acc_why = "a good long reason"

func TestAcceptanceParse(t *testing.T) {
	for _, c := range []struct {
		name, path, src string
		want            string // target:rules:bad? per comment
	}{
		{"same line", "a.js", "x()  // assay:ignore R101 -- " + acc_why, "1:R101:ok"},
		{"line above", "a.js", "// assay:ignore R101 -- " + acc_why + "\nx()", "2:R101:ok"},
		{"skips blank and comment", "a.js", "// assay:ignore R101 -- " + acc_why + "\n\n// other\n/* more\n more */\nx()", "6:R101:ok"},
		{"stacked", "a.js", "// assay:ignore R101 -- " + acc_why + "\n// assay:ignore S100 -- " + acc_why + "\nx()", "3:R101:ok 3:S100:ok"},
		{"list", "a.py", "x()  # assay:ignore R101, s100 -- " + acc_why, "1:R101,S100:ok"},
		{"list tight", "a.py", "x()  # assay:ignore R101,S100 until=2027-03-01 -- " + acc_why, "1:R101,S100:ok"},
		{"block", "a.go", "x() /* assay:ignore R101 -- " + acc_why + " */", "1:R101:ok"},
		{"yaml", "a.yaml", "a: b # assay:ignore R114 -- " + acc_why, "1:R114:ok"},
		{"sql", "a.sql", "-- assay:ignore R115 -- " + acc_why + "\nGRANT ALL ON x TO PUBLIC;", "2:R115:ok"},
		{"string", "a.js", `const a = "// assay:ignore R101 -- ` + acc_why + `"`, ""},
		{"json", "a.json", `{"a": 1} // assay:ignore R101 -- ` + acc_why, ""},
		{"near words", "a.js", "// assay:ignored R101 -- " + acc_why + "\n// myassay:ignore R101 -- " + acc_why + "\nx()", ""},
		{"only mentioned", "a.go", "// An assay:ignore comment needs a reason.\n// See assay:ignore R101 -- " + acc_why + "\nx()", ""},
		{"block with stars", "a.js", "/**\n * assay:ignore R101 -- " + acc_why + "\n */\nx()", "4:R101:ok"},
		{"JSX, alone on its line", "a.tsx", "<p>\n  {/* assay:ignore R101 -- " + acc_why + " */}\n  {x()}\n</p>", "3:R101:ok"},
		{"no rule", "a.js", "x() // assay:ignore -- " + acc_why, "1::bad"},
		{"all", "a.js", "x() // assay:ignore all -- " + acc_why, "1:?:bad"},
		{"star", "a.js", "x() // assay:ignore * -- " + acc_why, "1:?:bad"},
		{"no reason", "a.js", "x() // assay:ignore R101", "1:R101:bad"},
		{"short reason", "a.js", "x() // assay:ignore R101 -- because  ", "1:R101:bad"},
		{"bad date", "a.js", "x() // assay:ignore R101 until=2027-02-30 -- " + acc_why, "1:R101:bad"},
		{"bad date form", "a.js", "x() // assay:ignore R101 until=1/3/2027 -- " + acc_why, "1:R101:bad"},
		{"nothing after", "a.js", "x()\n// assay:ignore R101 -- " + acc_why + "\n", "0:R101:bad"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			for _, k := range acc_parse(c.path, c.src) {
				s, r := "ok", strings.Join(k.Rules, ",")
				if k.Problem != "" {
					s = "bad"
				}
				if strings.Contains(c.want, "?") {
					r = "?"
				}
				got = append(got, fmt.Sprintf("%d:%s:%s", k.Target, r, s))
			}
			if strings.Join(got, " ") != c.want {
				t.Errorf("got %v want %s", got, c.want)
			}
		})
	}
	k := acc_parse("a.go", "x() /* assay:ignore R101 until=2027-03-01 -- "+acc_why+" */")
	if len(k) != 1 || k[0].Reason != acc_why || k[0].Until.Format("2006-01-02") != "2027-03-01" || k[0].Line != 1 || k[0].Path != "a.go" {
		t.Errorf("%+v", k)
	}
	m := acc_parse("a.go", "/*\n assay:ignore R101 -- "+acc_why+"\n unrelated text\n*/\nx()")
	if len(m) != 1 || m[0].Reason != acc_why || m[0].Target != 5 {
		t.Errorf("multi-line block: %+v", m)
	}
}

func acc_fnd(rule, path string, line int, fp string) finding.Finding {
	return finding.Finding{RuleID: rule, Path: path, Line: line, Fingerprint: fp}
}

func TestAcceptanceApply(t *testing.T) {
	now := time.Date(2026, 12, 28, 23, 30, 0, 0, time.UTC)
	fs := []finding.Finding{acc_fnd("R101", "a.js", 1, "1"), acc_fnd("R102", "a.js", 1, "2"), acc_fnd("R101", "b.js", 1, "3"), acc_fnd("R101", "a.js", 9, "4")}
	keep := append([]finding.Finding(nil), fs...)
	cs := acc_parse("a.js", "x() // assay:ignore R101 -- "+acc_why)
	a := Apply(fs, cs, now)
	if len(a.Ignored) != 1 || a.Ignored[0].Finding.Fingerprint != "1" || a.Ignored[0].Source != "comment" || a.Ignored[0].Reason != acc_why {
		t.Errorf("ignored %+v", a.Ignored)
	}
	if len(a.Kept) != 3 || a.Kept[0].Fingerprint != "2" || a.Kept[2].Fingerprint != "4" {
		t.Errorf("kept %+v", a.Kept)
	}
	if len(a.Problems) != 0 || !reflect.DeepEqual(fs, keep) {
		t.Errorf("problems %v or changed input", a.Problems)
	}
	for _, c := range []struct {
		until string
		n     int
	}{{"2026-12-28", 1}, {"2026-12-27", 0}, {"2026-12-29", 1}} {
		b := Apply(fs, acc_parse("a.js", "x() // assay:ignore R101 until="+c.until+" -- "+acc_why), now)
		if len(b.Ignored) != c.n || len(b.Problems) != 1-c.n {
			t.Errorf("until %s: ignored %d problems %v", c.until, len(b.Ignored), b.Problems)
		}
		if c.n == 0 && !strings.Contains(b.Problems[0], "expired") {
			t.Errorf("says %q", b.Problems[0])
		}
	}
	u := Apply(fs, acc_parse("a.js", "x() // assay:ignore R109 -- "+acc_why), now)
	if len(u.Problems) != 1 || !strings.Contains(u.Problems[0], "unused") || !strings.Contains(u.Problems[0], "a.js:1") {
		t.Errorf("unused: %v", u.Problems)
	}
	p := Apply(fs, acc_parse("a.js", "x() // assay:ignore R101"), now)
	if len(p.Ignored) != 0 || len(p.Problems) != 1 {
		t.Errorf("a comment with a problem: %+v", p)
	}
	e := Apply(nil, nil, now)
	if e.Kept == nil || e.Ignored == nil {
		t.Error("nil lists")
	}
	two := acc_parse("a.js", "// assay:ignore R101 -- "+acc_why+"\n// assay:ignore R101 -- "+acc_why+" two\nx()")
	d := Apply([]finding.Finding{acc_fnd("R101", "a.js", 3, "1"), acc_fnd("R101", "a.js", 3, "2")}, two, now)
	if len(d.Kept)+len(d.Ignored) != 2 || len(d.Ignored) != 2 {
		t.Errorf("findings lost or doubled: %+v", d)
	}
}

func TestAcceptanceBaseline(t *testing.T) {
	fs := []finding.Finding{acc_fnd("R101", "a.js", 1, "aaaaaaaaaaaaaaaa"), acc_fnd("S100", "a.js", 2, "bbbbbbbbbbbbbbbb"), acc_fnd("R102", "a.js", 3, "")}
	b := NewBaseline(fs)
	if len(b.Entries) != 1 {
		t.Fatalf("%+v", b)
	}
	raw := b.Bytes()
	if !strings.HasSuffix(string(raw), "}\n") || !strings.Contains(string(raw), "\n  \"version\": 1") && !strings.Contains(string(raw), "\n  \"findings\"") {
		t.Errorf("format %s", raw)
	}
	c, err := ReadBaseline(raw)
	if err != nil || !reflect.DeepEqual(b, c) {
		t.Errorf("round trip %v %+v", err, c)
	}
	em, err := ReadBaseline(NewBaseline(nil).Bytes())
	if err != nil || !reflect.DeepEqual(em, NewBaseline(nil)) {
		t.Errorf("empty round trip %v", err)
	}
	for _, s := range []string{"", "{", `{"version":2,"findings":{}}`, `{"findings":{}}`, `{"version":1,"findings":{},"x":1}`, `{"version":1,"findings":{}} x`, `{"version":1,"findings":{"a":{"rule":"R1","path":"x","z":1}}}`} {
		if _, err := ReadBaseline([]byte(s)); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	moved := []finding.Finding{acc_fnd("R101", "a.js", 50, "aaaaaaaaaaaaaaaa"), acc_fnd("R109", "a.js", 1, "aaaaaaaaaaaaaaaa"), acc_fnd("R101", "z.js", 1, "aaaaaaaaaaaaaaaa"), acc_fnd("R101", "a.js", 1, "")}
	k, ig := c.Apply(moved)
	if len(ig) != 1 || ig[0].Finding.Line != 50 || ig[0].Source != "baseline" || ig[0].Reason != "already there when Assay was added" || len(k) != 3 {
		t.Errorf("apply: %+v %+v", k, ig)
	}
}

func TestAcceptanceSafetyBaselineSecrets(t *testing.T) {
	b, err := ReadBaseline([]byte(`{"version":1,"findings":{"bbbbbbbbbbbbbbbb":{"rule":"S100","path":"a.js"}}}`))
	if err != nil {
		return // refusing it is fine too
	}
	if k, ig := b.Apply([]finding.Finding{acc_fnd("S100", "a.js", 2, "bbbbbbbbbbbbbbbb")}); len(ig) != 0 || len(k) != 1 {
		t.Error("a baseline hid a secret")
	}
}

func TestAcceptanceConfig(t *testing.T) {
	for _, s := range []string{"", "  \n", "{}"} {
		c, err := ReadConfig([]byte(s))
		if err != nil || c.Pass != "C" || c.Off == nil || c.Levels == nil || c.Accept == nil {
			t.Errorf("%q: %+v %v", s, c, err)
		}
	}
	c, err := ReadConfig([]byte(`{"pass":"b","exclude":["vendor/**"],"rules":{"R102":"low","R104":"off","S100":"medium"},"accept":["0123456789abcdef"]}`))
	if err != nil || c.Pass != "B" || !c.Off["R104"] || c.Levels["R102"] != finding.Low || c.Levels["S100"] != finding.Medium || !c.Accept["0123456789abcdef"] || len(c.Levels) != 2 {
		t.Errorf("%+v %v", c, err)
	}
	for s, names := range map[string]string{
		`{`: "", `[]`: "", `{"pass":"A","pass":"D"}`: "pass", `{"PASS":"D"}`: "PASS", `{"exclude":["*/"]}`: "*/", `{"pass":"F"}`: "F", `{"pass":"Z"}`: "Z", `{"pas":"A"}`: "pas", `{} {}`: "", `{"rules":{"X":"off"}}`: "X", `{"rules":{"R101":"loud"}}`: "loud",
		`{"accept":["xyz"]}`: "xyz", `{"accept":["0123456789ABCDEF"]}`: "0123456789ABCDEF", `{"exclude":[""]}`: "", `{"exclude":["**"]}`: "**", `{"exclude":["*"]}`: "*", `{"exclude":["**/*"]}`: "", `{"exclude":["/"]}`: "", `{"exclude":["."]}`: "", `{"exclude":["./"]}`: "",
	} {
		_, err := ReadConfig([]byte(s))
		if err == nil {
			t.Errorf("accepted %s", s)
		} else if !strings.Contains(err.Error(), names) {
			t.Errorf("%s: %q does not name %s", s, err, names)
		}
	}
}

func TestAcceptanceSafetySecretsNotOff(t *testing.T) {
	if _, err := ReadConfig([]byte(`{"rules":{"S003":"off"}}`)); err == nil {
		t.Error("a secrets rule was switched off")
	}
}

func TestAcceptanceExcluded(t *testing.T) {
	for _, c := range []struct {
		pat, path string
		want      bool
	}{
		{"vendor/**", "vendor/a/b.go", true}, {"vendor/**", "vendor/a.go", true}, {"vendor/**", "x/vendor/a.go", false}, {"vendor/**", "vendored/a.go", false},
		{"**/*.min.js", "a.min.js", true}, {"**/*.min.js", "x/y/a.min.js", true}, {"*.min.js", "x/y/a.min.js", true}, {"*.min.js", "a.js", false},
		{"docs/", "docs/a.md", true}, {"docs/", "a/docs/x.md", true}, {"docs/", "docs", false}, {"docs/", "mydocs/x.md", false},
		{"web/docs/", "web/docs/a/b.md", true}, {"web/docs/", "x/web/docs/b.md", false},
		{"src/*.js", "src/a.js", true}, {"src/*.js", "src/x/a.js", false}, {"src/?.js", "src/a.js", true}, {"src/?.js", "src/ab.js", false},
		{"src/**/a.js", "src/a.js", true}, {"src/**/a.js", "src/x/y/a.js", true}, {"a.b", "aXb", false}, {"[a].js", "a.js", false}, {"[a].js", "x/[a].js", true},
	} {
		cfg := DefaultConfig()
		cfg.Exclude = []string{c.pat}
		if got := cfg.Excluded(c.path); got != c.want {
			t.Errorf("%s on %s: %v", c.pat, c.path, got)
		}
	}
	done := make(chan bool)
	go func() {
		cfg := DefaultConfig()
		cfg.Exclude = []string{strings.Repeat("**/", 30) + "a", strings.Repeat("*a", 30) + "b"}
		cfg.Excluded(strings.Repeat("x/", 300) + "b")
		cfg.Excluded(strings.Repeat("a", 3000))
		done <- true
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Error("pattern matching blew up")
	}
}
