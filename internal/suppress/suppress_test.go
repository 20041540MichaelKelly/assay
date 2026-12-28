package suppress

import (
	"fmt"
	"math/rand"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

const why = "a good enough reason"

func parse(lang, src string) []Comment {
	return Parse(finding.File{Path: "src/a", Lang: lang, Content: []byte(src)})
}

func one(t *testing.T, lang, src string) Comment {
	t.Helper()
	cs := parse(lang, src)
	if len(cs) != 1 {
		t.Fatalf("%s %q: got %d comments, want 1: %+v", lang, src, len(cs), cs)
	}
	return cs[0]
}

func day(s string) time.Time {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestParseFull(t *testing.T) {
	got := one(t, "js", "a()\n// assay:ignore r101,S100 until=2027-03-01 -- test key, rotated -- monthly \r\nb()\n")
	want := Comment{Path: "src/a", Line: 2, Target: 3, Rules: []string{"R101", "S100"},
		Reason: "test key, rotated -- monthly", Until: day("2027-03-01")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseLanguages(t *testing.T) {
	const d = "assay:ignore R101 -- " + why
	for lang, src := range map[string]string{
		"js": "// " + d, "go": "/* " + d + " */", "python": "# " + d, "yaml": "# " + d, "shell": "#" + d,
		"docker": "# " + d, "env": "# " + d, "sql": "--" + d, "prisma": "/// " + d,
	} {
		c := one(t, lang, src+"\nx = 1\n")
		if c.Problem != "" || c.Target != 2 || c.Reason != why || !slices.Equal(c.Rules, []string{"R101"}) {
			t.Errorf("%s: %+v", lang, c)
		}
	}
	for _, lang := range []string{"json", "html", "", "ruby"} {
		if cs := parse(lang, "// "+d+"\n# "+d+"\n<!-- "+d+" -->\nx\n"); len(cs) != 0 {
			t.Errorf("%q: %+v", lang, cs)
		}
	}
}

func TestParseNotAComment(t *testing.T) {
	const d = "assay:ignore R101 -- " + why
	for _, c := range [][2]string{
		{"js", `x = "// ` + d + `"`}, {"js", "x = `\n// " + d + "\n`"}, {"go", "x := `\n// " + d + "\n`"},
		{"python", "x = \"\"\"\n# " + d + "\n\"\"\""}, {"yaml", `x: "# ` + d + `"`}, {"sql", "select '-- " + d + "'"},
		{"js", "// assay:ignored R101 -- " + why}, {"js", "// my" + d}, {"js", "// my-" + d}, {"js", "// assay:ignore-file R101 -- " + why},
		{"js", "// Assay ignore R101 -- " + why}, {"js", d},
	} {
		if cs := parse(c[0], c[1]+"\nx()\n"); len(cs) != 0 {
			t.Errorf("%s %q: %+v", c[0], c[1], cs)
		}
	}
	// A near miss does not hide the real one after it.
	if c := one(t, "js", "// assay:ignore R101 -- "+why+"\nx()"); c.Problem != "" {
		t.Errorf("%+v", c)
	}
}

func TestTarget(t *testing.T) {
	const d = "assay:ignore R101 -- " + why
	for _, c := range []struct {
		lang, src    string
		line, target int
	}{
		{"js", "x() // " + d + "\ny()", 1, 1},
		{"js", "/* " + d + " */ x()\ny()", 1, 1},
		{"js", "// " + d + "\n\n  \t\r\n// note\n/* more\n   notes */\nx()", 1, 7},
		{"js", "// " + d + "\r\nx()\r\n", 1, 2},
		{"js", "/* intro\n   " + d + "\n   more */\nx()", 1, 4},
		{"js", "/* " + d + "\n */ x()\ny()", 1, 2},
		{"js", "\ufeff// " + d + "\nx()", 1, 2},
		{"python", "x = 1  # " + d + "\ny = 2", 1, 1},
		{"yaml", "a: 1\n  # " + d + "\n\n  # note\n  b: 2\n", 2, 5},
		// The lexer counts one line too many after this unclosed quote.
		{"js", "a\n'b\\\nc\n// " + d + "\nx()\ny()", 4, 5},
	} {
		got := one(t, c.lang, c.src)
		if got.Line != c.line || got.Target != c.target || got.Problem != "" || got.Reason != why {
			t.Errorf("%q: got %+v, want line %d target %d", c.src, got, c.line, c.target)
		}
	}
}

func TestStacked(t *testing.T) {
	cs := parse("js", "// assay:ignore R101 -- first good reason\n\n// a note\n// assay:ignore R102 -- second good reason\nx() // assay:ignore R103 -- third good reason\ny()")
	if len(cs) != 3 {
		t.Fatalf("%+v", cs)
	}
	var fs []finding.Finding
	for i, c := range cs {
		if c.Target != 5 || c.Problem != "" {
			t.Errorf("%+v", c)
		}
		fs = append(fs, finding.Finding{Path: "src/a", Line: 5, RuleID: fmt.Sprintf("R10%d", i+1)})
	}
	if a := Apply(fs, cs, time.Now()); len(a.Ignored) != 3 || len(a.Kept) != 0 || len(a.Problems) != 0 {
		t.Errorf("%+v", a)
	}
}

func TestNoCodeFollows(t *testing.T) {
	for _, src := range []string{"x()\n// assay:ignore R101 -- " + why, "x()\n// assay:ignore R101 -- " + why + "\n\n// end\n"} {
		c := one(t, "js", src)
		if c.Target != 0 || c.Problem == "" || c.Reason != why || len(c.Rules) != 1 {
			t.Errorf("%+v", c)
		}
	}
}

func TestParseProblems(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"assay:ignore", "no rule"},
		{"assay:ignore -- " + why, "no rule"},
		{"assay:ignore until=2027-03-01 -- " + why, "no rule"},
		{"assay:ignore all -- " + why, `"all" is not a rule`},
		{"assay:ignore * -- " + why, `"*" is not a rule`},
		{"assay:ignore R101,all -- " + why, `"all" is not a rule`},
		{"assay:ignore R10 -- " + why, "is not a rule"},
		{"assay:ignore R1011 -- " + why, "is not a rule"},
		{"assay:ignore 1101 -- " + why, "is not a rule"},
		{"assay:ignore É101 -- " + why, "is not a rule"},
		{"assay:ignore: R101 -- " + why, "is not a rule"},
		{"assay:ignore R101", "no reason"},
		{"assay:ignore R101 the box is old", "no reason"},
		{"assay:ignore R101 --", "no reason"},
		{"assay:ignore R101 --    ", "no reason"},
		{"assay:ignore R101 --   123456789   ", "too short"},
		{"assay:ignore R101 -- ééééééééé", "too short"}, // 9 characters, 18 bytes
		{"assay:ignore R101 until=2027-02-29 -- " + why, "not a real date"},
		{"assay:ignore R101 until=2027-3-1 -- " + why, "not a real date"},
		{"assay:ignore R101 until=01/03/2027 -- " + why, "not a real date"},
		{"assay:ignore R101 until=2027-03-01T00:00 -- " + why, "not a real date"},
		{"assay:ignore R101 until= -- " + why, "not a real date"},
		{"assay:ignore R101 until=0001-01-01 -- " + why, "not a real date"}, // the zero time would mean forever
		{"assay:ignore R101 until=2027-03-01 until=2099-01-01 -- " + why, "more than one end date"},
	} {
		got := one(t, "js", "// "+c.text+"\nx()")
		if !strings.Contains(got.Problem, c.want) || got.Target != 2 || got.Line != 1 {
			t.Errorf("%q: %+v, want a problem with %q", c.text, got, c.want)
		}
		f := finding.Finding{Path: "src/a", Line: 2, RuleID: "R101"}
		a := Apply([]finding.Finding{f}, []Comment{got}, day("2026-01-01"))
		if len(a.Kept) != 1 || len(a.Ignored) != 0 || len(a.Problems) != 1 || !strings.HasPrefix(a.Problems[0], "src/a:1: ") {
			t.Errorf("%q: %+v", c.text, a)
		}
	}
	got := one(t, "js", "// assay:ignore R101,zz until=2027-03-01 -- short\nx()")
	if !slices.Equal(got.Rules, []string{"R101"}) || got.Reason != "short" || !got.Until.Equal(day("2027-03-01")) {
		t.Errorf("not filled in: %+v", got)
	}
	if c := one(t, "js", "// assay:ignore R101 -- 1234567890\nx()"); c.Problem != "" {
		t.Errorf("10 characters are enough: %+v", c)
	}
}

func TestBlockComment(t *testing.T) {
	for _, src := range []string{"/* assay:ignore R101 -- 123456789 */", "/* assay:ignore R101 -- 123456789*/", "/** assay:ignore R101 -- 123456789 **/"} {
		if c := one(t, "js", src+"\nx()"); c.Reason != "123456789" || c.Problem == "" {
			t.Errorf("%q: %+v", src, c)
		}
	}
	// The next line is not part of the reason, nor a place for more rules.
	c := one(t, "js", "/*\n * assay:ignore R101 -- short\n * but there is more here R102\n */\nx()")
	if c.Reason != "short" || c.Problem == "" || len(c.Rules) != 1 || c.Line != 1 || c.Target != 5 {
		t.Errorf("%+v", c)
	}
	if c := one(t, "js", "// assay:ignore R101 -- matches src/*/\nx()"); c.Reason != "matches src/*/" {
		t.Errorf("%+v", c)
	}
	if cs := parse("js", "/*/ assay:ignore */"); len(cs) != 1 || cs[0].Problem == "" {
		t.Errorf("%+v", cs)
	}
}

func TestApplyMatching(t *testing.T) {
	c := Comment{Path: "a.js", Line: 1, Target: 2, Rules: []string{"R101", "S100"}, Reason: why}
	fs := []finding.Finding{
		{Path: "a.js", Line: 2, RuleID: "R101", Column: 1},
		{Path: "a.js", Line: 1, RuleID: "R101"},
		{Path: "b.js", Line: 2, RuleID: "R101"},
		{Path: "a.js", Line: 2, RuleID: "R102"},
		{Path: "a.js", Line: 2, RuleID: "S100"},
		{Path: "a.js", Line: 2, RuleID: "R101", Column: 9},
	}
	before := slices.Clone(fs)
	cs := []Comment{c, c}
	a := Apply(fs, cs, time.Now())
	if !reflect.DeepEqual(a.Kept, fs[1:4]) || len(a.Problems) != 0 {
		t.Errorf("%+v", a)
	}
	want := []finding.Ignored{{Finding: fs[0], Reason: why, Source: "comment"}, {Finding: fs[4], Reason: why, Source: "comment"}, {Finding: fs[5], Reason: why, Source: "comment"}}
	if !reflect.DeepEqual(a.Ignored, want) {
		t.Errorf("%+v", a.Ignored)
	}
	if !reflect.DeepEqual(fs, before) || !reflect.DeepEqual(cs, []Comment{c, c}) {
		t.Error("the input changed")
	}

	a = Apply(fs[1:4], []Comment{c}, time.Now())
	if len(a.Problems) != 1 || !strings.Contains(a.Problems[0], "unused") || !strings.HasPrefix(a.Problems[0], "a.js:1: ") {
		t.Errorf("%+v", a.Problems)
	}
	// No target is not "line 0".
	a = Apply([]finding.Finding{{Path: "a.js", RuleID: "R101"}}, []Comment{{Path: "a.js", Rules: []string{"R101"}}}, time.Now())
	if len(a.Kept) != 1 {
		t.Errorf("%+v", a)
	}
	a = Apply(nil, nil, time.Now())
	if a.Kept == nil || a.Ignored == nil || len(a.Problems) != 0 {
		t.Errorf("%+v", a)
	}
}

func TestUntilIsInclusive(t *testing.T) {
	c := Comment{Path: "a.js", Line: 1, Target: 2, Rules: []string{"R101"}, Reason: why, Until: day("2027-03-01")}
	fs := []finding.Finding{{Path: "a.js", Line: 2, RuleID: "R101"}}
	west, east := time.FixedZone("", -8*3600), time.FixedZone("", 13*3600)
	for _, x := range []struct {
		now  time.Time
		live bool
	}{
		{time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), true},
		{time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC), true},
		{time.Date(2027, 3, 1, 23, 59, 59, 999999999, time.UTC), true},
		{time.Date(2027, 3, 2, 0, 0, 0, 0, time.UTC), false},
		{time.Date(2027, 3, 1, 15, 59, 0, 0, west), true},
		{time.Date(2027, 3, 1, 16, 0, 0, 0, west), false}, // already 2 March in UTC
		{time.Date(2027, 3, 2, 12, 59, 0, 0, east), true}, // still 1 March in UTC
	} {
		a := Apply(fs, []Comment{c}, x.now)
		if x.live != (len(a.Ignored) == 1) || x.live != (len(a.Kept) == 0) || x.live != (len(a.Problems) == 0) {
			t.Errorf("%v: %+v", x.now, a)
		}
		if !x.live && (!strings.Contains(a.Problems[0], "expired") || !strings.HasPrefix(a.Problems[0], "a.js:1: ")) {
			t.Errorf("%v", a.Problems)
		}
	}
}

func TestEveryFindingComesOutOnce(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	rules := []string{"R101", "R102", "S100"}
	for range 500 {
		var fs []finding.Finding
		var cs []Comment
		for i := range r.Intn(12) {
			fs = append(fs, finding.Finding{Path: "a", Line: r.Intn(4), RuleID: rules[r.Intn(3)], Column: i, Fingerprint: fmt.Sprint(r.Intn(5))})
		}
		for range r.Intn(6) {
			c := Comment{Path: "a", Target: r.Intn(4), Rules: rules[r.Intn(3):], Reason: why}
			if r.Intn(4) == 0 {
				c.Problem = "bad"
			}
			if r.Intn(4) == 0 {
				c.Until = day("2020-01-01")
			}
			cs = append(cs, c)
		}
		a := Apply(fs, cs, day("2026-01-01"))
		kept, ignored := NewBaseline(fs).Apply(fs)
		for _, got := range []struct {
			kept    []finding.Finding
			ignored []finding.Ignored
		}{{a.Kept, a.Ignored}, {kept, ignored}} {
			seen := map[int]int{}
			for _, f := range got.kept {
				seen[f.Column]++
			}
			for _, g := range got.ignored {
				seen[g.Finding.Column]++
			}
			if len(got.kept)+len(got.ignored) != len(fs) || len(seen) != len(fs) {
				t.Fatalf("in %+v\nout %+v", fs, got)
			}
			if !slices.IsSortedFunc(got.kept, func(a, b finding.Finding) int { return a.Column - b.Column }) {
				t.Fatalf("order changed: %+v", got.kept)
			}
		}
	}
}

func TestBaseline(t *testing.T) {
	fs := []finding.Finding{
		{RuleID: "R102", Path: "b<c>&.js", Fingerprint: "bb"},
		{RuleID: "R101", Path: "a.js", Fingerprint: "aa"},
		{RuleID: "S100", Path: "a.js", Fingerprint: "cc"},
		{RuleID: "R101", Path: "a.js"},
	}
	b := NewBaseline(fs)
	want := `{
  "version": 1,
  "findings": {
    "aa": {
      "rule": "R101",
      "path": "a.js"
    },
    "bb": {
      "rule": "R102",
      "path": "b<c>&.js"
    }
  }
}
`
	if got := string(b.Bytes()); got != want {
		t.Errorf("got %s", got)
	}
	for _, b := range []Baseline{b, NewBaseline(nil)} {
		back, err := ReadBaseline(b.Bytes())
		if err != nil || !reflect.DeepEqual(back, b) {
			t.Errorf("%v %+v", err, back)
		}
	}
	if back, err := ReadBaseline(Baseline{}.Bytes()); err != nil || back.Entries == nil {
		t.Errorf("%v %+v", err, back)
	}

	kept, ignored := b.Apply(fs)
	if !reflect.DeepEqual(kept, fs[2:]) || len(ignored) != 2 {
		t.Errorf("%+v %+v", kept, ignored)
	}
	for i, g := range ignored {
		if !reflect.DeepEqual(g, finding.Ignored{Finding: fs[i], Reason: "already there when Assay was added", Source: "baseline"}) {
			t.Errorf("%+v", g)
		}
	}
	if k, g := b.Apply(nil); k == nil || g == nil {
		t.Error("nil slices")
	}
}

func TestBaselineSafety(t *testing.T) {
	b, err := ReadBaseline([]byte(`{"version":1,"findings":{"cc":{"rule":"S100","path":"a.js"},"":{"rule":"R101","path":"a.js"},"aa":{"rule":"R101","path":"a.js"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []finding.Finding{
		{RuleID: "S100", Path: "a.js", Fingerprint: "cc"},
		{RuleID: "R101", Path: "a.js", Fingerprint: ""},
		{RuleID: "R102", Path: "a.js", Fingerprint: "aa"},
		{RuleID: "R101", Path: "b.js", Fingerprint: "aa"},
		{RuleID: "R101", Path: "a.js", Fingerprint: "ab"},
		{RuleID: "S100", Path: "a.js", Fingerprint: "aa"},
	} {
		if kept, ignored := b.Apply([]finding.Finding{f}); len(kept) != 1 || len(ignored) != 0 {
			t.Errorf("ignored %+v", f)
		}
	}
}

func TestReadBaselineRefuses(t *testing.T) {
	for _, s := range []string{
		``, `{`, `null`, `[]`, `1`, `{}`, `{"findings":{}}`, `{"version":2,"findings":{}}`, `{"version":0}`, `{"version":"1"}`, `{"version":null}`,
		`{"version":1,"findings":{}} x`, `{"version":1,"findings":{}}{}`, `{"version":1,"extra":1}`, `{"Version":1}`,
		`{"version":1,"findings":{"a":{"rule":"R101","path":"a","why":"x"}}}`, `{"version":1,"findings":[]}`,
		`{"version":1,"findings":{"a":{"rule":1}}}`, `{"version":2,"version":1}`, `{"version":1,}`,
	} {
		if b, err := ReadBaseline([]byte(s)); err == nil || len(b.Entries) != 0 {
			t.Errorf("%s: accepted: %+v", s, b)
		}
	}
}

func TestReadConfig(t *testing.T) {
	for _, s := range []string{"", " \n\t", "{}", `{"exclude":[],"rules":{},"accept":[]}`} {
		c, err := ReadConfig([]byte(s))
		if err != nil || !reflect.DeepEqual(c, DefaultConfig()) {
			t.Errorf("%q: %v %+v", s, err, c)
		}
	}
	d := DefaultConfig()
	if d.Pass != "C" || d.Off == nil || d.Levels == nil || d.Accept == nil {
		t.Errorf("%+v", d)
	}
	c, err := ReadConfig([]byte(`{"pass":"b","exclude":["vendor/**","**/*.min.js","docs/"],
		"rules":{"R102":"low","r104":"off","S100":"Info"},"accept":["0123456789abcdef"]}`))
	want := Config{Pass: "B", Exclude: []string{"vendor/**", "**/*.min.js", "docs/"}, Off: map[string]bool{"R104": true},
		Levels: map[string]finding.Severity{"R102": finding.Low, "S100": finding.Info}, Accept: map[string]bool{"0123456789abcdef": true}}
	if err != nil || !reflect.DeepEqual(c, want) {
		t.Errorf("%v %+v", err, c)
	}
}

func TestReadConfigRefuses(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{`, "JSON"}, {`nope`, "JSON"}, {`null`, "object"}, {`[]`, "object"}, {`{} x`, "JSON"}, {`{}{}`, "JSON"}, {`{"pass":"C",}`, "JSON"},
		{`{"pas":"C"}`, "pas"}, {`{"Pass":"C"}`, "Pass"}, {`{"pass":"A","pass":"D"}`, "pass"},
		{`{"pass":"F"}`, `"F"`}, {`{"pass":"f"}`, `"f"`}, {`{"pass":""}`, "pass"}, {`{"pass":"AB"}`, "AB"}, {`{"pass":3}`, "pass"}, {`{"pass":null}`, "pass"},
		{`{"rules":{"all":"off"}}`, "all"}, {`{"rules":{"*":"off"}}`, `"*"`}, {`{"rules":{"R1022":"low"}}`, "R1022"}, {`{"rules":{"R10":"low"}}`, "R10"},
		{`{"rules":{"R102":"none"}}`, "none"}, {`{"rules":{"R102":""}}`, "R102"}, {`{"rules":{"R102":false}}`, "R102"}, {`{"rules":{"R102":null}}`, "R102"},
		{`{"rules":["R102"]}`, "rules"}, {`{"rules":{"R102":"off","r102":"low"}}`, "R102"},
		{`{"rules":{"S100":"off"}}`, "S100"}, {`{"rules":{"s100":"off"}}`, "S100"}, {`{"rules":{"S100":" OFF "}}`, "S100"},
		{`{"accept":["0123456789ABCDEF"]}`, "0123456789ABCDEF"}, {`{"accept":["0123456789abcde"]}`, "0123456789abcde"},
		{`{"accept":["0123456789abcdeg"]}`, "0123456789abcdeg"}, {`{"accept":["0123456789abcdef0"]}`, "accept"}, {`{"accept":[1]}`, "accept"}, {`{"accept":"x"}`, "accept"},
		{`{"exclude":"docs/"}`, "exclude"}, {`{"exclude":[null]}`, "exclude"}, {`{"exclude":["a.js",7]}`, "exclude"},
	} {
		got, err := ReadConfig([]byte(c.in))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one naming %s", c.in, err, c.want)
		}
		if !reflect.DeepEqual(got, DefaultConfig()) {
			t.Errorf("%s: half-read settings came back: %+v", c.in, got)
		}
	}
	for _, p := range []string{"", " ", "*", "**", "**/*", "/", ".", "./",
		"***", "?*", "*?", "**/", "**/**", "**/**/*", "*/", "*/**", "**/*/**", "/**", "./**", "./**/*", "//", "././", "/."} {
		if _, err := ReadConfig(fmt.Appendf(nil, `{"exclude":["ok.js",%q]}`, p)); err == nil || !strings.Contains(err.Error(), "exclude") {
			t.Errorf("%q: error %v", p, err)
		}
	}
	for _, p := range []string{"*.js", "a", "docs/", "?.js", "src/*", "**/a", "*/*", "?", ".*", "*.*", "**/.*", ".github/"} {
		if _, err := ReadConfig(fmt.Appendf(nil, `{"exclude":[%q]}`, p)); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
}

func TestExcluded(t *testing.T) {
	for _, c := range []struct{ pattern, yes, no string }{
		{"vendor/**", "vendor/a.js vendor/a/b/c.js", "vendor a/vendor/b.js vendors/a.js"},
		{"**/*.min.js", "a.min.js a/b/c.min.js", "a.js a.min.js/b a.min.jsx"},
		{"docs/", "docs/x.md a/docs/x.md a/docs/b/c.md", "docs a/docs mydocs/x.md docs.md"},
		{"web/docs/", "web/docs/x.md web/docs/a/b.md", "a/web/docs/x.md web/docs docs/x.md web/x/docs/y"},
		{"/docs/", "docs/x.md", "a/docs/x.md"},
		{"./src/a.go", "src/a.go", "b/src/a.go"},
		{"*.min.js", "x.min.js a/b/x.min.js", "x.min.js/a x.js"},
		{"gen.go", "gen.go a/gen.go", "gen.go/a agen.go gen.gox"},
		{"src/*", "src/a.go", "src/a/b.go a/src/b.go src"},
		{"src/*/x.go", "src/a/x.go", "src/x.go src/a/b/x.go"},
		{"src/**/x.go", "src/x.go src/a/x.go src/a/b/x.go", "x.go src/a/y.go a/src/x.go"},
		{"**/test/**/x.go", "test/x.go a/b/test/c/x.go", "test/y.go x.go"},
		{"a?.go", "ab.go x/aé.go", "a.go abc.go a/.go"},
		{"src/a?b", "src/a-b", "src/a/b"},
		{"a.go", "a.go", "abgo A.go"},
		{"[ab].go", "[ab].go", "a.go"},
		{"*a*b*c", "abc xxaxxbxxc aabbcc", "acb ab"},
		{"packages/*/dist/", "packages/a/dist/x.js packages/a/dist/b/c.js", "packages/dist/x.js packages/a/b/dist/x.js"},
	} {
		cfg := Config{Exclude: []string{"never-this", c.pattern}}
		for _, p := range strings.Fields(c.yes) {
			if !cfg.Excluded(p) {
				t.Errorf("%s should match %s", c.pattern, p)
			}
		}
		for _, p := range strings.Fields(c.no) {
			if cfg.Excluded(p) {
				t.Errorf("%s should not match %s", c.pattern, p)
			}
		}
	}
	if DefaultConfig().Excluded("a.js") || (Config{Exclude: []string{"", "/", "a"}}).Excluded("") {
		t.Error("nothing to match, yet it matched")
	}
}

// The matcher has to agree with a regular expression built from the same rules.
func TestExcludedAgainstRegexp(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	pick := func(from []string, n int) string {
		var out []string
		for range n {
			out = append(out, from[r.Intn(len(from))])
		}
		return strings.Join(out, "/")
	}
	for range 5000 {
		pattern := pick([]string{"**", "**", "*", "a", "b", "a*", "*b", "?", "a?b", "*a*b"}, 2+r.Intn(4))
		path := pick([]string{"a", "b", "ab", "aab", "axb", "ba"}, 1+r.Intn(6))
		re := "^"
		parts := strings.Split(pattern, "/")
		for i, s := range parts {
			last := i == len(parts)-1
			switch {
			case s == "**" && last:
				re += "([^/]+/)*[^/]+"
			case s == "**":
				re += "([^/]+/)*"
			default:
				re += strings.NewReplacer("*", "[^/]*", "?", "[^/]").Replace(s)
				if !last {
					re += "/"
				}
			}
		}
		want := regexp.MustCompile(re + "$").MatchString(path)
		if got := (Config{Exclude: []string{pattern}}).Excluded(path); got != want {
			t.Fatalf("%s on %s: got %v, want %v", pattern, path, got, want)
		}
	}
}

func TestExcludedIsFast(t *testing.T) {
	path := strings.Repeat("a/", 2000) + "b"
	name := strings.Repeat("a", 5000) + "b"
	start := time.Now()
	for _, p := range []string{
		"**/**/**/**/a", strings.Repeat("**/", 200) + "a", strings.Repeat("**/a/", 100) + "c", strings.Repeat("*a", 100) + "c", strings.Repeat("**/*a*/", 100) + "c",
	} {
		c := Config{Exclude: []string{p}}
		if c.Excluded(path) || c.Excluded(name) {
			t.Errorf("%.30s matched", p)
		}
	}
	for _, p := range []string{strings.Repeat("*/", 20000) + "*", strings.Repeat("**/", 20000), strings.Repeat("*", 50000)} {
		excludesAll(p)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %v", d)
	}
}

func FuzzParse(f *testing.F) {
	f.Add("js", "x() /* assay:ignore R101 until=2027-03-01 -- some good reason */\n")
	f.Add("sql", "-- assay:ignore\n/* assay:ignore R101 --*/")
	f.Add("python", "# assay:ignore R101 -- \xff\xfe\n\"\"\"")
	f.Fuzz(func(t *testing.T, lang, src string) {
		lines := strings.Count(src, "\n") + 1
		for _, c := range parse(lang, src) {
			if c.Line < 1 || c.Line > lines || c.Target > lines || c.Target != 0 && c.Target < c.Line {
				t.Fatalf("%+v", c)
			}
			if c.Problem == "" && (c.Target == 0 || len(c.Rules) == 0 || len([]rune(c.Reason)) < 10) {
				t.Fatalf("valid, but %+v", c)
			}
		}
	})
}
