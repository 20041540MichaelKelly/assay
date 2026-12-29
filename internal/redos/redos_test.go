package redos

import (
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

func TestHangs(t *testing.T) {
	for _, c := range []struct {
		re, flags string
		want      bool
	}{
		{`(a+)+$`, "", true},
		{`^(a|a)*$`, "", true},
		{`^(\w+\s?)*$`, "", true},
		{`^(.*,)+(.+)?$`, "", true},                                                          // brace-expansion, CVE-2017-18077
		{`^\s*(?:''|"")?\s*(?:,\s*(?:''|"")?\s*)*$`, "", true},                               // fast-csv, CVE-2020-26256
		{`"((?:\\[\x00-\x7f]|[^\x00-\x08\x0a-\x1f\x7f"])*)"`, "", true},                      // websocket-extensions, CVE-2020-7662
		{`^\b_((?:__|[\s\S])+?)_\b|^\*((?:\*\*|[\s\S])+?)\*(?!\*)`, "", true},                // marked, CVE-2017-16114
		{`(x86_64|aarch64)\ (\d+)+\.(\d+)+\.(\d+)+.*Chrome.*(?:CitrixChromeApp)$`, "", true}, // uap-core, CVE-2018-20164
		{`^(ab|a|b)*$`, "", true},
		{`^(?: {4}[^\n]+\n*)+(?:\n *)+\n?`, "", true},
		{`^([*_])\1((?:\[.*?\][([].*?[)\]]|<.*?>|.)*?)\1\1(?!\1)`, "", true}, // through a back reference
		{`(\w+)(?:=(?:"((?:\\.|[^"])*)"))?`, "g", true},                      // matches in the end, after all that work
		{`(?=(a+)+b)a`, "", true},                                            // inside a look ahead
		{`^(A+)+$`, "i", true},

		{`(a+)+`, "", false},       // nothing after it, so it never has to go back
		{`^(a+)+[^]*$`, "", false}, // whatever follows is taken
		{`^(::)?(((\d{1,3}\.){3}(\d{1,3}){1})?([0-9a-f]){0,4}:{0,2}){1,8}(::)?$`, "i", false}, // runs out of rounds
		{`^(?:a|b)*$`, "", false},   // no text fits both
		{`^(\d+,)*\d+$`, "", false}, // the comma decides
		{`^[\w.]+@[\w.]+$`, "", false},
		{`^\s+|\s+$`, "g", false}, // slow on long input, but it does not hang
		{`^\d{4}-\d{2}-\d{2}$`, "", false},
		{`^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?!$)|$)){4}$`, "", false},
		{`(`, "", false}, {`a{2`, "", false}, {`[`, "", false}, {`*`, "", false}, {`\`, "", false}, {``, "", false},
	} {
		v, ok := Hangs(c.re, c.flags, false)
		if ok != c.want {
			t.Errorf("/%s/%s: got %v, want %v (%+v)", c.re, c.flags, ok, c.want, v)
		}
		if !ok {
			continue
		}
		// the claim has to hold: a little more input, a lot more work
		p := compiled(t, c.re, c.flags)
		n := (v.Length - len([]rune(v.Prefix+v.Suffix))) / len([]rune(v.Pump))
		a, _, _ := p.search(v.Input(n-1), 1<<30)
		b, _, _ := p.search(v.Input(n), 1<<30)
		if b != v.Steps || float64(b) < 1.1*float64(a) {
			t.Errorf("/%s/: %d then %d steps, but it said %d", c.re, a, b, v.Steps)
		}
	}
}

func compiled(t *testing.T, re, flags string) *program {
	t.Helper()
	n, groups, err := parse(re, flags, false)
	if err != nil {
		t.Fatal(re, err)
	}
	p, err := compile(n, groups, false)
	if err != nil {
		t.Fatal(re, err)
	}
	p.every = strings.Contains(flags, "g")
	return p
}

func TestSlow(t *testing.T) {
	for _, c := range []struct {
		re     string
		degree int
	}{
		{`\s+$`, 2}, {`\s*\n\s*`, 2}, {` *, *`, 2}, {`<%([\s\S]+?)%>`, 2}, {`^.+@.*\..+$`, 3}, {`^([^-]+)-([^?]+)([?\S*]*)$`, 2}, {`(.*)x(.*)y(.*)z$`, 3},
		{`^\s+`, 0}, {`(?<=^|\/)\(.+?\)(?=$|\/)`, 0}, {`^[a-z]+$`, 0}, {`^\d+(,\d+)*$`, 0}, {`[&<>]`, 0},
	} {
		v, ok := Check(c.re, "", false)
		if ok != (c.degree > 0) || v.Degree != c.degree || v.Exponential {
			t.Errorf("/%s/: %v degree %d, want %d", c.re, ok, v.Degree, c.degree)
		}
	}
}

// The matcher has to agree with the real one. Answers checked in Node.
func TestSearch(t *testing.T) {
	for _, c := range []struct {
		re, flags, text string
		want            bool
	}{
		{`^a.c$`, "", "abc", true}, {`^a.c$`, "", "a\nc", false}, {`^a.c$`, "s", "a\nc", true}, {`^b`, "", "a\nb", false}, {`^b`, "m", "a\nb", true},
		{`(a)(b)?\2c`, "", "ac", true}, {`(a|b)\1`, "", "ab", false}, {`(a|b)\1`, "", "abb", true}, {`(?<x>a)\k<x>`, "", "aa", true},
		{`(?<=\$)\d+`, "", "$42", true}, {`(?<!\$)\b\d+`, "", "$42", false}, {`foo(?!bar)`, "", "foobar", false}, {`foo(?=bar)`, "", "foobar", true},
		{`\bcat\b`, "", "a cat.", true}, {`\Bcat`, "", "a cat", false}, {`[^\W\d]`, "", "123_", true}, {`[a-c\d-]x`, "", "-x", true}, {`A`, "i", "a", true},
		{`a{2,3}b`, "", "aab", true}, {`a{2,3}b`, "", "ab", false}, {`a{,2}`, "", "a{,2}", true}, {`x{2`, "", "x{2", true}, {`(?:)*x`, "", "x", true}, {`(a*)*b`, "", "aab", true},
		{`\u0041\x42\t`, "", "AB\t", true}, {`[]`, "", "a", false}, {`[^]`, "", "\n", true}, {`(z)((a+)?(b+)?(c))*`, "", "zaacbbbcac", true}, {`a??b`, "", "ab", true},
	} {
		if _, got, _ := compiled(t, c.re, c.flags).search(c.text, 1<<20); got != c.want {
			t.Errorf("/%s/%s on %q: %v", c.re, c.flags, c.text, got)
		}
	}
	for _, c := range []struct {
		re, text string
		want     bool
	}{
		{`(?P<x>a)(?P=x)$`, "aa", true}, {`a$`, "a\n", true}, {`a\Z`, "a\n", false}, {`(?>a+)a`, "aaa", false}, {`a++b`, "aab", true}, {`(?i)A(?-i:b)`, "ab", true}, {`(?i)A(?-i:b)`, "aB", false}, {`[]a]`, "]", true},
	} {
		n, groups, err := parse(c.re, "", true)
		if err != nil {
			t.Fatal(c.re, err)
		}
		p, _ := compile(n, groups, true)
		if _, got, _ := p.search(c.text, 1<<20); got != c.want {
			t.Errorf("python %s on %q: %v", c.re, c.text, got)
		}
	}
}

func TestScan(t *testing.T) {
	scan := func(path, src string) string {
		var out []string
		for _, f := range Scan(finding.File{Path: path, Lang: finding.LangOf(path), Content: []byte(src)}) {
			out = append(out, f.Snippet)
			if f.CWE == "" || f.Fix == "" || !strings.Contains(f.Message, "steps") {
				t.Errorf("%+v", f)
			}
		}
		return strings.Join(out, "|")
	}
	for _, c := range [][3]string{
		{"a.js", "const ok = /^[a-z]+$/;\nconst bad = /^(a+)+$/;\n", "const bad = /^(a+)+$/;"},
		{"a.ts", "const r = new RegExp('^(\\\\w+\\\\s?)*$');", "const r = new RegExp('^(\\\\w+\\\\s?)*$');"},
		{"a.ts", "const r = `${s.replace(/(a+)+$/, '')}`;", "const r = `${s.replace(/(a+)+$/, '')}`;"},
		{"a.js", "// /(a+)+$/\nconst s = '/(a+)+$/';", ""},
		{"a.py", "import re\nP = re.compile(r'^(\\w+\\s?)*$')\n", "P = re.compile(r'^(\\w+\\s?)*$')"},
		{"a.py", "import re\nre.match('^(a+)+$', s)\n", "re.match('^(a+)+$', s)"},
		{"a.go", "var r = regexp.MustCompile(`(a+)+$`)", ""}, // Go does not go back
	} {
		if got := scan(c[0], c[1]); got != c[2] {
			t.Errorf("%s: %q, want %q", c[1], got, c[2])
		}
	}
}

func TestExplain(t *testing.T) {
	v, _ := Hangs(`^(a+)+$`, "", false)
	if s := v.Explain(); !strings.Contains(s, "every character more doubles that") || !strings.Contains(s, `"a`) || !strings.Contains(s, ".repeat(") {
		t.Error(s)
	}
	v, _ = Check(`\s+$`, "", false)
	if s := v.Explain(); !strings.Contains(s, "four times the work") {
		t.Error(s)
	}
}

// Nothing may make the checker itself hang.
func TestHostile(t *testing.T) {
	for _, re := range []string{
		strings.Repeat("(a+)+", 200), strings.Repeat("(", 500), strings.Repeat("(a|", 100) + strings.Repeat(")*", 100), strings.Repeat("a?", 400) + strings.Repeat("a", 400),
		"(" + strings.Repeat("a|", 900) + "a)*b", "((a{1,100}){1,100}){1,100}b", strings.Repeat(`(\w*|\s*|\d*)*`, 60), strings.Repeat("(?=", 80) + strings.Repeat(")", 80), strings.Repeat("[a-z]*", 300),
		"(?<=" + strings.Repeat("a*", 50) + ")b", `(\1a|b)*c`, "(?:" + strings.Repeat("[^", 100),
	} {
		start := time.Now()
		Check(re, "", false)
		Check(re, "", true)
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%.60s took %v", re, d)
		}
	}
}

func FuzzCheck(f *testing.F) {
	for _, s := range []string{`(a+)+$`, `^(\w+\s?)*$`, `[^\]a-z]{2,}?x|(?!b)`, `(?<n>a)\k<n>\1(?<=x)`, `(?P<n>a)(?P=n)(?i:x)`, `\u{1F600}\p{L}\cA`, `(?>a+)++`} {
		f.Add(s, "i")
	}
	f.Fuzz(func(t *testing.T, re, flags string) {
		for _, python := range []bool{false, true} {
			if v, ok := (question{re, flags, python, true}).answer(); ok && (v.Pump == "" || v.Steps < 1 || v.Explain() == "") {
				t.Errorf("%q: %+v", re, v)
			}
		}
	})
}
