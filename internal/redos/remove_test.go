package redos

import "testing"

func TestComesBack(t *testing.T) {
	for _, c := range []struct{ re, flags, in, out string }{
		{`\.\.\/`, "g", "....//", "../"},
		{`\.\.\/`, "", "../../", "../"},
		{`\.\.(\/|\\)`, "g", "....//", "../"},
		{`<script[^>]*>`, "gi", "<scr<script>ipt>", "<script>"},
		{`<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>`, "gi", "<script><script></script></script>", ""},
		{`<!--`, "g", "<!<!----", "<!--"},
		{`javascript:`, "gi", "javascjavascript:ript:", "javascript:"},
		{`<[^>]*>`, "g", "", ""}, // a half-open tag is swallowed whole
		{`\.\.`, "g", "", ""},
		{`(\.\.\/)+`, "g", "....//", "../"},
		{`[^\w.-]`, "g", "", ""},
		{`\s+`, "g", "", ""},
		{`[<>]`, "g", "", ""},
		{`\.\/`, "g", "", ""},
	} {
		r := Pattern(c.re, c.flags, false, c.flags != "" && c.flags != "i")
		in, out, ok := r.ComesBack()
		if ok != (c.in != "") {
			t.Errorf("/%s/%s: %q → %q %v", c.re, c.flags, in, out, ok)
			continue
		}
		if !ok {
			continue
		}
		if got := r(in); got != out || c.out != "" && (in != c.in || out != c.out) {
			t.Errorf("/%s/%s: %q → %q (says %q), want %q → %q", c.re, c.flags, in, got, out, c.in, c.out)
		}
	}
	if in, out, ok := Plain("../", true).ComesBack(); !ok || in != "....//" || out != "../" {
		t.Error("plain:", in, out, ok)
	}
	if _, _, ok := Pattern("(", "g", false, true).ComesBack(); ok {
		t.Error("a pattern that cannot be read")
	}
}
