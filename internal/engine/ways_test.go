package engine

import (
	_ "embed"
	"regexp"
	"strings"
	"testing"
	"time"
)

//go:embed testdata/ways-out.txt
var waysOut string

var reImports = regexp.MustCompile(`^(?:import [^;]+; )+`)

// program puts a line of the table into a small web server. x is what the X in it stands for.
func program(lang, code, x string) (path, src string) {
	switch lang {
	case "js":
		imports := reImports.FindString(code)
		return "a.js", imports + "\napp.get(\"/x\", async (req, res) => {\n  " + strings.ReplaceAll(code[len(imports):], "X", x) + ";\n});\n"
	case "go":
		return "a.go", "package main\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tx := " + x + "\n\t" + strings.ReplaceAll(code, "X", "x") + "\n}\n"
	}
	var imports, body strings.Builder
	def := "def x():\n"
	for _, l := range strings.Split(code, `\n`) {
		if strings.HasPrefix(l, "import ") || strings.HasPrefix(l, "from ") {
			imports.WriteString(l + "\n")
			continue
		}
		if strings.Contains(l, "await ") || strings.HasPrefix(l, "async ") {
			def = "async def x():\n"
		}
		body.WriteString("    " + strings.ReplaceAll(l, "X", x) + "\n")
	}
	return "a.py", "from flask import request\n" + imports.String() + "\n@app.route(\"/x\")\n" + def + body.String()
}

// Every way to do damage that Assay knows, and the ones it is known to miss.
func TestWaysOut(t *testing.T) {
	input := map[string]string{"js": "req.query.x", "py": `request.args["x"]`, "go": `r.FormValue("x")`}
	n, missed := 0, 0
	for _, l := range strings.Split(waysOut, "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 4 {
			continue
		}
		lang, rule, name, code := f[0], f[1], f[2], f[3]
		n++
		path, src := program(lang, code, input[lang])
		r := GradeText(nil, map[string]string{path: src}, time.Now())
		got := "-"
		if len(r.Findings) > 0 {
			got = r.Findings[0].RuleID
		}
		if got != rule {
			t.Errorf("%s %s: got %s, want %s\n%s", lang, name, got, rule, src)
		}
		if rule == "-" {
			missed++
			continue
		}
		if rule[0] == 'T' { // the others go by the call alone
			path, src = program(lang, code, `"a"`)
			if r := GradeText(nil, map[string]string{path: src}, time.Now()); len(r.Findings) > 0 {
				t.Errorf("%s %s, with nothing coming in: %s\n%s", lang, name, r.Findings[0].RuleID, src)
			}
		}
	}
	if n < 240 || missed > 29 {
		t.Errorf("%d ways, %d not found", n, missed)
	}
}
