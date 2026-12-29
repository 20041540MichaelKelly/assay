package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Files with thousands of the same thing. Each of these once took minutes, or
// never ended, because every one was compared with, or read again for, all others.
func TestGiantFiles(t *testing.T) {
	many := func(n int, f string) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString(strings.ReplaceAll(f, "#", fmt.Sprint(i)))
		}
		return b.String()
	}
	for name, src := range map[string]string{
		"calls on calls":    "const a = q" + many(20000, ".then((r#) => r#.x)\n") + ";\n",
		"actions":           "\"use server\";\nconst x = { Query: { a: 1 } };\n" + many(20000, "export async function f#(a, b) { return g(a, b); }\n"),
		"procedures":        "import { z } from \"zod\";\nconst r = router({\n" + many(4000, "  p#: publicProcedure.input(z.object({ id#: z.number(), s: z.string() })).mutation(async ({ input }) => { run(\"x \" + input.s) }),\n") + "});\n",
		"slow patterns":     many(2000, "const r# = /(a+)+b#/; r#.test(req.body.x);\n"),
		"mergers":           many(10000, "function m#(a, b) { for (const k in b) { if (typeof b[k] === \"object\") m#(a[k], b[k]); else a[k] = b[k]; } return a; }\n"),
		"cases":             "module.exports = function (x, o) { let c = \"\"; switch (x) {\n" + many(20000, "  case \"k#\": c += o.v#; break;\n") + "} require(\"child_process\").exec(c); };\n",
		"input, everywhere": many(20000, "const b# = req.body.a#.b#.c#.trim().toLowerCase();\n"),
		"else if":           "function f(req) { " + many(20000, "if (req.body.a === #) { g(req.body.b); } else ") + "{ } }\n",
	} {
		from := time.Now()
		r := GradeText(nil, map[string]string{"a.ts": src}, from)
		if d := time.Since(from); d > 40*time.Second {
			t.Errorf("%s took %v", name, d)
		}
		if r.Grade == "-" {
			t.Errorf("%s was not looked at", name)
		}
	}
}
