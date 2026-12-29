package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

func with(m map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "" {
			delete(out, kv[i])
		} else {
			out[kv[i]] = kv[i+1]
		}
	}
	return out
}

// Grading text in memory has to give what grading the same push in git gives.
func TestGradeText(t *testing.T) {
	was := map[string]string{
		"package.json": `{"dependencies":{"pg":"8"}}`,
		"r.js":         "import { find } from './db.js';\nrouter.get('/a', requireAuth, async (req, res) => res.json(await find(1)));\n",
		"db.js":        "export const find = (id) => db.query('SELECT * FROM u WHERE id = $1', [id]);\n",
		"old.js":       "eval(location.hash);\n",
	}
	for name, is := range map[string]map[string]string{
		"nothing":            was,
		"a hole":             with(was, "r.js", "import { find } from './db.js';\nrouter.get('/a', requireAuth, async (req, res) => res.json(await db.query('SELECT ' + req.query.q)));\n"),
		"in the other file":  with(was, "r.js", strings.Replace(was["r.js"], "find(1)", "find(req.query.id)", 1), "db.js", "export const find = (id) => db.query('SELECT * FROM u WHERE id = ' + id);\n"),
		"a check taken out":  with(was, "r.js", strings.Replace(was["r.js"], "requireAuth, ", "", 1)),
		"a hole repaired":    with(was, "old.js", "log(location.hash);\n"),
		"a file taken away":  with(was, "old.js", ""),
		"a file with no end": with(was, "new.js", "eval(location.hash)"),
	} {
		w := newWorld(t, was)
		w.git("switch", "-qc", "f")
		change := map[string]string{}
		for p, s := range is {
			if was[p] != s {
				change[p] = s
			}
		}
		for p := range was {
			if _, ok := is[p]; !ok {
				w.git("rm", "-q", p)
			}
		}
		if len(change) > 0 || len(is) < len(was) {
			w.commit(name, change)
		}
		a, b := w.grade(Push{}), GradeText(was, is, time.Now())
		if a.Grade != b.Grade || a.Score != b.Score || ruleIDs(a.Findings) != ruleIDs(b.Findings) || ruleIDs(a.Fixed) != ruleIDs(b.Fixed) || a.Files != b.Files || a.Lines != b.Lines {
			t.Errorf("%s:\n git %s %d [%s] fixed [%s] %d files %d lines\ntext %s %d [%s] fixed [%s] %d files %d lines", name,
				a.Grade, a.Score, ruleIDs(a.Findings), ruleIDs(a.Fixed), a.Files, a.Lines, b.Grade, b.Score, ruleIDs(b.Findings), ruleIDs(b.Fixed), b.Files, b.Lines)
		}
		for i := range b.Findings {
			if i < len(a.Findings) && (a.Findings[i].Line != b.Findings[i].Line || a.Findings[i].Path != b.Findings[i].Path || a.Findings[i].Fingerprint != b.Findings[i].Fingerprint) {
				t.Errorf("%s: %+v\n%+v", name, a.Findings[i], b.Findings[i])
			}
		}
	}
}

// Input can come in through one file and do its damage in another. The repair
// then belongs in the other one.
func TestRepairInTheOtherFile(t *testing.T) {
	m := map[string]string{
		"r.js":   "import { shrink } from './lib.js';\napp.post('/s', async (req, res) => {\n  await shrink(req.query.w);\n  res.end();\n});\n",
		"lib.js": "import { exec } from 'node:child_process';\nexport function shrink(w) {\n  exec(`convert a.png -resize ${w} b.png`);\n}\n",
	}
	r := GradeText(nil, m, time.Now())
	var x finding.Finding
	for _, f := range r.Findings {
		if f.RuleID == "T202" {
			x = f
		}
	}
	if x.Path != "r.js" || x.Trace[len(x.Trace)-1].Path != "lib.js" {
		t.Fatalf("%+v", r.Findings)
	}
	y, ok := FixText(m, x.Fingerprint)
	want := "import { execFile } from 'node:child_process';\nexport function shrink(w) {\n  execFile('convert', ['a.png', '-resize', w, 'b.png']);\n}\n"
	if !ok || y.File != "lib.js" || y.After != want || y.Finding.Path != "r.js" {
		t.Fatalf("%v %s\n%s", ok, y.File, y.After)
	}
	if r := GradeText(nil, with(m, y.File, y.After), time.Now()); len(r.Findings) > 0 {
		t.Errorf("still there: %+v", r.Findings)
	}
	if _, ok := FixText(m, "0000"); ok {
		t.Error("a repair for nothing")
	}
}

// A route can turn people away in its own way, with a function of any name.
func TestRouteOpened(t *testing.T) {
	who := "import { cookies } from 'next/headers';\nexport async function whoIsThis() {\n  return read((await cookies()).get('me'));\n}\n"
	was := map[string]string{
		"lib/who.ts":           who,
		"app/api/a/route.ts":   "import { whoIsThis } from '@/lib/who';\nexport async function DELETE(req) {\n  const me = await whoIsThis();\n  if (!me) return new Response(null, { status: 401 });\n  await db.note.deleteMany();\n  return new Response(null, { status: 204 });\n}\n",
		"app/api/new/route.ts": "export async function GET() {\n  return Response.json(1);\n}\n",
	}
	const open = "export async function DELETE(req) {\n  await db.note.deleteMany();\n  return new Response(null, { status: 204 });\n}\n"
	for _, c := range []struct{ name, src, want string }{
		{"taken out", open, "G301"},
		{"written another way", "import { whoIsThis } from '@/lib/who';\nexport async function DELETE() {\n  if (!(await whoIsThis())) return Response.json({ error: 'Unauthorized' }, { status: 403 });\n  await db.note.deleteMany();\n  return new Response(null, { status: 204 });\n}\n", ""},
		{"moved to a function that asks", "import { mine } from '@/lib/mine';\nexport async function DELETE() {\n  await mine();\n  await db.note.deleteMany();\n  return new Response(null, { status: 204 });\n}\n", ""},
		{"moved to a wrapper", "import { crew } from '@/lib/crew';\nexport const DELETE = crew(async () => {\n  await db.note.deleteMany();\n  return new Response(null, { status: 204 });\n});\n", ""},
		{"handed to code that is not here", "import { notes } from 'notes-kit';\nexport async function DELETE(req) {\n  return notes.remove(req);\n}\n", ""},
		{"the route is gone", "export async function GET() {\n  return Response.json(1);\n}\n", ""},
	} {
		is := with(was, "app/api/a/route.ts", c.src,
			"lib/mine.ts", "export async function mine() {\n  if (!(await who())) throw new Response('no', { status: 401 });\n}\n",
			"lib/crew.ts", "export const crew = (f) => async (req) => (await who(req)) ? f(req) : new Response('no', { status: 401 });\n")
		r := GradeText(was, is, time.Now())
		if got := ruleIDs(r.Findings); got != c.want {
			t.Errorf("%s: got %q, want %q: %+v", c.name, got, c.want, r.Findings)
		}
		if c.want != "" {
			f := r.Findings[0]
			if f.Path != "app/api/a/route.ts" || f.Line != 1 || !strings.Contains(f.Message, "DELETE /api/a ") || !strings.Contains(f.Snippet, "401") {
				t.Errorf("%s: %+v", c.name, f)
			}
		}
	}
}
