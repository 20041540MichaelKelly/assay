package taint

import (
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

func files(m map[string]string) *Project {
	read := func(p string) (finding.File, bool) {
		s, ok := m[p]
		return finding.File{Path: p, Lang: finding.LangOf(p), Content: []byte(s)}, ok
	}
	return &Project{Read: read, List: func(d string) (out []string) {
		for p := range m {
			if path.Dir(p) == d {
				out = append(out, path.Base(p))
			}
		}
		sort.Strings(out)
		return
	}, Files: func() (out []string) {
		for p := range m {
			out = append(out, p)
		}
		return
	}}
}

func open(m map[string]string) string {
	p := files(m)
	var names, out []string
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f, _ := p.Read(n)
		for _, x := range p.OpenRoutes(f) {
			out = append(out, x.Path+":"+itoa(x.Line))
		}
	}
	return strings.Join(out, " ")
}

func with(m map[string]string, more ...string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	for i := 0; i < len(more); i += 2 {
		out[more[i]] = more[i+1]
	}
	return out
}

func TestOpenRoutes(t *testing.T) {
	// Next.js, with a check whose name says nothing
	next := map[string]string{
		"lib/gate.ts": "import { getSession } from './s'\nexport async function whoGoesThere() {\n  const s = await getSession()\n  if (!s) throw new Response('no', { status: 401 })\n  return s.user\n}\n",
		"lib/s.ts":    "export async function getSession() { return cookies().get('s') }\n",
	}
	for _, n := range []string{"orders", "users", "teams", "files", "plans", "notes"} {
		next["app/api/"+n+"/route.ts"] = "import { whoGoesThere } from '@/lib/gate'\nexport async function GET(req: Request) {\n  const user = await whoGoesThere()\n  return Response.json(await db." + n + ".findMany({ where: { user } }))\n}\n"
	}
	bad := "import { db } from '@/lib/db'\nexport async function DELETE(req: Request) {\n  await db.order.delete({ where: { id: 1 } })\n  return new Response(null)\n}\n"
	wrapped := map[string]string{"lib/api.ts": "export const door = (h) => async (req) => {\n  const s = await read(req)\n  if (!s) return NextResponse.json({}, { status: 403 })\n  return h(req, s)\n}\n"}
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		wrapped["app/api/"+n+"/route.ts"] = "import { door } from '../../../lib/api'\nexport const POST = door(async (req, s) => {\n  return Response.json(await save(req))\n})\n"
	}
	trpc := map[string]string{"server/trpc.ts": "export const memberProcedure = t.procedure.use(({ ctx, next }) => {\n  if (!ctx.user) throw new TRPCError({ code: 'UNAUTHORIZED' })\n  return next()\n})\nexport const plainProcedure = t.procedure\n",
		"server/r.ts": "import { memberProcedure, plainProcedure } from './trpc'\nexport const r = router({\n  a: memberProcedure.query(() => x()),\n  b: memberProcedure.input(z.string()).mutation(() => x()),\n  c: memberProcedure.query(() => x()),\n  d: memberProcedure.query(() => x()),\n})\n"}
	fast := map[string]string{"deps.py": "def who(token: str = Header()):\n    u = find(token)\n    if not u:\n        raise HTTPException(status_code=401)\n    return u\n",
		"api.py": "from deps import who\n\n@app.get('/a')\ndef a(u=Depends(who)):\n    return 1\n\n@app.get('/b')\ndef b(u=Depends(who)):\n    return 1\n\n@app.post('/c')\nasync def c(item: Item, u: User = Depends(who)):\n    return 1\n"}
	gin := map[string]string{"go.mod": "module a\n", "mw/mw.go": "package mw\nfunc Members() gin.HandlerFunc {\n\treturn func(c *gin.Context) {\n\t\tif c.GetHeader(\"X\") == \"\" {\n\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n\t\t}\n\t}\n}\n",
		"main.go": "package main\nimport \"a/mw\"\nfunc main() {\n\tr := gin.New()\n\tr.GET(\"/a\", mw.Members(), a)\n\tr.GET(\"/b\", mw.Members(), b)\n\tr.POST(\"/c\", mw.Members(), c)\n\tr.DELETE(\"/d\", d)\n}\nfunc a(c *gin.Context) {}\nfunc b(c *gin.Context) {}\nfunc c(c *gin.Context) {}\nfunc d(c *gin.Context) { db.Delete(c.Param(\"id\")) }\n"}
	actions := map[string]string{"lib/safe.ts": "export async function me() {\n  const s = await auth0()\n  if (!s) redirect('/login')\n  return s\n}\n",
		"app/actions.ts": "'use server'\nimport { me } from '../lib/safe'\nexport async function a() { const u = await me(); await x(u) }\nexport async function b() { const u = await me(); await x(u) }\nexport async function c() { const u = await me(); await x(u) }\nexport async function removeAll() { await db.x.deleteMany() }\n"}
	for _, c := range []struct {
		name string
		m    map[string]string
		want string
	}{
		{"Next.js, all fine", next, ""},
		{"Next.js, one open", with(next, "app/api/orders/purge/route.ts", bad), "app/api/orders/purge/route.ts:2"},
		{"Next.js, open on purpose", with(next, "app/api/webhooks/stripe/route.ts", bad), ""},
		{"Next.js, asks by itself", with(next, "app/api/x/route.ts", strings.Replace(bad, "  await", "  if (!req.headers.get('x')) return new Response('', { status: 401 })\n  await", 1)), ""},
		{"Next.js, another check", with(next, "app/api/x/route.ts", strings.Replace(bad, "  await", "  await requireAdmin()\n  await", 1)), ""},
		{"Next.js, few to compare with", map[string]string{"app/api/x/route.ts": bad, "app/api/y/route.ts": next["app/api/orders/route.ts"], "lib/gate.ts": next["lib/gate.ts"]}, ""},
		{"wrapped", with(wrapped, "app/api/z/route.ts", "export const POST = async (req) => {\n  return Response.json(await save(req))\n}\n"), "app/api/z/route.ts:1"},
		{"wrapped, all fine", wrapped, ""},
		{"tRPC", with(trpc, "server/r.ts", strings.Replace(trpc["server/r.ts"], "\n})", "\n  e: plainProcedure.mutation(() => x()),\n})", 1)), "server/r.ts:7"},
		{"tRPC, all fine", trpc, ""},
		{"FastAPI", with(fast, "api.py", fast["api.py"]+"\n@app.delete('/d')\ndef d(id: int):\n    drop(id)\n"), "api.py:15"},
		{"FastAPI, a check for all", with(fast, "api.py", "from deps import who\nr = APIRouter(dependencies=[Depends(who)])\n"+strings.ReplaceAll(fast["api.py"], "@app", "@r")+"\n@r.delete('/d')\ndef d(id: int):\n    drop(id)\n"), ""},
		{"Go", gin, "main.go:8"},
		{"Go, a check for all", with(gin, "main.go", strings.Replace(gin["main.go"], "gin.New()\n", "gin.New()\n\tr.Use(mw.Members())\n", 1)), ""},
		{"server actions", actions, "app/actions.ts:6"},
	} {
		if got := open(c.m); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}

	p := files(with(next, "app/api/orders/purge/route.ts", bad))
	f, _ := p.Read("app/api/orders/purge/route.ts")
	x := p.OpenRoutes(f)[0]
	if !strings.Contains(x.Message, "6 of the 6 other Next.js routes") || !strings.Contains(x.Message, "whoGoesThere()") || len(x.Trace) != 4 || x.Trace[0].Path != "lib/gate.ts" || x.Trace[0].Line != 2 {
		t.Errorf("%s\n%+v", x.Message, x.Trace)
	}
	f, _ = p.Read("app/api/orders/route.ts")
	if got := strings.Join(p.Checks(f), " "); got != "whoGoesThere" {
		t.Errorf("checks: %q", got)
	}
}
