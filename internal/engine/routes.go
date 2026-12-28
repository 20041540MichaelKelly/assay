package engine

import (
	"regexp"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

var (
	reJSRoute = regexp.MustCompile("(?:^|[^\\w.])(?:app|api|server|fastify|\\w*[rR]outer|\\w*[rR]outes)\\.(get|post|put|patch|delete|all)\\(\\s*(?:[\"'`]([^\"'`]*)[\"'`])")
	rePyRoute = regexp.MustCompile(`^\s*@\w+(?:\.\w+)*\.(?:route|get|post|put|patch|delete)\(\s*[rf]?["']([^"']*)["']`)
	reGuarded = regexp.MustCompile(`(?i)auth|login|logged|permission|require|ensure|protect|guard|session|admin|role|jwt|token|current_user|verify`)
	// routes that are meant to be open
	rePublic = regexp.MustCompile(`(?i)(login|logout|log-?in|sign-?in|sign-?up|sign-?out|register|auth|oauth|callback|forgot|reset|verify|confirm|health|healthz|ready|live|ping|status|metrics|version|webhooks?|public|static|assets|robots|favicon|sitemap|docs|openapi|swagger|about|home|terms|privacy|csrf|token)\b|^/?$|\*`)
)

type route struct {
	path    string
	line    int
	col     int
	text    string // up to where the handler starts
	guarded bool
}

func routes(f finding.File) []route {
	var out []route
	code := strings.Split(string(lex.Code(f)), "\n")
	for i, l := range code {
		switch f.Lang {
		case "js":
			m := reJSRoute.FindStringSubmatchIndex(l)
			if m == nil {
				continue
			}
			// the middleware sits between the path and the handler
			rest := strings.Join(code[i:min(len(code), i+6)], "\n")[m[5]+1:]
			for _, end := range []string{"=>", "function", "{", ");"} {
				if k := strings.Index(rest, end); k >= 0 {
					rest = rest[:k]
				}
			}
			if !strings.Contains(rest, ",") { // app.get("setting") or a chained form
				continue
			}
			out = append(out, route{path: l[m[4]:m[5]], line: i + 1, col: m[2] + 1, text: l, guarded: reGuarded.MatchString(rest)})
		case "python":
			m := rePyRoute.FindStringSubmatchIndex(l)
			if m == nil {
				continue
			}
			// decorators around it, and the parameters of the function
			a, b := i, i
			for a > 0 && strings.HasPrefix(strings.TrimSpace(code[a-1]), "@") {
				a--
			}
			for b+1 < len(code) && b < i+25 && !strings.HasSuffix(strings.TrimSpace(code[b]), ":") {
				b++
			}
			block := strings.Join(append(append([]string{}, code[a:i]...), code[i][m[3]:]+"\n"+strings.Join(code[i+1:b+1], "\n")), "\n")
			// the name of the function says nothing about a check
			block = regexp.MustCompile(`def\s+\w+`).ReplaceAllString(block, "def")
			out = append(out, route{path: l[m[2]:m[3]], line: i + 1, col: 1, text: l, guarded: reGuarded.MatchString(block)})
		}
	}
	return out
}

// openRoutes finds a route with no login check in a file where nearly every
// other route has one.
func openRoutes(f finding.File) []finding.Finding {
	if f.Lang != "js" && f.Lang != "python" || finding.IsTest(f.Path) {
		return nil
	}
	rs := routes(f)
	if len(rs) < 4 {
		return nil
	}
	for _, s := range protections[0].sights(newView(f)) { // app.use(requireAuth) covers them all
		if s.wide {
			return nil
		}
	}
	with := 0
	for _, r := range rs {
		if r.guarded {
			with++
		}
	}
	var out []finding.Finding
	for _, r := range rs {
		if r.guarded || rePublic.MatchString(r.path) || with < 3 || with*4 < (len(rs)-1)*3 {
			continue
		}
		out = append(out, finding.Finding{RuleID: "G308", Title: "Route without the login check its neighbours have", Severity: finding.Medium, CWE: "CWE-862", OWASP: "A01:2025",
			Message: "Most other routes in this file check who is calling. This one does not, so anyone may be able to use it.",
			Fix:     "Add the same check, or say why this route is meant to be open with an assay:ignore comment.",
			Path:    f.Path, Line: r.line, Column: r.col, Snippet: clip(strings.TrimSpace(r.text), 200)})
	}
	return out
}
