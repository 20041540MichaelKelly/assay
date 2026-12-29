package engine

import (
	"path"
	"regexp"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
	"github.com/20041540MichaelKelly/assay/internal/taint"
)

// protection is something whose removal makes code less safe. Removing one adds
// no bad line, so a scanner of new code sees nothing.
type protection struct {
	id, title, msg, fix, cwe, owasp string
	sev                             finding.Severity
	re                              *regexp.Regexp
	langs                           string
	hints                           string // a line without one of these words cannot match; far quicker than the pattern
}

var protections = []protection{
	{"G301", "Login or permission check removed", "This push takes away a check on who is asking, so people who should be turned away may now get in.",
		"Put the check back, or show where it is now done instead.", "CWE-862", "A01:2025", finding.High,
		regexp.MustCompile(`(?i)\b(require|ensure|check|verify|assert|enforce|validate|must_?have|must_?be)_?(auth\w*|login\w*|logged_?in\w*|signed_?in\w*|admin\w*|roles?\w*|permissions?\w*|owner\w*|access(_?token)?|id_?token|token|jwt|session)\b` +
			`|\b(is|has)_?(auth\w*|logged_?in\w*|signed_?in\w*|admin\w*|roles?|permissions?|owner)\(` +
			`|\b(isAuthenticated|authenticateToken|authenticateUser|authMiddleware|auth_required|login_required|permission_required|jwt_required|permission_classes|LoginRequiredMixin|PermissionRequiredMixin|getServerSession|get_current_(active_)?user|passport\.authenticate|jwt\.(verify|decode|Parse\w*)|UseGuards|PreAuthorize)\b`), "js python go", "auth login logged signed admin role permission owner access token jwt session guards"},
	{"G302", "Protection against forged requests removed", "This push takes away a CSRF check, so another site can make a logged-in user's browser send requests to yours.",
		"Put the CSRF check back.", "CWE-352", "A01:2025", finding.High,
		regexp.MustCompile(`(?i)\b(csurf|csrf_?protect(ion)?|CsrfViewMiddleware|(verify|validate|check)_?csrf\w*|nosurf|gorilla/csrf|csrf\.Protect)\b`), "js python go", "csrf csurf nosurf"},
	{"G303", "Cleaning of user input removed", "This push takes away code that made user input safe.",
		"Put the cleaning back, or show that the value can no longer come from a user.", "CWE-20", "A05:2025", finding.Medium,
		regexp.MustCompile(`\b(DOMPurify\.sanitize|sanitizeHtml|sanitize_html|escapeHtml|escapeHTML|bleach\.clean|nh3\.clean|html\.(escape|EscapeString)|shlex\.quote|secure_filename|path\.basename|os\.path\.basename|filepath\.Base|SafeLoader|yaml\.safe_load|timingSafeEqual|compare_digest|ConstantTimeCompare)\b`), "js python go", "purify sanitiz escape bleach nh3 quote secure_filename base safe compare"},
	{"G304", "Rate limit removed", "This push takes away a limit on how often something can be called, so passwords and codes can be guessed quickly.",
		"Put the limit back, above all on login, sign-up and password reset.", "CWE-307", "A07:2025", finding.Medium,
		regexp.MustCompile(`(?i)\b(rate_?limit\w*|ratelimiter|slow_?down|throttle_classes|loginLimiter|\w*limiter\.(limit|check|consume|Allow))\b`), "js python go", "limit slow throttle"},
	{"G305", "Security headers removed", "This push takes away headers that tell browsers to block attacks.",
		"Put the headers back.", "CWE-693", "A02:2025", finding.Medium,
		regexp.MustCompile(`(?i)\bhelmet\(|Content-Security-Policy|Strict-Transport-Security|X-Frame-Options|X-Content-Type-Options|SECURE_HSTS_SECONDS|django\.middleware\.security`), "js python go yaml json", "helmet policy security options hsts"},
	{"G306", "Row level security removed", "This push drops a database policy that kept users to their own rows.",
		"Keep the policy, or replace it in the same migration.", "CWE-862", "A01:2025", finding.High,
		regexp.MustCompile(`(?i)\b(ENABLE\s+ROW\s+LEVEL\s+SECURITY|FORCE\s+ROW\s+LEVEL\s+SECURITY|CREATE\s+POLICY)\b`), "sql", "level policy"},
	{"G307", "Security check removed from CI", "This push takes a security scan out of the build, so later problems will go unseen.",
		"Put the step back.", "CWE-693", "A08:2025", finding.High,
		regexp.MustCompile(`(?i)\b(assay|codeql|semgrep|gitleaks|trufflehog|trivy|snyk|bandit|gosec|npm audit|govulncheck|dependency-review)\b`), "ci", "assay codeql semgrep gitleaks trufflehog trivy snyk bandit gosec audit govulncheck review"},
}

var reImport = regexp.MustCompile(`^\s*(import\b|from\s+\S+\s+import\b|const\s+[\w{},\s]+=\s*require\(|export\s+\{|"[\w./-]+"\s*$)`)

func isCI(path string) bool {
	return strings.HasPrefix(path, ".github/workflows/") && (strings.HasSuffix(path, ".yml") || strings.HasSuffix(path, ".yaml"))
}

// view is a file as the protections see it, worked out once for all of them.
type view struct {
	file  finding.File
	lines []string // without comments and, in CI, without jobs and steps that are switched off
	lower []string
	known map[string]bool // see units
	twos  map[string]int  // see body
	own   *regexp.Regexp  // the project's own names for a login check
}

func newView(f finding.File) *view {
	v := &view{file: f}
	if len(f.Content) == 0 || finding.IsTest(f.Path) {
		return v
	}
	v.lines = strings.Split(string(lex.Code(f)), "\n")
	if isCI(f.Path) {
		switchedOff(v.lines)
	}
	v.lower = strings.Split(strings.ToLower(strings.Join(v.lines, "\n")), "\n")
	return v
}

func (p protection) match(v *view, i int) bool {
	if p.id == "G301" && v.own != nil && v.own.MatchString(v.lines[i]) && !reImport.MatchString(v.lines[i]) {
		return true
	}
	for _, h := range strings.Fields(p.hints) {
		if strings.Contains(v.lower[i], h) {
			if p.id == "G303" && reCompare.MatchString(v.lines[i]) {
				return false // looks at the file name, and cleans nothing
			}
			return p.re.MatchString(v.lines[i]) && !reImport.MatchString(v.lines[i])
		}
	}
	return false
}

func (p protection) covers(f finding.File) bool {
	if p.langs == "ci" {
		return isCI(f.Path)
	}
	return f.Lang != "" && strings.Contains(" "+p.langs+" ", " "+f.Lang+" ")
}

// switchedOff blanks out the jobs and steps of a workflow that have "if: false".
func switchedOff(lines []string) {
	for i := range lines {
		m := reOff.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		in := len(m[1])
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "- ") {
			in += 2
		}
		a, b := i, i+1
		for a > 0 && (strings.TrimSpace(lines[a-1]) == "" || indent(lines[a-1]) >= in) {
			a--
		}
		if a > 0 && indent(lines[a-1]) == in-2 && strings.HasPrefix(strings.TrimSpace(lines[a-1]), "- ") {
			a-- // the "- uses:" or "- name:" line that opens the step
		}
		for b < len(lines) && (strings.TrimSpace(lines[b]) == "" || indent(lines[b]) >= in) {
			b++
		}
		for k := a; k < b; k++ {
			lines[k] = ""
		}
	}
}

var (
	reJSRoute = regexp.MustCompile("(?:^|[^\\w.])(?:app|api|server|fastify|\\w*[rR]outer|\\w*[rR]outes)\\.(get|post|put|patch|delete|all)\\(\\s*(?:[\"'`]([^\"'`]*)[\"'`])")
	rePyRoute = regexp.MustCompile(`^\s*@\w+(?:\.\w+)*\.(?:route|get|post|put|patch|delete)\(\s*[rf]?["']([^"']*)["']`)
	reCompare = regexp.MustCompile(`(?i)\b(?:path\.)?base(?:name)?\([^()]*\)\s*(?:\.(?:startsWith|endsWith|includes|match|toLowerCase|startswith|endswith)\(|[!=]=)`)
	reSession = regexp.MustCompile(`(?:\bif\s*\(|\bif\s+|&&|\|\||\?\?)\s*!?\s*(?:\w+\.)*(?:session|user|userId)\b`)
	reLiteral = regexp.MustCompile("[\"'`]([^\"'`]{2,})[\"'`]")
	reUnit    = regexp.MustCompile(`^\s*(?:export\s+|default\s+|public\s+|private\s+|protected\s+|static\s+|async\s+)*(?:(?:function\*?|def|class|func(?:\s*\([^)]*\))?)\s+([\w$]+)|(?:const|let|var)\s+([\w$]+)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\(|function|\w+\s*=>|\w+\()|([\w$]+)\s*\([^;]*\)\s*(?::[^{;]+)?\{\s*$)`)
	reWide    = regexp.MustCompile(`(?i)\.(use|addHook|register)\(|dependencies\s*=|before_request|middleware`)
	reOn      = regexp.MustCompile(`(\w+)\.(?:use|addHook|register|get|post|put|patch|delete|all)\(`)
	reWho     = regexp.MustCompile(`admin|role|permission|owner|guards|preauthorize`)
	reOff     = regexp.MustCompile(`^(\s*)(?:- )?if:\s*(?:\$\{\{\s*)?['"]?false['"]?(?:\s*\}\})?\s*$`)
)

// sight is one line that holds a protection.
type sight struct {
	text  string // with its spacing evened out
	names map[string]bool
	route string // "get /users/:id" when the line sets up a route
	unit  string // the function, class or route it stands in
	body  string // the two lines after it, which show whether what it protected is still there
	line  int
	wide  bool   // guards everything that follows, such as app.use(requireAuth)
	on    string // for a wide one, the router it is set on
}

func even(s string) string { return strings.Join(strings.Fields(s), " ") }

// sights finds the lines that hold p, with where they stand.
func (p protection) sights(v *view) []sight {
	if !p.covers(v.file) {
		return nil
	}
	lines := v.lines
	var out []sight
	for i, l := range lines {
		if !p.match(v, i) {
			continue
		}
		s := sight{text: even(l), names: map[string]bool{}, line: i + 1, body: body(lines, i)}
		for _, n := range p.re.FindAllString(l, -1) {
			s.names[strings.ToLower(strings.TrimRight(n, "("))] = true
		}
		if p.id == "G301" && v.own != nil {
			for _, n := range v.own.FindAllString(l, -1) {
				s.names[strings.ToLower(n)] = true
			}
		}
		s.route = routeOf(l)
		s.wide = s.route == "" && reWide.MatchString(l) && !reLiteral.MatchString(l)
		if m := reOn.FindStringSubmatch(l); m != nil {
			s.on = m[1]
		}
		s.unit = unitOf(lines, i)
		out = append(out, s)
	}
	return out
}

func routeOf(l string) string {
	if !strings.Contains(l, "(") || !strings.ContainsAny(l, "'\"`") {
		return ""
	}
	if m := reJSRoute.FindStringSubmatch(l); m != nil {
		return m[1] + " " + m[2]
	}
	if m := rePyRoute.FindStringSubmatch(l); m != nil {
		return "py " + m[1]
	}
	return ""
}

// unitOf names what line i belongs to: the route on it, the function a
// decorator stands on, or the nearest function, class or route around it.
func unitOf(lines []string, i int) string {
	if r := routeOf(lines[i]); r != "" {
		return r
	}
	if strings.HasPrefix(strings.TrimSpace(lines[i]), "@") {
		for k := i + 1; k < len(lines) && k < i+12; k++ {
			if u := header(lines[k]); u != "" {
				return u
			}
		}
	}
	if u := header(lines[i]); u != "" {
		return u
	}
	in := indent(lines[i])
	for k := i - 1; k >= 0 && k > i-400 && in > 0; k-- {
		if strings.TrimSpace(lines[k]) == "" || indent(lines[k]) >= in {
			continue
		}
		in = indent(lines[k])
		if r := routeOf(lines[k]); r != "" {
			return r
		}
		if u := header(lines[k]); u != "" {
			return u
		}
	}
	return ""
}

func header(l string) string {
	m := reUnit.FindStringSubmatch(l)
	if m == nil {
		return ""
	}
	n := m[1] + m[2] + m[3]
	switch n {
	case "if", "for", "while", "switch", "catch", "with", "return", "else":
		return ""
	}
	return n
}

func indent(l string) int { return len(l) - len(strings.TrimLeft(l, " \t")) }

// units lists the functions, classes and routes of the file.
func (v *view) units() map[string]bool {
	if v.known == nil {
		v.known = map[string]bool{}
		for _, l := range v.lines {
			if r := routeOf(l); r != "" {
				v.known[r] = true
			} else if u := header(l); u != "" {
				v.known[u] = true
			}
		}
	}
	return v.known
}

// body joins the two lines of code after line i, or returns "" if they say too
// little to be recognised by.
func body(lines []string, i int) string {
	var next []string
	for k := i + 1; k < len(lines) && len(next) < 2; k++ {
		if t := even(lines[k]); t != "" {
			next = append(next, t)
		}
	}
	if len(next) < 2 || len(next[0])+len(next[1]) < 24 {
		return ""
	}
	return next[0] + "\n" + next[1]
}

// bodies counts how often each pair of lines stands in the file.
func (v *view) bodies() map[string]int {
	if v.twos == nil {
		v.twos = map[string]int{}
		last := ""
		for _, l := range v.lines {
			if t := even(l); t != "" {
				v.twos[last+"\n"+t]++
				last = t
			}
		}
	}
	return v.twos
}

// asks says whether the check looks at what someone may do, not only at who they are.
func (s sight) asks() bool {
	for n := range s.names {
		if reWho.MatchString(n) {
			return true
		}
	}
	return false
}

// replaces says whether n does at least what s did. Swapping an admin check for
// a login check does not.
func (n sight) replaces(s sight) bool { return n.asks() || !s.asks() }

func overlap(a, b map[string]bool) bool {
	for k := range a {
		if b[k] {
			return true
		}
	}
	return false
}

// removed compares every changed file before and after, one protection at a
// time. A line that held one and is gone is excused only when
//   - what it protected went too,
//   - the same function or route is still protected, in this file or a new place,
//   - or the file got a check that covers all of it.
//
// Counting would not do: a push could make up for a removed check with one
// that protects something else.
func removed(files []changed, before, after *taint.Project, read func(string) (finding.File, bool)) []finding.Finding {
	var out []finding.Finding
	was, is := make([]*view, len(files)), make([]*view, len(files))
	own := houseChecks(files, before)
	for i, c := range files {
		if len(c.old.Content) == 0 && c.new.IsBundle() || c.old.IsBundle() {
			c.old, c.new = finding.File{}, finding.File{}
		}
		was[i], is[i] = newView(code(c.old)), newView(code(c.new))
		was[i].own, is[i].own = own, own
	}
	for _, p := range protections {
		type side struct{ was, now []sight }
		sides := make([]side, len(files))
		for i := range files {
			sides[i] = side{p.sights(was[i]), p.sights(is[i])}
		}
		for i, c := range files {
			if c.new.Content == nil && p.langs != "ci" || len(sides[i].was) == 0 {
				continue
			}
			now := append([]sight{}, sides[i].now...)
			take := func(ok func(sight) bool) bool {
				for k, s := range now {
					if ok(s) {
						now = append(now[:k:k], now[k+1:]...)
						return true
					}
				}
				return false
			}
			var gone []sight
			for _, s := range sides[i].was { // the very same line first
				if !take(func(n sight) bool { return n.text == s.text && n.unit == s.unit }) {
					gone = append(gone, s)
				}
			}
			var still []sight
			for _, s := range gone {
				if s.unit != "" && take(func(n sight) bool { return n.unit == s.unit && n.replaces(s) }) {
					continue
				}
				if s.unit == "" && take(func(n sight) bool {
					return n.unit == "" && n.replaces(s) && (n.text == s.text || overlap(n.names, s.names))
				}) {
					continue
				}
				if take(func(n sight) bool { // the function has a new name
					return n.replaces(s) && (s.body != "" && n.body == s.body || n.text == s.text && !is[i].units()[s.unit] && !was[i].units()[n.unit])
				}) {
					continue
				}
				still = append(still, s)
			}
			if len(still) > 0 {
				still = p.excuse(still, sides[i].now, was, is, files, func(k int) []sight { return sides[k].now }, i)
			}
			if len(still) == 0 || p.id == "G301" && loadChecks(c.new.Path, read) {
				continue
			}
			where := c.new.Path
			if where == "" {
				where = c.old.Path
			}
			var all []string
			for _, s := range still {
				all = append(all, s.text)
			}
			f := finding.Finding{RuleID: p.id, Title: p.title, Message: p.msg, Fix: p.fix, Severity: p.sev, CWE: p.cwe, OWASP: p.owasp,
				Path: where, Line: 1, Column: 1, Snippet: "removed: " + clip(still[0].text, 180), Raw: strings.Join(all, "\n")}
			for _, r := range c.change.Removed {
				if even(r.Text) == still[0].text || strings.HasPrefix(even(r.Text), still[0].text) {
					f.Line = r.Near
					break
				}
			}
			if n := len(still); n > 1 {
				f.Message += " " + count(n, "check") + " went from this file; the first is shown."
			}
			out = append(out, f)
		}
	}
	return append(out, opened(files, before, after, out)...)
}

// opened finds the routes that turned people away before the push and let
// anyone in now, whatever the check was called. known holds what is reported already.
func opened(files []changed, before, after *taint.Project, known []finding.Finding) (out []finding.Finding) {
	if before == nil || after == nil {
		return nil
	}
	told := map[string]bool{}
	for _, f := range known {
		told[f.RuleID+f.Path] = true
	}
	p := protections[0]
	for _, c := range files {
		if len(c.old.Content) == 0 || len(c.new.Content) == 0 || told[p.id+c.new.Path] || c.new.IsBundle() || c.old.IsBundle() {
			continue
		}
		lost := taint.Opened(before, c.old, after, c.new)
		if len(lost) == 0 {
			continue
		}
		l, was := lost[0], c.old.Lines()
		f := finding.Finding{RuleID: p.id, Title: p.title, Fix: p.fix, Severity: p.sev, CWE: p.cwe, OWASP: p.owasp, Path: c.new.Path, Line: max(l.Line, 1), Column: 1}
		f.Message = "Before this push, " + l.What + " turned away people who may not use it. Now nothing in it does, so anyone may be able to call it."
		if l.By != "" {
			f.Message = "Before this push, " + l.What + " called " + l.By + "(), which turns people away. Now it does not, so anyone may be able to call it."
		}
		if n := len(lost); n > 1 {
			f.Message += " The same goes for " + count(n-1, "other route") + " in this file."
		}
		if l.Was > 0 && l.Was <= len(was) {
			f.Snippet = "removed: " + clip(even(was[l.Was-1]), 180)
		}
		f.Raw = f.Snippet
		out = append(out, f)
	}
	return out
}

// houseChecks matches the names of the functions that turn people away for the
// routes in the changed files, as they were before the push. A project can call
// its login check anything.
func houseChecks(files []changed, before *taint.Project) *regexp.Regexp {
	if before == nil {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	for _, c := range files {
		if len(c.old.Content) == 0 || finding.IsTest(c.old.Path) {
			continue
		}
		for _, n := range before.Checks(c.old) {
			if !seen[n] && len(names) < 50 {
				seen[n] = true
				names = append(names, regexp.QuoteMeta(n))
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	return regexp.MustCompile(`\b(?:` + strings.Join(names, "|") + `)\b\s*(?:[(),.\]]|$)`) // where it is used, not where a text has the word
}

// loadChecks says whether a SvelteKit page still has a check on the session
// where its data is loaded. That is the file next to it, and the one that counts.
func loadChecks(p string, read func(string) (finding.File, bool)) bool {
	if path.Base(p) != "+page.svelte" || read == nil {
		return false
	}
	for _, n := range []string{"+page.server.ts", "+page.server.js", "+page.ts", "+page.js"} {
		if f, ok := read(path.Join(path.Dir(p), n)); ok && reSession.Match(lex.Code(f)) {
			return true
		}
	}
	return false
}

// excuse drops the removed checks that are accounted for elsewhere.
func (p protection) excuse(gone, now []sight, was, is []*view, files []changed, nowOf func(int) []sight, self int) (still []sight) {
	if p.langs == "ci" {
		return gone
	}
	left := is[self].units()
	first := 0 // the first route of the new file: a check for all of them has to come before it
	for i, l := range is[self].lines {
		if routeOf(l) != "" {
			first = i + 1
			break
		}
	}
	var wide []sight
	for _, s := range now {
		if s.wide && (first == 0 || s.line < first || is[self].file.Lang == "python") {
			wide = append(wide, s)
		}
	}
next:
	for _, s := range gone {
		for _, w := range wide {
			if !s.wide && w.replaces(s) && (w.on == "" || s.route == "" && first > 0 || w.on == s.on) {
				continue next
			}
		}
		here := s.unit != "" && left[s.unit]                                                   // the function or route is still in this file
		here = here || s.body != "" && was[self].bodies()[s.body] <= is[self].bodies()[s.body] // or what it does is, under a new name
		moved := false
		for k, f := range files {
			if k == self {
				continue
			}
			for _, n := range nowOf(k) {
				if !f.change.Added[n.line] || !n.replaces(s) {
					continue
				}
				if !here && (s.unit != "" && n.unit == s.unit || n.text == s.text && s.body != "" && n.body == s.body) {
					continue next // it moved, and is still protected
				}
				// cleaning, limits and headers are often pulled into a helper
				if p.sev < finding.High && overlap(n.names, s.names) {
					continue next
				}
			}
			moved = moved || s.route != "" && is[k].units()[s.route] && !was[k].units()[s.route] ||
				s.body != "" && is[k].bodies()[s.body] > was[k].bodies()[s.body]
		}
		if s.unit != "" && !here && !moved {
			continue // what it protected is gone
		}
		still = append(still, s)
	}
	return still
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
