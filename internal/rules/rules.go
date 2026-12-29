// Package rules is the risky-pattern checker (H2). It reports settings and calls
// that are unsafe on their own, whoever supplies the input. Matches inside
// comments are never reported, and for js, python and go matches inside
// ordinary string literals are never reported either (a setting that is itself
// a string, such as 'md5' or 'none', still counts).
package rules

import (
	"bytes"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

// Rule is one risky-pattern check.
type Rule struct {
	ID       string
	Title    string
	Severity finding.Severity
	CWE      string
	OWASP    string
	Message  string
	Fix      string
	Langs    []string
	hits     func(c *fileCtx) []int
}

// All returns every rule, sorted by ID.
func All() []Rule {
	out := make([]Rule, len(allRules))
	copy(out, allRules)
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

type scanner struct{}

// New returns the risky-pattern scanner.
func New() finding.Scanner { return scanner{} }

// Name returns "rules".
func (scanner) Name() string { return "rules" }

// Scan reports every rule match in one file, in line order.
func (scanner) Scan(f finding.File) (out []finding.Finding) {
	if f.IsBinary() {
		return nil
	}
	lang := f.Lang
	if lang == "" {
		lang = finding.LangOf(f.Path)
	}
	var c *fileCtx
	for i := range allRules {
		r := &allRules[i]
		if !r.applies(lang) {
			continue
		}
		if c == nil {
			c = newCtx(f, lang)
		}
		seen := map[int]bool{}
		for _, off := range r.hits(c) {
			line := c.lineOf(off)
			if seen[line] {
				continue
			}
			seen[line] = true
			out = append(out, c.finding(r, off, line))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		return a.RuleID < b.RuleID
	})
	return out
}

func (r *Rule) applies(lang string) bool {
	for _, l := range r.Langs {
		if l == lang {
			return true
		}
	}
	return false
}

// span is the inside of a string literal: its quotes sit at a-1 and b.
type span struct{ a, b int }

// loc is a match in byte offsets.
type loc struct{ s, e int }

// rx is one pattern. kw is lower-case text that must occur in the file for the
// pattern to be worth running; "" means always run it.
type rx struct {
	kw string
	re *regexp.Regexp
}

type fileCtx struct {
	lang       string
	path       string
	workflow   bool
	src        []byte
	code       []byte // comments blanked, string contents kept, same offsets
	masked     []byte // comments and string contents blanked
	joined     []byte // code with backslash-newline joins blanked, same offsets
	low        []byte // ASCII lower case of code
	bodies     []span // string literal contents, sorted
	lineStarts []int
	closeOf    []int32 // for each '(' in masked: index of its ')', or -1; built once
}

func newCtx(f finding.File, lang string) *fileCtx {
	c := &fileCtx{lang: lang, src: f.Content}
	c.path = strings.ReplaceAll(f.Path, `\`, "/")
	c.workflow = strings.HasPrefix(c.path, ".github/workflows/") || strings.Contains(c.path, "/.github/workflows/")
	f.Lang = lang
	switch lang {
	case "js", "python", "go":
		var in [][2]int
		c.code, in = lex.Mask(f)
		for _, b := range in {
			c.bodies = append(c.bodies, span{b[0], b[1]})
		}
	default:
		c.code = lex.Code(f)
	}
	c.masked = append([]byte(nil), c.code...)
	for _, s := range c.bodies {
		blank(c.masked, s.a, s.b)
	}
	c.joined = joinContinuations(c.code)
	c.low = asciiLower(c.code)
	c.lineStarts = []int{0}
	for i, b := range c.code {
		if b == '\n' {
			c.lineStarts = append(c.lineStarts, i+1)
		}
	}
	return c
}

func blank(b []byte, from, to int) {
	if from < 0 {
		from = 0
	}
	if to > len(b) {
		to = len(b)
	}
	for i := from; i < to; i++ {
		if b[i] != '\n' && b[i] != '\r' {
			b[i] = ' '
		}
	}
}

// joinContinuations blanks a trailing backslash and its newline, so a command
// split over lines reads as one line. Offsets do not change.
func joinContinuations(b []byte) []byte {
	out := append([]byte(nil), b...)
	for i := 0; i < len(out); i++ {
		if out[i] != '\\' {
			continue
		}
		j := i + 1
		if j < len(out) && out[j] == '\r' {
			j++
		}
		if j < len(out) && out[j] == '\n' {
			for k := i; k <= j; k++ {
				out[k] = ' '
			}
			i = j
		}
	}
	return out
}

func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// valid reports whether a match is real code: every string literal it touches
// must be covered whole, quotes included. A match inside a string is rejected.
func (c *fileCtx) valid(ms, me int) bool {
	i := sort.Search(len(c.bodies), func(i int) bool { return c.bodies[i].b > ms })
	for ; i < len(c.bodies) && c.bodies[i].a < me; i++ {
		s := c.bodies[i]
		if ms > s.a-1 || me < s.b+1 {
			return false
		}
	}
	return true
}

// find runs the patterns over view and returns the valid matches in order.
func (c *fileCtx) find(view []byte, list ...rx) []loc {
	var out []loc
	for _, x := range list {
		if x.kw != "" && !bytes.Contains(c.low, []byte(x.kw)) {
			continue
		}
		for _, m := range x.re.FindAllIndex(view, -1) {
			if c.valid(m[0], m[1]) {
				out = append(out, loc{m[0], m[1]})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].s < out[j].s })
	return out
}

func starts(ls []loc) []int {
	out := make([]int, len(ls))
	for i, l := range ls {
		out[i] = l.s
	}
	return out
}

// unclosedCap bounds how far an unclosed call is read.
const unclosedCap = 4000

// call is one opening call: s is where the match starts, open the '(' and end
// the index of its ')' (or open+unclosedCap when it is never closed).
type call struct{ s, open, end int }

// closes returns the matching ')' of every '(' in the masked view, computed
// once per file with a stack, so the cost does not depend on the number of calls.
func (c *fileCtx) closes() []int32 {
	if c.closeOf == nil {
		c.closeOf = make([]int32, len(c.masked))
		var stack []int32
		for i, b := range c.masked {
			switch b {
			case '(':
				c.closeOf[i] = -1
				stack = append(stack, int32(i))
			case ')':
				if n := len(stack); n > 0 {
					c.closeOf[stack[n-1]] = int32(i)
					stack = stack[:n-1]
				}
			}
		}
	}
	return c.closeOf
}

// callsOf finds the calls whose opener matches, with their argument range.
func (c *fileCtx) callsOf(view []byte, kw string, opener *regexp.Regexp) []call {
	if kw != "" && !bytes.Contains(c.low, []byte(kw)) {
		return nil
	}
	cl := c.closes()
	var out []call
	for _, m := range opener.FindAllIndex(view, -1) {
		if !c.valid(m[0], m[1]) {
			continue
		}
		open := m[1] - 1
		end := int(cl[open])
		if end < 0 {
			end = min(len(c.masked), open+unclosedCap)
		}
		out = append(out, call{m[0], open, end})
	}
	return out
}

// anyIn reports whether a sorted list of matches has one inside (open, end).
func anyIn(occ []loc, open, end int) bool {
	i := sort.Search(len(occ), func(i int) bool { return occ[i].s > open })
	return i < len(occ) && occ[i].s < end
}

// directOpens maps each '(' to the first match that sits directly inside it,
// not inside a call nested within it. occ must be sorted.
func (c *fileCtx) directOpens(occ []loc) map[int]int {
	first := map[int]int{}
	var stack []int
	k := 0
	for i, b := range c.masked {
		for k < len(occ) && occ[k].s <= i {
			if n := len(stack); n > 0 {
				if _, ok := first[stack[n-1]]; !ok {
					first[stack[n-1]] = occ[k].s
				}
			}
			k++
		}
		switch b {
		case '(':
			stack = append(stack, i)
		case ')':
			if n := len(stack); n > 0 {
				stack = stack[:n-1]
			}
		}
	}
	return first
}

func (c *fileCtx) lineOf(off int) int {
	return sort.Search(len(c.lineStarts), func(i int) bool { return c.lineStarts[i] > off })
}

func (c *fileCtx) lineEnd(i int) int {
	if i+1 < len(c.lineStarts) {
		return c.lineStarts[i+1] - 1
	}
	return len(c.code)
}

func (c *fileCtx) lineText(i int) string {
	return string(c.code[c.lineStarts[i]:c.lineEnd(i)])
}

func (c *fileCtx) finding(r *Rule, off, line int) finding.Finding {
	ls := c.lineStarts[line-1]
	return finding.Finding{
		RuleID:   r.ID,
		Title:    r.Title,
		Message:  r.Message,
		Fix:      r.Fix,
		Severity: r.Severity,
		CWE:      r.CWE,
		OWASP:    r.OWASP,
		Path:     c.path,
		Line:     line,
		Column:   off - ls + 1,
		Snippet:  clip(strings.TrimSpace(string(c.src[ls:c.lineEnd(line-1)])), 200),
	}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func indentOf(l string) int {
	n := 0
	for n < len(l) && (l[n] == ' ' || l[n] == '\t') {
		n++
	}
	return n
}

// ---- patterns ----

var (
	// R101
	reNodeTLS      = regexp.MustCompile(`(?i)['"]?NODE_TLS_REJECT_UNAUTHORIZED['"]?\]?\s*[=:]\s*['"]?0['"]?`)
	reJSReject     = regexp.MustCompile(`['"]?\brejectUnauthorized['"]?\s*:\s*false\b`)
	reJSStrictSSL  = regexp.MustCompile(`['"]?\bstrictSSL['"]?\s*:\s*false\b`)
	reNewBuffer    = regexp.MustCompile(`\bnew\s+Buffer\(\s*((?:[\w$]+\.)*([\w$]+))\s*\)`)
	reBufferSize   = regexp.MustCompile(`(?i)^(?:\d.*|.*(?:len|length|size|bytes|count|capacity|max|total|offset|num))$`)
	rePyVerify     = regexp.MustCompile(`\bverify\s*=\s*False\b`)
	rePyUnverified = regexp.MustCompile(`\bssl\._create_unverified_context\b`)
	reGoInsecure   = regexp.MustCompile(`\bInsecureSkipVerify\s*[:=]\s*true\b`)

	// R102
	reJSHash       = regexp.MustCompile(`(?i)createHash\s*\(\s*['"\x60](?:md5|sha1)['"\x60]`)
	rePyHash       = regexp.MustCompile(`\bhashlib\.(?:md5|sha1)\s*\(`)
	reUsedSecFalse = regexp.MustCompile(`\busedforsecurity\s*=\s*False\b`)
	reGoHash       = regexp.MustCompile(`\b(?:md5|sha1)\.(?:New|Sum)\s*\(`)

	// R103
	reCreateCipher = regexp.MustCompile(`\bcreateCipher\s*\(`)
	reCipheriv     = regexp.MustCompile(`(?i)createCipheriv\s*\(\s*['"\x60][^'"\x60\n]*?(?:des|rc4|ecb)[^'"\x60\n]*['"\x60]`)
	rePyDES        = regexp.MustCompile(`\bDES\.new\s*\(`)
	rePyARC4       = regexp.MustCompile(`\bARC4\.new\s*\(`)
	rePyECB        = regexp.MustCompile(`\bMODE_ECB\b`)
	reGoDES        = regexp.MustCompile(`\bdes\.NewCipher\s*\(`)
	reGo3DES       = regexp.MustCompile(`\bdes\.NewTripleDESCipher\s*\(`)
	reGoRC4        = regexp.MustCompile(`\brc4\.NewCipher\s*\(`)

	// R104
	reMathRandom = regexp.MustCompile(`\bMath\.random\s*\(\s*\)`)
	rePyRandom   = regexp.MustCompile(`\brandom\.(?:random|randint|choice|choices|randrange|getrandbits)\s*\(`)
	reGoRand     = regexp.MustCompile(`\brand\.(?:Int|Intn|Int63|IntN)\s*\(`)
	reGoRandImp  = regexp.MustCompile(`"math/rand(?:/v2)?"`)

	// R105
	reJSNoneAlg   = regexp.MustCompile(`(?i)['"\x60]?\balgorithms?['"\x60]?\s*:\s*['"\x60]none['"\x60]`)
	reJSNoneList  = regexp.MustCompile(`(?i)['"\x60]?\balgorithms['"\x60]?\s*:\s*\[[^\]\n]*['"\x60]none['"\x60]`)
	rePyNoneAlg   = regexp.MustCompile(`(?i)['"]?\balgorithms?['"]?\s*=\s*['"]none['"]`)
	rePyNoneList  = regexp.MustCompile(`(?i)['"]?\balgorithms?['"]?\s*=\s*\[[^\]\n]*['"]none['"]`)
	rePyNoneDict  = regexp.MustCompile(`(?i)['"]algorithms?['"]\s*:\s*['"]none['"]`)
	rePyVerifySig = regexp.MustCompile(`['"]verify_signature['"]\s*:\s*False\b`)
	reGoNoneSig   = regexp.MustCompile(`\bUnsafeAllowNoneSignatureType\b`)
	reGoParseUnv  = regexp.MustCompile(`\bParseUnverified\s*\(`)

	// R106
	reJSOriginStar = regexp.MustCompile(`(?i)['"\x60]?\borigin['"\x60]?\s*:\s*['"\x60]\*['"\x60]`)
	reJSOriginTrue = regexp.MustCompile(`(?i)['"\x60]?\borigin['"\x60]?\s*:\s*true\b`)
	reJSOriginAny  = regexp.MustCompile(`\borigin\s*:\s*(?:async\s+)?(?:function\s*\w*\s*)?\(\s*\w+\s*,\s*\w+\s*\)\s*(?:=>)?\s*\{?\s*(?:return\s+)?\w+\(\s*null\s*,\s*true\s*\)`)
	reGoOriginAny  = regexp.MustCompile(`\bAllowOriginFunc\s*:\s*func\([^)]*\)\s*bool\s*\{\s*return\s+true\b`)
	reGoCreds      = regexp.MustCompile(`\bAllowCredentials\s*:\s*true\b`)
	reACAOStar     = regexp.MustCompile(`(?i)['"\x60]access-control-allow-origin['"\x60][\]\),:=\s]{0,8}['"\x60]\*['"\x60]`)
	rePyAllowOrig  = regexp.MustCompile(`\ballow_origins\s*=\s*\[\s*['"]\*['"]`)
	reJSCreds      = regexp.MustCompile(`['"]?\bcredentials['"]?\s*:\s*true\b`)
	reACAC         = regexp.MustCompile(`(?i)['"\x60]access-control-allow-credentials['"\x60][\]\),:=\s]{0,8}['"\x60]?true(?:['"\x60]|\b)`)
	rePyAllowCreds = regexp.MustCompile(`\ballow_credentials\s*=\s*True\b`)

	// R107
	reJSHttpOnly    = regexp.MustCompile(`['"]?\bhttpOnly['"]?\s*:\s*false\b`)
	reJSSecure      = regexp.MustCompile(`['"]?\bsecure['"]?\s*:\s*false\b`)
	rePyHttpOnly    = regexp.MustCompile(`['"]?\bhttponly['"]?\s*[=:]\s*False\b`)
	rePySecure      = regexp.MustCompile(`['"]?\bsecure['"]?\s*[=:]\s*False\b`)
	rePyCookieConst = regexp.MustCompile(`\b(?:SESSION_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|CSRF_COOKIE_SECURE)\s*=\s*False\b`)
	rePyCookieDict  = regexp.MustCompile(`["'](?:SESSION_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|CSRF_COOKIE_SECURE)["']\]?\s*[:=]\s*False\b`)

	// R108
	rePyDebug   = regexp.MustCompile(`(?m)^[ \t]*DEBUG\s*=\s*True\b`)
	rePyRunOpen = regexp.MustCompile(`\.run\s*\(`)
	rePyDebugOn = regexp.MustCompile(`\bdebug\s*=\s*True\b`)

	// R109
	rePickle   = regexp.MustCompile(`\b(?:(?:cloud)?pickle|dill)\.loads?\s*\(|\bjsonpickle\.decode\s*\(`)
	reMarshal  = regexp.MustCompile(`\bmarshal\.loads\s*\(`)
	reUnser    = regexp.MustCompile(`\.unserialize\s*\(`)
	reYamlLoad = regexp.MustCompile(`\byaml\.load\s*\(`)
	reSafeLdr  = regexp.MustCompile(`\bC?SafeLoader\b`)

	// R127
	reJSEntities = regexp.MustCompile(`\bnoent['"]?\s*:\s*true\b`)
	rePyEntities = regexp.MustCompile(`\bresolve_entities\s*=\s*True\b|\bfeature_external_[gp]es\s*,\s*(?:True|1)\b`)

	// R110
	reRunKey = regexp.MustCompile(`^(\s*(?:-\s+)*)run\s*:(.*)$`)
	reExpr   = regexp.MustCompile(`\$\{\{(.*?)\}\}`)
	reCtx    = regexp.MustCompile(`github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|pull_request\.head\.ref|pull_request\.head\.label|comment\.body|review\.body|head_commit\.message)\b|github\.head_ref\b`)

	// R111
	reUses = regexp.MustCompile(`(?m)\buses\s*:\s*['"]?([A-Za-z0-9][\w.\-]*)/[\w.\-/]+?@(?:main|master|latest|HEAD)(?:['"\s#]|\r|$)`)

	// R112
	reCurl = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|]*\|[ \t]*(?:sudo[ \t]+)?(?:\S*/)?(?:sh|bash|zsh|python[0-9.]*)\b`)

	// R124
	reHTTPProgram = regexp.MustCompile(`(?im)\bhttp://([a-z0-9.\-\[\]:]+)/[^\s"'\x60<>()]*\.(?:exe|msi|dmg|pkg|deb|rpm|apk|jar|zip|tar\.gz|tgz|tar\.xz|tar\.bz2|7z|ps1|sh|appimage|dll|whl|run)(?:["'\x60\s?#)]|$)`)
	reLocalHost   = regexp.MustCompile(`^(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[|[^.]+$|.*\.(?:local|internal|test|localhost|lan)(?::|$)|(?:.*\.)?example\.)`)

	// R125
	reLogCall = regexp.MustCompile(`\b(?:console\.(?:log|info|debug|warn|error)|(?:log|logger|logging|winston|this\.logger|req\.log|slog)\.(?:info|debug|warn|warning|error|log|trace|Println|Printf|Print|Info|Debug|Warn|Error|Infof|Debugf|Errorf)|print|fmt\.Print(?:ln|f)?)\(`)
	reLogged  = regexp.MustCompile(`(?i)[^\w.\-]((?:[\w$]+\??\.)*(?:\w*(?:password|passwd|passphrase|client_?secret|api_?secret|app_?secret|secret_?key|access_?key|api_?key|access_?token|auth_?token|refresh_?token|id_?token|session_?token|bearer_?token|api_?token|private_?key)))\b`)
	reMasked  = regexp.MustCompile(`(?i)mask|redact|hide|\blen\(|\.slice\(|\.substr|truncat|sanitiz`)

	// R117: build tools copy variables with these prefixes into the page
	rePublicSecret = regexp.MustCompile(`(?i)\b(?:VITE|(?:NEXT|NUXT|EXPO)_PUBLIC|REACT_APP|VUE_APP|GATSBY|PUBLIC)_(?:\w+_)?(?:SECRET|PASSWORD|PASSWD|PRIVATE_?KEY|SERVICE_?ROLE)(?:_?KEY|_?TOKEN|_?VALUE|_(?:DEV|TEST|STAGING|PROD|PRODUCTION|\d+))*\b`)

	// R118
	rePRTarget  = regexp.MustCompile(`\bpull_request_target\b|\bworkflow_run\s*:`)
	reJobs      = regexp.MustCompile(`(?m)^jobs\s*:`)
	reForkCode  = regexp.MustCompile(`(?m)^\s*(?:-\s+)?ref\s*:.*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/|github\.event\.workflow_run\.head_(?:sha|branch))|\bgh\s+pr\s+checkout\b|\bgit\s+(?:fetch|pull)\b[^\n]*\bpull/`)
	reOwnBranch = regexp.MustCompile(`head\.repo\.full_name\s*==\s*(?:github\.repository|github\.event\.repository\.full_name|github\.event\.pull_request\.base\.repo\.full_name)|head\.repo\.fork\s*==\s*false|!\s*github\.event\.pull_request\.head\.repo\.fork|github\.event\.workflow_run\.head_repository\.full_name\s*==\s*github\.repository`)

	// R113
	reChmod     = regexp.MustCompile(`(?i)\bchmod\w*[^\n;]*?[^\w](?:0o777|0777|777|a\+rwx)\b`)
	reOsOpen    = regexp.MustCompile(`\bos\.(?:WriteFile|Mkdir|MkdirAll|OpenFile)\(`)
	reOsModeArg = regexp.MustCompile(`,\s*(?:0o777|0777|0o666|0666)\s*[,)]`)

	// R114
	reAPIVersion = regexp.MustCompile(`(?m)^apiVersion\s*:`)
	reKind       = regexp.MustCompile(`(?m)^kind\s*:`)
	reK8sPriv    = regexp.MustCompile(`\bprivileged\s*:\s*['"]?true\b`)
	reK8sEsc     = regexp.MustCompile(`\ballowPrivilegeEscalation\s*:\s*['"]?true\b`)
	reK8sNet     = regexp.MustCompile(`\bhostNetwork\s*:\s*['"]?true\b`)
	reK8sPID     = regexp.MustCompile(`\bhostPID\s*:\s*['"]?true\b`)
	reK8sRoot    = regexp.MustCompile(`\brunAsUser\s*:\s*['"]?0\b`)

	// R115
	reGrant = regexp.MustCompile(`(?i)\bGRANT\s+ALL\b[^;]*?\bTO\s+PUBLIC\b`)
	reRLS   = regexp.MustCompile(`(?i)\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b`)
)

var secretWords = []string{"token", "secret", "password", "session", "otp", "nonce", "csrf", "salt", "apikey"}

func hasSecretWord(lower []byte) bool {
	for _, w := range secretWords {
		if bytes.Contains(lower, []byte(w)) {
			return true
		}
	}
	return false
}

// exprHits returns the offsets of ${{ ... }} expressions in text that name
// text a stranger controls.
func exprHits(text string, base int) []int {
	var out []int
	for _, m := range reExpr.FindAllStringSubmatchIndex(text, -1) {
		if reCtx.MatchString(text[m[2]:m[3]]) {
			out = append(out, base+m[0])
		}
	}
	return out
}

// ---- rule matchers ----

func hitsR101(c *fileCtx) []int {
	var list []rx
	switch c.lang {
	case "js":
		list = append(list, rx{"rejectunauthorized", reJSReject}, rx{"strictssl", reJSStrictSSL})
	case "python":
		list = append(list, rx{"verify", rePyVerify}, rx{"_create_unverified", rePyUnverified})
	case "go":
		list = append(list, rx{"insecureskipverify", reGoInsecure})
	}
	list = append(list, rx{"node_tls_reject_unauthorized", reNodeTLS})
	return starts(c.find(c.code, list...))
}

func hitsR102(c *fileCtx) []int {
	switch c.lang {
	case "js":
		return starts(c.find(c.code, rx{"createhash", reJSHash}))
	case "python":
		occ := c.find(c.code, rx{"usedforsecurity", reUsedSecFalse})
		var out []int
		for _, cl := range c.callsOf(c.code, "hashlib", rePyHash) {
			if !anyIn(occ, cl.open, cl.end) {
				out = append(out, cl.s)
			}
		}
		return out
	case "go":
		return starts(c.find(c.code, rx{"", reGoHash}))
	}
	return nil
}

func hitsR103(c *fileCtx) []int {
	switch c.lang {
	case "js":
		return starts(c.find(c.code,
			rx{"createcipher", reCreateCipher},
			rx{"createcipheriv", reCipheriv}))
	case "python":
		return starts(c.find(c.code,
			rx{"des.new", rePyDES},
			rx{"arc4.new", rePyARC4},
			rx{"mode_ecb", rePyECB}))
	case "go":
		return starts(c.find(c.code,
			rx{"des.newcipher", reGoDES},
			rx{"newtripledescipher", reGo3DES},
			rx{"rc4.newcipher", reGoRC4}))
	}
	return nil
}

func hitsR104(c *fileCtx) []int {
	var call *regexp.Regexp
	switch c.lang {
	case "js":
		call = reMathRandom
	case "python":
		call = rePyRandom
	case "go":
		if len(c.find(c.code, rx{"math/rand", reGoRandImp})) == 0 {
			return nil
		}
		call = reGoRand
	default:
		return nil
	}
	var out []int
	for i := range c.lineStarts {
		ls, le := c.lineStarts[i], c.lineEnd(i)
		m := call.FindIndex(c.masked[ls:le])
		if m == nil || !hasSecretWord(c.low[max(ls, ls+m[0]-150):min(le, ls+m[1]+150)]) { // near it, so that a minified line does not match itself
			continue
		}
		out = append(out, ls+m[0])
	}
	return out
}

func hitsR105(c *fileCtx) []int {
	var list []rx
	switch c.lang {
	case "js":
		list = []rx{{"algorithm", reJSNoneAlg}, {"algorithm", reJSNoneList}, {"algorithm", rePyNoneDict}}
	case "python":
		list = []rx{
			{"algorithm", rePyNoneAlg}, {"algorithm", rePyNoneList}, {"algorithm", rePyNoneDict},
			{"verify_signature", rePyVerifySig},
		}
	case "go":
		list = []rx{{"unsafeallownone", reGoNoneSig}, {"parseunverified", reGoParseUnv}}
	default:
		return nil
	}
	return starts(c.find(c.code, list...))
}

func hitsR106(c *fileCtx) []int {
	var wild, cred []rx
	switch c.lang {
	case "js":
		wild = []rx{{"origin", reJSOriginStar}, {"origin", reJSOriginTrue}, {"origin", reJSOriginAny}, {"access-control-allow-origin", reACAOStar}}
		cred = []rx{{"credentials", reJSCreds}, {"access-control-allow-credentials", reACAC}}
	case "python":
		wild = []rx{{"allow_origins", rePyAllowOrig}}
		cred = []rx{{"allow_credentials", rePyAllowCreds}}
	case "go":
		wild = []rx{{"access-control-allow-origin", reACAOStar}, {"alloworiginfunc", reGoOriginAny}}
		cred = []rx{{"access-control-allow-credentials", reACAC}, {"allowcredentials", reGoCreds}}
	default:
		return nil
	}
	ws := c.find(c.code, wild...)
	cs := c.find(c.code, cred...)
	var credLines []int
	for _, k := range cs {
		credLines = append(credLines, c.lineOf(k.s))
	}
	sort.Ints(credLines)
	var out []int
	for _, w := range ws {
		wl := c.lineOf(w.s)
		i := sort.SearchInts(credLines, wl-6)
		if i < len(credLines) && credLines[i] <= wl+6 {
			out = append(out, w.s)
		}
	}
	return out
}

func hitsR107(c *fileCtx) []int {
	switch c.lang {
	case "js":
		return starts(c.find(c.code, rx{"httponly", reJSHttpOnly}, rx{"secure", reJSSecure}))
	case "python":
		return starts(c.find(c.code,
			rx{"httponly", rePyHttpOnly},
			rx{"secure", rePySecure},
			rx{"_cookie_", rePyCookieConst},
			rx{"_cookie_", rePyCookieDict}))
	}
	return nil
}

func hitsR108(c *fileCtx) []int {
	if c.lang != "python" {
		return nil
	}
	out := starts(c.find(c.code, rx{"debug", rePyDebug}))
	first := c.directOpens(c.find(c.code, rx{"debug", rePyDebugOn}))
	for _, cl := range c.callsOf(c.code, "run", rePyRunOpen) {
		if p, ok := first[cl.open]; ok && p < cl.end {
			out = append(out, cl.s)
		}
	}
	sort.Ints(out)
	return out
}

func hitsR109(c *fileCtx) []int {
	if c.lang != "js" && c.lang != "python" {
		return nil
	}
	out := starts(c.find(c.code, rx{"pickle", rePickle}, rx{"dill", rePickle}, rx{"marshal", reMarshal}, rx{"unserialize", reUnser}))
	if c.lang == "js" { // js-yaml's load has been safe since version 4
		return out
	}
	occ := c.find(c.code, rx{"safeloader", reSafeLdr})
	for _, cl := range c.callsOf(c.code, "yaml", reYamlLoad) {
		if !anyIn(occ, cl.open, cl.end) {
			out = append(out, cl.s)
		}
	}
	sort.Ints(out)
	return out
}

func hitsR110(c *fileCtx) []int {
	if c.lang != "yaml" || !c.workflow {
		return nil
	}
	var out []int
	var blocks []int // key columns of open "run: |" blocks, strictly increasing
	for i := range c.lineStarts {
		text := c.lineText(i)
		if strings.TrimSpace(text) == "" {
			continue
		}
		ind := indentOf(text)
		for len(blocks) > 0 && blocks[len(blocks)-1] >= ind {
			blocks = blocks[:len(blocks)-1]
		}
		if len(blocks) > 0 {
			out = append(out, exprHits(text, c.lineStarts[i])...)
		}
		m := reRunKey.FindStringSubmatchIndex(text)
		if m == nil {
			continue
		}
		keyCol := m[3]
		val := text[m[4]:m[5]]
		t := strings.TrimSpace(val)
		if t == "" || t[0] == '|' || t[0] == '>' {
			blocks = append(blocks, keyCol)
			continue
		}
		out = append(out, exprHits(val, c.lineStarts[i]+m[4])...)
	}
	return out
}

func hitsR111(c *fileCtx) []int {
	if c.lang != "yaml" || !c.workflow {
		return nil
	}
	var out []int
	for _, m := range reUses.FindAllSubmatchIndex(c.code, -1) {
		owner := strings.ToLower(string(c.code[m[2]:m[3]]))
		if owner == "actions" || owner == "github" {
			continue
		}
		out = append(out, m[0])
	}
	return out
}

func hitsR117(c *fileCtx) []int {
	switch path.Ext(c.path) { // .env.example only repeats what the code reads
	case ".example", ".sample", ".template", ".dist":
		return nil
	}
	var out []int
	seen := map[string]bool{} // each name once, where it first appears
	for _, m := range rePublicSecret.FindAllIndex(c.code, -1) {
		if n := strings.ToUpper(string(c.code[m[0]:m[1]])); !seen[n] {
			seen[n] = true
			out = append(out, m[0])
		}
	}
	return out
}

// hitsR118 finds workflows that run with the repo's own rights, and check out
// code from a pull request that anyone can open.
func hitsR118(c *fileCtx) []int {
	if c.lang != "yaml" || !c.workflow {
		return nil
	}
	jobs := reJobs.FindIndex(c.code)
	if jobs == nil || !rePRTarget.Match(c.code[:jobs[0]]) {
		return nil
	}
	var out []int
	for _, m := range reForkCode.FindAllIndex(c.code[jobs[1]:], -1) {
		off := jobs[1] + m[0]
		for off < len(c.code) && (c.code[off] == ' ' || c.code[off] == '\n' || c.code[off] == '-') {
			off++
		}
		if !reOwnBranch.Match(c.job(jobs[1], off)) {
			out = append(out, off)
		}
	}
	return out
}

// job is the text of the job that holds off. from is where the jobs start.
func (c *fileCtx) job(from, off int) []byte {
	first, a, b := -1, from, len(c.code)
	for i := c.lineOf(from); i < len(c.lineStarts); i++ { // lineOf counts from 1, so this is the next line
		text := c.lineText(i)
		if strings.TrimSpace(text) == "" {
			continue
		}
		ind := indentOf(text)
		if first < 0 {
			first = ind
		}
		if ind > first {
			continue
		}
		if c.lineStarts[i] > off {
			b = c.lineStarts[i]
			break
		}
		a = c.lineStarts[i]
	}
	return c.code[a:b]
}

func hitsR112(c *fileCtx) []int {
	return starts(c.find(c.joined, rx{"", reCurl}))
}

func hitsR113(c *fileCtx) []int {
	out := starts(c.find(c.joined, rx{"chmod", reChmod}))
	if c.lang == "go" {
		first := c.directOpens(c.find(c.joined, rx{"", reOsModeArg}))
		for _, cl := range c.callsOf(c.joined, "os.", reOsOpen) {
			if p, ok := first[cl.open]; ok && p < cl.end {
				out = append(out, cl.s)
			}
		}
	}
	sort.Ints(out)
	return out
}

func hitsR114(c *fileCtx) []int {
	if c.lang != "yaml" {
		return nil
	}
	if len(c.find(c.code, rx{"apiversion", reAPIVersion})) == 0 || len(c.find(c.code, rx{"kind", reKind})) == 0 {
		return nil
	}
	return starts(c.find(c.code,
		rx{"privileged", reK8sPriv},
		rx{"allowprivilegeescalation", reK8sEsc},
		rx{"hostnetwork", reK8sNet},
		rx{"hostpid", reK8sPID},
		rx{"runasuser", reK8sRoot}))
}

func hitsR115(c *fileCtx) []int {
	if c.lang != "sql" {
		return nil
	}
	return starts(c.find(c.code, rx{"grant", reGrant}, rx{"disable", reRLS}))
}

var allRules = []Rule{
	{
		ID: "R101", Title: "TLS certificate checks turned off", Severity: finding.High, CWE: "CWE-295", OWASP: "A07:2025",
		Message: "Certificates are not checked, so anyone on the network path can read or change the traffic.",
		Fix:     "Leave certificate checks on, and trust a private CA through a CA bundle setting instead.",
		Langs:   []string{"js", "python", "go", "env", "shell", "yaml", "docker"}, hits: hitsR101,
	},
	{
		ID: "R102", Title: "Weak hash (MD5 or SHA-1)", Severity: finding.Medium, CWE: "CWE-328", OWASP: "A04:2025",
		Message: "MD5 and SHA-1 can be forged or made to collide, so they must not protect passwords, signatures or integrity.",
		Fix:     "Use SHA-256 or stronger, or for passwords a slow password hash such as argon2, scrypt or bcrypt.",
		Langs:   []string{"js", "python", "go"}, hits: hitsR102,
	},
	{
		ID: "R103", Title: "Broken or weak cipher", Severity: finding.High, CWE: "CWE-327", OWASP: "A04:2025",
		Message: "DES, RC4, ECB mode and the old createCipher call are broken or leak patterns in the data.",
		Fix:     "Use AES-256-GCM (or ChaCha20-Poly1305) through createCipheriv, with a fresh random IV or nonce.",
		Langs:   []string{"js", "python", "go"}, hits: hitsR103,
	},
	{
		ID: "R104", Title: "Guessable random number used for a secret", Severity: finding.High, CWE: "CWE-338", OWASP: "A04:2025",
		Message: "Math.random and math/rand are predictable, so an attacker can work out the token, password, session or nonce.",
		Fix:     "Use crypto.randomBytes, Python secrets, or Go crypto/rand for anything secret.",
		Langs:   []string{"js", "python", "go"}, hits: hitsR104,
	},
	{
		ID: "R105", Title: "JWT signature not checked", Severity: finding.Critical, CWE: "CWE-347", OWASP: "A04:2025",
		Message: "A token signed with alg none, or accepted without a signature check, can be forged by anyone.",
		Fix:     "Name one real algorithm such as HS256 or RS256 in the allow list, and keep signature verification on.",
		Langs:   []string{"js", "python", "go"}, hits: hitsR105,
	},
	{
		ID: "R106", Title: "CORS open to every origin with credentials", Severity: finding.High, CWE: "CWE-942", OWASP: "A02:2025",
		Message: "Any website can make logged-in requests to this API and read the replies.",
		Fix:     "List the allowed origins explicitly, and allow credentials only for those.",
		Langs:   []string{"js", "python", "go"}, hits: hitsR106,
	},
	{
		ID: "R107", Title: "Cookie protection turned off", Severity: finding.Medium, CWE: "CWE-1004", OWASP: "A02:2025",
		Message: "Page scripts can read the cookie, or it can be sent over plain HTTP.",
		Fix:     "Set HttpOnly and Secure to true on session and CSRF cookies.",
		Langs:   []string{"js", "python"}, hits: hitsR107,
	},
	{
		ID: "R108", Title: "Debug mode left on", Severity: finding.Medium, CWE: "CWE-489", OWASP: "A02:2025",
		Message: "Debug mode shows stack traces and internal state, and can allow code execution from the browser.",
		Fix:     "Read DEBUG from an environment variable that defaults to False.",
		Langs:   []string{"python"}, hits: hitsR108,
	},
	{
		ID: "R109", Title: "Unsafe deserialization", Severity: finding.High, CWE: "CWE-502", OWASP: "A08:2025",
		Message: "Loading untrusted pickle, marshal, YAML or serialized data can run code chosen by an attacker.",
		Fix:     "Use JSON, or yaml.safe_load (or a SafeLoader), and never load pickle from untrusted input.",
		Langs:   []string{"js", "python"}, hits: hitsR109,
	},
	{
		ID: "R110", Title: "Untrusted text placed into a workflow script", Severity: finding.Critical, CWE: "CWE-94", OWASP: "A05:2025",
		Message: "An issue title, pull request body or comment is pasted into the shell before it runs, so its text can run commands.",
		Fix:     "Pass the value through an env: entry and use it as a quoted shell variable, for example \"$TITLE\".",
		Langs:   []string{"yaml"}, hits: hitsR110,
	},
	{
		ID: "R111", Title: "Third-party action on a moving version", Severity: finding.Medium, CWE: "CWE-829", OWASP: "A03:2025",
		Message: "The branch can change at any time, so a later commit can run new code with the workflow's secrets.",
		Fix:     "Pin the action to a full commit SHA, with the version in a comment.",
		Langs:   []string{"yaml"}, hits: hitsR111,
	},
	{
		ID: "R112", Title: "Download piped straight into a shell", Severity: finding.Medium, CWE: "CWE-494", OWASP: "A08:2025",
		Message: "The script runs unseen, and a changed or hijacked download runs at once.",
		Fix:     "Download to a file, check its checksum or signature, then run it.",
		Langs:   []string{"docker", "shell", "yaml"}, hits: hitsR112,
	},
	{
		ID: "R113", Title: "World-writable permissions", Severity: finding.Medium, CWE: "CWE-732", OWASP: "A01:2025",
		Message: "Anyone on the machine can change or replace these files or directories.",
		Fix:     "Use 0755 for programs and directories, and 0644 or 0600 for data and secrets.",
		Langs:   []string{"js", "python", "go", "docker", "shell"}, hits: hitsR113,
	},
	{
		ID: "R114", Title: "Kubernetes container with too much power", Severity: finding.High, CWE: "CWE-250", OWASP: "A02:2025",
		Message: "A compromised container gets root-like access to the node, its network or its processes.",
		Fix:     "Set runAsNonRoot: true, allowPrivilegeEscalation: false, privileged: false, and drop capabilities.",
		Langs:   []string{"yaml"}, hits: hitsR114,
	},
	{
		ID: "R115", Title: "Database access granted too widely", Severity: finding.High, CWE: "CWE-732", OWASP: "A01:2025",
		Message: "Every database user gets the rights, or row level security is switched off for the table.",
		Fix:     "Grant only the needed rights to named roles, and keep row level security enabled.",
		Langs:   []string{"sql"}, hits: hitsR115,
	},
	{
		ID: "R116", Title: "Hidden characters that reorder code", Severity: finding.High, CWE: "CWE-1007", OWASP: "A08:2025",
		Message: "This line holds invisible characters that change the order text is shown in, so the code a reviewer sees is not the code that runs.",
		Fix:     "Delete the hidden characters. Write \\u202e and the like as escapes if a test needs them.",
		Langs:   []string{"js", "python", "go", "sql", "yaml", "docker", "shell", "json", "env", "prisma"}, hits: hitsR116,
	},
	{
		ID: "R117", Title: "Secret sent to the browser", Severity: finding.High, CWE: "CWE-522", OWASP: "A02:2025",
		Message: "Build tools copy variables with this prefix into the page, so every visitor can read the value.",
		Fix:     "Change the secret, drop the prefix, and use it only in code that runs on the server.",
		Langs:   []string{"js", "env", "yaml", "docker", "shell"}, hits: hitsR117,
	},
	{
		ID: "R118", Title: "Pull request code run with the repo's rights", Severity: finding.High, CWE: "CWE-829", OWASP: "A08:2025",
		Message: "Anyone can open a pull request, and this workflow checks out its code in a job that can reach the repo's secrets and token.",
		Fix:     "Use the pull_request trigger, which gets no secrets for forks. If you need this one, do not check out or run the pull request's code in it.",
		Langs:   []string{"yaml"}, hits: hitsR118,
	},
	{
		ID: "R124", Title: "Program fetched without encryption", Severity: finding.Medium, CWE: "CWE-494", OWASP: "A08:2025",
		Message: "It comes over plain http://, so anyone on the way can swap it for their own, and it then runs here.",
		Fix:     "Use an https:// address, and check the file against a known checksum.",
		Langs:   []string{"js", "python", "go", "docker", "shell", "yaml"}, hits: hitsR124,
	},
	{
		ID: "R125", Title: "Secret written to the log", Severity: finding.Medium, CWE: "CWE-532", OWASP: "A09:2025",
		Message: "Logs are kept for long, copied to other services, and read by more people than the secret is meant for.",
		Fix:     "Leave it out, or log only whether it is there.",
		Langs:   []string{"js", "python", "go"}, hits: hitsR125,
	},
	{
		ID: "R126", Title: "Buffer made from a value of any kind", Severity: finding.Low, CWE: "CWE-770", OWASP: "A06:2025",
		Message: "new Buffer(x) copies a text, but given a number it sets aside that many bytes, and older versions of Node leave in them what the memory held before. Whoever can send a number where a text is expected can fill the memory, or read it.",
		Fix:     "Use Buffer.from(x) for a text or a list, and Buffer.alloc(n) for a size.",
		Langs:   []string{"js"}, hits: hitsR126,
	},
	{
		ID: "R127", Title: "XML that can pull in other files", Severity: finding.High, CWE: "CWE-611", OWASP: "A02:2025",
		Message: "This parser follows what a document refers to. A document from outside can name a file on the server, or an address inside your network, and get its content back.",
		Fix:     "Leave this off: no noent in libxmljs, resolve_entities=False in lxml, or parse with defusedxml.",
		Langs:   []string{"js", "python"}, hits: hitsR127,
	},
}

func hitsR127(c *fileCtx) []int {
	return starts(c.find(c.code, rx{"noent", reJSEntities}, rx{"resolve_entities", rePyEntities}, rx{"feature_external", rePyEntities}))
}

// hitsR126 finds new Buffer(x) where nothing says that x is a text or a size.
func hitsR126(c *fileCtx) []int {
	if !bytes.Contains(c.low, []byte("buffer(")) {
		return nil
	}
	var out []int
	for _, m := range reNewBuffer.FindAllSubmatchIndex(c.masked, -1) {
		arg, last := c.masked[m[2]:m[3]], c.masked[m[4]:m[5]]
		if reBufferSize.Match(last) {
			continue
		}
		before := c.masked[max(0, m[0]-300):m[0]]
		if i := bytes.LastIndex(before, append([]byte("typeof "), arg...)); i >= 0 && !bytes.Contains(c.code[max(0, m[0]-300)+i:m[0]], []byte("number")) {
			continue // what it is was looked at just before
		}
		if bytes.Contains(before, append(append([]byte("isArray("), arg...), ')')) || bytes.Contains(before, append(append([]byte("isString("), arg...), ')')) {
			continue
		}
		out = append(out, m[0])
	}
	return out
}

// hitsR124 finds programs and archives that are downloaded over plain http.
func hitsR124(c *fileCtx) []int {
	if !bytes.Contains(c.low, []byte("http://")) {
		return nil
	}
	var out []int
	for _, m := range reHTTPProgram.FindAllSubmatchIndex(c.code, -1) {
		if h := string(c.low[m[2]:m[3]]); !reLocalHost.MatchString(h) {
			out = append(out, m[0])
		}
	}
	return out
}

// hitsR125 finds calls that log a value whose name says it is a secret.
func hitsR125(c *fileCtx) []int {
	if finding.IsTest(c.path) || !hasSecretWord(c.low) && !bytes.Contains(c.low, []byte("key")) {
		return nil
	}
	var out []int
	for _, cl := range c.callsOf(c.masked, "", reLogCall) {
		for _, m := range reLogged.FindAllSubmatchIndex(c.masked[cl.open:min(cl.end, cl.open+600)], -1) {
			s, e := cl.open+m[2], cl.open+m[3]
			next := bytes.TrimLeft(c.masked[e:min(e+40, len(c.masked))], " \t\r\n")
			prev := bytes.TrimRight(c.masked[max(0, s-40):s], " \t\r\n")
			if len(next) > 0 && strings.IndexByte("(?.=:", next[0]) >= 0 && !bytes.HasPrefix(next, []byte("==")) || bytes.HasSuffix(prev, []byte("!")) || bytes.HasSuffix(prev, []byte("typeof")) || reMasked.Match(c.masked[cl.open:min(cl.end, cl.open+600)]) {
				continue // a call, a question, a part of it such as .length, or a masked form
			}
			out = append(out, cl.s)
			break
		}
	}
	return out
}

// hitsR116 looks at the raw text, because the trick is played with comments and strings.
func hitsR116(c *fileCtx) (out []int) {
	for i := 0; i+2 < len(c.src); i++ { // U+202A to U+202E, U+2066 to U+2069
		if c.src[i] == 0xe2 && (c.src[i+1] == 0x80 && c.src[i+2] >= 0xaa && c.src[i+2] <= 0xae || c.src[i+1] == 0x81 && c.src[i+2] >= 0xa6 && c.src[i+2] <= 0xa9) {
			out = append(out, i)
		}
	}
	return out
}
