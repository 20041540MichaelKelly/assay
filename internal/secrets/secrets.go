// Package secrets finds hard-coded credentials in any file: provider tokens
// with a known shape (rules S001 to S011) and generic password or secret
// assignments (rule S100).
package secrets

import (
	"math"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

const (
	fixText   = "Revoke this secret first, then move it to an environment variable or secret store. Removing it from the code is not enough."
	cweSecret = "CWE-798"
	owaspSec  = "A07:2025"
)

type scanner struct{}

// New returns the secrets scanner.
func New() finding.Scanner { return scanner{} }

// Name is the scanner's name in reports.
func (scanner) Name() string { return "secrets" }

type ruleInfo struct {
	title   string
	message string
	sev     finding.Severity
	cwe     string
	owasp   string
}

var ruleTable = map[string]ruleInfo{
	"S001": {"AWS access key ID", "This looks like a live AWS access key ID hard-coded in the file.", finding.Critical, cweSecret, owaspSec},
	"S002": {"AWS secret access key", "An AWS secret access key is hard-coded in the file.", finding.Critical, cweSecret, owaspSec},
	"S003": {"GitHub token", "This looks like a GitHub token hard-coded in the file.", finding.Critical, cweSecret, owaspSec},
	"S004": {"Slack token or webhook", "This looks like a Slack token or webhook URL hard-coded in the file.", finding.Critical, cweSecret, owaspSec},
	"S005": {"Stripe live secret key", "A live Stripe secret key is hard-coded in the file.", finding.Critical, cweSecret, owaspSec},
	"S006": {"Google API key", "This looks like a Google API key hard-coded in the file.", finding.High, cweSecret, owaspSec},
	"S007": {"AI provider API key", "This looks like an AI provider API key hard-coded in the file.", finding.Critical, cweSecret, owaspSec},
	"S008": {"npm access token", "This looks like an npm access token hard-coded in the file.", finding.Critical, cweSecret, owaspSec},
	"S009": {"Private key", "A private key is embedded in the file.", finding.Critical, "CWE-321", "A04:2025"},
	"S010": {"Password in a URL", "A password is written into a connection URL in the file.", finding.High, cweSecret, owaspSec},
	"S011": {"Token of a known service", "Tokens of GitLab, SendGrid, Supabase and twenty others, told by their shape.", finding.Critical, cweSecret, owaspSec},
	"S100": {"Hard-coded password or secret", "A password, token or secret is assigned a literal value in the file.", finding.High, cweSecret, owaspSec},
}

// cand is one secret, as byte offsets into its line.
type cand struct {
	rule string
	s, e int
	name string // whose token it is
}

// Rules lists the rules of this package, for the documentation.
func Rules() []finding.Finding {
	var out []finding.Finding
	for id, r := range ruleTable {
		out = append(out, finding.Finding{RuleID: id, Title: r.title, Message: r.message, Severity: r.sev, CWE: r.cwe, OWASP: r.owasp})
	}
	return out
}

// matcher is one provider pattern. sec is the capture group holding the
// secret (0 means the whole match). When token is set the match must stand
// alone; check, if set, applies further rule-specific tests.
type matcher struct {
	rule  string
	name  string
	re    *regexp.Regexp
	sec   int
	pre   string
	token bool
	check func(line string, loc []int) bool
}

var matchers = []matcher{
	{rule: "S001", re: regexp.MustCompile(`AKIA[A-Z2-7]{16}`), token: true},
	{rule: "S001", re: regexp.MustCompile(`ASIA[A-Z2-7]{16}`), token: true},
	{rule: "S002", re: regexp.MustCompile(`(?i)aws[_-]?secret[_-]?access[_-]?key["'\x60]?[ \t]*(?::=|=>|=|:)[ \t]*["'\x60]?([A-Za-z0-9/+]{40})`), sec: 1, pre: "aws", check: afterAWSSecretOK},
	{rule: "S003", re: regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36}`), token: true},
	{rule: "S003", re: regexp.MustCompile(`github_pat_[A-Za-z0-9_]{82}`), token: true},
	{rule: "S004", re: regexp.MustCompile(`xox[abprs]-[A-Za-z0-9-]{10,}`), token: true},
	{rule: "S004", re: regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+`), token: true},
	{rule: "S005", re: regexp.MustCompile(`sk_live_[A-Za-z0-9]{16,}`), token: true},
	{rule: "S005", re: regexp.MustCompile(`rk_live_[A-Za-z0-9]{16,}`), token: true},
	{rule: "S006", re: regexp.MustCompile(`AIza[A-Za-z0-9_-]{35}`), token: true},
	{rule: "S007", re: regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`), token: true},
	{rule: "S007", re: regexp.MustCompile(`sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}`), token: true},
	{rule: "S007", re: regexp.MustCompile(`sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}`), token: true},
	{rule: "S007", re: regexp.MustCompile(`sk-or-v1-[a-f0-9]{64}|gsk_[A-Za-z0-9]{52}|xai-[A-Za-z0-9]{70,}|pplx-[A-Za-z0-9]{48}|r8_[A-Za-z0-9]{37}`), token: true},
	{rule: "S008", re: regexp.MustCompile(`npm_[A-Za-z0-9]{36}`), token: true},
	{rule: "S009", re: regexp.MustCompile(`-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) PRIVATE KEY-----|PRIVATE KEY-----|PGP PRIVATE KEY BLOCK-----)`), check: realKey},
	{rule: "S010", re: regexp.MustCompile(`(?i)(?:postgresql|postgres|mysql|mongodb\+srv|mongodb|rediss|redis|amqps|amqp|https|http|ftp)://([^\s:/@'"\x60]*):([^\s/@'"\x60]+)@([^\s/'"\x60?#]+)`), sec: 2, pre: "://", check: urlPasswordOK},
}

// assignRe reads what follows a name: an optional closing quote, an optional
// TypeScript annotation, and the assignment operator. It is anchored.
var assignRe = regexp.MustCompile(`^["'\x60]?\]?[ \t]*\??(?:[ \t]*:[ \t]*[A-Za-z_][A-Za-z0-9_.<>\[\] |]{0,60}?)?[ \t]*(?::=|=>|=|:)[ \t]*`)

// valueRe reads a value: a quoted literal, or (group 4) an unquoted value.
var valueRe = regexp.MustCompile(`^(?:[bBuUrR]{0,2}"((?:[^"\\\n]|\\.)*)"|[bBuUrR]{0,2}'((?:[^'\\\n]|\\.)*)'|\x60([^\x60\n]*)\x60|([^\s'"\x60=,;{}()\[\]][^\s'"\x60,;{}()\[\]]*))`)

var dottedName = regexp.MustCompile(`^[/.]?[A-Za-z]+(?:[._/-][A-Za-z]+)+/?$`)

var genericKeywords = []string{
	"password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "api-key",
	"private_key", "privatekey", "client_secret", "access_key",
}

var placeholderWords = []string{
	"example", "changeme", "change-me", "change_me", "changethis", "change-this", "change_this", "your_", "your-", "yourpassword",
	"placeholder", "dummy", "redacted", "insert", "replace", "xxxx", "****", "todo",
}

// Scan returns one finding per secret in f, in line order. It never panics.
func (scanner) Scan(f finding.File) (out []finding.Finding) {
	if f.IsBinary() {
		return nil
	}
	lang := f.Lang
	if lang == "" {
		lang = finding.LangOf(f.Path)
	}
	test := isTestPath(f.Path)
	lines := f.Lines()
	at := &around{f: f, lines: lines}
	for i, line := range lines {
		if line == "" {
			continue
		}
		for _, x := range scanLine(f.Path, i+1, line, lang, test, at) {
			if x.RuleID == "S009" && (reads[lang] || finding.IsDoc(f.Path)) && !strings.Contains(line, "-----END") && !keyFollows(lines[i:min(i+8, len(lines))]) {
				continue
			}
			out = append(out, x)
		}
	}
	return out
}

// reads are the languages in which a program may read a key.
var reads = map[string]bool{"js": true, "python": true, "go": true, "sfc": true, "html": true}

var reKeyText = regexp.MustCompile(`[A-Za-z0-9+/]{32}`)

// keyFollows says whether the lines from a key's header on hold the key. A
// program that reads keys only names the header.
func keyFollows(lines []string) bool {
	i := strings.LastIndex(lines[0], "-----")
	for k, l := range lines {
		if k == 0 {
			l = l[i+5:]
		}
		if reKeyText.MatchString(l) {
			return true
		}
	}
	return false
}

// scanLine returns the findings for one line, sorted by column.
func scanLine(path string, lineNo int, line, lang string, test bool, at *around) []finding.Finding {
	lower := asciiLower(line)

	// Provider rules. Every match is kept in raw, including ones that lose
	// to a lower rule, so their text is still hidden in snippets.
	var prov []cand
	for _, m := range matchers {
		m.each(line, lower, func(loc []int) {
			s, e := loc[2*m.sec], loc[2*m.sec+1]
			if isPlaceholder(line[s:e]) {
				return
			}
			prov = append(prov, cand{rule: m.rule, s: s, e: e, name: m.name})
		})
	}
	sort.SliceStable(prov, func(i, j int) bool {
		if prov[i].rule != prov[j].rule {
			return prov[i].rule < prov[j].rule
		}
		return prov[i].s < prov[j].s
	})
	var accP []cand
	for _, c := range prov {
		if !overlapsAny(c, accP) {
			accP = append(accP, c)
		}
	}

	// Generic rule: only where no provider rule covers the same characters.
	var gen []cand
	if !reTranslations.MatchString(path) && !reLock.MatchString(path) { // a translated word is not a secret
		gen = genericCands(line, lower, lang)
	}
	var accG []cand
	for _, c := range gen {
		if overlapsAny(c, prov) || overlapsAny(c, accG) {
			continue
		}
		accG = append(accG, c)
	}

	accepted := append(append([]cand{}, accP...), accG...)
	if len(accepted) == 0 {
		return nil
	}
	sort.Slice(accepted, func(i, j int) bool { return accepted[i].s < accepted[j].s })

	merged, starts, snipLine, lead := hiddenLine(line, append(append([]cand{}, prov...), gen...))

	out := make([]finding.Finding, 0, len(accepted))
	for _, c := range accepted {
		ri := ruleTable[c.rule]
		sev, fix := ri.sev, fixText
		if c.name != "" {
			ri.title, ri.message = c.name, "This looks like a "+c.name+" hard-coded in the file."
		}
		if v := at.judge(c, lineNo); v != nil {
			ri.title, ri.message, fix, sev = v.title, v.message, v.fix, v.sev
		}
		if test && (c.rule == "S100" || c.rule == "S010") {
			sev = finding.Low
		} else if test && c.rule == "S009" {
			sev = finding.Medium
		}
		k := sort.Search(len(merged), func(i int) bool { return merged[i].e > c.s })
		center := starts[k] - lead
		out = append(out, finding.Finding{
			RuleID:   c.rule,
			Title:    ri.title,
			Message:  ri.message,
			Fix:      fix,
			Severity: sev,
			CWE:      ri.cwe,
			OWASP:    ri.owasp,
			Path:     path,
			Line:     lineNo,
			Column:   c.s + 1,
			Snippet:  window(snipLine, center),
		})
	}
	return out
}

// each runs the matcher over one line and calls fn for every accepted match.
func (m matcher) each(line, lower string, fn func(loc []int)) {
	if m.pre != "" && !strings.Contains(lower, m.pre) {
		return
	}
	pos := 0
	for pos <= len(line) {
		loc := m.re.FindStringSubmatchIndex(line[pos:])
		if loc == nil {
			return
		}
		for i := range loc {
			if loc[i] >= 0 {
				loc[i] += pos
			}
		}
		ms, me := loc[0], loc[1]
		if loc[2*m.sec] < 0 {
			pos = ms + 1
			continue
		}
		if (m.token && !standalone(line, ms, me)) || (m.check != nil && !m.check(line, loc)) {
			pos = ms + 1
			continue
		}
		fn(loc)
		if me > ms {
			pos = me
		} else {
			pos = ms + 1
		}
	}
}

// genericCands finds NAME = VALUE assignments where NAME contains a
// secret-like word. Each name is handled once, even if it holds several words.
func genericCands(line, lower, lang string) []cand {
	var pos []int
	for _, kw := range genericKeywords {
		off := 0
		for {
			j := strings.Index(lower[off:], kw)
			if j < 0 {
				break
			}
			pos = append(pos, off+j)
			off += j + 1
		}
	}
	if len(pos) == 0 {
		return nil
	}
	sort.Ints(pos)
	allowUnquoted := lang == "env" || lang == "yaml" || lang == "shell" || lang == "docker"

	var out []cand
	last := -1
	for _, p := range pos {
		if p < last {
			continue
		}
		e := p
		for e < len(line) && nameChar(line[e]) {
			e++
		}
		last = e
		if d := strings.LastIndexByte(line[p:e], '.'); d >= 0 && !hasKeyword(lower[p+d:e]) {
			continue // PasswordInput.displayName is not a password
		}

		w := line[e:min(e+128, len(line))]
		loc := assignRe.FindStringSubmatchIndex(w)
		if loc == nil {
			continue
		}
		op := e + loc[1]
		vw := line[op:min(op+1024, len(line))]
		vl := valueRe.FindStringSubmatchIndex(vw)
		if vl == nil {
			continue
		}
		vs, ve, kind := -1, -1, 0
		for g := 1; g <= 4; g++ {
			if vl[2*g] >= 0 {
				vs, ve, kind = op+vl[2*g], op+vl[2*g+1], g
				break
			}
		}
		if vs < 0 || (kind == 4 && !allowUnquoted) {
			continue
		}
		if !genericValueOK(line[vs:ve]) {
			continue
		}
		out = append(out, cand{rule: "S100", s: vs, e: ve})
	}
	return out
}

func genericValueOK(v string) bool {
	if utf8.RuneCountInString(v) < 8 {
		return false
	}
	if strings.IndexFunc(v, unicode.IsSpace) >= 0 {
		return false
	}
	if strings.HasPrefix(v, ".*") { // s|SECRET=.*|SECRET=new|
		return false
	}
	if isPlaceholder(v) || dottedName.MatchString(v) || rePlainWord.MatchString(v) || meantToBeSeen(v) {
		return false
	}
	letters := true
	for i := 0; i < len(v); i++ {
		if v[i] >= 0x80 { // text in some language
			return false
		}
		letters = letters && isAlnum(v[i]) && v[i] > '9'
	}
	if (letters || nameLike(v)) && hasKeyword(asciiLower(v)) { // a name such as "accessToken" or "x-csrf-token:"
		return false
	}
	if reAddress.MatchString(v) && !strings.Contains(v, "@") && !strings.Contains(v, "?") { // where to get a token, not the token
		return false
	}
	return entropy(v) >= 3.0-1e-9
}

// rePlainWord matches settings that stand where a secret could.
var rePlainWord = regexp.MustCompile(`^(?i)(?:development|production|authorization|authentication|application|configuration|undefined|documentation|description|unauthorized|authenticated)$`)

var reAddress = regexp.MustCompile(`^(?i)(https?|wss?|file|urn|arn):`)

// nameLike says whether a value is made of words and separators only.
func nameLike(v string) bool {
	for i := 0; i < len(v); i++ {
		if !(isAlnum(v[i]) && v[i] > '9') && strings.IndexByte("-_:.=/;,", v[i]) < 0 {
			return false
		}
	}
	return true
}

func hasKeyword(lower string) bool {
	for _, k := range genericKeywords {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}

// realKey turns down a made-up private key written on one line, such as
// "-----BEGIN PRIVATE KEY-----\nMOCK\n-----END PRIVATE KEY-----".
// lineJoin takes out what stands between the lines of a key in a program.
var lineJoin = strings.NewReplacer(`\n`, "", `\r`, "", `\`, "", `"`, "", "'", "", "`", "", "+", "", ",", "", " ", "", "\t", "", "\r", "")

func realKey(line string, loc []int) bool {
	rest := line[loc[1]:]
	end := strings.Index(rest, "-----END")
	if end < 0 { // a header with a sentence after it is somebody writing about keys
		w := strings.Fields(rest)
		return len(w) < 2 || len(w[0]) >= 32 || lineJoin.Replace(rest) == ""
	}
	n := 0
	for i := 0; i < end; i++ {
		if isAlnum(rest[i]) || rest[i] == '+' || rest[i] == '/' {
			n++
		}
	}
	return n >= 64
}

func afterAWSSecretOK(line string, loc []int) bool {
	se := loc[3]
	return se >= len(line) || !(isAlnum(line[se]) || line[se] == '/' || line[se] == '+')
}

func urlPasswordOK(line string, loc []int) bool {
	pw := strings.ToLower(line[loc[4]:loc[5]])
	host := strings.ToLower(line[loc[6]:loc[7]])
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	switch pw {
	case "password", "pass", "postgres", "root", "admin", "user", "test", "secret":
		return false
	}
	switch host {
	case "localhost", "127.0.0.1", "db", "postgres", "mysql", "redis", "mongo":
		return false
	}
	return true
}

// isPlaceholder reports whether a candidate is a placeholder or a reference.
func isPlaceholder(secret string) bool {
	if secret == "" {
		return true
	}
	lower := strings.ToLower(secret)
	for _, w := range placeholderWords {
		if strings.Contains(lower, w) {
			return true
		}
	}
	for _, w := range []string{"${", "{{", "$(", "<", ">"} {
		if strings.Contains(secret, w) {
			return true
		}
	}
	for _, p := range []string{"$", "%", "process.env", "os.environ", "os.getenv", "secrets.", "vault:", "env:"} {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	first, _ := utf8.DecodeRuneInString(secret)
	for _, c := range secret {
		if c != first {
			return false
		}
	}
	return true
}

func entropy(s string) float64 {
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	h := 0.0
	for _, c := range counts {
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}

// hiddenLine masks every secret in cands on the line. It returns the merged
// spans, the start of each masked span in the masked text, the trimmed masked
// line, and how many bytes trimming removed from the front.
func hiddenLine(line string, cands []cand) ([]cand, []int, string, int) {
	spans := make([]cand, 0, len(cands))
	seen := map[string]bool{}
	for _, c := range cands {
		spans = append(spans, c)
		text := line[c.s:c.e]
		if seen[text] || len(seen) > 100 {
			continue
		}
		seen[text] = true
		for off := 0; ; {
			j := strings.Index(line[off:], text)
			if j < 0 {
				break
			}
			spans = append(spans, cand{s: off + j, e: off + j + len(text)})
			off += j + 1
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].s < spans[j].s })
	var merged []cand
	for _, sp := range spans {
		if n := len(merged); n > 0 && sp.s < merged[n-1].e {
			if sp.e > merged[n-1].e {
				merged[n-1].e = sp.e
			}
			continue
		}
		merged = append(merged, sp)
	}

	var b strings.Builder
	starts := make([]int, len(merged))
	cur := 0
	for k, sp := range merged {
		b.WriteString(line[cur:sp.s])
		starts[k] = b.Len()
		b.WriteString(maskOf(line[sp.s:sp.e]))
		cur = sp.e
	}
	b.WriteString(line[cur:])
	masked := b.String()
	lead := len(masked) - len(strings.TrimLeftFunc(masked, unicode.IsSpace))
	return merged, starts, strings.TrimRightFunc(masked[lead:], unicode.IsSpace), lead
}

// maskOf shows the first four characters of a secret and an ellipsis, or
// only an ellipsis when the secret is under 12 characters.
func maskOf(s string) string {
	r := []rune(s)
	if len(r) < 12 {
		return "…"
	}
	return string(r[:4]) + "…"
}

// window returns at most 200 bytes of the trimmed line around byte c.
func window(t string, c int) string {
	const limit, budget = 200, 194
	if c < 0 {
		c = 0
	}
	if c > len(t) {
		c = len(t)
	}
	if len(t) <= limit {
		return t
	}
	left := c - budget/2
	if left < 0 {
		left = 0
	}
	right := left + budget
	if right > len(t) {
		right = len(t)
		left = right - budget
	}
	for left < len(t) && !utf8.RuneStart(t[left]) {
		left++
	}
	for right > left && right < len(t) && !utf8.RuneStart(t[right]) {
		right--
	}
	s := t[left:right]
	if left > 0 {
		s = "…" + s
	}
	if right < len(t) {
		s += "…"
	}
	return s
}

func standalone(line string, ms, me int) bool {
	if ms > 0 && isTokenChar(line[ms-1]) {
		return false
	}
	return me >= len(line) || !isTokenChar(line[me])
}

func overlapsAny(c cand, list []cand) bool {
	for _, x := range list {
		if c.s < x.e && x.s < c.e {
			return true
		}
	}
	return false
}

// isTestPath covers test code and documentation, where a password is most
// often a made-up one.
func isTestPath(p string) bool {
	return finding.IsTest(p) || finding.IsDoc(p) || finding.IsOthers(p) || reSample.MatchString(p) || reDocs.MatchString(p)
}

var reSample = regexp.MustCompile(`(?i)\.(example|sample|template|dist)(\.\w+)?$`)
var reLock = regexp.MustCompile(`(?i)(^|/)(yarn\.lock|package-lock\.json|pnpm-lock\.yaml|npm-shrinkwrap\.json|bun\.lock|poetry\.lock|uv\.lock|pdm\.lock|Pipfile\.lock|Cargo\.lock|composer\.lock|Gemfile\.lock|go\.sum)$`)

var reTranslations = regexp.MustCompile(`(?i)(^|/)(i18n|l10n|locales?|lang|langs|languages|translations|messages)/`)

func isAlnum(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9')
}

func isTokenChar(c byte) bool { return isAlnum(c) || c == '_' || c == '-' }

func nameChar(c byte) bool { return isAlnum(c) || c == '_' || c == '.' || c == '-' }

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
