package secrets

import (
	"encoding/base64"
	"path"
	"regexp"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
)

// verdict replaces what a rule says about one secret.
type verdict struct {
	title, message, fix string
	sev                 finding.Severity
}

// services are tokens that say themselves whose they are. The shapes are the
// ones the services document, so a match is hardly ever a coincidence.
var services = []matcher{
	{name: "GitLab token", pre: "gl", re: regexp.MustCompile(`gl(?:pat|dt|rt|cbt|oas|ptt)-[A-Za-z0-9_-]{20,}`)},
	{name: "SendGrid API key", pre: "sg.", re: regexp.MustCompile(`SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`)},
	{name: "Hugging Face token", pre: "hf_", re: regexp.MustCompile(`hf_[A-Za-z0-9]{34}`)},
	{name: "Shopify token", pre: "shp", re: regexp.MustCompile(`shp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}`)},
	{name: "Telegram bot token", pre: ":aa", re: regexp.MustCompile(`[0-9]{8,10}:AA[A-Za-z0-9_-]{33}`)},
	{name: "DigitalOcean token", pre: "_v1_", re: regexp.MustCompile(`do[opr]_v1_[a-f0-9]{64}`)},
	{name: "PyPI token", pre: "pypi-", re: regexp.MustCompile(`pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}`)},
	{name: "Linear token", pre: "lin_", re: regexp.MustCompile(`lin_(?:api|oauth)_[A-Za-z0-9]{40}`)},
	{name: "Notion token", pre: "ntn_", re: regexp.MustCompile(`ntn_[A-Za-z0-9]{40,}`)},
	{name: "Databricks token", pre: "dapi", re: regexp.MustCompile(`dapi[a-f0-9]{32}`)},
	{name: "Docker Hub token", pre: "dckr_pat_", re: regexp.MustCompile(`dckr_pat_[A-Za-z0-9_-]{27}`)},
	{name: "Vault token", pre: "hvs.", re: regexp.MustCompile(`hvs\.[A-Za-z0-9_-]{24,}`)},
	{name: "Google OAuth secret", pre: "gocspx-", re: regexp.MustCompile(`GOCSPX-[A-Za-z0-9_-]{28}`)},
	{name: "Azure storage key", pre: "accountkey=", sec: 1, re: regexp.MustCompile(`AccountKey=([A-Za-z0-9+/]{86}==)`), check: notEmulator},
	{name: "Mailgun API key", pre: "key-", re: regexp.MustCompile(`key-[0-9a-f]{32}`)},
	{name: "Sentry token", pre: "sntry", re: regexp.MustCompile(`sntry[su]_[A-Za-z0-9_+/=-]{40,}`)},
	{name: "Grafana token", pre: "glsa_", re: regexp.MustCompile(`glsa_[A-Za-z0-9]{32}_[a-f0-9]{8}`)},
	{name: "New Relic key", pre: "nrak-", re: regexp.MustCompile(`NRAK-[A-Z0-9]{27}`)},
	{name: "Heroku token", pre: "hrku-", re: regexp.MustCompile(`HRKU-AA[A-Za-z0-9_-]{58}`)},
	{name: "Netlify token", pre: "nfp_", re: regexp.MustCompile(`nfp_[A-Za-z0-9]{36,40}`)},
	{name: "PlanetScale token", pre: "pscale_", re: regexp.MustCompile(`pscale_(?:pw|tkn|oauth)_[A-Za-z0-9_.-]{32,}`)},
	{name: "Postman key", pre: "pmak-", re: regexp.MustCompile(`PMAK-[a-f0-9]{24}-[a-f0-9]{34}`)},
	{name: "Discord webhook", pre: "/api/webhooks/", re: regexp.MustCompile(`https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,}`)},
	{name: "Supabase secret key", pre: "sb_secret_", re: regexp.MustCompile(`sb_secret_[A-Za-z0-9_-]{20,}`)},
	{name: "Supabase service key", pre: "eyj", re: reJWT, check: serviceRole},
}

func init() {
	for _, m := range services {
		m.rule, m.token = "S011", true
		matchers = append(matchers, m)
	}
}

// The key of Azure's emulator is the same on every computer.
func notEmulator(line string, loc []int) bool {
	return !strings.HasPrefix(line[loc[2]:loc[3]], "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq")
}

var reJWT = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}`)

// serviceRole reads the token: one kind of Supabase key obeys the rules on each
// row and is meant to be seen, the other goes past all of them.
func serviceRole(line string, loc []int) bool { return claims(line[loc[2]:loc[3]], `"service_role"`) }

func claims(part, what string) bool {
	b, _ := base64.RawURLEncoding.DecodeString(part) // what was read before an error counts too
	return strings.Contains(string(b), what)
}

var (
	rePublic   = regexp.MustCompile(`^(?:pk_live_|pk_test_|pk\.eyJ|phc_|sb_publishable_)`)
	reTestKey  = regexp.MustCompile(`^[sr]k_test_`)
	reHex32    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reFirebase = regexp.MustCompile(`(?i)firebase|authDomain|messagingSenderId|storageBucket`)
	reAlgolia  = regexp.MustCompile(`(?i)docsearch|algolia|indexName`)
	reMaps     = regexp.MustCompile(`(?i)maps\.google(?:apis)?\.com/maps`)
	reDocs     = regexp.MustCompile(`(?i)(?:^|/)(?:docs?|documentation|seeds?|seeders)/|(?:^|/)seeds?[-._][^/]*$|\.ngdoc$`)
	reExample  = regexp.MustCompile(`(?i)\bexamples?["']?\s*[:=(]`)
)

// meantToBeSeen says whether a value is a key that belongs in a web page.
func meantToBeSeen(v string) bool {
	if rePublic.MatchString(v) {
		return true
	}
	m := reJWT.FindStringSubmatch(v)
	return m != nil && claims(m[1], `"anon"`)
}

// around looks at the lines next to a secret, and at the comments of the file.
type around struct {
	f        finding.File
	lines    []string
	made     bool
	comments []lex.Token
}

func (a *around) near(line int) string {
	return strings.Join(a.lines[max(0, line-8):min(line+8, len(a.lines))], "\n")
}

// comment finds the comment that a place is in. Lines and columns count from 1.
func (a *around) comment(line, col int) (text string, ok bool) {
	if !a.made {
		a.made, a.comments = true, lex.Comments(a.f)
	}
	for _, c := range a.comments {
		more := strings.Count(c.Text, "\n")
		last := len(c.Text) - 1 - strings.LastIndexByte(c.Text, '\n')
		if more == 0 {
			last += c.Col - 1
		}
		if (line > c.Line || line == c.Line && col >= c.Col) && (line < c.Line+more || line == c.Line+more && col <= last) {
			return c.Text, true
		}
	}
	return "", false
}

// judge looks at where a secret stands. A few keys are public by design, and
// what is in a comment is often an example.
func (a *around) judge(c cand, line int) *verdict {
	r := ruleTable[c.rule]
	text := a.lines[line-1]
	switch c.rule {
	case "S006":
		base := strings.ToLower(path.Base(a.f.Path))
		if base == "google-services.json" || base == "googleservice-info.plist" || reFirebase.MatchString(a.near(line)) {
			return &verdict{"Firebase key without known limits", "A Firebase key like this is meant to be seen: it names the project, and your security rules guard the data. But without limits it also works for the other Google APIs that are switched on in the project, and you pay.",
				"In the Google Cloud console, limit this key to the Firebase APIs and to your own sites or apps.", finding.Low}
		}
		if reMaps.MatchString(text) {
			return &verdict{"Google Maps key without known limits", "A Maps key has to be in the page, so anyone can copy it. Without limits they can use it on your bill.",
				"In the Google Cloud console, limit this key to the Maps APIs and to your own sites.", finding.Medium}
		}
	case "S100", "S010":
		if c.rule == "S100" {
			v := text[c.s:c.e]
			if reTestKey.MatchString(v) {
				return &verdict{"Test key in the code", "This is the test key of a payment service. No money moves with it, but anyone can use up or read your test account.", fixText, finding.Low}
			}
			if reHex32.MatchString(v) && reAlgolia.MatchString(a.near(line)) {
				return &verdict{"Algolia key", "Algolia's search key is meant to be seen, and this looks like one. The admin key looks the same, and it can change or delete everything.",
					"Check in Algolia's dashboard that this is the search-only key. If it is the admin key, revoke it.", finding.Low}
			}
		}
		if reExample.MatchString(strings.Join(a.lines[max(0, line-6):line], "\n")) {
			return &verdict{r.title, r.message + " It stands in an example, so it may be made up.", fixText, finding.Low}
		}
		if t, ok := a.comment(line, c.s+1); ok {
			sev := finding.Medium
			if strings.HasPrefix(t, "/**") || strings.HasPrefix(t, "///") {
				sev = finding.Low
			}
			return &verdict{r.title, r.message + " It is in a comment, so it may be only an example.", fixText, sev}
		}
	}
	return nil
}
