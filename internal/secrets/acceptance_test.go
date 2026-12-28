package secrets

import (
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

var (
	hAWS   = "AKI" + "A" + "Q7ZT3MNPL5RDWX2K"
	hAWSS  = "wJ7rX/K9dMENG+bPxRfiCYz8Kq" + "LmNoPqRsTuVwX5"
	hGH    = "gh" + "p_" + "a8Kd93jLqP0sTz5VbNc7RmXw2YhGf6Ue1BoQ"
	hPAT   = "github" + "_pat_" + strings.Repeat("aB3_dE5fGh", 8) + "z9"
	hSlack = "xo" + "xb-" + "2483910582-a8Kd93jLqP0s"
	hStr   = "sk" + "_live_" + "a8Kd93jLqP0sTz5VbNc7"
	hGoog  = "AI" + "za" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"
	hAnt   = "sk-" + "ant-" + "api03-a8Kd93jLqP0sTz5VbNc7Rm"
	hNpm   = "np" + "m_" + "a8Kd93jLqP0sTz5VbNc7RmXw2YhGf6Ue1BoQ"
	hPw    = "tR9#kLw2$vQz"
)

func hs(p, c string) []finding.Finding {
	return New().Scan(finding.File{Path: p, Lang: finding.LangOf(p), Content: []byte(c)})
}
func ids(fs []finding.Finding) string {
	var o []string
	for _, f := range fs {
		o = append(o, f.RuleID)
	}
	return strings.Join(o, ",")
}

func TestAcceptanceCases(t *testing.T) {
	for _, c := range []struct{ name, path, src, want string }{
		{"aws id", "a.js", `const k = "` + hAWS + `"`, "S001"},
		{"aws id inside longer token", "a.js", `x = "Z` + hAWS + `9"`, ""},
		{"aws secret env", ".env", "AWS_SECRET_ACCESS_KEY=" + hAWSS, "S002"},
		{"aws secret camel", "a.ts", `awsSecretAccessKey: '` + hAWSS + `',`, "S002"},
		{"github", "a.go", `t := "` + hGH + `"`, "S003"},
		{"github pat", "a.md", "use " + hPAT + " here", "S003"},
		{"slack", "a.py", `x = "` + hSlack + `"`, "S004"},
		{"slack hook", "a.py", `u = "https://hooks.slack.com/serv` + `ices/T02AB3CDE/B04FG5HIJ/a8Kd93jLqP0sTz5VbNc7RmXw"`, "S004"},
		{"stripe", "a.ts", `new Stripe("` + hStr + `")`, "S005"},
		{"stripe test key is not live", "a.ts", `new Stripe("sk` + `_test_a8Kd93jLqP0sTz5VbNc7")`, ""},
		{"google", "a.html", `<script src="https://maps/api?key=` + hGoog + `">`, "S006"},
		{"anthropic", "a.ts", `const c = "` + hAnt + `"`, "S007"},
		{"npm", ".npmrc", "//registry.npmjs.org/:_authToken=" + hNpm, "S008"},
		{"pem", "k.pem", "-----BEGIN RSA PRIV" + "ATE KEY-----\nabc", "S009"},
		{"pem pkcs8", "k.pem", "-----BEGIN PRIV" + "ATE KEY-----\nabc", "S009"},
		{"public pem", "k.pem", "-----BEGIN PUBLIC KEY-----\nabc", ""},
		{"pg url", "a.ts", `const u = "postgres://svc:k8Qz2LmP@db.internal.io:5432/x"`, "S010"},
		{"redis url no user", "a.ts", `const u = "redis://:k8Qz2LmP@cache.internal.io"`, "S010"},
		{"url localhost", "a.ts", `const u = "postgres://svc:k8Qz2LmP@localhost:5432/x"`, ""},
		{"url env ref", "a.ts", "const u = `postgres://svc:${PW}@db.internal.io/x`", ""},
		{"url weak pw", "a.ts", `const u = "postgres://postgres:postgres@pg.internal.io/x"`, ""},
		{"url without password", "a.ts", `const u = "https://user@host.io/a:b@c"`, ""},
		{"generic js", "a.js", `const dbPassword = "` + hPw + `";`, "S100"},
		{"generic single quotes", "a.py", `API_KEY = '` + hPw + `'`, "S100"},
		{"python bytes", "a.py", `app.secret_key = b'` + hPw + `'`, "S100"},
		{"in brackets", "a.py", `app.config['SECRET_KEY'] = '` + hPw + `'`, "S100"},
		{"in brackets js", "a.js", `config["apiKey"] = "` + hPw + `"`, "S100"},
		{"generic go", "a.go", "apiKey := \"" + hPw + "\"", "S100"},
		{"generic ts annotation", "a.ts", `const token: string = "` + hPw + `"`, "S100"},
		{"generic json key", "a.json", `{"client_secret": "` + hPw + `"}`, "S100"},
		{"generic yaml bare", "a.yaml", `password: ` + "tR9kLw2vQz8p", "S100"},
		{"generic env bare", ".env", "SESSION_SECRET=tR9kLw2vQz8p", "S100"},
		{"bare in js is code", "a.js", "const password = getPasswordFromVault1;", ""},
		{"comparison", "a.js", `if (password === "` + hPw + `") {}`, ""},
		{"comparison 2", "a.py", `if token == "` + hPw + `":`, ""},
		{"env ref", "a.js", `const apiKey = process.env.API_KEY`, ""},
		{"yaml ref", "a.yaml", "password: ${DB_PASSWORD_2}", ""},
		{"gh secrets ref", "a.yaml", "token: ${{ secrets.DEPLOY_TOKEN }}", ""},
		{"placeholder", "a.js", `const apiKey = "your_api_key_h3re"`, ""},
		{"placeholder angle", "a.js", `const apiKey = "<API-k3y-goes-9>"`, ""},
		{"placeholder aws doc key", "a.js", `const k = "AKI` + `AIOSFODNN7EXAMPLE"`, ""},
		{"same char", "a.js", `const password = "aaaaaaaaaaaa"`, ""},
		{"low entropy", "a.js", `const password = "aabbaabbaabb"`, ""},
		{"short", "a.js", `const password = "aB3$x"`, ""},
		{"spaces", "a.js", `const passwordHint = "Use 8 letters and 1 digit"`, ""},
		{"i18n key", "a.js", `const tokenError = "auth.token.missing"`, ""},
		{"route", "a.js", `const tokenUrl = "/api/token/refresh"`, ""},
		{"translated word", "a.json", `{"password_hint": "パスワードを入力してください"}`, ""},
		{"translation file", "src/i18n/locales/nl.json", `{"password": "Wachtwoord"}`, ""},
		{"name of a component", "a.tsx", `PasswordInput.displayName = "PasswordInput"`, ""},
		{"name of a field", "a.ts", `const TOKEN_KEY = "refreshAccessToken"`, ""},
		{"made-up key", "a.ts", `key: "-----BEGIN PRIV` + `ATE KEY-----\nMOCK_KEY\n-----END PRIV` + `ATE KEY-----"`, ""},
		{"writing about keys", "a.md", "Look for `-----BEGIN PRIV" + "ATE KEY-----` in the file.", ""},
		{"key on one line", "a.ts", `key: "-----BEGIN PRIV` + `ATE KEY-----\n` + strings.Repeat("aB3/", 40) + `\n-----END PRIV` + `ATE KEY-----"`, "S009"},
		{"lock file", "yarn.lock", `  "jsonwebtoken": "npm:9.0.2-k8Qz2LmP"`, ""},
		{"provider key in a translation file", "i18n/a.json", `{"x": "` + hGH + `"}`, "S003"},
		{"test path is still found", "src/auth.test.ts", `const password = "` + hPw + `"`, "S100"},
		{"provider beats generic", "a.js", `const token = "` + hGH + `"`, "S003"},
		{"two on a line", "a.js", `f("` + hGH + `", "` + hStr + `")`, "S003,S005"},
		{"line order", "a.js", `const password = "` + hPw + "\"\nx = \"" + hGH + `"`, "S100,S003"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := ids(hs(c.path, c.src)); got != c.want {
				t.Errorf("got [%s] want [%s] for %s", got, c.want, c.src)
			}
		})
	}
}

func TestAcceptanceSeverity(t *testing.T) {
	if f := hs("src/auth.test.ts", `const password = "`+hPw+`"`); len(f) != 1 || f[0].Severity != finding.Low {
		t.Errorf("S100 in a test path should be low: %+v", f)
	}
	if f := hs("src/auth.test.ts", `const x = "`+hGH+`"`); len(f) != 1 || f[0].Severity != finding.Critical {
		t.Errorf("provider rule in a test path should stay critical: %+v", f)
	}
	for _, p := range []string{"src/latest/a.ts", "src/special.ts", "src/contest/a.ts", "inspect.go"} {
		if f := hs(p, `password = "`+hPw+`"`); len(f) != 1 || f[0].Severity != finding.High {
			t.Errorf("%s was taken for test code: %+v", p, f)
		}
	}
	if f := hs("k.pem", "-----BEGIN EC PRIV"+"ATE KEY-----"); len(f) != 1 || f[0].CWE != "CWE-321" || f[0].OWASP != "A04:2025" {
		t.Errorf("S009 codes: %+v", f)
	}
}

func TestAcceptanceColumnAndFields(t *testing.T) {
	src := "\n  const apiKey = \"" + hPw + "\";"
	f := hs("a.js", src)
	if len(f) != 1 {
		t.Fatalf("got %+v", f)
	}
	if f[0].Line != 2 || f[0].Column != 19 {
		t.Errorf("at %d:%d want 2:19", f[0].Line, f[0].Column)
	}
	if f[0].Title == "" || f[0].Message == "" || f[0].Fix == "" || f[0].Path != "a.js" || f[0].CWE != "CWE-798" || f[0].OWASP != "A07:2025" {
		t.Errorf("missing fields: %+v", f[0])
	}
	if !strings.Contains(strings.ToLower(f[0].Fix), "revoke") && !strings.Contains(strings.ToLower(f[0].Fix), "rotate") {
		t.Errorf("fix does not say to revoke: %q", f[0].Fix)
	}
}

func TestAcceptanceSafetyNeverLeaks(t *testing.T) {
	all := map[string]string{
		"gh": hGH, "aws": hAWS, "stripe": hStr, "slack": hSlack, "ant": hAnt, "npm": hNpm, "goog": hGoog, "pat": hPAT,
	}
	for n, s := range all {
		for _, src := range []string{`const token = "` + s + `"`, `f("` + hPw + `", "` + s + `"); const password = "` + hPw + `"`, strings.Repeat("a = 1; ", 200) + `x="` + s + `"` + strings.Repeat("; b = 2", 200)} {
			for _, f := range hs("a.js", src) {
				blob := f.Title + f.Message + f.Fix + f.Snippet
				if strings.Contains(blob, s) || strings.Contains(blob, s[:12]) || strings.Contains(blob, s[len(s)-8:]) {
					t.Errorf("%s leaks: %q", n, blob)
				}
				if len([]rune(f.Snippet)) > 200 {
					t.Errorf("%s snippet is %d long", n, len([]rune(f.Snippet)))
				}
			}
		}
	}
	line := `const password = "` + hPw + `", gh = "` + hGH + `"`
	fs := hs("a.js", line)
	if len(fs) != 2 {
		t.Fatalf("want 2, got %s", ids(fs))
	}
	for _, f := range fs {
		if strings.Contains(f.Snippet, hPw[4:]) || strings.Contains(f.Snippet, hGH[8:]) {
			t.Errorf("the other secret on the line shows in %q", f.Snippet)
		}
	}
	u := hs("a.ts", `const u = "postgres://svc:k8Qz2LmP@db.internal.io/x"`)
	if len(u) != 1 || strings.Contains(u[0].Snippet+u[0].Message, "k8Qz") {
		t.Errorf("url password shows (under 12 characters, so nothing of it may): %+v", u)
	}
}

func TestAcceptanceSafetyBinaryAndJunk(t *testing.T) {
	if f := hs("a.bin", "\x00\x01"+hGH); len(f) != 0 {
		t.Error("binary file was scanned")
	}
	for _, s := range []string{"", "\xff\xfe" + `password = "` + "\xff\xfe\xfd\xfa\xfb\xfc\xf0\xf1" + `"`, "password=", `password="`, "://:@", strings.Repeat("password=", 1000)} {
		hs("a.js", s)
		hs(".env", s)
		hs("a.yaml", s)
	}
}

func TestAcceptanceSpeed(t *testing.T) {
	for n, unit := range map[string]string{"names": `password:token=secret,`, "quotes": `a="b",`, "urls": `http://a:b`, "word": `abcdefgh`, "mixed": `var a=1,b="x";function c(d){return d.token}`} {
		start := time.Now()
		hs("a.min.js", strings.Repeat(unit, 2_000_000/len(unit)))
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s took %v", n, d)
		}
	}
}
