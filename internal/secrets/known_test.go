package secrets

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

// The keys here are made up, and put together at run time so that no scanner
// takes them for real ones.
func jwt(role string) string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + e([]byte(`{"iss":"supabase","ref":"qwfzxcvbnm","role":"`+role+`","iat":1700000000}`)) + "." + strings.Repeat("aB3_", 10)
}

func TestTokensOfKnownServices(t *testing.T) {
	mix := func(n int) string { return strings.Repeat("aB3dE5fG7h", 20)[:n] }
	hexa := func(n int) string { return strings.Repeat("0a1b2c3d4e5f6789", 20)[:n] }
	for title, key := range map[string]string{
		"GitLab token":         "gl" + "pat-" + mix(20),
		"SendGrid API key":     "S" + "G." + mix(22) + "." + mix(43),
		"Hugging Face token":   "h" + "f_" + mix(34),
		"Shopify token":        "shp" + "at_" + hexa(32),
		"Telegram bot token":   "123456789" + ":AA" + mix(33),
		"DigitalOcean token":   "do" + "p_v1_" + hexa(64),
		"Docker Hub token":     "dckr" + "_pat_" + mix(27),
		"Google OAuth secret":  "GOC" + "SPX-" + mix(28),
		"Supabase secret key":  "sb_" + "secret_" + mix(30),
		"Supabase service key": jwt("service_" + "role"),
		"Discord webhook":      "https://discord.com/api/" + "webhooks/123456789012345678/" + mix(68),
	} {
		fs := hs("src/a.js", "const c = connect('"+key+"')\n")
		if len(fs) != 1 || fs[0].RuleID != "S011" || fs[0].Title != title || fs[0].Severity != finding.Critical {
			t.Errorf("%s: %+v", title, fs)
			continue
		}
		if strings.Contains(fs[0].Snippet, key[8:]) {
			t.Errorf("%s: the report shows the key: %s", title, fs[0].Snippet)
		}
	}
	azure := "DefaultEndpointsProtocol=https;AccountName=x;Account" + "Key="
	if fs := hs("a.cs", `var c = "`+azure+mix(86)+`==";`); ids(fs) != "S011" {
		t.Errorf("Azure: %v", ids(fs))
	}
	if fs := hs("a.cs", `var c = "`+azure+`Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";`); ids(fs) != "" {
		t.Errorf("the emulator's key is no secret: %v", ids(fs))
	}
}

func TestKeysThatAreMeantToBeSeen(t *testing.T) {
	google := "AI" + "za" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"
	firebase := "const config = {\n  apiKey: '" + google + "',\n  authDomain: 'x.firebaseapp.com',\n  projectId: 'x',\n}\n"
	algolia := "docsearch({\n  apiKey: 'c6aa63796ef2f94c7e7e7f0b93b4a223',\n  indexName: 'handbook',\n})\n"
	maps := `<script src="https://maps.googleapis.com/maps/api/js?key=` + google + `"></script>`
	for _, c := range []struct {
		name, path, src, rules string
		sev                    finding.Severity
	}{
		{"Firebase", "src/firebase.js", firebase, "S006", finding.Low},
		{"Firebase on a phone", "android/app/google-services.json", `{"current_key": "` + google + `"}`, "S006", finding.Low},
		{"Google key with nothing said about it", "src/a.js", "const key = '" + google + "'\n", "S006", finding.High},
		{"Maps", "index.html", maps, "S006", finding.Medium},
		{"Algolia next to an index", "src/search.js", algolia, "S100", finding.Low},
		{"the same shape anywhere else", "src/pay.js", "const apiKey = 'c6aa63796ef2f94c7e7e7f0b93b4a223'\n", "S100", finding.High},
		{"Stripe's publishable key", "src/pay.js", "const apiKey = 'pk" + "_live_a8Kd93jLqP0sTz5VbNc7'\n", "", 0},
		{"Stripe's test key", "src/pay.js", "const apiKey = 'sk" + "_test_a8Kd93jLqP0sTz5VbNc7'\n", "S100", finding.Low},
		{"Supabase's public key", "src/db.js", "const token = '" + jwt("anon") + "'\n", "", 0},
		{"another signed token", "src/db.js", "const token = '" + jwt("admin") + "'\n", "S100", finding.High},
	} {
		fs := hs(c.path, c.src)
		if ids(fs) != c.rules || len(fs) > 0 && fs[0].Severity != c.sev {
			t.Errorf("%s: %+v", c.name, fs)
		}
	}
}

func TestSecretsInComments(t *testing.T) {
	const pw = "tR9#kLw2$vQz"
	for _, c := range []struct {
		name, path, src string
		sev             finding.Severity
	}{
		{"in the code", "a.js", "const password = '" + pw + "'\n", finding.High},
		{"behind //", "a.js", "// const password = '" + pw + "'\n", finding.Medium},
		{"after a comment", "a.js", "/* old */ const password = '" + pw + "'\n", finding.High},
		{"in the middle of a comment", "a.js", "/*\n  password = '" + pw + "'\n*/\n", finding.Medium},
		{"on the last line of one", "a.js", "/*\n  password = '" + pw + "' */\n", finding.Medium},
		{"after the end of one", "a.js", "/*\n  x */ const password = '" + pw + "'\n", finding.High},
		{"in the notes on a function", "a.js", "/**\n * @example\n * login({ password: '" + pw + "' })\n */\n", finding.Low},
		{"a URL", "a.js", "// see https://bob:" + "k8Qz2LmP@files.internal.io/x\n", finding.Medium},
		{"in Python", "a.py", "# password = '" + pw + "'\n", finding.Medium},
		{"in a string that holds //", "a.js", "const u = 'http://x'; const password = '" + pw + "'\n", finding.High},
		{"in the documentation", "docs/setup/config.js", "const password = '" + pw + "'\n", finding.Low},
		{"in a package that was copied in", "node_modules/x/index.js", "const password = '" + pw + "'\n", finding.Low},
		{"in the example of an API", "a.ts", "@ApiProperty({\n  example: {\n    name: 'x',\n    password: '" + pw + "',\n  },\n})\n", finding.Low},
		{"in the first data of a database", "scripts/seed.ts", "const password = '" + pw + "'\n", finding.Low},
	} {
		fs := hs(c.path, c.src)
		if len(fs) != 1 || fs[0].Severity != c.sev {
			t.Errorf("%s: %+v", c.name, fs)
		}
	}
	if fs := hs("deploy/install.sh", "sed -i 's|APP_SECRET=.*|APP_SECRET='\"$(openssl rand -base64 32)\"'|g' .env\n"); len(fs) > 0 {
		t.Errorf("a pattern for sed is no secret: %+v", fs)
	}
	for _, v := range []string{"development", "production", ";x-amz-security-token", "x-csrf-token,x-api-token"} {
		if fs := hs("a.js", "const secret = '"+v+"'\n"); len(fs) > 0 {
			t.Errorf("%s is no secret: %+v", v, fs)
		}
	}
}
