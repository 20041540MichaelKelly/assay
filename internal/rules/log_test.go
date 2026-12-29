package rules

import (
	"testing"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

func TestDownloadsAndLogs(t *testing.T) {
	for _, c := range []struct{ path, src, want string }{
		{"a.js", `download("http://files.acme.io/tool-1.2.zip", dir)`, "R124"},
		{"a.js", `download("https://files.acme.io/tool-1.2.zip", dir)`, ""},
		{"a.js", `download("http://localhost:8080/tool.zip", dir)`, ""},
		{"a.js", `download("http://10.0.0.4/tool.zip", dir)`, ""},
		{"a.js", `download("http://example.com/tool.zip", dir)`, ""},
		{"a.js", `// see http://files.acme.io/tool.zip`, ""},
		{"a.js", `const ns = "http://www.w3.org/2000/svg"`, ""},
		{"install.sh", "curl -O http://files.acme.io/tool.tar.gz\n", "R124"},
		{"Dockerfile", "RUN wget http://files.acme.io/tool.deb\n", "R124"},
		{"a.py", "urlretrieve('http://files.acme.io/m.whl', p)\n", "R124"},
		{"a.js", `console.log("got", user.password)`, "R125"},
		{"a.js", `console.log({ accessToken })`, "R125"},
		{"a.js", "logger.info(`key ${process.env.STRIPE_SECRET_KEY}`)", "R125"},
		{"a.js", `console.log("password changed")`, ""},
		{"a.js", `console.log("has key", !!apiKey)`, ""},
		{"a.js", `console.log(apiKey ? "set" : "missing")`, ""},
		{"a.js", `console.log(password.length)`, ""},
		{"a.js", `console.log(checkPassword(x))`, ""},
		{"a.js", `console.log(mask(apiKey))`, ""},
		{"a.js", `console.log(token)`, ""}, // often the token of a parser
		{"a.test.js", `console.log(password)`, ""},
		{"a.py", "print(api_key)\n", "R125"},
		{"a.py", "logger.info('login %s', user.email)\n", ""},
		{"a.py", "logger.debug('t %s', access_token)\n", "R125"},
		{"a.go", "package a\nfunc f() { log.Printf(\"%s\", cfg.APIKey) }", "R125"},
		{"a.go", "package a\nfunc f() { log.Printf(\"%d\", len(cfg.APIKey)) }", ""},
	} {
		got := ""
		for _, f := range New().Scan(finding.File{Path: c.path, Lang: finding.LangOf(c.path), Content: []byte(c.src)}) {
			got += f.RuleID
		}
		if got != c.want {
			t.Errorf("%s: %s\n   %q, want %q", c.path, c.src, got, c.want)
		}
	}
}
