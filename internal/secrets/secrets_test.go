package secrets

import (
	"encoding/json"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

// Token-shaped values are built from pieces so that no file holds a whole one.

func scan(path, content string) []finding.Finding {
	return New().Scan(finding.File{Path: path, Lang: finding.LangOf(path), Content: []byte(content)})
}

func ruleIDs(fs []finding.Finding) []string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.RuleID)
	}
	return ids
}

func expectRules(t *testing.T, fs []finding.Finding, want ...string) {
	t.Helper()
	got := ruleIDs(fs)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("rules = %v, want %v (findings: %+v)", got, want, fs)
	}
}

// noLeak checks that no full secret appears in any field of any finding.
func noLeak(t *testing.T, fs []finding.Finding, secrets ...string) {
	t.Helper()
	b, err := json.Marshal(fs)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		if strings.Contains(string(b), s) {
			t.Fatalf("full secret %q leaked in findings: %s", s, b)
		}
	}
}

// googleKey is AIza plus 35 characters.
func googleKey() string { return "AIza" + strings.Repeat("Q1-", 11) + "Qx" }

func TestName(t *testing.T) {
	if got := New().Name(); got != "secrets" {
		t.Fatalf("Name() = %q", got)
	}
}

func TestAWSAccessKey(t *testing.T) {
	key := "AKIA" + "ABCDEFGHIJKLMNOP"
	fs := scan("main.go", "package main\nvar k = \""+key+"\"\n")
	expectRules(t, fs, "S001")
	f := fs[0]
	if f.Severity != finding.Critical || f.Line != 2 || f.Column != len("var k = \"")+1 {
		t.Fatalf("bad finding: %+v", f)
	}
	if f.CWE != "CWE-798" || f.OWASP != "A07:2025" || f.Title == "" || f.Message == "" || f.Path != "main.go" {
		t.Fatalf("metadata missing: %+v", f)
	}
	if !strings.Contains(f.Fix, "Revoke") {
		t.Fatalf("fix does not say revoke: %q", f.Fix)
	}
	if !strings.Contains(f.Snippet, "AKIA…") {
		t.Fatalf("snippet = %q", f.Snippet)
	}
	noLeak(t, fs, key)
}

func TestProviderMustStandAlone(t *testing.T) {
	fs := scan("main.go", `x := "AKIA`+"ABCDEFGHIJKLMNOP"+`Q"`+"\n")
	expectRules(t, fs)
	fs = scan("main.go", `x := "ghp_`+strings.Repeat("aB3", 12)+`x"`+"\n")
	expectRules(t, fs)
}

func TestPlaceholderAWSExampleSuppressed(t *testing.T) {
	fs := scan("main.go", `k := "AKIA`+"IOSFODNN7EXAMPLE"+`"`+"\n")
	expectRules(t, fs)
}

func TestGitHubToken(t *testing.T) {
	tok := "ghp_" + strings.Repeat("aB3", 12)
	fs := scan("ci.yml", "token: "+tok+"\n")
	expectRules(t, fs, "S003")
	noLeak(t, fs, tok)
	pat := "github_pat_" + strings.Repeat("aB3_", 20) + "aB"
	fs = scan("a.py", "t = '"+pat+"'\n")
	expectRules(t, fs, "S003")
	noLeak(t, fs, pat)
}

func TestOtherProviderRules(t *testing.T) {
	cases := []struct {
		path, content, rule string
	}{
		{"a.js", "const s = \"xoxb-" + "1234567890-abcdefgh" + "\"\n", "S004"},
		{"a.js", "u = \"https://hooks.slack.com/services/T" + "ABC12345/B" + "ABC12345/" + "xyzXYZ123abc" + "\"\n", "S004"},
		{"a.js", "k = \"sk_live_" + "51HabcdEFGHIJklmn" + "\"\n", "S005"},
		{"a.js", "k = \"" + googleKey() + "\"\n", "S006"},
		{"a.py", "k = \"sk-ant-" + strings.Repeat("aZ9-", 6) + "\"\n", "S007"},
		{"a.py", "k = \"npm_" + strings.Repeat("aB3", 12) + "\"\n", "S008"},
		{"key.txt", "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIB\n", "S009"},
	}
	for _, c := range cases {
		expectRules(t, scan(c.path, c.content), c.rule)
	}
}

func TestPrivateKeyMetadata(t *testing.T) {
	fs := scan("key.txt", "-----BEGIN "+"RSA PRIVATE KEY-----\n")
	if fs[0].CWE != "CWE-321" || fs[0].OWASP != "A04:2025" || fs[0].Severity != finding.Critical {
		t.Fatalf("private key metadata: %+v", fs[0])
	}
}

func TestGoogleKeyIsHigh(t *testing.T) {
	fs := scan("a.js", "k = \""+googleKey()+"\"\n")
	expectRules(t, fs, "S006")
	if fs[0].Severity != finding.High {
		t.Fatalf("severity = %v", fs[0].Severity)
	}
}

func TestAWSSecretKeyOneFinding(t *testing.T) {
	val := strings.Repeat("aB3/+", 8)
	fs := scan("cfg.py", "aws_secret_access_key = \""+val+"\"\n")
	expectRules(t, fs, "S002")
	if fs[0].Severity != finding.Critical {
		t.Fatalf("severity = %v", fs[0].Severity)
	}
	noLeak(t, fs, val)
}

func TestPasswordInURL(t *testing.T) {
	pw := "s3cr3tPassw0rd"
	prefix := "dsn := \"postgres://app:"
	fs := scan("app.go", prefix+pw+"@db.prod.internal:5432/x\"\n")
	expectRules(t, fs, "S010")
	if fs[0].Severity != finding.High {
		t.Fatalf("severity = %v", fs[0].Severity)
	}
	if fs[0].Column != len(prefix)+1 {
		t.Fatalf("column = %d, want %d", fs[0].Column, len(prefix)+1)
	}
	noLeak(t, fs, pw)
}

func TestPasswordInURLSuppressed(t *testing.T) {
	expectRules(t, scan("app.go", "u := \"postgres://app:s3cr3tPassw0rd@localhost:5432/x\"\n"))
	expectRules(t, scan("app.go", "u := \"mysql://u:root@prodhost/x\"\n"))
	expectRules(t, scan("app.go", "u := \"https://me:password@prodhost/x\"\n"))
}

func TestGenericQuotedPassword(t *testing.T) {
	pw := "Tr0ub4dor&3xq"
	fs := scan("main.go", "password := \""+pw+"\"\n")
	expectRules(t, fs, "S100")
	if fs[0].Severity != finding.High {
		t.Fatalf("severity = %v", fs[0].Severity)
	}
	noLeak(t, fs, pw)
}

func TestGenericJSONAndTSAnnotation(t *testing.T) {
	expectRules(t, scan("cfg.json", "{\"password\": \"Tr0ub4dor&3xq\"}\n"), "S100")
	expectRules(t, scan("a.ts", "const token: string = \"Zq8vLm2Pk9Rw\";\n"), "S100")
}

func TestGenericUnquotedOnlyInConfigFiles(t *testing.T) {
	pw := "Tr0ub4dor3xq"
	expectRules(t, scan("main.go", "password = "+pw+"\n"))
	expectRules(t, scan(".env", "DB_PASSWORD="+pw+"\n"), "S100")
	expectRules(t, scan("deploy.yaml", "token: "+pw+"\n"), "S100")
	expectRules(t, scan("run.sh", "API_TOKEN="+pw+"\n"), "S100")
	expectRules(t, scan("Dockerfile", "ENV SECRET="+pw+"\n"), "S100")
}

func TestGenericTestPathIsLow(t *testing.T) {
	fs := scan("internal/auth_test.go", "password := \"Tr0ub4dor&3xq\"\n")
	expectRules(t, fs, "S100")
	if fs[0].Severity != finding.Low {
		t.Fatalf("severity = %v, want low", fs[0].Severity)
	}
	fs = scan("pkg/fixtures/x.go", "token := \"Tr0ub4dor&3xq\"\n")
	if len(fs) != 1 || fs[0].Severity != finding.Low {
		t.Fatalf("fixtures path: %+v", fs)
	}
}

func TestGenericNotComparison(t *testing.T) {
	for _, line := range []string{
		"if password == \"Tr0ub4dor&3xq\" {\n",
		"if token === \"Tr0ub4dor&3xq\" {\n",
		"if secret != \"Tr0ub4dor&3xq\" {\n",
	} {
		expectRules(t, scan("main.js", line))
	}
}

func TestGenericPlaceholdersAndRefs(t *testing.T) {
	for _, line := range []string{
		"password = \"changeme123\"\n",
		"token = \"${TOKEN_VALUE}\"\n",
		"token = \"{{ .Token }}\"\n",
		"secret = \"$SECRET_VALUE\"\n",
		"password = \"aaaaaaaaaaaa\"\n",
		"password = \"<your-password>\"\n",
		"password = \"hunter 2 secret\"\n",
		"password = \"short\"\n",
		"token = \"auth.token.missing\"\n",
		"token = \"/api/token/refresh\"\n",
		"token = \"todo-set-later-soon\"\n",
	} {
		if fs := scan("main.js", line); len(fs) != 0 {
			t.Fatalf("%q should not be reported, got %+v", line, fs)
		}
	}
}

func TestGenericLowEntropySuppressed(t *testing.T) {
	expectRules(t, scan("main.go", "password := \"passwordpassword\"\n"))
}

func TestProviderBeatsGeneric(t *testing.T) {
	tok := "ghp_" + strings.Repeat("aB3", 12)
	expectRules(t, scan("main.go", "token := \""+tok+"\"\n"), "S003")
}

func TestSeveralSecretsOnOneLineAllHidden(t *testing.T) {
	a := "ghp_" + strings.Repeat("aB3", 12)
	b := "AKIA" + "ABCDEFGHIJKLMNOP"
	fs := scan("main.go", "x := \""+a+"\" + \""+b+"\"\n")
	expectRules(t, fs, "S003", "S001")
	noLeak(t, fs, a, b)
	for _, f := range fs {
		if strings.Contains(f.Snippet, "ABCDEFGH") || strings.Contains(f.Snippet, "aB3aB3") {
			t.Fatalf("snippet leaks: %q", f.Snippet)
		}
	}
}

func TestSnippetMasking(t *testing.T) {
	// 7 characters, all distinct: under 8 characters, so not reported.
	expectRules(t, scan("main.go", "password := \"Ab1!xyz\"\n"))
	fs := scan("main.go", "password := \"Ab1!xyzQ9&ka\"\n")
	expectRules(t, fs, "S100")
	if !strings.Contains(fs[0].Snippet, "Ab1!…") || strings.Contains(fs[0].Snippet, "xyzQ9") {
		t.Fatalf("snippet = %q", fs[0].Snippet)
	}
}

func TestBinaryReturnsNothing(t *testing.T) {
	content := []byte("\x00password := \"Tr0ub4dor&3xq\"\n")
	if fs := New().Scan(finding.File{Path: "a.go", Content: content}); fs != nil {
		t.Fatalf("binary produced %+v", fs)
	}
}

func TestNeverPanicsOnRandomBytes(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	alphabet := "password=\"'`:=.-_ AKIA\n\\"
	s := New()
	for i := 0; i < 300; i++ {
		b := make([]byte, r.Intn(400))
		for j := range b {
			b[j] = byte(r.Intn(256))
			if r.Intn(4) == 0 {
				b[j] = alphabet[r.Intn(len(alphabet))]
			}
		}
		_ = s.Scan(finding.File{Path: "x.env", Content: b})
	}
}

func TestBigSingleLineIsFast(t *testing.T) {
	var b strings.Builder
	for b.Len() < 2<<20 {
		b.WriteString("token password secret = \"abc\" postgres://u:p@h ghp_ AKIA xoxb- ")
	}
	b.WriteString("password := \"Tr0ub4dor&3xq\"")
	start := time.Now()
	fs := scan("big.go", b.String())
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
	if len(fs) == 0 {
		t.Fatal("expected the final password to be found")
	}
	for _, f := range fs {
		if len(f.Snippet) > 200 {
			t.Fatalf("snippet too long: %d", len(f.Snippet))
		}
	}
}

func TestFindingsInLineOrder(t *testing.T) {
	tok := "ghp_" + strings.Repeat("aB3", 12)
	fs := scan("main.go", "a := \""+tok+"\"\n\nb := \"AKIA"+"ABCDEFGHIJKLMNOP\"\n")
	expectRules(t, fs, "S003", "S001")
	if fs[0].Line != 1 || fs[1].Line != 3 {
		t.Fatalf("lines = %d, %d", fs[0].Line, fs[1].Line)
	}
}

func TestCRLFLines(t *testing.T) {
	fs := scan("main.go", "x := 1\r\npassword := \"Tr0ub4dor&3xq\"\r\n")
	expectRules(t, fs, "S100")
	if fs[0].Line != 2 {
		t.Fatalf("line = %d", fs[0].Line)
	}
}

func TestNotASecret(t *testing.T) {
	head := "-----BEGIN " + "PRIVATE KEY-----"
	for _, c := range []struct{ path, src string }{
		{"a.js", "s = s.substring('" + head + "'.length);\n"},
		{"CHANGELOG.md", "* add support of certificates (" + head + ")\n"},
		{"a.js", "const TOKEN_ISSUER = 'https://appleid.apple.com';\n"},
		{"a.js", "tokenHeader = 'x-amz-security-token:' + sessionToken;\n"},
		{"a.js", "var passwordKey = ':_password'\n"},
	} {
		if fs := scan(c.path, c.src); len(fs) > 0 {
			t.Errorf("%s: %s %s", c.src, fs[0].RuleID, fs[0].Title)
		}
	}
	key := strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", 2)
	expectRules(t, scan("a.js", "const k = `"+head+"\n"+key+"\n`;\n"), "S009")
	expectRules(t, scan("a.js", "const k = '"+head+"\\n"+key+"'\n"), "S009")
	expectRules(t, scan("a.js", "const k = '"+head+"\\n' +\n  '"+key+"\\n'\n"), "S009")
	expectRules(t, scan("a.js", "const password = 'Tr0ub4dor&3xyz'\n"), "S100")
}
