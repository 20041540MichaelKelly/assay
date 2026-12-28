package rules

import (
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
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

const wf = ".github/workflows/ci.yml"

func TestAcceptanceCases(t *testing.T) {
	for _, c := range []struct{ name, path, src, want string }{
		{"tls js", "a.ts", "new https.Agent({ rejectUnauthorized: false })", "R101"},
		{"tls js true", "a.ts", "new https.Agent({ rejectUnauthorized: true })", ""},
		{"tls js comment", "a.ts", "// rejectUnauthorized: false\n/* rejectUnauthorized: false */", ""},
		{"tls js in string", "a.ts", `throw new Error("do not set rejectUnauthorized: false")`, ""},
		{"tls env var js", "a.js", `process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"`, "R101"},
		{"tls env var shell", "a.sh", "export NODE_TLS_REJECT_UNAUTHORIZED=0", "R101"},
		{"tls env var docker", "Dockerfile", "ENV NODE_TLS_REJECT_UNAUTHORIZED=0", "R101"},
		{"tls env var yaml", "a.yaml", "NODE_TLS_REJECT_UNAUTHORIZED: \"0\"", "R101"},
		{"tls env var on", ".env", "NODE_TLS_REJECT_UNAUTHORIZED=1", ""},
		{"tls python", "a.py", "requests.get(u, verify=False)", "R101"},
		{"tls python ctx", "a.py", "ssl._create_default_https_context = ssl._create_unverified_context", "R101"},
		{"tls go", "a.go", "&tls.Config{InsecureSkipVerify: true}", "R101"},
		{"tls go assign", "a.go", "cfg.InsecureSkipVerify = true", "R101"},
		{"md5 js", "a.js", "crypto.createHash('md5')", "R102"},
		{"sha1 js upper", "a.js", "crypto.createHash(\"SHA1\")", "R102"},
		{"sha256 js", "a.js", "crypto.createHash('sha256')", ""},
		{"md5 py", "a.py", "hashlib.md5(x)", "R102"},
		{"md5 py not security", "a.py", "hashlib.md5(x, usedforsecurity=False)", ""},
		{"md5 py not security, lines", "a.py", "hashlib.md5(\n    x,\n    usedforsecurity=False,\n)", ""},
		{"sha1 go", "a.go", "h := sha1.New()", "R102"},
		{"cipher js", "a.js", "crypto.createCipheriv('des-ede3-cbc', k, iv)", "R103"},
		{"cipher ecb js", "a.js", "crypto.createCipheriv('aes-128-ecb', k, null)", "R103"},
		{"cipher ok js", "a.js", "crypto.createCipheriv('aes-256-gcm', k, iv)", ""},
		{"cipher old js", "a.js", "crypto.createCipher('aes-256-cbc', p)", "R103"},
		{"cipher py", "a.py", "AES.new(k, AES.MODE_ECB)", "R103"},
		{"cipher go", "a.go", "c, _ := rc4.NewCipher(k)", "R103"},
		{"random token js", "a.js", "const resetToken = Math.random().toString(36)", "R104"},
		{"random colour js", "a.js", "const colour = Math.random() * 360", ""},
		{"random py", "a.py", "otp = random.randint(1000, 9999)", "R104"},
		{"random go", "a.go", "import \"math/rand\"\nsessionID := rand.Intn(1 << 30)", "R104"},
		{"random go crypto", "a.go", "import \"crypto/rand\"\ntoken, _ := rand.Int(rand.Reader, max)", ""},
		{"jwt none js", "a.js", "jwt.verify(t, k, { algorithms: ['HS256', 'none'] })", "R105"},
		{"jwt ok js", "a.js", "jwt.verify(t, k, { algorithms: ['HS256'] })", ""},
		{"jwt py", "a.py", `jwt.decode(t, options={"verify_signature": False})`, "R105"},
		{"jwt py none", "a.py", `jwt.encode(p, "", algorithm="none")`, "R105"},
		{"jwt go", "a.go", "p.ParseUnverified(tok, claims)", "R105"},
		{"cors both js", "a.js", "cors({\n  origin: '*',\n  methods: ['GET'],\n  credentials: true,\n})", "R106"},
		{"cors origin only", "a.js", "cors({ origin: '*' })", ""},
		{"cors creds only", "a.js", "cors({ origin: 'https://a.ie', credentials: true })", ""},
		{"cors headers js", "a.js", "res.setHeader('Access-Control-Allow-Origin', '*');\nres.setHeader('Access-Control-Allow-Credentials', 'true');", "R106"},
		{"cors far apart", "a.js", "cors({ origin: '*' });\n" + strings.Repeat("a();\n", 20) + "fetch(u, { credentials: true })", ""},
		{"cors py", "a.py", "app.add_middleware(CORSMiddleware, allow_origins=[\"*\"], allow_credentials=True)", "R106"},
		{"cors go", "a.go", "w.Header().Set(\"Access-Control-Allow-Origin\", \"*\")\nw.Header().Set(\"Access-Control-Allow-Credentials\", \"true\")", "R106"},
		{"cookie js", "a.js", "res.cookie('s', v, { httpOnly: false })", "R107"},
		{"cookie js both, one line", "a.js", "res.cookie('s', v, { httpOnly: false, secure: false })", "R107"},
		{"cookie ok", "a.js", "res.cookie('s', v, { httpOnly: true, secure: true })", ""},
		{"cookie py", "a.py", "SESSION_COOKIE_SECURE = False", "R107"},
		{"cookie py dict", "a.py", "CONF = {\n    \"SESSION_COOKIE_SECURE\": False,\n}", "R107"},
		{"debug django", "a.py", "DEBUG = True", "R108"},
		{"debug django off", "a.py", "DEBUG = False", ""},
		{"debug flask", "a.py", "app.run(host='0.0.0.0', debug=True)", "R108"},
		{"debug flask lines", "a.py", "app.run(\n    host='0.0.0.0',\n    debug=True,\n)", "R108"},
		{"debug other call", "a.py", "build(debug=True)", ""},
		{"pickle", "a.py", "obj = pickle.loads(data)", "R109"},
		{"yaml load", "a.py", "yaml.load(f)", "R109"},
		{"yaml safe", "a.py", "yaml.safe_load(f)\nyaml.load(f, Loader=yaml.SafeLoader)", ""},
		{"yaml safe lines", "a.py", "yaml.load(\n    f,\n    Loader=yaml.SafeLoader,\n)", ""},
		{"js-yaml is safe", "a.js", "yaml.load(x)", ""},
		{"minified", "a.min.js", "var a=Math.random();" + strings.Repeat("b=1;", 80) + "token=2", ""},
		{"unserialize", "a.js", "const o = serialize.unserialize(body)", "R109"},
		{"gha run", wf, "jobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.issue.title }}", "R110"},
		{"gha run block", wf, "jobs:\n  a:\n    steps:\n      - name: x\n        run: |\n          set -e\n          echo \"${{ github.event.pull_request.title }}\"\n      - run: ok", "R110"},
		{"gha env is safe", wf, "jobs:\n  a:\n    steps:\n      - name: x\n        env:\n          T: ${{ github.event.pull_request.title }}\n        run: echo \"$T\"", ""},
		{"gha env after run block", wf, "jobs:\n  a:\n    steps:\n      - run: |\n          echo \"$T\"\n        env:\n          T: ${{ github.event.comment.body }}", ""},
		{"gha safe field", wf, "jobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.pull_request.number }} ${{ github.sha }}", ""},
		{"gha head_ref", wf, "jobs:\n  a:\n    steps:\n      - run: git checkout ${{ github.head_ref }}", "R110"},
		{"gha elsewhere", "docs/ci.yml", "      - run: echo ${{ github.event.issue.title }}", ""},
		{"action main", wf, "      - uses: someone/thing@main", "R111"},
		{"action pinned", wf, "      - uses: someone/thing@v2\n      - uses: actions/checkout@main\n      - uses: ./local", ""},
		{"curl sh", "Dockerfile", "RUN curl -fsSL https://x.io/i.sh | sh", "R112"},
		{"curl sudo bash", "a.sh", "curl -s https://x.io/i.sh | sudo /bin/bash -s -- -y", "R112"},
		{"curl two lines", "a.sh", "curl -s https://x.io/i.sh \\\n  | bash", "R112"},
		{"curl jq", "a.sh", "curl -s https://x.io/i.json | jq . > shell.txt", ""},
		{"chmod", "a.sh", "chmod -R 777 /srv", "R113"},
		{"chmod js", "a.js", "fs.chmodSync(p, 0o777)", "R113"},
		{"chmod py", "a.py", "os.chmod(p, 0o777)", "R113"},
		{"chmod ok", "a.sh", "chmod 755 /srv", ""},
		{"go perms", "a.go", "os.WriteFile(p, b, 0666)", "R113"},
		{"go perms ok", "a.go", "os.WriteFile(p, b, 0o600)", ""},
		{"k8s", "d.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - securityContext:\n        privileged: true", "R114"},
		{"k8s not k8s", "d.yaml", "settings:\n  privileged: true", ""},
		{"k8s two", "d.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  runAsUser: 0\n  other:\n    runAsUser: 1000", "R114,R114"},
		{"sql grant", "m.sql", "GRANT ALL PRIVILEGES\n  ON users\n  TO PUBLIC;", "R115"},
		{"sql grant role", "m.sql", "GRANT ALL ON users TO app_role;\nGRANT SELECT ON x TO PUBLIC;", ""},
		{"sql rls", "m.sql", "alter table t disable row  level security;", "R115"},
		{"sql comment", "m.sql", "-- DISABLE ROW LEVEL SECURITY\nselect 1;", ""},
		{"wrong language", "a.md", "verify=False rejectUnauthorized: false", ""},
		{"py comment", "a.py", "# yaml.load(f)\nx = 1  # verify=False", ""},
		{"py docstring", "a.py", "def f():\n    \"\"\"Never use verify=False or pickle.loads(x) here.\"\"\"\n", ""},
		{"go string", "a.go", "log.Println(\"InsecureSkipVerify: true is not allowed\")", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := ids(hs(c.path, c.src)); got != c.want {
				t.Errorf("got [%s] want [%s] for %q", got, c.want, c.src)
			}
		})
	}
}

func TestAcceptanceAll(t *testing.T) {
	want := map[string]struct {
		sev finding.Severity
		cwe string
	}{"R101": {finding.High, "CWE-295"}, "R105": {finding.Critical, "CWE-347"}, "R110": {finding.Critical, "CWE-94"}, "R115": {finding.High, "CWE-732"}}
	all := All()
	if len(all) != 18 {
		t.Errorf("%d rules, want 18", len(all))
	}
	if !sort.SliceIsSorted(all, func(i, j int) bool { return all[i].ID < all[j].ID }) {
		t.Error("not sorted")
	}
	for _, r := range all {
		if w, ok := want[r.ID]; ok && (r.Severity != w.sev || r.CWE != w.cwe) {
			t.Errorf("%s: %v %s", r.ID, r.Severity, r.CWE)
		}
		if r.Title == "" || r.OWASP == "" {
			t.Errorf("%s has empty fields", r.ID)
		}
	}
}

func TestAcceptancePlace(t *testing.T) {
	f := hs("a.ts", "\n/* é */ const a = new https.Agent({ rejectUnauthorized: false });")
	if len(f) != 1 || f[0].Line != 2 || f[0].Column != 38 {
		t.Fatalf("want 2:38, got %+v", f)
	}
	if f[0].Message == "" || f[0].Fix == "" || f[0].Title == "" || f[0].OWASP != "A07:2025" || !strings.HasPrefix(f[0].Snippet, "/* é */ const") {
		t.Errorf("fields: %+v", f[0])
	}
	g := hs("a.py", "x = 1\nyaml.load(f)\nDEBUG = True\nh = hashlib.md5(x)")
	if ids(g) != "R109,R108,R102" {
		t.Errorf("not in line order: %s", ids(g))
	}
}

func TestAcceptanceSafety(t *testing.T) {
	if f := hs("a.js", "\x00rejectUnauthorized: false"); len(f) != 0 {
		t.Error("binary scanned")
	}
	for _, p := range []string{"a.js", "a.py", "a.go", "a.sql", wf, "Dockerfile", "a.sh", ".env"} {
		for _, s := range []string{"", "(", "yaml.load(", "app.run(", "\xff\xfe(", "run: |", "- run:", "${{", "cors({origin:'*'", "GRANT ALL", "curl |", "hashlib.md5("} {
			hs(p, s)
		}
	}
}

func TestAcceptanceSpeed(t *testing.T) {
	for _, c := range []struct{ p, unit string }{
		{"a.js", "f(a, b);\n"}, {"a.js", "origin: '*',\n"}, {"a.py", "yaml.load(\n"}, {"a.py", "app.run("}, {"a.py", "hashlib.md5("}, {"a.sql", "GRANT ALL ON x\n"}, {wf, "      - run: |\n          echo ${{ x }}\n"}, {"a.sh", "curl x \\\n"}, {"a.js", "a=1;"},
	} {
		start := time.Now()
		hs(c.p, strings.Repeat(c.unit, 2_000_000/len(c.unit)))
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s %q took %v", c.p, c.unit, d)
		}
	}
}

// A regular expression such as /\/*$/ was once taken for the start of a comment.
func TestAcceptanceRegexIsNotAComment(t *testing.T) {
	for _, c := range []struct{ name, path, src, want string }{
		{"slash star in regex hides the file", "a.js", "const c = p.replace(/\\/*$/, '');\nnew https.Agent({ rejectUnauthorized: false });", "R101"},
		{"double slash in regex hides the line", "a.js", "if (/^https?:\\/\\//.test(u)) a({ rejectUnauthorized: false });", "R101"},
		{"quote in regex", "a.js", "s.replace(/\"/g, ''); a({ rejectUnauthorized: false }); // \"", "R101"},
		{"apostrophes in JSX", "a.tsx", "<p>don't {f({ rejectUnauthorized: false })} can't</p>", "R101"},
		{"division is not a regex", "a.js", "x = a / b; // rejectUnauthorized: false /\ny = c / d", ""},
	} {
		if got := ids(hs(c.path, c.src)); got != c.want {
			t.Errorf("%s: got [%s] want [%s]", c.name, got, c.want)
		}
	}
}
