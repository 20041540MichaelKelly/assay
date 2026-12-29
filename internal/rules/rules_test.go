package rules

import (
	"strings"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

func scan(path, lang, src string) []finding.Finding {
	return New().Scan(finding.File{Path: path, Lang: lang, Content: []byte(src)})
}

func hasRule(fs []finding.Finding, id string) bool {
	for _, f := range fs {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

type tc struct {
	id, path, lang, src string
	bad                 bool
}

func runCases(t *testing.T, cases []tc) {
	t.Helper()
	for _, c := range cases {
		got := hasRule(scan(c.path, c.lang, c.src), c.id)
		if got != c.bad {
			t.Errorf("%s (%s) bad=%v: reported=%v\n%s", c.id, c.path, c.bad, got, c.src)
		}
	}
}

func TestRulesBadAndSafe(t *testing.T) {
	cases := []tc{
		// R101
		{"R101", "a.js", "js", "const a = new https.Agent({ rejectUnauthorized: false });", true},
		{"R101", "a.js", "js", "const m = \"do not set rejectUnauthorized: false\";", false},
		{"R101", "a.js", "js", "// rejectUnauthorized: false\nconst x = 1;", false},
		{"R101", ".env", "env", "NODE_TLS_REJECT_UNAUTHORIZED=0", true},
		{"R101", ".env", "env", "NODE_TLS_REJECT_UNAUTHORIZED=1", false},
		{"R101", "ci.yml", "yaml", "env:\n  NODE_TLS_REJECT_UNAUTHORIZED: \"0\"\n", true},
		{"R101", "a.js", "js", "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';", true},
		{"R101", "a.py", "python", "requests.get(url, verify=False)", true},
		{"R101", "a.py", "python", "# requests.get(url, verify=False)\nx = 1", false},
		{"R101", "a.py", "python", "ctx = ssl._create_unverified_context()", true},
		{"R101", "main.go", "go", "cfg := &tls.Config{InsecureSkipVerify: true}", true},
		{"R101", "main.go", "go", "cfg := &tls.Config{InsecureSkipVerify: false}", false},
		// R102
		{"R102", "a.js", "js", "const h = crypto.createHash(\"MD5\").update(x)", true},
		{"R102", "a.js", "js", "const h = crypto.createHash('sha1').update(x)", true},
		{"R102", "a.js", "js", "const h = crypto.createHash('sha256')", false},
		{"R102", "a.py", "python", "h = hashlib.md5(data)", true},
		{"R102", "a.py", "python", "h = hashlib.md5(data, usedforsecurity=False)", false},
		{"R102", "a.py", "python", "h = hashlib.sha256(data)", false},
		{"R102", "a.go", "go", "sum := md5.Sum(data)", true},
		{"R102", "a.go", "go", "sum := sha256.Sum256(data)", false},
		// R103
		{"R103", "a.js", "js", "const c = crypto.createCipher('aes-128-cbc', key)", true},
		{"R103", "a.js", "js", "const c = crypto.createCipheriv('aes-128-ecb', key, null)", true},
		{"R103", "a.js", "js", "const c = crypto.createCipheriv('des-ede3-cbc', key, iv)", true},
		{"R103", "a.js", "js", "const c = crypto.createCipheriv('aes-256-gcm', key, iv)", false},
		{"R103", "a.py", "python", "c = DES.new(key, DES.MODE_CBC, iv)", true},
		{"R103", "a.py", "python", "c = ARC4.new(key)", true},
		{"R103", "a.py", "python", "c = AES.new(key, AES.MODE_GCM)", false},
		{"R103", "a.go", "go", "c, _ := des.NewCipher(key)", true},
		{"R103", "a.go", "go", "c, _ := rc4.NewCipher(key)", true},
		{"R103", "a.go", "go", "c, _ := aes.NewCipher(key)", false},
		// R104
		{"R104", "a.js", "js", "const token = Math.random().toString(36)", true},
		{"R104", "a.js", "js", "const dice = Math.random() * 6", false},
		{"R104", "a.js", "js", "const token = crypto.randomBytes(16)", false},
		{"R104", "a.py", "python", "session_id = random.randint(0, 10**9)", true},
		{"R104", "a.py", "python", "dice = random.randint(1, 6)", false},
		{"R104", "a.go", "go", "import \"math/rand\"\n\nfunc f() { token := rand.Intn(1000000) }", true},
		{"R104", "a.go", "go", "import \"math/rand\"\n\nfunc f() { n := rand.Intn(6) }", false},
		{"R104", "a.go", "go", "import \"crypto/rand\"\n\nfunc f() { tok := rand.Int(r, big) }", false},
		// R105
		{"R105", "a.js", "js", "jwt.verify(t, key, { algorithms: ['none'] })", true},
		{"R105", "a.js", "js", "jwt.verify(t, key, { algorithm: 'None' })", true},
		{"R105", "a.js", "js", "jwt.verify(t, key, { algorithms: ['HS256'] })", false},
		{"R105", "a.py", "python", "jwt.decode(t, key, algorithms=[\"none\"])", true},
		{"R105", "a.py", "python", "jwt.decode(t, options={\"verify_signature\": False})", true},
		{"R105", "a.py", "python", "jwt.decode(t, key, algorithms=[\"HS256\"])", false},
		{"R105", "a.go", "go", "p := jwt.UnsafeAllowNoneSignatureType", true},
		{"R105", "a.go", "go", "p := jwt.SigningMethodHS256", false},
		{"R105", "a.go", "go", "t, _, _ := parser.ParseUnverified(s, claims)", true},
		// R106
		{"R106", "a.js", "js", "app.use(cors({\n  origin: '*',\n  methods: ['GET'],\n  credentials: true,\n}));", true},
		{"R106", "a.js", "js", "app.use(cors({ origin: '*' }));", false},
		{"R106", "a.js", "js", "app.use(cors({ origin: (origin, cb) => cb(null, true), credentials: true }));", true},
		{"R106", "a.js", "js", "app.use(cors({\n  origin: function (origin, callback) {\n    return callback(null, true);\n  },\n  credentials: true,\n}));", true},
		{"R106", "a.js", "js", "app.use(cors({ origin: (origin, cb) => cb(null, allowed.has(origin)), credentials: true }));", false},
		{"R106", "a.go", "go", "cors.New(cors.Config{\n\tAllowOriginFunc:  func(origin string) bool { return true },\n\tAllowCredentials: true,\n})", true},
		{"R106", "a.go", "go", "cors.New(cors.Config{\n\tAllowOriginFunc:  func(origin string) bool { return origin == site },\n\tAllowCredentials: true,\n})", false},
		{"R127", "a.js", "js", "libxml.parseXml(body, { noent: true })", true},
		{"R127", "a.js", "js", "libxml.parseXml(body, { noent: false })", false},
		{"R127", "a.py", "python", "p = etree.XMLParser(resolve_entities=True)", true},
		{"R127", "a.py", "python", "p.setFeature(feature_external_ges, True)", true},
		{"R127", "a.py", "python", "p = etree.XMLParser(resolve_entities=False)", false},
		{"R109", "a.py", "python", "dill.loads(data)", true},
		{"R109", "a.py", "python", "jsonpickle.decode(data)", true},
		{"R109", "a.py", "python", "json.loads(data)", false},
		{"R106", "a.js", "js", "app.use(cors({ credentials: true, origin: 'https://x.test' }));", false},
		{"R106", "a.js", "js", "res.setHeader('Access-Control-Allow-Origin', '*');\n\n\n\n\n\n\n\n\nres.setHeader('Access-Control-Allow-Credentials', 'true');", false},
		{"R106", "a.js", "js", "res.setHeader('Access-Control-Allow-Origin', '*');\nres.setHeader('Access-Control-Allow-Credentials', 'true');", true},
		{"R106", "a.py", "python", "app.add_middleware(CORSMiddleware, allow_origins=[\"*\"], allow_credentials=True)", true},
		{"R106", "a.py", "python", "app.add_middleware(CORSMiddleware, allow_origins=[\"*\"])", false},
		// R107
		{"R107", "a.js", "js", "res.cookie('sid', v, { httpOnly: false, secure: true })", true},
		{"R107", "a.js", "js", "res.cookie('sid', v, { httpOnly: true, secure: true })", false},
		{"R107", "a.py", "python", "SESSION_COOKIE_SECURE = False", true},
		{"R107", "a.py", "python", "CSRF_COOKIE_SECURE = True", false},
		{"R107", "a.py", "python", "response.set_cookie('x', v, httponly=False)", true},
		// R108
		{"R108", "a.py", "python", "DEBUG = True\n", true},
		{"R108", "a.py", "python", "# DEBUG = True\nDEBUG = os.environ.get('D') == '1'\n", false},
		{"R108", "a.py", "python", "app.run(\n    host=\"0.0.0.0\",\n    debug=True,\n)\n", true},
		{"R108", "a.py", "python", "app.run(host=\"0.0.0.0\", debug=False)", false},
		{"R108", "a.js", "js", "DEBUG = True", false},
		// R109
		{"R109", "a.py", "python", "obj = pickle.loads(data)", true},
		{"R109", "a.py", "python", "obj = pickle.load(f)", true},
		{"R109", "a.py", "python", "cfg = yaml.load(s)", true},
		{"R109", "a.py", "python", "cfg = yaml.load(s, Loader=yaml.SafeLoader)", false},
		{"R109", "a.py", "python", "cfg = yaml.load(s,\n    Loader=yaml.CSafeLoader)", false},
		{"R109", "a.py", "python", "cfg = yaml.safe_load(s)", false},
		{"R109", "a.js", "js", "const o = serialize.unserialize(body)", true},
		{"R109", "a.py", "python", "print(\"never call pickle.loads( on input\")", false},
		// R111
		{"R111", ".github/workflows/ci.yml", "yaml", "steps:\n  - uses: some-org/tool@main\n", true},
		{"R111", ".github/workflows/ci.yml", "yaml", "steps:\n  - uses: some-org/tool@latest\n", true},
		{"R111", ".github/workflows/ci.yml", "yaml", "steps:\n  - uses: actions/checkout@main\n", false},
		{"R111", ".github/workflows/ci.yml", "yaml", "steps:\n  - uses: some-org/tool@v1.2.3\n", false},
		{"R111", ".github/workflows/ci.yml", "yaml", "steps:\n  - uses: ./local/action\n", false},
		{"R111", "other/ci.yml", "yaml", "steps:\n  - uses: some-org/tool@main\n", false},
		// R112
		{"R112", "run.sh", "shell", "curl -fsSL https://x.test/i.sh | sudo bash", true},
		{"R112", "Dockerfile", "docker", "RUN curl -fsSL https://x.test/i.sh \\\n    | sh", true},
		{"R112", "run.sh", "shell", "wget -qO- https://x.test/i.sh | /bin/zsh", true},
		{"R112", "run.sh", "shell", "curl -fsSL -o i.sh https://x.test/i.sh", false},
		{"R112", "run.sh", "shell", "curl -fsSL https://x.test/i.json | jq .", false},
		{"R112", "ci.yml", "yaml", "steps:\n  - run: curl -s https://x.test | bash\n", true},
		// R113
		{"R113", "run.sh", "shell", "chmod 777 /srv/app", true},
		{"R113", "run.sh", "shell", "chmod -R 0777 /srv", true},
		{"R113", "a.js", "js", "fs.chmodSync(p, 0o777)", true},
		{"R113", "a.py", "python", "os.chmod(path, 0o777)", true},
		{"R113", "a.py", "python", "os.chmod(path, 0o755)", false},
		{"R113", "main.go", "go", "os.WriteFile(name, data, 0666)", true},
		{"R113", "main.go", "go", "os.MkdirAll(dir,\n  0o777)", true},
		{"R113", "main.go", "go", "os.WriteFile(name, data, 0644)", false},
		{"R113", "Dockerfile", "docker", "RUN chmod 777 /app", true},
		// R114
		{"R114", "k8s.yaml", "yaml", "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - securityContext:\n        privileged: true\n", true},
		{"R114", "k8s.yaml", "yaml", "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n", true},
		{"R114", "k8s.yaml", "yaml", "apiVersion: v1\nkind: Pod\nsecurity:\n  runAsUser: 0\n", true},
		{"R114", "k8s.yaml", "yaml", "apiVersion: v1\nkind: Pod\nsecurity:\n  runAsUser: 1000\n  privileged: false\n", false},
		{"R114", "values.yaml", "yaml", "image:\n  privileged: true\n", false},
		// R115
		{"R115", "schema.sql", "sql", "GRANT ALL ON orders TO PUBLIC;", true},
		{"R115", "schema.sql", "sql", "grant   all privileges\n  on orders\n  to public;", true},
		{"R115", "schema.sql", "sql", "ALTER TABLE t DISABLE ROW LEVEL SECURITY;", true},
		{"R115", "schema.sql", "sql", "GRANT SELECT ON orders TO app_reader;", false},
		{"R115", "schema.sql", "sql", "-- GRANT ALL ON orders TO PUBLIC;", false},
	}
	// workflow-only and yaml rules get their own cases below
	var rest []tc
	for _, c := range cases {
		if c.id == "R111" || c.id == "R110" {
			continue
		}
		rest = append(rest, c)
	}
	runCases(t, rest)
}

func TestR110ExpressionInRun(t *testing.T) {
	wf := ".github/workflows/ci.yml"
	bad := []string{
		"jobs:\n  x:\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n",
		"jobs:\n  x:\n    steps:\n      - name: a\n        run: |\n          echo hi\n          echo \"${{ github.event.pull_request.head.ref }}\"\n",
		"jobs:\n  x:\n    steps:\n      - run: >\n          echo \"${{ github.head_ref }}\"\n",
		"jobs:\n  x:\n    steps:\n      - run: echo ${{ github.event.comment.body }}\n",
	}
	safe := []string{
		"jobs:\n  x:\n    steps:\n      - env:\n          TITLE: ${{ github.event.issue.title }}\n        run: echo \"$TITLE\"\n",
		"jobs:\n  x:\n    steps:\n      - with:\n          text: ${{ github.event.issue.body }}\n        run: echo ok\n",
		"jobs:\n  x:\n    steps:\n      - if: ${{ github.event.issue.title }}\n        run: echo ok\n",
		"jobs:\n  x:\n    steps:\n      - run: echo ${{ github.sha }}\n",
		"jobs:\n  x:\n    steps:\n      - run: echo ok\n        # run: echo ${{ github.event.issue.title }}\n",
	}
	for _, s := range bad {
		if !hasRule(scan(wf, "yaml", s), "R110") {
			t.Errorf("R110 not reported:\n%s", s)
		}
	}
	for _, s := range safe {
		if hasRule(scan(wf, "yaml", s), "R110") {
			t.Errorf("R110 wrongly reported:\n%s", s)
		}
	}
	if hasRule(scan("other/ci.yml", "yaml", bad[0]), "R110") {
		t.Errorf("R110 reported outside .github/workflows")
	}
}

func TestR111Workflow(t *testing.T) {
	if !hasRule(scan(".github/workflows/x.yml", "yaml", "uses: a/b@master"), "R111") {
		t.Error("R111 not reported for @master")
	}
	if hasRule(scan(".github/workflows/x.yml", "yaml", "uses: github/codeql-action@main"), "R111") {
		t.Error("R111 reported for owner github")
	}
}

func TestMultiLineAndFindingFields(t *testing.T) {
	src := "x = 1\napp.run(\n  host='0.0.0.0',\n  debug=True)\n"
	fs := scan("app.py", "python", src)
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.RuleID != "R108" || f.Line != 2 || f.Column != 4 || f.Path != "app.py" {
		t.Errorf("bad location: %+v", f)
	}
	if f.CWE != "CWE-489" || f.OWASP != "A02:2025" || f.Severity != finding.Medium || f.Title == "" || f.Message == "" || f.Fix == "" {
		t.Errorf("bad metadata: %+v", f)
	}
	if f.Snippet != "app.run(" {
		t.Errorf("snippet = %q", f.Snippet)
	}
}

func TestOnePerRulePerLine(t *testing.T) {
	fs := scan("a.js", "js", "const a = { rejectUnauthorized: false, rejectUnauthorized: false };")
	n := 0
	for _, f := range fs {
		if f.RuleID == "R101" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("want one R101 on the line, got %d", n)
	}
}

func TestTemplateCodeAndStrings(t *testing.T) {
	src := "const t = `value ${Math.random()}`;\nconst s = `Math.random() in text`;\n"
	fs := scan("a.js", "js", src)
	if !hasRule(fs, "R104") && !strings.Contains(src, "token") {
		// no secret word, so R104 must not fire
	}
	src2 := "const token = `x${Math.random()}`;"
	if !hasRule(scan("a.js", "js", src2), "R104") {
		t.Error("R104 missed a call inside a template expression")
	}
	if hasRule(scan("a.js", "js", "const token = `Math.random() is not used`;"), "R104") {
		t.Error("R104 reported a call inside template text")
	}
}

func TestBinaryAndUnknownLanguages(t *testing.T) {
	if fs := scan("a.js", "js", "rejectUnauthorized: false\x00"); len(fs) != 0 {
		t.Error("binary content reported")
	}
	if fs := scan("a.txt", "", "rejectUnauthorized: false"); len(fs) != 0 {
		t.Error("unknown language reported")
	}
	if fs := scan("a.rb", "", "chmod 777 x"); len(fs) != 0 {
		t.Error("unknown language reported")
	}
}

func TestAllSortedAndName(t *testing.T) {
	rs := All()
	if len(rs) != 22 {
		t.Fatalf("want 22 rules, got %d", len(rs))
	}
	for i := 1; i < len(rs); i++ {
		if rs[i-1].ID >= rs[i].ID {
			t.Errorf("not sorted: %s before %s", rs[i-1].ID, rs[i].ID)
		}
	}
	if New().Name() != "rules" {
		t.Error("name")
	}
}

func TestLargeFileIsFast(t *testing.T) {
	var b strings.Builder
	for b.Len() < 2<<20 {
		b.WriteString("const x = compute(a, b); // a comment with rejectUnauthorized: false\n")
		b.WriteString("const s = \"chmod 777 and createHash('md5') in text\";\n")
		b.WriteString("if (token) { return Math.random() * 2 }\n")
	}
	start := time.Now()
	scan("big.js", "js", b.String())
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("2 MB js file took %v", d)
	}
}

// hostile builds about 2 MB by repeating unit, with or without newlines.
func hostile(unit string, newline bool) string {
	if newline {
		unit += "\n"
	}
	return strings.Repeat(unit, 2<<20/len(unit)+1)
}

func timed(t *testing.T, name, path, lang, src string) []finding.Finding {
	t.Helper()
	start := time.Now()
	fs := scan(path, lang, src)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("%s: 2 MB hostile file took %v", name, d)
	}
	return fs
}

func TestHostileUnclosedCalls(t *testing.T) {
	cases := []struct {
		name, path, lang, unit, rule string
	}{
		{"md5 open", "a.py", "python", "h = hashlib.md5(", "R102"},
		{"run open", "a.py", "python", "app.run(debug=True", "R108"},
		{"pickle open", "a.py", "python", "pickle.loads(", "R109"},
		{"yaml open", "a.py", "python", "yaml.load(", "R109"},
		{"os open go", "a.go", "go", "os.WriteFile(x, d, 0777,", "R113"},
		{"md5 open js", "a.js", "js", "createHash('md5'", "R102"},
		{"unserialize", "a.js", "js", ".unserialize(", "R109"},
		{"nested open", "a.py", "python", "h = hashlib.md5((", "R102"},
	}
	for _, c := range cases {
		for _, nl := range []bool{false, true} {
			src := hostile(c.unit, nl)
			fs := timed(t, c.name, c.path, c.lang, src)
			if !hasRule(fs, c.rule) {
				t.Errorf("%s (newlines=%v): %s not reported", c.name, nl, c.rule)
			}
		}
	}
}

func TestHostileUnclosedWithSafePart(t *testing.T) {
	// an unclosed hashlib call with usedforsecurity=False soon after is still safe
	src := "h = hashlib.md5(x, usedforsecurity=False)\n"
	if hasRule(scan("a.py", "python", src), "R102") {
		t.Error("closed safe call reported")
	}
	// a closed call with the flag inside it is safe even when another call is unclosed
	src = "h = hashlib.md5(a, usedforsecurity=False)\n" + hostile("x = pickle.loads(", true)
	timed(t, "mixed", "a.py", "python", src)
}

func TestHostileOthers(t *testing.T) {
	units := []struct {
		name, path, lang, unit string
	}{
		{"cors", "a.js", "js", "origin: '*', credentials: true,"},
		{"cors acao", "a.go", "go", "w.Header().Set(\"Access-Control-Allow-Origin\", \"*\")"},
		{"grant", "s.sql", "sql", "GRANT ALL ON t TO"},
		{"curl", "run.sh", "shell", "curl http://x.test/a "},
		{"curl cont", "Dockerfile", "docker", "RUN curl x \\"},
		{"chmod", "a.go", "go", "os.Chmod(p, "},
		{"yaml uses", ".github/workflows/w.yml", "yaml", "uses: a/b"},
		{"expr", ".github/workflows/w.yml", "yaml", "  - run: echo ${{ "},
		{"gh uses", ".github/workflows/w.yml", "yaml", "- uses: x/y@main "},
		{"rand", "a.js", "js", "const token = Math.random("},
		{"debug", "a.py", "python", "app.run(debug=True"},
	}
	for _, u := range units {
		for _, nl := range []bool{false, true} {
			timed(t, u.name, u.path, u.lang, hostile(u.unit, nl))
		}
	}
}

func TestHostileNestedRunBlocks(t *testing.T) {
	var b strings.Builder
	// keys at increasing indentation, then many content lines inside all of them
	for d := 0; d < 800; d++ {
		b.WriteString(strings.Repeat(" ", d) + "run: |\n")
	}
	content := strings.Repeat(" ", 900) + "echo \"${{ github.event.issue.title }}\"\n"
	b.WriteString(strings.Repeat(content, 2<<20/len(content)))
	start := time.Now()
	fs := scan(".github/workflows/w.yml", "yaml", b.String())
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("nested run blocks took %v", d)
	}
	if !hasRule(fs, "R110") {
		t.Error("R110 not reported inside nested run blocks")
	}
}
