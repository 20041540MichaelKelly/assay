package fix

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/lex"
	"github.com/20041540MichaelKelly/assay/internal/redos"
)

// ---- SQL: values become parameters ----

var (
	reValue  = regexp.MustCompile(`(?i)(?:=|<|>|<=|>=|<>|!=|\b(?:like|ilike|limit|offset|between|and|regexp|when|then|else|is)|\|\||\+|\*|-)\s*$`)
	reListed = regexp.MustCompile(`(?i)\b(?:in|values|any|coalesce|lower|upper|concat|date|to_timestamp|now|interval|least|greatest|length)\s*\((?:[^()]|\([^()]*\))*$`)
	reMarked = regexp.MustCompile(`\$\d+|\?|%s|:\w+|@\w+`)
)

// driver says how a database takes its parameters: "$" for $1, "?" or "%s".
func (d *doc) driver(name int) string {
	has := func(names ...string) bool {
		for _, n := range names {
			if regexp.MustCompile(`["'/]` + regexp.QuoteMeta(n) + `["'/]|\b(?:import|from)\s+` + regexp.QuoteMeta(n) + `\b`).MatchString(d.src) {
				return true
			}
		}
		return false
	}
	switch d.lang {
	case "js":
		if d.id(name, "knex") {
			return "?"
		}
		for _, uses := range []func(...string) bool{has, func(n ...string) bool {
			for _, x := range n {
				if d.p.Uses(x) {
					return true
				}
			}
			return false
		}} {
			my := uses("mysql", "mysql2", "sqlite3", "sqlite", "better-sqlite3", "@libsql/client", "mariadb")
			pg := uses("pg", "pg-promise", "@vercel/postgres", "@neondatabase/serverless", "postgres", "slonik")
			if my != pg {
				if my {
					return "?"
				}
				return "$"
			}
		}
	case "python":
		if has("sqlite3", "aiosqlite") {
			return "?"
		}
		if has("psycopg2", "psycopg", "pymysql", "MySQLdb", "mysql.connector", "django.db", "mysql", "mariadb") {
			return "%s"
		}
		for _, n := range []string{"psycopg2", "psycopg2-binary", "psycopg", "pymysql", "mysqlclient", "mysql-connector-python", "django"} {
			if d.p.Uses(n) {
				return "%s"
			}
		}
	case "go":
		for _, uses := range []func(string) bool{func(n string) bool { return strings.Contains(d.src, `"`+n) }, d.p.Uses} {
			if uses("github.com/lib/pq") || uses("github.com/jackc/pgx") {
				return "$"
			}
			if uses("github.com/go-sql-driver/mysql") || uses("github.com/mattn/go-sqlite3") || uses("modernc.org/sqlite") {
				return "?"
			}
		}
	}
	// what the rest of the file does
	pg, my := regexp.MustCompile(`[=(,]\s*\$[1-9]\b`).MatchString(d.src), regexp.MustCompile(`=\s*\?[\s"'`+"`"+`,)]`).MatchString(d.src)
	if pg != my {
		if pg {
			return "$"
		}
		return "?"
	}
	return ""
}

// params turns the values in a statement into parameters.
func (d *doc) params(ps []piece, style string) (sql string, vals []string, ok bool) {
	var b strings.Builder
	cat := func(a string, isText bool, more *[]string) {
		if isText {
			a = d.quote(a)
		}
		*more = append(*more, a)
	}
	mark := func() {
		switch style {
		case "$":
			b.WriteString("$" + strconv.Itoa(len(vals)))
		default:
			b.WriteString(style)
		}
	}
	inQuote := false
	var joined []string // what stands between two quotes, when a value is in it
	var text string     // the text since the quote opened
	filled := false
	for _, p := range ps {
		if p.expr != "" {
			if inQuote {
				if text != "" {
					cat(text, true, &joined)
				}
				text = ""
				joined = append(joined, p.expr)
				filled = true
				continue
			}
			s := b.String()
			if !reValue.MatchString(s) && !reListed.MatchString(s) {
				return "", nil, false // a table, a column or a keyword cannot be a parameter
			}
			vals = append(vals, p.expr)
			mark()
			continue
		}
		for i := 0; i < len(p.lit); i++ {
			c := p.lit[i]
			if inQuote {
				if c == '\'' {
					inQuote = false
					if filled {
						if text != "" {
							cat(text, true, &joined)
						}
						vals = append(vals, d.concat(joined))
						mark()
					} else {
						if style == "%s" {
							text = strings.ReplaceAll(text, "%", "%%")
						}
						b.WriteString("'" + text + "'")
					}
					joined, text, filled = nil, "", false
					continue
				}
				text += string(c)
				continue
			}
			if c == '\'' {
				inQuote = true
				continue
			}
			if c == '%' && style == "%s" {
				b.WriteByte('%')
			}
			b.WriteByte(c)
		}
	}
	return b.String(), vals, !inQuote && len(vals) > 0
}

func (d *doc) concat(parts []string) string {
	if len(parts) == 1 {
		return parts[0]
	}
	if d.lang == "python" {
		var b strings.Builder
		b.WriteString(`f"`)
		for _, p := range parts {
			if u, err := strconv.Unquote(p); err == nil {
				b.WriteString(strings.NewReplacer("{", "{{", "}", "}}", `"`, `\"`).Replace(u))
			} else if len(p) > 1 && p[0] == '\'' {
				b.WriteString(strings.NewReplacer("{", "{{", "}", "}}", `"`, `\"`).Replace(p[1 : len(p)-1]))
			} else if strings.ContainsAny(p, `"{}\`) {
				return "" // quotes in an f-string are trouble before 3.12
			} else {
				b.WriteString("{" + p + "}")
			}
		}
		return b.String() + `"`
	}
	return strings.Join(parts, " + ")
}

func (d *doc) sql(x finding.Finding) []Patch {
	open, name, ok := d.call(x)
	if !ok {
		return nil
	}
	args := d.args(open)
	if len(args) == 0 {
		return nil
	}
	at := 0
	meth := d.ts[open-1].Text
	if d.lang == "go" && strings.HasSuffix(meth, "Context") {
		at = 1
	}
	if at >= len(args) {
		return nil
	}
	if d.lang == "js" && (meth == "$queryRawUnsafe" || meth == "$executeRawUnsafe") {
		return d.prisma(open, args)
	}
	style := d.driver(name)
	if style == "" {
		return nil
	}
	where := args[at]
	wrap := false // text("…") of SQLAlchemy
	if s := d.trim(where); d.lang == "python" && d.id(s.a, "text") && d.is(s.a+1, "(") && d.mate[s.a+1] == s.b-1 {
		return d.alchemy(args, at, s)
	}
	_ = wrap
	src := where
	if s := d.trim(where); s.b == s.a+1 && d.id(s.a) { // const sql = `…`; db.query(sql)
		if src, ok = d.only(d.ts[s.a].Text, s.a); !ok {
			return nil
		}
	}
	ps, ok := d.pieces(src)
	if !ok {
		return nil
	}
	for _, p := range ps {
		if p.expr == "" && reMarked.MatchString(regexp.MustCompile(`'[^']*'`).ReplaceAllString(p.lit, "")) {
			return nil // it already has some
		}
	}
	d.like(src)
	text, vals, ok := d.params(ps, style)
	if !ok {
		return nil
	}
	for _, v := range vals {
		if v == "" {
			return nil
		}
	}
	edits := []Edit{d.edit(src, d.quote(text))}
	list := strings.Join(vals, ", ")
	end := d.ts[d.trim(where).b-1].End
	rest := args[at+1:]
	switch d.lang {
	case "js":
		list = "[" + list + "]"
		if meth == "query" && (d.p.Uses("sequelize") || strings.Contains(d.src, "sequelize")) && style == "?" {
			return nil
		}
		if len(rest) > 0 {
			if r := d.trim(rest[0]); !(d.hasPunct(r, "=>") || d.id(r.a, "function", "async") || r.b == r.a+1 && d.id(r.a)) {
				return nil // it already takes some
			}
		}
	case "python":
		if len(rest) > 0 {
			return nil
		}
		if len(vals) == 1 {
			list += ","
		}
		list = "(" + list + ")"
	case "go":
		if len(rest) > 0 {
			return nil
		}
	}
	edits = append(edits, Edit{end, end, ", " + list})
	return []Patch{{Edits: edits, Did: "sends " + count(len(vals), "value") + " as a query parameter instead of as part of the statement"}}
}

func (d *doc) hasPunct(s span, p string) bool {
	for i := s.a; i < s.b; i++ {
		if d.is(i, p) {
			return true
		}
	}
	return false
}

func count(n int, what string) string {
	if n == 1 {
		return "the " + what
	}
	return strconv.Itoa(n) + " " + what + "s"
}

// only finds the one place where a name gets its value, when it is used once.
func (d *doc) only(name string, use int) (span, bool) {
	def, n := span{}, 0
	for i := range d.ts {
		if !d.id(i, name) || d.is(i-1, ".") {
			continue
		}
		n++
		if i < use && (d.is(i+1, "=") || d.is(i+1, ":=")) {
			def = span{i + 2, d.exprEnd(i + 2)}
		}
	}
	return def, n == 2 && def.b > def.a
}

// prisma turns $queryRawUnsafe(`… ${x}`) into $queryRaw`… ${x}`, which sends
// the values as parameters.
func (d *doc) prisma(open int, args []span) []Patch {
	if len(args) != 1 {
		return nil
	}
	ps, ok := d.pieces(args[0])
	if !ok {
		return nil
	}
	// check that every value stands where a parameter can
	text, vals, ok := d.params(ps, "\x00")
	if !ok {
		return nil
	}
	var b strings.Builder
	parts := strings.Split(text, "\x00")
	for i, p := range parts {
		b.WriteString(strings.NewReplacer("`", "\\`", `\`, `\\`, "${", "\\${").Replace(p))
		if i < len(vals) {
			b.WriteString("${" + vals[i] + "}")
		}
	}
	name := strings.TrimSuffix(d.ts[open-1].Text, "Unsafe")
	return []Patch{{Edits: []Edit{{d.ts[open-1].Pos, d.ts[d.mate[open]].End, name + "`" + b.String() + "`"}},
		Did: "uses " + name + ", which sends " + count(len(vals), "value") + " as a parameter"}}
}

// alchemy names the parameters: text("… :id"), {"id": x}.
func (d *doc) alchemy(args []span, at int, s span) []Patch {
	if len(args) != at+1 {
		return nil
	}
	inner := d.args(s.a + 1)
	if len(inner) != 1 {
		return nil
	}
	ps, ok := d.pieces(inner[0])
	if !ok {
		return nil
	}
	text, vals, ok := d.params(ps, "\x00")
	if !ok {
		return nil
	}
	parts := strings.Split(text, "\x00")
	out, dict := parts[0], []string{}
	used := map[string]bool{}
	for i, v := range vals {
		n := regexp.MustCompile(`\W+`).ReplaceAllString(v[strings.LastIndexAny(v, ".")+1:], "")
		if n == "" || used[n] || n[0] >= '0' && n[0] <= '9' {
			n = "p" + strconv.Itoa(i+1)
		}
		used[n] = true
		out += ":" + n + parts[i+1]
		dict = append(dict, d.quote(n)+": "+v)
	}
	end := d.ts[s.b-1].End
	return []Patch{{Edits: []Edit{d.edit(inner[0], d.quote(out)), {end, end, ", {" + strings.Join(dict, ", ") + "}"}},
		Did: "sends " + count(len(vals), "value") + " as a query parameter instead of as part of the statement"}}
}

// ---- commands: no shell in between ----

// words splits a command into its arguments, the way a shell would, but gives
// up when the command needs a shell.
func (d *doc) words(ps []piece) (out []string, ok bool) {
	var cur []string
	var text string
	open := byte(0)
	some := false
	flush := func() {
		if text != "" {
			cur = append(cur, d.quote(text))
		}
		text = ""
	}
	end := func() {
		flush()
		if some || len(cur) > 0 {
			if len(cur) == 0 {
				cur = []string{d.quote("")}
			}
			w := d.concat(cur)
			if w == "" {
				ok = false
			}
			out = append(out, w)
		}
		cur, some = nil, false
	}
	ok = true
	for _, p := range ps {
		if p.expr != "" {
			flush()
			cur = append(cur, p.expr)
			continue
		}
		for i := 0; i < len(p.lit); i++ {
			c := p.lit[i]
			switch {
			case open != 0:
				if c == open {
					open = 0
				} else if c == '$' && open == '"' || c == '`' || c == '\\' {
					return nil, false
				} else {
					text += string(c)
				}
			case c == '"' || c == '\'':
				open, some = c, true
			case c == ' ' || c == '\t':
				end()
			case strings.IndexByte("|&;<>()$`\\*?[]{}~#!\n", c) >= 0:
				return nil, false
			default:
				text += string(c)
			}
		}
	}
	end()
	if open != 0 || len(out) == 0 || !ok || !strings.ContainsAny(out[0][:1], "\"'`") {
		return nil, false
	}
	return out, true
}

func (d *doc) command(x finding.Finding) []Patch {
	open, name, ok := d.call(x)
	if !ok {
		return nil
	}
	args := d.args(open)
	if len(args) == 0 {
		return nil
	}
	const then = "If a value can begin with a dash, put \"--\" in front of it, so that it is not read as an option."
	meth := d.ts[open-1].Text
	at := 0
	if d.lang == "go" { // exec.Command("sh", "-c", x)
		for k, a := range args {
			if d.lone(a, lex.String) && d.ts[d.trim(a).a].Text == "-c" {
				at = k + 1
			}
		}
		if at == 0 || at >= len(args) {
			return nil
		}
	}
	src := args[at]
	if s := d.trim(src); s.b == s.a+1 && d.id(s.a) {
		if src, ok = d.only(d.ts[s.a].Text, s.a); !ok {
			return nil
		}
	}
	ps, ok := d.pieces(src)
	if !ok {
		return nil
	}
	w, ok := d.words(ps)
	if !ok {
		return nil
	}
	var edits []Edit
	if src != args[at] { // the text moved into the call; its name is not needed any more
		a := d.trim(src).a
		for a > 0 && !d.is(a-1, ";") && d.ts[a-1].Kind != lex.Newline && !d.is(a-1, "{") {
			a--
		}
		from, to := d.lineStart(d.ts[a].Pos), d.lineEnd(d.ts[src.b-1].End)
		if strings.TrimSpace(d.src[from:d.ts[a].Pos]) != "" {
			return nil
		}
		edits = append(edits, Edit{from, to, ""})
	}
	switch d.lang {
	case "js":
		to := map[string]string{"exec": "execFile", "execSync": "execFileSync"}[meth]
		if to == "" {
			if p, ok := d.promised(meth); ok { // const run = promisify(exec)
				edits = append(edits, p...)
				to = meth
			} else {
				return nil
			}
		}
		for _, a := range args[1:] {
			for i := a.a; i < a.b; i++ {
				if d.id(i, "shell") {
					return nil
				}
			}
		}
		if to != meth {
			edits = append(edits, Edit{d.ts[open-1].Pos, d.ts[open-1].End, to})
			if name == open-1 { // a bare exec(): import the other one
				more, ok := d.also(meth, to)
				if !ok {
					return nil
				}
				edits = append(edits, more...)
			}
		}
		edits = append(edits, d.edit(args[0], w[0]+", ["+strings.Join(w[1:], ", ")+"]"))
		return []Patch{{Edits: edits, Did: "runs the program directly, with its arguments in a list, so no shell reads them", Then: then}}
	case "python":
		list := "[" + strings.Join(w, ", ") + "]"
		if d.id(name, "os") && (meth == "system" || meth == "popen") {
			if meth == "popen" {
				return nil
			}
			p := d.back(name)
			tail := ""
			if p > 0 && (d.is(p-1, "=") || d.id(p-1, "if", "return", "not") || d.is(p-1, "(")) {
				tail = ".returncode"
			}
			edits = append(edits, Edit{d.ts[name].Pos, d.ts[d.mate[open]].End, "subprocess.run(" + list + ")" + tail})
			return []Patch{{Edits: append(edits, d.needPython("subprocess")...), Did: "runs the program directly, with its arguments in a list, so no shell reads them", Then: then}}
		}
		off := false
		for _, a := range args[1:] {
			if s := d.trim(a); d.id(s.a, "shell") && d.is(s.a+1, "=") && d.id(s.a+2, "True") {
				edits = append(edits, Edit{d.ts[d.trim(args[0]).b-1].End, d.ts[d.trim(args[0]).b-1].End, ""})
				from := d.ts[s.a].Pos
				k := a.a - 1 // its comma
				edits = append(edits, Edit{d.ts[k].Pos, from, ""}, Edit{from, d.ts[s.b-1].End, ""})
				off = true
			}
		}
		if !off {
			return nil
		}
		return []Patch{{Edits: append(edits, d.edit(args[0], list)), Did: "runs the program directly, with its arguments in a list, so no shell reads them", Then: then}}
	case "go":
		edits = append(edits, Edit{d.ts[d.trim(args[0]).a].Pos, d.ts[d.trim(args[at]).b-1].End, strings.Join(w, ", ")})
		return []Patch{{Edits: edits, Did: "runs the program directly, with its arguments in a list, so no shell reads them", Then: then}}
	}
	return nil
}

// promised handles const run = promisify(exec), used once.
func (d *doc) promised(name string) ([]Edit, bool) {
	n, at := 0, -1
	for i := range d.ts {
		if d.id(i, name) && !d.is(i-1, ".") {
			n++
			if d.is(i+1, "=") {
				at = i
			}
		}
	}
	if n != 2 || at < 0 {
		return nil, false
	}
	for i := at; i < d.exprEnd(at+2); i++ {
		if d.id(i, "exec") {
			e := []Edit{{d.ts[i].Pos, d.ts[i].End, "execFile"}}
			if d.is(i-1, ".") {
				return e, true
			}
			more, ok := d.also("exec", "execFile")
			return append(e, more...), ok
		}
	}
	return nil, false
}

// also imports a second name from where the first one comes from, or in its
// place when nothing else uses that.
func (d *doc) also(have, want string) ([]Edit, bool) {
	in, uses, has := -1, 0, false
	for i := range d.ts {
		if d.id(i, want) {
			has = true
		}
		if !d.id(i, have) || d.is(i-1, ".") {
			continue
		}
		uses++
		for k := i - 1; in < 0 && k >= 0 && k > i-40; k-- {
			if d.is(k, "{") {
				if m := d.mate[k]; m > i && (d.id(m+1, "from") || d.is(m+1, "=") && d.id(m+2, "require")) {
					in = i
				}
				break
			}
		}
	}
	if has {
		return nil, true
	}
	if in < 0 || !d.is(in+1, ",") && !d.is(in+1, "}") {
		return nil, false
	}
	if uses == 2 {
		return []Edit{{d.ts[in].Pos, d.ts[in].End, want}}, true
	}
	return []Edit{{d.ts[in].End, d.ts[in].End, ", " + want}}, true
}

func (d *doc) code(x finding.Finding) []Patch {
	open, name, ok := d.call(x)
	if !ok || !d.id(name, "eval") || name != open-1 || len(d.args(open)) != 1 {
		return nil
	}
	if d.lang == "js" {
		if d.is(name-1, "=") && d.id(name-2) { // const n = eval(x); if (isNaN(n)) …
			for i := open; i+2 < len(d.ts); i++ {
				if d.id(i, "isNaN", "isInteger", "isFinite") && d.is(i+1, "(") && d.id(i+2, d.ts[name-2].Text) {
					return []Patch{{Edits: []Edit{{d.ts[name].Pos, d.ts[name].End, "Number"}}, Did: "reads it as a number, which is what the check further down expects"}}
				}
			}
		}
		return []Patch{{Edits: []Edit{{d.ts[name].Pos, d.ts[name].End, "JSON.parse"}}, Did: "reads it as data, and runs nothing", Then: "Text that is a program, such as 2 * 3, now gives an error."}}
	}
	if d.lang != "python" {
		return nil
	}
	return []Patch{{Edits: append([]Edit{{d.ts[name].Pos, d.ts[name].End, "ast.literal_eval"}}, d.needPython("ast")...),
		Did: "reads plain values only: numbers, text, lists and dictionaries", Then: "If the text holds sums such as 2 * 3, it now gives an error."}}
}

// ---- pages ----

const escapeHelper = `const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";")`

func (d *doc) html(x finding.Finding) (out []Patch) {
	if d.f.Lang == "sfc" { // v-html="x", {@html x}
		a, b := d.line(x.Line)
		l := d.src[a:b]
		if i := strings.Index(l, "v-html="); i >= 0 {
			return []Patch{{Edits: []Edit{{a + i, a + i + 7, "v-text="}}, Did: "shows the value as text", Then: "If the value is meant to hold formatting, clean it with DOMPurify instead."}}
		}
		if i := strings.Index(l, "{@html "); i >= 0 {
			return []Patch{{Edits: []Edit{{a + i, a + i + 7, "{"}}, Did: "shows the value as text", Then: "If the value is meant to hold formatting, clean it with DOMPurify instead."}}
		}
		return nil
	}
	// el.innerHTML = x
	if d.lang == "js" {
		for i, t := range d.ts {
			if t.Line != x.Line || !(d.is(i, "=") || d.is(i, "+=")) || !(d.id(i-1, "innerHTML") || d.id(i-1, "outerHTML")) {
				continue
			}
			s := span{i + 1, d.exprEnd(i + 1)}
			ps, ok := d.pieces(s)
			if !ok {
				return nil
			}
			if !d.markup(s, ps) && d.id(i-1, "innerHTML") {
				out = append(out, Patch{Edits: []Edit{{d.ts[i-1].Pos, d.ts[i-1].End, "textContent"}}, Did: "writes the value as text", Then: "If the value is meant to hold formatting, clean it with DOMPurify instead."})
			}
			return append(out, d.escaped(s)...)
		}
		if i := d.on(x.Line, "__html"); i >= 0 && d.is(i+1, ":") && (d.p.Uses("dompurify") || d.p.Uses("isomorphic-dompurify")) {
			from := "dompurify"
			if d.p.Uses("isomorphic-dompurify") {
				from = "isomorphic-dompurify"
			}
			s := span{i + 2, d.exprEnd(i + 2)}
			e := []Edit{d.edit(s, "DOMPurify.sanitize("+d.text(s)+")")}
			if !strings.Contains(d.src, "DOMPurify") {
				p := d.top()
				e = append(e, Edit{p, p, "import DOMPurify from " + d.quote(from) + ";\n"})
			}
			return []Patch{{Edits: e, Did: "cleans the HTML with DOMPurify, which this project already has"}}
		}
	}
	open, _, ok := d.call(x)
	if !ok {
		// Python: return f"<p>{name}</p>"
		for i, t := range d.ts {
			if t.Line == x.Line && d.id(i, "return") {
				return d.escaped(span{i + 1, d.exprEnd(i + 1)})
			}
		}
		return nil
	}
	meth := d.ts[open-1].Text
	args := d.args(open)
	if len(args) == 0 {
		return nil
	}
	if d.lang == "js" && meth == "html" && d.is(open-2, ".") {
		if ps, ok := d.pieces(args[0]); ok {
			if !d.markup(args[0], ps) {
				return []Patch{{Edits: []Edit{{d.ts[open-1].Pos, d.ts[open-1].End, "text"}}, Did: "writes the value as text", Then: "If the value is meant to hold formatting, clean it with DOMPurify instead."}}
			}
		}
	}
	if d.lang == "go" && strings.HasPrefix(meth, "Fprint") { // fmt.Fprintf(w, "<p>%s", x)
		for _, a := range args[1:] {
			if !d.lone(a, lex.String) {
				out = append(out, Patch{Edits: append([]Edit{d.edit(a, "html.EscapeString("+d.text(a)+")")}, d.needGo("html")...), Did: "escapes the value before it goes into the page"})
			}
		}
		return out
	}
	for _, a := range args {
		out = append(out, d.escaped(a)...)
	}
	return out
}

var reMarkup = regexp.MustCompile(`(?i)html|markup|svg|templ|tpl|body|content|markdown|snippet|icon`)

// markup says whether a value is meant to be HTML, so that showing it as text
// would show its tags.
func (d *doc) markup(s span, ps []piece) bool {
	for _, p := range ps {
		if strings.Contains(p.lit, "<") || reMarkup.MatchString(p.expr) {
			return true
		}
	}
	if s = d.trim(s); s.b == s.a+1 && d.id(s.a) {
		for i := range d.ts {
			if d.id(i, d.ts[s.a].Text) && (d.is(i+1, "=") || d.is(i+1, "+=")) && !d.is(i-1, ".") {
				e := d.exprEnd(i + 2)
				if e > i+2 && strings.Contains(d.text(span{i + 2, e}), "<") {
					return true
				}
			}
		}
	}
	return false
}

// plainPlace says whether escaping is enough for a value that comes after the
// HTML in before: not in a script, a style, an event handler or a link.
func plainPlace(before string) bool {
	low := strings.ToLower(before)
	if strings.LastIndex(low, "<script") > strings.LastIndex(low, "</script") || strings.LastIndex(low, "<style") > strings.LastIndex(low, "</style") {
		return false
	}
	return !regexp.MustCompile(`(?i)(?:\bon\w+\s*=\s*(?:"[^"]*|'[^']*)|\b(?:href|src|action|formaction)\s*=\s*["']?|=\s*)$`).MatchString(before)
}

func (d *doc) on(line int, name string) int {
	for i, t := range d.ts {
		if t.Line == line && d.id(i, name) {
			return i
		}
	}
	return -1
}

// escaped escapes the values in a piece of HTML: each one alone first, then all.
func (d *doc) escaped(s span) (out []Patch) {
	s = d.trim(s)
	if s.b == s.a+1 && d.id(s.a) {
		def, ok := d.only(d.ts[s.a].Text, s.a)
		if !ok {
			return nil
		}
		s = def
	}
	ps, ok := d.pieces(s)
	if !ok {
		return nil
	}
	f, need := "escapeHtml", d.helper("escapeHtml", escapeHelper)
	switch d.lang {
	case "python":
		f, need = "html.escape", d.needPython("html")
		if regexp.MustCompile(`(?m)\bhtml\s*=|\bdef html\b|import html as|from \S+ import .*\bhtml\b`).MatchString(d.src) {
			f, need = "escape", d.needFrom("html", "escape")
		}
	case "go":
		f, need = "html.EscapeString", d.needGo("html")
	}
	var all []Edit
	before := ""
	for _, p := range ps {
		before += p.lit
		if p.expr == "" || strings.HasSuffix(p.expr, ".length") {
			continue
		}
		if !plainPlace(before) {
			return nil
		}
		var e Edit
		v := strings.TrimSpace(p.expr)
		if p.in != nil {
			if d.lang == "python" && strings.ContainsAny(v, ":!") {
				continue
			}
			e = Edit{p.in[0].Pos, p.in[len(p.in)-1].End, f + "(" + v + ")"}
		} else if p.at.b > p.at.a {
			e = d.edit(p.at, f+"("+strings.TrimSuffix(strings.TrimPrefix(v, "("), ")")+")")
			if !strings.HasPrefix(v, "(") {
				e.Text = f + "(" + v + ")"
			}
		} else {
			continue
		}
		all = append(all, e)
		out = append(out, Patch{Edits: append([]Edit{e}, need...), Did: "escapes " + clip(v, 40) + " before it goes into the page"})
	}
	if len(all) > 1 {
		out = append(out, Patch{Edits: append(all, need...), Did: "escapes " + strconv.Itoa(len(all)) + " values before they go into the page"})
	}
	return out
}

func (d *doc) needFrom(module, name string) []Edit {
	if regexp.MustCompile(`(?m)^\s*from\s+` + regexp.QuoteMeta(module) + `\s+import\s+.*\b` + name + `\b`).MatchString(d.src) {
		return nil
	}
	return []Edit{{d.top(), d.top(), "from " + module + " import " + name + "\n"}}
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// ---- files ----

func (d *doc) path(x finding.Finding) (out []Patch) {
	base := map[string]string{"js": "path.basename", "python": "os.path.basename", "go": "filepath.Base"}[d.lang]
	const did = "keeps only the file name, so \"../\" has no effect"
	const then = "Files in folders below this one can no longer be reached. If they should be, check that the resolved path starts with the folder instead."
	lines := map[int]bool{x.Line: true}
	for _, s := range x.Trace {
		if s.Path == "" {
			lines[s.Line] = true
		}
	}
	var need []Edit
	switch d.lang {
	case "js":
		if m := regexp.MustCompile(`(?m)(?:import\s+(?:\*\s+as\s+)?(\w+)\s+from|(?:const|let|var)\s+(\w+)\s*=\s*require\()\s*["'](?:node:)?path["']`).FindStringSubmatch(d.src); m != nil {
			base = m[1] + m[2] + ".basename"
		} else {
			line := `const path = require("path");` + "\n"
			if regexp.MustCompile(`(?m)^import\s`).MatchString(d.src) {
				line = `import path from "node:path";` + "\n"
			}
			if regexp.MustCompile(`\bpath\b\s*[=,)]`).MatchString(d.src) {
				return nil
			}
			need = []Edit{{d.top(), d.top(), line}}
		}
	case "python":
		if strings.Contains(d.src, "secure_filename") {
			base = "secure_filename"
		} else {
			need = d.needPython("os")
		}
	case "go":
		need = d.needGo("path/filepath")
	}
	add := func(s span) {
		if v := d.text(s); v != "" && !strings.Contains(v, base+"(") {
			out = append(out, Patch{Edits: append([]Edit{d.edit(s, base+"("+v+")")}, need...), Did: did, Then: then})
		}
	}
	for i, t := range d.ts {
		if !lines[t.Line] || t.Kind != lex.Ident || !d.is(i+1, "(") || !d.is(i-1, ".") {
			continue
		}
		if t.Text == "join" || t.Text == "resolve" || t.Text == "Join" {
			if t.Text == "join" && !d.id(i-2, "path", "posixpath") {
				continue
			}
			for k, a := range d.args(i + 1) {
				if k > 0 && !d.lone(a, lex.String) {
					add(a)
				}
			}
		}
	}
	if open, _, ok := d.call(x); ok {
		if args := d.args(open); len(args) > 0 {
			src := args[0]
			if s := d.trim(src); s.b == s.a+1 && d.id(s.a) {
				if def, ok := d.only(d.ts[s.a].Text, s.a); ok {
					src = def
				}
			}
			if ps, ok := d.pieces(src); ok {
				for _, p := range ps {
					if p.expr != "" && p.in != nil {
						out = append(out, Patch{Edits: append([]Edit{{p.in[0].Pos, p.in[len(p.in)-1].End, base + "(" + p.expr + ")"}}, need...), Did: did, Then: then})
					} else if p.expr != "" && len(ps) > 1 && p.at.b > p.at.a {
						add(p.at)
					}
				}
			}
		}
	}
	return out
}

func (d *doc) redirect(x finding.Finding) []Patch {
	open, _, ok := d.call(x)
	if !ok {
		return nil
	}
	args := d.args(open)
	if len(args) == 0 {
		return nil
	}
	a := args[len(args)-1]
	if d.lang == "go" {
		return nil
	}
	v := d.text(a)
	if s := d.trim(a); d.hasPunct(s, "(") || d.hasPunct(s, "+") || d.hasPunct(s, "||") || d.hasPunct(s, "?") {
		return nil
	}
	const did = "only sends people to pages of this site"
	const then = "Anything else now goes to \"/\". Change that to the page you want."
	if d.lang == "python" {
		return []Patch{{Edits: []Edit{d.edit(a, v+` if (`+v+` or "").startswith("/") and not `+v+`.startswith(("//", "/\\")) else "/"`)}, Did: did, Then: then}}
	}
	return []Patch{{Edits: []Edit{d.edit(a, `/^\/(?![\/\\])/.test(`+v+`) ? `+v+` : "/"`)}, Did: did, Then: then}}
}

func (d *doc) nosql(x finding.Finding) []Patch {
	open, _, ok := d.call(x)
	if !ok || d.lang != "js" {
		return nil
	}
	args := d.args(open)
	if len(args) == 0 {
		return nil
	}
	s := d.trim(args[0])
	if !d.is(s.a, "{") || d.mate[s.a] != s.b-1 {
		return nil
	}
	var edits []Edit
	for _, a := range d.args(s.a) {
		kv := d.split(a, ":")
		if len(kv) == 1 { // { email }
			if k := d.trim(kv[0]); k.b == k.a+1 && d.id(k.a) {
				edits = append(edits, d.edit(k, d.ts[k.a].Text+": String("+d.ts[k.a].Text+")"))
			}
			continue
		}
		if v := d.trim(kv[1]); len(kv) == 2 && v.b > v.a && d.id(v.a) && !d.id(v.a, "String", "Number", "new", "true", "false", "null", "undefined") && !d.hasPunct(v, "(") {
			edits = append(edits, d.edit(v, "String("+d.text(v)+")"))
		}
	}
	if len(edits) == 0 {
		return nil
	}
	return []Patch{{Edits: edits, Did: "turns what comes in into text, so it cannot be a query such as {\"$ne\": null}"}}
}

func (d *doc) pattern(x finding.Finding) []Patch {
	open, name, ok := d.call(x)
	if !ok || d.lang == "go" {
		return nil
	}
	args := d.args(open)
	if len(args) == 0 {
		return nil
	}
	ps, ok := d.pieces(args[0])
	if !ok {
		return nil
	}
	f, need := "escapeRegExp", d.helper("escapeRegExp", `const escapeRegExp = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")`)
	if d.lang == "python" {
		f, need = "re.escape", nil
	}
	_ = name
	var edits []Edit
	for _, p := range ps {
		if p.expr == "" {
			continue
		}
		if p.in != nil {
			edits = append(edits, Edit{p.in[0].Pos, p.in[len(p.in)-1].End, f + "(" + p.expr + ")"})
		} else if p.at.b > p.at.a {
			edits = append(edits, d.edit(p.at, f+"("+d.text(p.at)+")"))
		}
	}
	if len(edits) == 0 {
		return nil
	}
	return []Patch{{Edits: append(edits, need...), Did: "looks for the text itself, whatever characters are in it", Then: "Patterns that people type in, such as a.*b, are now searched for as they are."}}
}

func (d *doc) selector(x finding.Finding) []Patch {
	open, name, ok := d.call(x)
	if !ok || name != open-1 {
		return nil
	}
	args := d.args(open)
	if len(args) != 1 {
		return nil
	}
	return []Patch{{Edits: []Edit{d.edit(args[0], "document"), {d.ts[d.mate[open]].End, d.ts[d.mate[open]].End, ".find(" + d.text(args[0]) + ")"}},
		Did: "looks the element up with find(), which never builds one from text"}}
}

func (d *doc) merge(x finding.Finding) []Patch {
	at := -1
	for i, t := range d.ts {
		if t.Line == x.Line && t.Col == x.Column {
			at = i
		}
	}
	if at < 0 || d.lang != "js" {
		return nil
	}
	skip := func(open int, key, leave string) []Patch {
		q := d.quote
		in := d.indentAt(d.ts[open].Pos)
		next := d.skip(open+1, len(d.ts))
		if next < len(d.ts) && d.ts[next].Line > d.ts[open].Line {
			in = d.indentAt(d.ts[next].Pos)
		} else {
			in += "  "
		}
		p := d.ts[open].End
		return []Patch{{Edits: []Edit{{p, p, "\n" + in + "if (" + key + " === " + q("__proto__") + " || " + key + " === " + q("constructor") + " || " + key + " === " + q("prototype") + ") " + leave + ";"}},
			Did: "skips the keys that lead to the prototype all objects share"}}
	}
	key := ""
	if d.is(at+1, "[") && d.id(at+2) && d.is(at+3, "]") {
		key = d.ts[at+2].Text
	}
	for k := at; k > 0; k-- { // the loop around it
		if d.mate[k] >= 0 && d.mate[k] < k {
			k = d.mate[k]
			continue
		}
		if !d.is(k, "{") {
			continue
		}
		p := d.back(k) - 1
		if d.is(p, ")") && d.mate[p] > 0 && d.id(d.mate[p]-1, "for") {
			for i := d.mate[p]; i < p; i++ {
				if d.id(i, "in", "of") && d.id(i-1) && (key == "" || d.ts[i-1].Text == key) {
					return skip(k, d.ts[i-1].Text, "continue")
				}
			}
			// for (let i = 0; …) { const key = keys[i]
			for i := k; i < d.mate[k] && i < at; i++ {
				if d.id(i, key) && d.is(i+1, "=") && key != "" {
					e := d.exprEnd(i + 2)
					end := d.ts[e-1].End
					if d.is(e, ";") {
						end = d.ts[e].End
					}
					return []Patch{{Edits: []Edit{{end, end, "\n" + d.indentAt(d.ts[i].Pos) + "if (" + key + " === " + d.quote("__proto__") + " || " + key + " === " + d.quote("constructor") + " || " + key + " === " + d.quote("prototype") + ") continue;"}},
						Did: "skips the keys that lead to the prototype all objects share"}}
				}
			}
		}
		if d.is(p, "=>") || d.is(p, ")") { // .forEach(key => {
			q := p
			if d.is(p, "=>") {
				q = p - 1
			}
			first := q
			if d.is(q, ")") && d.mate[q] >= 0 {
				first = d.mate[q] + 1
			}
			b := first - 1
			for b > 0 && (d.is(b, "(") || d.id(b, "function", "async")) && !d.id(b-1, "forEach") {
				b--
			}
			if d.id(first) && (key == "" || d.ts[first].Text == key) && d.is(b, "(") && d.id(b-1, "forEach") {
				return skip(k, d.ts[first].Text, "return")
			}
		}
	}
	return nil
}

func (d *doc) random(x finding.Finding) []Patch {
	a, b := d.line(x.Line)
	l := d.src[a:b]
	if d.lang == "js" {
		if m := regexp.MustCompile(`Math\.random\(\)\.toString\(\d*\)(?:\.(?:slice|substring|substr|replace)\([^()]*\))*(?:\s*\+\s*Math\.random\(\)\.toString\(\d*\)(?:\.(?:slice|substring|substr|replace)\([^()]*\))*)*`).FindStringIndex(l); m != nil {
			if regexp.MustCompile(`\bcrypto\b`).MatchString(d.src) && !regexp.MustCompile(`import\s+crypto|crypto\s*=\s*require|(?:globalThis|window|self)\.crypto|[^\w.]crypto\.(?:randomUUID|getRandomValues|subtle)`).MatchString(d.src) {
				return nil
			}
			return []Patch{{Edits: []Edit{{a + m[0], a + m[1], "crypto.randomUUID()"}}, Did: "uses the system's secure random numbers", Then: "The value is now 36 characters long. crypto is built in from Node 19 on; older versions need require(\"crypto\")."}}
		}
	}
	if d.lang == "python" {
		if m := regexp.MustCompile(`\brandom\.(choice|randint|randrange|choices|random)\(`).FindStringSubmatchIndex(l); m != nil {
			switch l[m[2]:m[3]] {
			case "choice":
				return []Patch{{Edits: append([]Edit{{a + m[0], a + m[0] + 6, "secrets"}}, d.needPython("secrets")...), Did: "uses the system's secure random numbers"}}
			case "randint", "choices", "randrange":
				return []Patch{{Edits: []Edit{{a + m[0], a + m[0] + 6, "random.SystemRandom()"}}, Did: "uses the system's secure random numbers"}}
			}
		}
	}
	return nil
}

func (d *doc) first(x finding.Finding) []Patch {
	open, _, ok := d.call(x)
	if !ok {
		return nil
	}
	args := d.args(open)
	if len(args) != 2 || d.lang != "js" {
		return nil
	}
	s := d.trim(args[0])
	if s.b != s.a+1 {
		return nil
	}
	switch t := d.ts[s.a]; t.Kind {
	case lex.Regex:
		if raw := d.src[t.Pos:t.End]; !strings.Contains(raw[strings.LastIndexByte(raw, '/'):], "g") {
			return []Patch{{Edits: []Edit{{t.End, t.End, "g"}}, Did: "changes every one of them, not only the first"}}
		}
	case lex.String:
		what := undo(t, d.src)
		if what == "" {
			return nil
		}
		return []Patch{{Edits: []Edit{{t.Pos, t.End, "/" + strings.ReplaceAll(regexp.QuoteMeta(what), "/", `\/`) + "/g"}}, Did: "changes every one of them, not only the first"}}
	}
	return nil
}

// crash puts JSON.parse() and decodeURIComponent() into a try.
func (d *doc) crash(x finding.Finding) []Patch {
	open, name, ok := d.call(x)
	if !ok {
		return nil
	}
	// const x = JSON.parse(m);
	s := name
	for s > 0 && d.ts[s-1].Kind != lex.Newline && !d.is(s-1, ";") && !d.is(s-1, "{") && !d.is(s-1, "}") {
		s--
	}
	if !d.id(s, "const", "let", "var") || !d.id(s+1) || !d.is(s+2, "=") || s+3 != name {
		return nil
	}
	e := d.mate[open] + 1
	if e < len(d.ts) && !d.is(e, ";") && d.ts[e].Kind != lex.Newline {
		return nil
	}
	end := d.ts[e-1].End
	if d.is(e, ";") {
		end = d.ts[e].End
	}
	leave := "return;"
	for i := range d.ts { // the answer, when there is one to give
		if d.id(i, "createServer") && d.is(i+1, "(") && i < open && d.mate[i+1] > open || d.id(i, "get", "post", "put", "patch", "delete", "use") && d.is(i+1, "(") && d.is(i-1, ".") && i < open && d.mate[i+1] > open {
			for k := i + 2; k < open && k < i+40; k++ {
				if d.is(k, "=>") || d.is(k, "{") {
					break
				}
				if d.is(k, ",") && d.id(k+1) && d.id(k-1, "req", "request", "q") {
					leave = d.ts[k+1].Text + ".statusCode = 400; return " + d.ts[k+1].Text + ".end();"
				}
			}
		}
	}
	in := d.indentAt(d.ts[s].Pos)
	v := d.ts[s+1].Text
	return []Patch{{Edits: []Edit{{d.ts[s].Pos, end, "let " + v + ";\n" + in + "try { " + v + " = " + d.src[d.ts[name].Pos:d.ts[e-1].End] + "; } catch { " + leave + " }"}},
		Did: "catches the error, so a bad message ends there and not the program"}}
}

var reSecretName = regexp.MustCompile(`(?i)(?:password|passwd|passphrase|client_?secret|api_?secret|app_?secret|secret_?key|access_?key|api_?key|access_?token|auth_?token|refresh_?token|id_?token|session_?token|bearer_?token|api_?token|private_?key)$`)

func (d *doc) log(x finding.Finding) (out []Patch) {
	for i, t := range d.ts {
		if t.Line != x.Line || !d.is(i, "(") || d.mate[i] < 0 || !d.id(i-1) {
			continue
		}
		var edits []Edit
		for _, a := range d.args(i) {
			ps, ok := d.pieces(a)
			if !ok {
				continue
			}
			for _, p := range ps {
				if p.expr == "" || !reSecretName.MatchString(strings.Trim(p.expr, "()")) {
					continue
				}
				if p.in != nil { // ${key} in a template, {key} in an f-string
					from, to := strings.LastIndexByte(d.src[:p.in[0].Pos], '{'), p.in[len(p.in)-1].End
					if d.lang == "js" {
						from--
					}
					edits = append(edits, Edit{from, to + strings.IndexByte(d.src[to:], '}') + 1, "[hidden]"})
				} else if p.at.b > p.at.a {
					edits = append(edits, d.edit(p.at, d.quote("[hidden]")))
				}
			}
		}
		if len(edits) > 0 {
			return []Patch{{Edits: edits, Did: "leaves the secret out of the log"}}
		}
	}
	return nil
}

func (d *doc) hidden() []Patch {
	var edits []Edit
	for i := 0; i+2 < len(d.src); i++ {
		if d.src[i] == 0xe2 && (d.src[i+1] == 0x80 && d.src[i+2] >= 0xaa && d.src[i+2] <= 0xae || d.src[i+1] == 0x81 && d.src[i+2] >= 0xa6 && d.src[i+2] <= 0xa9) {
			edits = append(edits, Edit{i, i + 3, ""})
		}
	}
	if len(edits) == 0 {
		return nil
	}
	return []Patch{{Edits: edits, Did: "takes out the hidden characters, so the code reads the way it runs", Then: "Read the lines again: somebody may have put them there on purpose."}}
}

// ---- slow patterns ----

var reNested = regexp.MustCompile(`\(((?:\?:)?(?:\[(?:[^\]\\]|\\.)*\]|\\[wWdDsS]|[A-Za-z0-9 _-]))([+*])\)([+*])`)

// slow rewrites (a+)+ as (a+). It means the same, and that is not taken on
// trust: both patterns are run on many texts and have to agree.
func (d *doc) slow(x finding.Finding) []Patch {
	lines := map[int]bool{x.Line: true}
	for _, s := range x.Trace {
		if s.Path == "" {
			lines[s.Line] = true
		}
	}
	out := d.once(lines)
	// a limit on the length, where the answer is only yes or no
	if open, name, ok := d.call(x); ok && d.lang == "js" && x.RuleID != "R119" && d.id(open-1, "test") {
		if args := d.args(open); len(args) == 1 {
			v := d.text(args[0])
			if a := d.trim(args[0]); d.id(a.a) && !d.hasPunct(a, "(") && !d.hasPunct(a, "+") {
				start := d.ts[name].Pos
				if name >= 2 && d.is(name-1, ".") && d.ts[name-2].Kind == lex.Regex { // /re/.test(x)
					start = d.ts[name-2].Pos
				}
				end := d.ts[d.mate[open]].End
				out = append(out, Patch{Edits: []Edit{{start, start, "(" + v + "?.length <= 1000 && "}, {end, end, ")"}},
					Did: "turns down text of more than 1,000 characters before the pattern sees it", Then: "Pick the limit that fits: an address or a name needs far less."})
			}
		}
	}
	return out
}

// once rewrites the patterns on some lines that repeat a repeat.
func (d *doc) once(lines map[int]bool) []Patch {
	for _, t := range d.ts {
		if !lines[t.Line] || t.Kind != lex.Regex && t.Kind != lex.String {
			continue
		}
		raw := d.src[t.Pos:t.End]
		re, flags, tail := t.Text, "", ""
		if t.Kind == lex.Regex {
			var ok bool
			if re, flags, ok = redos.Split(raw); !ok {
				continue
			}
			tail = raw[strings.LastIndexByte(raw, '/'):]
		} else if d.lang != "python" || raw[0] != 'r' {
			continue
		}
		next := re
		for i := 0; i < 4; i++ {
			next = reNested.ReplaceAllStringFunc(next, func(m string) string {
				p := reNested.FindStringSubmatch(m)
				q := "+"
				if p[2] == "*" || p[3] == "*" {
					q = "*"
				}
				return "(" + p[1] + q + ")"
			})
		}
		if next == re {
			continue
		}
		then := ""
		if v, bad := redos.Check(next, flags, d.lang == "python"); bad {
			if v.Exponential {
				continue
			}
			then = "It still slows down on very long text, so turn that down before the pattern sees it."
		}
		n, same := redos.Agree(re, next, flags, d.lang == "python")
		if !same {
			continue
		}
		text := "/" + next + tail
		if t.Kind == lex.String {
			i := strings.Index(raw, re)
			if i < 0 {
				continue
			}
			text = raw[:i] + next + raw[i+len(re):]
		}
		return []Patch{{Edits: []Edit{{t.Pos, t.End, text}}, Did: "repeats once instead of twice. Both patterns gave the same answer on " + thousands(n) + " texts", Then: then}}
	}
	return nil
}

// ---- secrets ----

func (d *doc) secret(x finding.Finding) []Patch {
	if d.lang != "js" && d.lang != "python" && d.lang != "go" || d.f.Lang == "sfc" || finding.IsTest(d.f.Path) {
		return nil // a test may well check for the very value
	}
	if d.lang == "js" && d.browser() {
		return nil // everything here goes to the browser; the call has to move to a server
	}
	for i, t := range d.ts {
		if t.Line != x.Line || t.Kind != lex.String || t.Col > x.Column || t.Col+t.End-t.Pos <= x.Column {
			continue
		}
		name := map[string]string{"S001": "AWS_ACCESS_KEY_ID", "S002": "AWS_SECRET_ACCESS_KEY", "S003": "GITHUB_TOKEN", "S004": "SLACK_TOKEN", "S005": "STRIPE_SECRET_KEY", "S006": "GOOGLE_API_KEY", "S008": "NPM_TOKEN", "S010": "DATABASE_URL"}[x.RuleID]
		if x.RuleID == "S007" {
			name = "OPENAI_API_KEY"
			if strings.HasPrefix(t.Text, "sk-ant-") {
				name = "ANTHROPIC_API_KEY"
			}
		}
		if k := i - 2; name == "" && k >= 0 && (d.is(i-1, "=") || d.is(i-1, ":") || d.is(i-1, ":=")) && (d.id(k) || d.ts[k].Kind == lex.String) {
			name = envName(d.ts[k].Text)
			switch name {
			case "PASSWORD", "PASS", "SECRET", "TOKEN", "KEY", "PASSWD", "PWD": // too common to share with others
				name = "APP_" + name
			}
		}
		if name == "" || x.RuleID == "S009" || d.is(i+1, ":") || regexp.MustCompile(`\b`+name+`\b`).MatchString(strings.ReplaceAll(d.src, d.src[t.Pos:t.End], "")) && !d.id(i-2, name) {
			return nil // or the name already stands for something else here
		}
		p := Patch{Did: "reads it from the setting " + name, Then: "Set " + name + " where this runs, and change the old value: it stays in the git history."}
		switch d.lang {
		case "js":
			p.Edits = []Edit{{t.Pos, t.End, "process.env." + name}}
		case "python":
			p.Edits = append([]Edit{{t.Pos, t.End, `os.environ[` + d.quote(name) + `]`}}, d.needPython("os")...)
		case "go":
			for k := i; k > 0 && d.ts[k].Kind != lex.Newline; k-- { // a constant cannot hold it
				if d.id(k, "const") {
					p.Edits = append(p.Edits, Edit{d.ts[k].Pos, d.ts[k].End, "var"})
				}
			}
			p.Edits = append(append(p.Edits, Edit{t.Pos, t.End, `os.Getenv("` + name + `")`}), d.needGo("os")...)
		}
		return []Patch{p}
	}
	return nil
}

func (d *doc) browser() bool {
	if strings.HasSuffix(d.f.Path, ".tsx") || strings.HasSuffix(d.f.Path, ".jsx") {
		return true
	}
	for i, t := range d.ts {
		if t.Kind == lex.String && t.Text == "use client" || d.id(i, "document", "window") && !d.is(i-1, ".") && d.is(i+1, ".") {
			return true
		}
	}
	return false
}

func thousands(n int) string {
	s := strconv.Itoa(n)
	if len(s) > 3 {
		s = s[:len(s)-3] + "," + s[len(s)-3:]
	}
	return s
}

func envName(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' && i > 0 && s[i-1] >= 'a' && s[i-1] <= 'z' {
			b.WriteByte('_')
		}
		if c >= 'a' && c <= 'z' {
			c -= 32
		}
		if c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' && b.Len() > 0 {
			b.WriteByte(c)
		} else if b.Len() > 0 {
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "_")
}

// ---- workflows ----

var reExpr = regexp.MustCompile(`\$\{\{\s*([\w.\-\[\]*']+)\s*\}\}`)

// workflow moves ${{ … }} out of a script and into its environment, where a
// shell reads it as text.
func (d *doc) workflow(x finding.Finding) []Patch {
	a, b := d.line(x.Line)
	l := d.src[a:b]
	m := reExpr.FindAllStringSubmatchIndex(l, -1)
	if m == nil {
		return nil
	}
	// the step's run: key
	lines := strings.Split(d.src, "\n")
	run := -1
	for i := x.Line - 1; i >= 0 && i > x.Line-200; i-- {
		if regexp.MustCompile(`^\s*(?:-\s+)?run:`).MatchString(lines[i]) {
			run = i
			break
		}
	}
	if run < 0 {
		return nil
	}
	key := strings.Index(lines[run], "run:")
	in := strings.Repeat(" ", key)
	var edits []Edit
	var vars []string
	seen := map[string]bool{}
	for _, g := range m {
		expr := l[g[2]:g[3]]
		parts := strings.FieldsFunc(expr, func(r rune) bool { return r == '.' || r == '[' || r == ']' || r == '\'' || r == '*' })
		name := envName(parts[len(parts)-1])
		if len(parts) > 1 && (name == "REF" || name == "LABEL" || name == "NAME" || name == "MESSAGE" || name == "EMAIL") {
			name = envName(parts[len(parts)-2] + "_" + parts[len(parts)-1])
		}
		if name == "" || name == "PATH" || name == "HOME" {
			return nil
		}
		from, to := a+g[0], a+g[1]
		v := "$" + name
		if q := strings.Count(l[:g[0]], `"`); q%2 == 0 {
			if strings.Count(l[:g[0]], "'")%2 == 1 { // '…' keeps a shell from reading it
				return nil
			}
			v = `"$` + name + `"`
		} else {
			v = "${" + name + "}"
		}
		edits = append(edits, Edit{from, to, v})
		if !seen[name] {
			seen[name] = true
			vars = append(vars, in+"  "+name+": ${{ "+expr+" }}\n")
		}
	}
	// an env: of the same step, or a new one after the script
	end := run + 1
	for end < len(lines) && (strings.TrimSpace(lines[end]) == "" || indentOf(lines[end]) > key) {
		end++
	}
	for i := run; i >= 0 && i > run-40; i-- {
		if indentOf(lines[i]) == key && strings.HasPrefix(strings.TrimSpace(lines[i]), "env:") {
			p := d.lineEnd(offset(lines, i))
			return []Patch{{Edits: append(edits, Edit{p, p, strings.Join(vars, "")}), Did: "hands the text over in a variable, where the shell takes it as text"}}
		}
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "- ") && strings.Index(lines[i], "- ")+2 == key {
			break
		}
	}
	for i := end; i < len(lines) && indentOf(lines[i]) == key && !strings.HasPrefix(strings.TrimSpace(lines[i]), "- "); i++ {
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "env:") {
			p := d.lineEnd(offset(lines, i))
			return []Patch{{Edits: append(edits, Edit{p, p, strings.Join(vars, "")}), Did: "hands the text over in a variable, where the shell takes it as text"}}
		}
	}
	for end > run+1 && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	p := offset(lines, end)
	block := in + "env:\n" + strings.Join(vars, "")
	if p > len(d.src) {
		p = len(d.src)
	}
	if p == len(d.src) && !strings.HasSuffix(d.src, "\n") {
		block = "\n" + strings.TrimSuffix(block, "\n")
	}
	return []Patch{{Edits: append(edits, Edit{p, p, block}), Did: "hands the text over in a variable, where the shell takes it as text"}}
}

func indentOf(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }

func offset(lines []string, n int) int {
	p := 0
	for _, l := range lines[:n] {
		p += len(l) + 1
	}
	return p
}

// ---- settings that are simply the wrong way round ----

type swap struct {
	rule, lang string
	re         *regexp.Regexp
	to         string
	did, then  string
}

var swaps = []swap{
	{"R101", "js", regexp.MustCompile(`(rejectUnauthorized|strictSSL)(\s*:\s*)false`), "${1}${2}true", "checks certificates again", "If the server has a certificate of its own, pass that in the ca option."},
	{"R126", "js", regexp.MustCompile(`\bnew\s+Buffer\(`), "Buffer.from(", "copies a text or a list, and turns a number away", ""},
	{"R101", "python", regexp.MustCompile(`(verify\s*=\s*)False`), "${1}True", "checks certificates again", "If the server has a certificate of its own, give verify the path to it."},
	{"R101", "python", regexp.MustCompile(`ssl\._create_unverified_context`), "ssl.create_default_context", "checks certificates again", ""},
	{"R101", "go", regexp.MustCompile(`(InsecureSkipVerify\s*:\s*)true`), "${1}false", "checks certificates again", "If the server has a certificate of its own, put it in RootCAs."},
	{"R105", "python", regexp.MustCompile(`(["']?verify_signature["']?\s*[:=]\s*)False`), "${1}True", "checks the signature again", ""},
	{"R107", "js", regexp.MustCompile(`((?:httpOnly|secure)\s*:\s*)false`), "${1}true", "turns the protection on", "A secure cookie is only sent over https, so test this on a site that has it."},
	{"R107", "python", regexp.MustCompile(`((?:httponly|secure|SESSION_COOKIE_\w+|CSRF_COOKIE_\w+)["'\]]*\s*[=:]\s*)False`), "${1}True", "turns the protection on", "A secure cookie is only sent over https, so test this on a site that has it."},
	{"R107", "go", regexp.MustCompile(`((?:HttpOnly|Secure)\s*:\s*)false`), "${1}true", "turns the protection on", "A secure cookie is only sent over https, so test this on a site that has it."},
	{"R108", "python", regexp.MustCompile(`(?i)(debug["'\]]*\s*=\s*)True`), "${1}False", "turns debug mode off", ""},
	{"R113", "", regexp.MustCompile(`\b(0o?)777\b`), "${1}755", "lets only the owner make changes", ""},
	{"R113", "", regexp.MustCompile(`\b(0o?)666\b`), "${1}644", "lets only the owner make changes", ""},
	{"R113", "", regexp.MustCompile(`(chmod\s+(?:-R\s+)?)777\b`), "${1}755", "lets only the owner make changes", ""},
	{"R113", "", regexp.MustCompile(`(chmod\s+(?:-R\s+)?)666\b`), "${1}644", "lets only the owner make changes", ""},
	{"R114", "yaml", regexp.MustCompile(`((?:privileged|allowPrivilegeEscalation|hostNetwork|hostPID|hostIPC)\s*:\s*)true`), "${1}false", "takes the extra power away", "Test the container: some need part of it."},
	{"R122", "js", regexp.MustCompile(`(?i)\bjavascript:`), "(?:javascript|data|vbscript):", "turns down data: and vbscript: links as well", "Links that hold a picture (data:image/…) are now turned down too."},
	{"R124", "", regexp.MustCompile(`http://`), "https://", "fetches it over an encrypted connection", "Check that the server answers on https."},
}

// yaml turns yaml.load(x, Loader=…) into yaml.safe_load(x).
func (d *doc) yaml(x finding.Finding) []Patch {
	for i, t := range d.ts {
		if t.Line != x.Line || !d.id(i, "load", "unsafe_load", "full_load") || !d.id(i-2, "yaml") || !d.is(i+1, "(") {
			continue
		}
		args := d.args(i + 1)
		if len(args) == 0 {
			return nil
		}
		return []Patch{{Edits: []Edit{{t.Pos, t.End, "safe_load"}, {d.ts[d.trim(args[0]).b-1].End, d.ts[d.mate[i+1]].Pos, ""}}, Did: "reads plain data only"}}
	}
	return nil
}

func (d *doc) swap(x finding.Finding) (out []Patch) {
	if x.RuleID == "R109" && d.lang == "python" {
		return d.yaml(x)
	}
	a, b := d.line(x.Line)
	l := d.src[a:b]
	for _, s := range swaps {
		if s.rule != x.RuleID || s.lang != "" && s.lang != d.lang {
			continue
		}
		if s.rule == "R122" && !strings.Contains(l, "/") {
			continue
		}
		n := s.re.ReplaceAllString(l, s.to)
		if n == l {
			continue
		}
		out = append(out, Patch{Edits: []Edit{{a, b, n}}, Did: s.did, Then: s.then})
	}
	if x.RuleID == "R101" { // process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0", curl -k
		if regexp.MustCompile(`^\s*(?:process\.env\.)?NODE_TLS_REJECT_UNAUTHORIZED\b[^;]*;?\s*$|^\s*process\.env\[.NODE_TLS_REJECT_UNAUTHORIZED.\][^;]*;?\s*$`).MatchString(l) {
			out = append(out, Patch{Edits: []Edit{{a, d.lineEnd(b), ""}}, Did: "takes out the line that turned the check off", Then: "If a server has a certificate of its own, name it in NODE_EXTRA_CA_CERTS."})
		}
		if m := regexp.MustCompile(`\s(?:-k|--insecure|--no-check-certificate)\b`).FindStringIndex(l); m != nil {
			out = append(out, Patch{Edits: []Edit{{a + m[0], a + m[1], ""}}, Did: "checks certificates again"})
		}
	}
	return out
}
