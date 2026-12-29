package taint

import (
	"regexp"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

// kind is a set of the ways a value is still dangerous.
type kind uint16

const (
	kSQL kind = 1 << iota
	kCmd
	kCode
	kXSS
	kPath
	kSSRF
	kRedirect
	kTmpl
	kNoSQL
	kSlow   // hangs a pattern when it is long
	kRegexp // becomes a pattern
	kSel    // becomes a jQuery selector
	kOwn    // begins with the path that was asked for
	kHang   // hangs a pattern even when it is short; a limit on its length does not help
	kWhole  // everything that was sent, with whatever fields the sender likes; not part of kAll
	kOrigin // is told to the browser as a website that may read the answer
	kAll    = kSQL | kCmd | kCode | kXSS | kPath | kSSRF | kRedirect | kTmpl | kNoSQL | kSlow | kRegexp | kSel | kOwn | kHang | kOrigin
)

type rule struct {
	id, title, msg, fix, cwe, owasp string
	sev                             finding.Severity
}

var rules = map[kind]rule{
	kSQL: {"T201", "SQL injection", "Text a user controls becomes part of an SQL statement, so they can read or change any data the query can reach.",
		"Pass the value as a query parameter ($1, ? or a tagged template) instead of building the SQL text from it. For a column name or sort order, pick it from a fixed list.", "CWE-89", "A05:2025", finding.Critical},
	kCmd: {"T202", "Command injection", "Text a user controls reaches a shell, so they can run any command on the server.",
		"Call the program directly with a list of arguments and no shell (execFile, subprocess.run([...]), exec.Command(name, arg)).", "CWE-78", "A05:2025", finding.Critical},
	kCode: {"T203", "Code injection", "Text a user controls is run as code.",
		"Do not evaluate input. Parse it as data (JSON.parse, ast.literal_eval) or look it up in a fixed table.", "CWE-95", "A05:2025", finding.Critical},
	kXSS: {"T204", "Cross-site scripting", "Text a user controls is written into a page as HTML, so they can run scripts as whoever opens it.",
		"Let the framework escape it (JSX, templates, textContent), or clean it with DOMPurify or bleach first.", "CWE-79", "A05:2025", finding.High},
	kPath: {"T205", "Path traversal", "A user controls part of a file path, so \"../\" lets them reach files outside the folder.",
		"Take only the file name (path.basename, os.path.basename, filepath.Base), or resolve the path and check it is still inside the folder.", "CWE-22", "A01:2025", finding.High},
	kSSRF: {"T206", "Server-side request forgery", "A user controls the address the server calls, so they can reach internal services through it.",
		"Fix the host in code and let the user choose only the rest, or check the host against a fixed list.", "CWE-918", "A01:2025", finding.High},
	kRedirect: {"T207", "Open redirect", "A user controls where the page sends people, so a link to your site can land on a fake login page.",
		"Redirect only to paths on your own site, or to addresses from a fixed list.", "CWE-601", "A01:2025", finding.Medium},
	kTmpl: {"T208", "Template injection", "Text a user controls is compiled as a template, which can run code on the server.",
		"Keep the template fixed and pass the text in as a variable.", "CWE-1336", "A05:2025", finding.Critical},
	kNoSQL: {"T209", "NoSQL injection", "A request field goes straight into a database filter. Sent as an object such as {\"$ne\": null}, it matches everything.",
		"Turn it into a string first (String(value)), or validate the request against a schema.", "CWE-943", "A05:2025", finding.Medium},
	kSlow: {"T210", "Slow pattern on user input", "", "Turn down long input before the pattern sees it, or rewrite the pattern so that only one part can match each piece of text.", "CWE-1333", "A06:2025", finding.High},
	kWhole: {"T214", "Everything the request sends is saved", "All fields of the request go into the database, also the ones that your form does not have. Anyone can add isAdmin, a price or someone else's id.",
		"Pick the fields that may be set, { name: body.name }, or check the body against a schema that drops all others.", "CWE-915", "A08:2025", finding.Medium},
	kOrigin: {"T215", "Every website may read the answers", "The answer says that whatever site asked may read it, with the cookies of the visitor. So any page that somebody opens can fetch their data from here.",
		"Give the origin back only when it is on a list of your own: if (allowed.includes(origin)).", "CWE-942", "A02:2025", finding.High},
	kRegexp: {"T211", "Pattern built from user input", "Text a user controls becomes a regular expression. Some patterns take forever, so one request can hang the server.",
		"Escape it first (RegExp.escape, escape-string-regexp, re.escape), or compare plain text.", "CWE-1333", "A05:2025", finding.Medium},
}

// Rules lists every rule this package can report, for the documentation.
func Rules() []finding.Finding {
	var out []finding.Finding
	for _, set := range []map[kind]rule{rules, asked} {
		for k := kSQL; k <= kRegexp; k <<= 1 {
			if r, ok := set[k]; ok {
				out = append(out, finding.Finding{RuleID: r.id, Title: r.title, Message: r.msg, Fix: r.fix, Severity: r.sev, CWE: r.cwe, OWASP: r.owasp})
			}
		}
	}
	for _, r := range []rule{pollution, rules[kWhole], rules[kOrigin], fromPage, selector, firstOnly, comesBack, halfBlock, crash, openRoute} {
		out = append(out, finding.Finding{RuleID: r.id, Title: r.title, Message: r.msg, Fix: r.fix, Severity: r.sev, CWE: r.cwe, OWASP: r.owasp})
	}
	return out
}

// sink is a call where a value does damage. names are dotted; a leading "*."
// means any receiver.
type sink struct {
	kind  kind
	names string
	args  []int  // which arguments matter; -1 is the last one
	needs string // the file must contain this text (a regexp)
	mode  byte   // 'i' needs "insertHTML" first; 'q' needs SQL-looking text or a database-looking receiver; 'h' needs HTML; 's' needs shell on; 'd' receiver must look like a database; 'm' looks like a model
}

// Some input cannot do every kind of harm. A page's own address keeps its host,
// and another site cannot choose the headers or cookies a browser sends.
var (
	reOwnURL  = regexp.MustCompile(`^((ctx|c|context|self|flask)\.)?(req|request|r|event)\.(url|originalUrl|rawPath|path|full_path|RequestURI|URL\.(Path|RawPath|String\(\)))$|^ctx\.url$|(^|\.)location\.href$|^document\.(URL|documentURI)$`)
	reHeaders = regexp.MustCompile(`^((ctx|c|context|self|flask)\.)?(req|request|r|event|ctx|c|Request)\.(headers|cookies|COOKIES|META|Header|GetHeader|Cookies|Cookie|UserAgent|Referer)(\.|$|\(\))|^(req|request)\.get\(\)$`)
)

type spec struct {
	sources   *regexp.Regexp // against the dotted chain, "()" after calls
	browser   *regexp.Regexp // sources that only exist in a browser
	entry     *regexp.Regexp // the name of a file inside an archive
	entryIf   string         // the file must contain this
	clean     string         // calls whose result is safe for everything
	cleanFor  map[kind]string
	pass      string // calls that pass their arguments through
	passMeth  string // methods that pass their receiver through
	sinks     []sink
	assign    map[string]kind // property names that are sinks when assigned
	sinkIndex map[string][]int
	sets      map[string]kind // name → what it cleans
	passSet   map[string]bool
	methSet   map[string]bool
}

var reDB = regexp.MustCompile(`(?i)^(.*[_.])?\$?(db|database|pool|client|conn|connection|pg|mysql|sqlite|sequelize|knex|prisma|tx|trx|cursor|cur|curs|session|engine|sql|querier|store|repo|repository|manager|em|dbh?|c)(client|pool|conn|connection)?$`)
var reSQL = regexp.MustCompile(`(?i)\b(select\s|insert\s+into|update\s+\S+\s+set|delete\s+from|where\s|order\s+by|group\s+by|values\s*\(|drop\s|alter\s|truncate\s|limit\s|\sfrom\s|\slike\s|\bin\s*\(|\band\s)`)
var reHTML = regexp.MustCompile(`<\s*/?[a-zA-Z!]`)

const (
	idx0 = 0
	last = -1
)

var specs = map[string]*spec{
	"js": {
		sources: regexp.MustCompile(`^(req|request|ctx|ctx\.request|ctx\.req|context\.req|c\.req|event)\.(query|body|params|headers|cookies|url|originalUrl|path|hostname|queryStringParameters|pathParameters|rawPath|nextUrl\.searchParams)(\.|$|\(\))|` +
			`^(req|request|ctx\.request|c\.req)\.(json|text|formData|param|get|header|queries|parseBody)\(\)|` +
			`(^|\.)(searchParams|formData|headersList)\.(get|getAll)\(\)|^(useSearchParams|useParams)\(\)|^(params|searchParams)\.\w+$|^await\.(params|searchParams)`),
		browser: regexp.MustCompile(`^((window|document|self|globalThis)\.)?location\.(search|hash|href)|^document\.(URL|documentURI|referrer|cookie)$|^window\.name$|^(useSearchParams|useParams)\(\)|^(this\.)?\$?route\.(query|params|hash)(\.|$)`),
		entry:   regexp.MustCompile(`^(entry|header|zipEntry|file|item|_entry)\.(path|fileName|filename|entryName|name|linkname|relativePath)$`),
		entryIf: `\.on\(\s*['"]entry['"]|['"](unzip|unzipper|yauzl|adm-zip|tar-stream|tar|tar-fs|jszip|extract-zip|decompress[\w-]*|node-stream-zip|unzip-stream)['"]|\.entryName\b|\.linkname\b`,
		clean:   "Number parseInt parseFloat Boolean Number.parseInt Number.parseFloat BigInt Date Math.floor Math.min Math.max Math.round Math.abs validator.toInt crypto.randomUUID hash bcrypt.hash",
		cleanFor: map[kind]string{
			kXSS | kPath | kSSRF | kRedirect | kCmd: "encodeURIComponent",
			kXSS:                                    "DOMPurify.sanitize sanitizeHtml escapeHtml escapeHTML escape _.escape he.encode he.escape xss validator.escape encodeHTML sanitize sanitizeHTML marked.sanitize",
			kPath:                                   "path.basename basename sanitizeFilename sanitize",
			kSQL:                                    "mysql.escape mysql.escapeId connection.escape pool.escape escapeId format.ident format.literal pgFormat SqlString.escape",
			kCmd:                                    "shellescape shellEscape quote shq",
			kNoSQL:                                  "String JSON.stringify sanitize mongoSanitize",
			kXSS | kNoSQL:                           "encodeURI",
		},
		pass:     "String decodeURIComponent decodeURI atob btoa JSON.parse JSON.stringify path.join path.resolve path.normalize join resolve normalize Object.assign Object.values Object.fromEntries Array.from Array.of util.format format URL Buffer.from structuredClone unescape String.raw qs.parse querystring.parse url.parse Promise.resolve util.inspect $.extend jQuery.extend _.extend _.assign _.defaults _.defaultsDeep _.merge angular.extend extend merge deepmerge assign Prisma.sql template ref shallowRef toRef computed reactive marked marked.parse URLSearchParams Object.entries",
		passMeth: "trim toString toLowerCase toUpperCase replace replaceAll slice substring substr split join concat padStart padEnd normalize get getAll json text parse parseAsync safeParse validate map filter flat flatMap find pop shift at reverse sort then catch valueOf entries values keys trimStart trimEnd repeat href format flatten",
		sinks: []sink{
			{kSQL, "*.query *.execute *.queryObject *.queryArray", []int{0}, "", 'q'},
			{kSQL, "*.$queryRawUnsafe *.$executeRawUnsafe *.whereRaw *.orWhereRaw *.orderByRaw *.havingRaw *.groupByRaw *.joinRaw *.selectRaw *.fromRaw Prisma.raw sql.raw sql.unsafe *.unsafe sequelize.literal Sequelize.literal", []int{0}, "", 0},
			{kSQL, "*.raw *.prepare *.exec *.all *.run", []int{0}, "", 'q'},
			{kSQL, "*.get *.each", []int{0}, `(?i)sqlite`, 't'},
			{kSQL, "*.where *.andWhere *.orWhere *.having *.andHaving *.orHaving *.orderBy *.addOrderBy", []int{0}, `typeorm|createQueryBuilder`, 't'},
			{kCmd, "exec execSync execAsync execPromise", []int{0}, `child_process|shelljs/global`, 0},
			{kCmd, "child_process.exec child_process.execSync cp.exec cp.execSync childProcess.exec childProcess.execSync shell.exec shelljs.exec execa.command execa.commandSync execa.shell execa.shellSync execaCommand execaCommandSync execa.execaCommand execa.execaCommandSync", []int{0}, "", 0},
			{kCmd, "spawn spawnSync execFile execFileSync fork child_process.spawn child_process.spawnSync child_process.execFile child_process.fork cp.spawn cp.spawnSync cp.execFile cp.fork", []int{0}, `child_process`, 0},
			{kCmd, "spawn spawnSync execFile execFileSync child_process.spawn child_process.spawnSync child_process.execFile cp.spawn cp.spawnSync cp.execFile", []int{1}, `child_process`, 's'},
			{kCode, "Function", []int{0, last}, "", 0},
			{kCode, "eval global.eval globalThis.eval window.eval root.eval vm.runInNewContext vm.runInThisContext vm.runInContext vm.compileFunction vm.Script", []int{0}, "", 0},
			{kCode, "setTimeout setInterval window.setTimeout window.setInterval", []int{0}, "", 't'},
			{kCode, "require import", []int{0}, "", 0},
			{kRegexp, "RegExp", []int{0}, "", 0},
			{kXSS, "document.write document.writeln", []int{0}, "", 0},
			{kXSS, "$ jQuery", []int{0}, "", 'b'},
			{kXSS, "*.insertAdjacentHTML", []int{1}, "", 0},
			{kXSS, "*.execCommand", []int{2}, `(?i)insertHTML`, 'i'},
			{kXSS, "$().html $().append $().prepend $().after $().before", []int{0}, "", 0},
			{kXSS, "res.send response.send reply.send", []int{0}, "", 'h'},
			{kXSS, "res.write res.end response.write response.end", []int{0}, "", 'H'},
			{kXSS, "Response NextResponse c.html", []int{0}, `text/html|c\.html`, 'H'},
			{kPath, "fs.readFile fs.readFileSync fs.createReadStream fs.createWriteStream fs.writeFile fs.writeFileSync fs.appendFile fs.appendFileSync fs.unlink fs.unlinkSync fs.rm fs.rmSync fs.rmdir fs.readdir fs.readdirSync fs.open fs.openSync fs.copyFile fs.mkdir fs.mkdirSync fs.outputFile fs.outputFileSync " +
				"fs.promises.readFile fs.promises.writeFile fs.promises.unlink fs.promises.rm fs.promises.readdir fsp.readFile fsp.writeFile fsp.unlink fsp.rm fsp.readdir fsPromises.readFile fsPromises.writeFile fsPromises.unlink Bun.file Deno.readFile Deno.readTextFile", []int{0}, "", 0},
			{kPath, "fs.remove fs.removeSync fs.move fs.moveSync fs.copy fs.copySync fs.cp fs.cpSync fs.emptyDir fs.emptyDirSync fs.ensureDir fs.ensureDirSync fs.ensureFile fs.readJson fs.readJsonSync fs.readJSON fs.writeJson fs.writeJsonSync fs.writeJSON fs.outputJson fs.truncate fs.chmod " +
				"fs.promises.open fs.promises.mkdir fs.promises.rmdir fs.promises.cp fs.promises.copyFile fs.promises.appendFile fs.promises.rename fsp.mkdir fsp.rmdir fsp.copyFile fsp.appendFile fsp.rename fsp.open fsPromises.mkdir fsPromises.copyFile fsPromises.appendFile Deno.writeFile Deno.writeTextFile Deno.remove Deno.open", []int{0}, "", 0},
			{kPath, "readFile readFileSync createReadStream createWriteStream writeFile writeFileSync unlink unlinkSync rm rmSync readdir readdirSync appendFile", []int{0}, `['"](node:)?fs(/promises)?['"]`, 0},
			{kPath, "fs.link fs.symlink fs.linkSync fs.symlinkSync fs.rename fs.renameSync", []int{0, 1}, "", 0},
			{kPath, "fs.stat fs.statSync fs.lstat fs.lstatSync fs.exists fs.existsSync fs.access fs.accessSync fs.realpath fs.realpathSync fs.promises.stat fs.promises.access", []int{0}, "", 'l'},
			{kPath, "fstream.Writer", []int{0}, "", 'o'},
			{kPath, "res.render response.render", []int{0}, "", 0},
			{kTmpl, "res.render response.render", []int{1}, "", 'v'},
			{kPath, "res.sendFile res.download response.sendFile reply.sendFile", []int{0}, "", 'r'},
			{kSSRF, "fetch axios got ky needle nodeFetch axios.get axios.post axios.put axios.patch axios.delete axios.head axios.request got.get got.post http.get http.request https.get https.request superagent.get superagent.post undici.request undici.fetch request.get request.post needle.get needle.post needle.request axios.create ky.get ky.post ky.put ky.patch ky.delete", []int{0}, "", 0},
			{kSSRF, "*.goto", []int{0}, `puppeteer|playwright`, 0},
			{kSSRF, "net.connect net.createConnection tls.connect", []int{1}, "", 0},
			{kRedirect, "res.redirect response.redirect reply.redirect ctx.redirect NextResponse.redirect Response.redirect c.redirect location.assign location.replace window.location.assign window.location.replace window.open", []int{0, last}, "", 0},
			{kRedirect, "redirect permanentRedirect", []int{0}, `next/navigation|@remix-run|react-router|sveltejs`, 0},
			{kTmpl, "ejs.render pug.render pug.compile Handlebars.compile handlebars.compile nunjucks.renderString _.template Mustache.render mustache.render doT.template", []int{0}, "", 0},
			{kWhole, "*.create *.insertOne *.insertMany *.bulkCreate", []int{0}, "", 'W'},
			{kWhole, "*.updateOne *.updateMany *.replaceOne *.findByIdAndUpdate *.findOneAndUpdate *.findOneAndReplace", []int{1}, "", 'W'},
			{kWhole, "*.create *.createMany *.update *.updateMany *.upsert", []int{0}, `[pP]risma`, 'P'},
			{kWhole, "*.values *.set", []int{0}, `drizzle`, 0},
			{kWhole, "Object.assign", []int{1}, `\.save\(\)`, 0},
			{kNoSQL, "*.aggregate", []int{0}, "", 'm'},
			{kNoSQL, "*.find *.findOne *.findOneAndUpdate *.findOneAndDelete *.findOneAndReplace *.updateOne *.updateMany *.deleteOne *.deleteMany *.countDocuments *.replaceOne", []int{0}, "", 'm'},
		},
		assign: map[string]kind{"innerHTML": kXSS, "outerHTML": kXSS, "srcdoc": kXSS, "location": kRedirect, "location.href": kRedirect},
	},
	"python": {
		sources: regexp.MustCompile(`^(self\.)?(flask\.)?request\.(args|form|json|values|data|headers|cookies|files|view_args|query_string|path|url|full_path|GET|POST|COOKIES|META|body|query_params|path_params|query|match_info|rel_url)(\.|$|\(\))|^(self\.)?(flask\.)?request\.(get_json|get_data|json|body|form|post|text)\(\)|^self\.get_(query_|body_)?arguments?\(\)|^self\.kwargs(\.|$)`),
		entry:   regexp.MustCompile(`^(member|info|zinfo|zip_info|tarinfo|entry|m|zi|ti)\.(name|filename|linkname)$`),
		entryIf: `\b(zipfile|tarfile)\b`,
		clean:   "int float bool len uuid.UUID UUID Decimal ord datetime.strptime date.fromisoformat datetime.fromisoformat hash isinstance generate_password_hash",
		cleanFor: map[kind]string{
			kCmd:                             "shlex.quote quote pipes.quote",
			kXSS:                             "escape html.escape bleach.clean conditional_escape markupsafe.escape nh3.clean cgi.escape jsonify json.dumps",
			kPath:                            "secure_filename os.path.basename basename get_valid_filename",
			kSSRF | kRedirect | kPath | kXSS: "urllib.parse.quote urllib.parse.quote_plus quote_plus urlencode urllib.parse.urlencode",
			kRedirect:                        "url_for reverse",
			kCode:                            "ast.literal_eval",
		},
		pass:     "str repr bytes list dict tuple set sorted reversed json.loads json.dumps os.path.join os.path.normpath os.path.abspath os.path.realpath Path pathlib.Path PurePath urllib.parse.unquote unquote urljoin urllib.parse.urljoin base64.b64decode next iter zip enumerate format max min unquote_plus textwrap.dedent join text sa.text sqlalchemy.text",
		passMeth: "strip lstrip rstrip lower upper title replace format split rsplit splitlines join encode decode get getlist getall pop items values keys copy casefold capitalize center ljust rjust zfill partition rpartition read to_dict dict model_dump resolve joinpath absolute format_map removeprefix removesuffix expandtabs first",
		sinks: []sink{
			{kSQL, "*.execute *.executemany *.executescript *.fetch *.fetchrow *.fetchval *.fetch_all *.fetch_one *.read_sql", []int{0}, "", 'q'},
			{kSQL, "*.raw *.extra RawSQL", []int{0}, "", 'q'},
			{kSQL, "*.extra", []int{0, 1, 2}, `objects\.`, 0},
			{kSQL, "*.execute_sql *.mogrify", []int{0}, "", 0},
			{kSQL, "text sa.text sqlalchemy.text", []int{0}, `\bsa\.text|sqlalchemy\.text|(?s)from sqlalchemy[\w.]* import (\([^)]*|[^\n(]*)\btext\b`, 0},
			{kCmd, "os.system os.popen subprocess.getoutput subprocess.getstatusoutput commands.getoutput asyncio.create_subprocess_shell", []int{0}, "", 0},
			{kCmd, "subprocess.run subprocess.call subprocess.check_call subprocess.check_output subprocess.Popen Popen run check_output check_call", []int{0}, `subprocess`, 's'},
			{kCode, "eval exec compile __import__ importlib.import_module", []int{0}, "", 0},
			{kCmd, "*.exec_command", []int{0}, `paramiko|asyncssh`, 0},
			{kNoSQL, "*.find_one *.find *.find_one_and_update *.find_one_and_delete *.update_one *.update_many *.delete_one *.delete_many *.count_documents *.aggregate", []int{0}, `(?i)pymongo|mongo|motor`, 'O'},
			{kXSS, "Markup mark_safe markupsafe.Markup format_html SafeString", []int{0}, "", 0},
			{kXSS, "HttpResponse HTMLResponse make_response Response", []int{0}, "", 'h'},
			{kRegexp, "re.compile re.match re.search re.fullmatch re.findall re.finditer re.sub re.subn re.split", []int{0}, "", 0},
			{kPath, "*.save", []int{0}, `request\.files|UploadFile`, 0},
			{kSSRF, "session.get session.post session.put session.delete session.head session.patch s.get s.post sess.get client.get client.post client.put client.delete client.patch self.session.get self.session.post self.client.get self.client.post", []int{0}, `requests\.Session\(|httpx\.(Async)?Client\(|aiohttp\.ClientSession\(`, 0},
			{kSSRF, "session.request client.request self.session.request", []int{1}, `requests\.Session\(|httpx\.(Async)?Client\(|aiohttp\.ClientSession\(`, 0},
			{kPath, "open io.open send_file FileResponse os.remove os.unlink os.rmdir os.listdir shutil.rmtree shutil.copy shutil.copyfile shutil.move codecs.open aiofiles.open os.makedirs os.mkdir os.walk os.scandir glob.glob glob.iglob zipfile.ZipFile tarfile.open shutil.copytree shutil.copy2 Image.open pd.read_csv", []int{0}, "", 0},
			{kPath, "os.rename os.replace os.symlink os.link", []int{0, 1}, "", 0},
			{kSSRF, "*.goto", []int{0}, `playwright|pyppeteer`, 0},
			{kSSRF, "http.request pool.request", []int{1}, `urllib3`, 0},
			{kSSRF, "requests.get requests.post requests.put requests.patch requests.delete requests.head httpx.get httpx.post httpx.put httpx.delete httpx.stream urllib.request.urlopen urlopen urllib.request.Request urllib.request.urlretrieve", []int{0}, "", 0},
			{kSSRF, "requests.request httpx.request", []int{1}, "", 0},
			{kRedirect, "redirect flask.redirect RedirectResponse HttpResponseRedirect HttpResponsePermanentRedirect", []int{0}, "", 0},
			{kTmpl, "render_template_string flask.render_template_string", []int{0}, "", 0},
			{kTmpl, "Template jinja2.Template *.from_string", []int{0}, `jinja2|\bmako\b`, 0},
		},
		assign: map[string]kind{"Location": kRedirect, "location": kRedirect, "Access-Control-Allow-Origin": kOrigin},
	},
	"go": {
		sources: regexp.MustCompile(`^(r|req|request|c\.Request|ctx\.Request|c\.Request\(\))\.(URL\.Query\(\)|URL\.Path|URL\.RawQuery|URL\.RawPath|URL\.String\(\)|RequestURI|FormValue\(\)|PostFormValue\(\)|Form|PostForm|MultipartForm|Header\.Get\(\)|Header|PathValue\(\)|Cookie\(\)|Body|Referer\(\)|UserAgent\(\)|Host)(\.|$)|` +
			`^(c|ctx)\.(Param|Query|PostForm|DefaultQuery|DefaultPostForm|GetHeader|FormValue|QueryParam|Params|GetRawData|QueryArray|PostFormArray|Cookies|FormFile|BodyRaw|QueryParams)\(\)|^mux\.Vars\(\)|^chi\.URLParam\(\)|^(ps|params)\.ByName\(\)`),
		entry:   regexp.MustCompile(`^(f|file|header|hdr|h|zf|zipFile|entry|th)\.(Name|Linkname)$`),
		entryIf: `"archive/(zip|tar)"`,
		clean:   "len strconv.Atoi strconv.ParseInt strconv.ParseUint strconv.ParseFloat strconv.ParseBool uuid.Parse uuid.MustParse int int64 int32 uint uint64 float64 bool time.Parse time.ParseDuration",
		cleanFor: map[kind]string{
			kSSRF | kPath | kRedirect | kXSS: "url.QueryEscape url.PathEscape",
			kXSS:                             "html.EscapeString template.HTMLEscapeString template.HTMLEscaper template.JSEscapeString template.URLQueryEscaper",
			kPath:                            "filepath.Base path.Base",
			kSQL:                             "pq.QuoteIdentifier pq.QuoteLiteral strconv.Quote",
			kCmd:                             "shellescape.Quote",
		},
		pass:     "string byte rune fmt.Sprintf fmt.Sprint fmt.Sprintln fmt.Errorf filepath.Join path.Join filepath.Clean path.Clean filepath.Abs append io.ReadAll ioutil.ReadAll url.Parse url.QueryUnescape url.PathUnescape strings.NewReader bytes.NewReader bytes.NewBufferString bytes.NewBuffer strings.TrimSpace strings.Trim strings.TrimPrefix strings.TrimSuffix strings.TrimLeft strings.TrimRight strings.ToLower strings.ToUpper strings.Replace strings.ReplaceAll strings.Split strings.SplitN strings.Fields strings.Join strings.Title strings.Repeat bufio.NewReader bufio.NewScanner json.NewDecoder strings.Cut cases.Title",
		passMeth: "Get String Values Bytes Text Path Query Param Clone Encode ReadString Host Hostname",
		sinks: []sink{
			{kSQL, "*.Query *.QueryRow *.Exec *.Prepare *.Queryx *.QueryRowx *.MustExec", []int{0}, "", 'q'},
			{kSQL, "*.QueryContext *.QueryRowContext *.ExecContext *.PrepareContext *.Get *.Select", []int{1}, "", 'q'},
			{kSQL, "*.Query *.QueryRow *.Exec", []int{1}, "", 'c'}, // pgx: the context comes first
			{kSQL, "*.SelectContext *.GetContext", []int{2}, "", 'q'},
			{kSQL, "*.NewRaw *.NamedExec *.NamedQuery", []int{0}, "", 'q'},
			{kSQL, "*.NamedExecContext *.NamedQueryContext", []int{1}, "", 'q'},
			{kSQL, "*.Raw *.Where *.Order *.Having", []int{0}, `gorm|sqlx|bun|ent`, 'q'},
			{kSQL, "*.Where *.Having *.OrderBy *.GroupBy *.Join *.LeftJoin", []int{0}, `squirrel`, 0},
			{kSQL, "db.Raw db.Where db.Order db.Having db.Joins db.Group DB.Raw DB.Where DB.Order DB.Having DB.Joins DB.Group tx.Raw tx.Where tx.Order tx.Having *.db.Raw *.db.Where *.db.Order *.db.Having *.db.Joins *.db.Group *.DB.Raw *.DB.Where *.DB.Order *.DB.Having *.DB.Joins *.DB.Group", []int{0}, "", 'q'},
			{kCmd, "exec.Command os.StartProcess syscall.Exec plugin.Open", []int{0}, "", 0},
			{kCmd, "exec.CommandContext", []int{1}, "", 0},
			{kCmd, "exec.Command exec.CommandContext", []int{2, 3}, "", 's'},
			{kXSS, "template.HTML template.JS template.HTMLAttr template.URL", []int{0}, "", 0},
			{kXSS, "fmt.Fprintf fmt.Fprint fmt.Fprintln io.WriteString", []int{0, 1, 2, 3, 4}, "", 'w'},
			{kXSS, "w.Write rw.Write c.Writer.Write", []int{0}, "", 'h'},
			{kXSS, "c.HTML c.HTMLString", []int{1}, "", 'h'},
			{kPath, "os.Open os.ReadFile os.Create os.OpenFile os.Remove os.RemoveAll os.WriteFile os.ReadDir ioutil.ReadFile ioutil.WriteFile ioutil.ReadDir c.File c.SendFile os.Mkdir os.MkdirAll os.DirFS os.Truncate filepath.Glob filepath.Walk filepath.WalkDir", []int{0}, "", 0},
			{kPath, "os.Rename os.Symlink os.Link", []int{0, 1}, "", 0},
			{kPath, "http.ServeFile", []int{2}, "", 0},
			{kSSRF, "http.Get http.Post http.Head http.PostForm *.client.Get client.Get httpClient.Get", []int{0}, "", 0},
			{kSSRF, "c.Get c.Post c.Head hc.Get hc.Post cli.Get http.DefaultClient.Get http.DefaultClient.Post client.Post client.Head httpClient.Post httpClient.Head *.httpClient.Get *.http.Get", []int{0}, `http\.(Default)?Client\b`, 0},
			{kSSRF, "http.NewRequest net.Dial net.DialTimeout tls.Dial", []int{1}, "", 0},
			{kSSRF, "*.R().Get *.R().Post *.R().Put *.R().Patch *.R().Delete *.R().Head", []int{0}, `resty`, 0},
			{kSSRF, "http.NewRequestWithContext", []int{2}, "", 0},
			{kRedirect, "http.Redirect", []int{2}, "", 0},
			{kRedirect, "c.Redirect ctx.Redirect", []int{1}, "", 0},
			{kTmpl, "template.New().Parse template.Must().Parse", []int{0}, "", 0},
		},
	},
}

func init() {
	for _, s := range specs {
		s.sets, s.passSet, s.methSet, s.sinkIndex = map[string]kind{}, map[string]bool{}, map[string]bool{}, map[string][]int{}
		for _, n := range strings.Fields(s.clean) {
			s.sets[n] = kAll
		}
		for k, ns := range s.cleanFor {
			for _, n := range strings.Fields(ns) {
				s.sets[n] |= k
			}
		}
		for _, n := range strings.Fields(s.pass) {
			s.passSet[n] = true
		}
		for _, n := range strings.Fields(s.passMeth) {
			s.methSet[n] = true
		}
		for i, k := range s.sinks {
			for _, n := range strings.Fields(k.names) {
				s.sinkIndex[n] = append(s.sinkIndex[n], i)
			}
		}
	}
}
