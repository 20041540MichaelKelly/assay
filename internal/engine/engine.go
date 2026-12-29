// Package engine puts the parts together: it works out what is new in a push,
// runs the scanners over it, and grades the result.
package engine

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
	"github.com/20041540MichaelKelly/assay/internal/grade"
	"github.com/20041540MichaelKelly/assay/internal/lex"
	"github.com/20041540MichaelKelly/assay/internal/redos"
	"github.com/20041540MichaelKelly/assay/internal/rules"
	"github.com/20041540MichaelKelly/assay/internal/secrets"
	"github.com/20041540MichaelKelly/assay/internal/suppress"
	"github.com/20041540MichaelKelly/assay/internal/taint"
)

const (
	Version      = "0.1.0"
	ConfigFile   = ".assay.json"
	BaselineFile = ".assay-baseline.json"
	maxCommits   = 1000
)

type changed struct {
	change   gitx.Change
	old, new finding.File
	big      bool
}

// Languages that hold code but have no rules yet. Only secrets are looked for in them.
var otherCode = map[string]bool{".java": true, ".kt": true, ".rb": true, ".php": true, ".cs": true, ".rs": true, ".swift": true, ".c": true, ".cc": true, ".cpp": true, ".h": true, ".hpp": true,
	".scala": true, ".ex": true, ".exs": true, ".dart": true, ".lua": true, ".pl": true, ".m": true, ".groovy": true, ".tf": true, ".ps1": true}

func graded(lang string) bool { return lang != "" && lang != "json" && lang != "html" && lang != "env" }

type scanned struct {
	fs   []finding.Finding
	note string
}

// guarded runs one scanner. A crash must not look like a clean file, so it is noted.
func guarded(f finding.File, scan func(finding.File) []finding.Finding) (out scanned) {
	defer func() {
		if recover() != nil {
			out = scanned{note: "could not be read all the way through"}
		}
	}()
	return scanned{fs: scan(f)}
}

// code returns the part of a file that is program text. For a Vue, Svelte or
// Astro component that is its script, with the rest blanked out.
func code(f finding.File) finding.File {
	if f.Lang == "sfc" {
		f.Content, _ = lex.Component(f.Path, f.Content)
		f.Lang = "js"
	}
	return f
}

// scan runs every scanner over one file. Values are followed into other files of p.
func scan(f finding.File, p *taint.Project) scanned {
	if len(f.Content) == 0 || f.IsBinary() {
		return scanned{}
	}
	var out scanned
	js := code(f)
	type step struct {
		f    finding.File
		scan func(finding.File) []finding.Finding
	}
	steps := []step{{f, findSecrets}, {js, rules.New().Scan}, {js, redos.Scan}, {f, p.OpenRoutes}}
	bundle := isBundle(f)
	if bundle {
		steps = steps[:1]
		out.note = "compiled bundle; checked for secrets only"
	}
	for _, s := range steps {
		x := guarded(s.f, s.scan)
		out.fs = append(out.fs, x.fs...)
		if x.note != "" {
			out.note = x.note
		}
	}
	if !bundle {
		t, note := p.Scan(f)
		out.fs = append(out.fs, t...)
		if note != "" {
			out.note = note
		}
	}
	out.fs = onePattern(out.fs)
	// Given here, where every copy of a line is seen, so that a second copy of
	// an accepted line does not pass for the first.
	defer func() { finding.SetFingerprints(out.fs) }()
	lines := f.Lines()
	for i := range out.fs {
		if x := &out.fs[i]; (x.RuleID[0] == 'R' || x.RuleID[0] == 'T' || x.RuleID[0] == 'L') && x.Severity > finding.Low && finding.IsTest(f.Path) {
			x.Severity = finding.Low
			x.Message += " It counts as low because this is test or example code."
		}
		if x := &out.fs[i]; f.Lang == "sfc" && x.RuleID[0] == 'R' && x.Line >= 1 && x.Line <= len(lines) {
			x.Snippet = clip(strings.TrimSpace(lines[x.Line-1]), 200)
		}
		if x := &out.fs[i]; strings.HasPrefix(x.RuleID, "S") && x.Line >= 1 && x.Line <= len(lines) {
			x.Raw = lines[x.Line-1]
		}
	}
	return out
}

// onePattern drops the finding about a pattern that can hang when there is one
// that shows how text gets to it.
func onePattern(fs []finding.Finding) []finding.Finding {
	used := map[int]bool{}
	for _, f := range fs {
		if f.RuleID != "T210" && f.RuleID != "L210" {
			continue
		}
		used[f.Line] = true
		for _, s := range f.Trace {
			if s.Path == "" && s.Note == taint.PatternHere {
				used[s.Line] = true
			}
		}
	}
	if len(used) == 0 {
		return fs
	}
	out := fs[:0]
	for _, f := range fs {
		if f.RuleID != "R119" || !used[f.Line] {
			out = append(out, f)
		}
	}
	return out
}

var (
	reBuilt = regexp.MustCompile(`(?:^|/)(?:_app/immutable|\.next/static|\.svelte-kit/output|dist/assets|build/static/js)/`)
	reOut   = regexp.MustCompile(`(?:^|/)(?:build|dist|out|vendor|public|static|assets)/|\.min\.[cm]?js$|[.-][0-9a-fA-F]{8,}\.[cm]?js$`)
)

// isBundle says whether a file is the output of a bundler. Its names are gone
// and its lines run on for pages, so the rules see patterns that are not there.
// It is listed as not fully checked, and that keeps the grade at B.
func isBundle(f finding.File) bool {
	if f.Lang != "js" {
		return false
	}
	if reBuilt.MatchString(f.Path) {
		return true
	}
	if !reOut.MatchString(f.Path) || len(f.Content) < 1000 {
		return false
	}
	long := 0
	for _, l := range f.Lines() {
		if len(l) > 500 {
			long += len(l)
		}
	}
	return long > len(f.Content)/2
}

// findSecrets leaves out guesses from a variable's name in a bundle, where
// names mean nothing. Keys with a known form are still found.
func findSecrets(f finding.File) []finding.Finding {
	fs := secrets.New().Scan(f)
	if !isBundle(f) {
		return fs
	}
	out := fs[:0]
	for _, x := range fs {
		if x.RuleID != "S100" {
			out = append(out, x)
		}
	}
	return out
}

var reShebang = regexp.MustCompile(`^#!\s*\S*/(?:env\s+(?:-\S+\s+)*)?(python|node|deno|bun|bash|sh|zsh|dash|ksh)`)

// file names the language, from the first line when the name has no ending.
func file(p string, b []byte) finding.File {
	b = utf8Text(b)
	f := finding.File{Path: p, Lang: finding.LangOf(p), Content: b}
	if f.Lang == "" && path.Ext(p) == "" {
		if m := reShebang.FindSubmatch(b[:min(len(b), 200)]); m != nil {
			switch string(m[1]) {
			case "python":
				f.Lang = "python"
			case "node", "deno", "bun":
				f.Lang = "js"
			default:
				f.Lang = "shell"
			}
		}
	}
	return f
}

func isUTF16(b []byte) bool {
	return len(b) >= 2 && len(b)%2 == 0 && (b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff)
}

// utf8Text converts UTF-16 with a byte order mark, which would look binary.
func utf8Text(b []byte) []byte {
	if !isUTF16(b) {
		return b
	}
	var order binary.ByteOrder = binary.LittleEndian
	if b[0] == 0xfe {
		order = binary.BigEndian
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 2; i < len(b); i += 2 {
		u = append(u, order.Uint16(b[i:]))
	}
	return []byte(string(utf16.Decode(u)))
}

func scanAll(files []finding.File, in func(i int) *taint.Project) []scanned {
	out := make([]scanned, len(files))
	var wg sync.WaitGroup
	next := make(chan int)
	for range max(runtime.GOMAXPROCS(0), 1) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				out[i] = scan(files[i], in(i))
			}
		}()
	}
	for i := range files {
		next <- i
	}
	close(next)
	wg.Wait()
	return out
}

// Push describes what to grade.
type Push struct {
	Base   string // commit before the push; "" for a new branch
	Head   string
	Remote string // "" means origin
	Main   string // the main branch's name; "" to work it out
	ToMain bool   // the push goes to the main branch itself
	Exact  bool   // compare with Base and nothing else, even if the commits are on main already
	Pass   string // a pass mark from the command line; it can only raise the bar
	Now    time.Time
}

// GradePush grades what a push adds to the remote.
func GradePush(repo gitx.Repo, p Push) (finding.Result, error) {
	res := finding.Result{Tool: "assay", Version: Version, Findings: []finding.Finding{}, Ignored: []finding.Ignored{}, Skipped: []finding.Skipped{}, Notes: []string{}}
	head, err := repo.Commit(p.Head)
	if err != nil {
		return res, err
	}
	old, _ := repo.Commit(p.Base) // "" on a new branch, or when it is missing here
	main := repo.AnyTip(p.Remote, p.Main)
	lost := old == "" && strings.Trim(p.Base, "0") != "" // there was one, but a force push or a shallow clone lost it
	if lost && p.ToMain && main != "" && main != head {
		old = main // the last state of main known here
	}

	// Settings come from the main branch, not from the push, so a push cannot
	// lower its own bar, not even in two steps on a side branch.
	trust := main
	if p.ToMain {
		trust = old
	}
	if trust == "" && old != "" && main == "" {
		trust = old
	}

	// What the push is compared with: what was there before, unless the branch
	// was rewritten or the main branch was merged in. Then it is the point where
	// the branch left main, so nobody is blamed for other people's commits.
	base, whole := gitx.EmptyTree, false
	switch {
	case p.Exact && p.Base == gitx.EmptyTree: // everything there is
	case old != "" && (p.ToMain || p.Exact): // even after a force push: what main had and lost matters
		base = old
	case old != "" && repo.IsAncestor(old, head) && (main == "" || !mergedMain(repo, main, old, head)):
		base = old
	case !p.ToMain && main != "" && repo.MergeBase(main, head) != "":
		base, whole = repo.MergeBase(main, head), true
	case old != "" && repo.MergeBase(old, head) != "":
		base = repo.MergeBase(old, head)
	}
	res.Scope = "push " + short(base) + ".." + short(head)
	if whole {
		res.Scope = "branch since " + short(base) + ".." + short(head)
	}
	if base == gitx.EmptyTree {
		res.Scope = "first push, up to " + short(head)
		if lost {
			res.Scope = "everything up to " + short(head)
		}
	}

	cfg, bl, notes, err := settings(repo, trust, head, p.Pass, lost)
	if err != nil {
		return res, err
	}
	res.Notes = append(res.Notes, notes...)

	diff, err := repo.Diff(base, head)
	if err != nil {
		return res, err
	}
	blobs, err := repo.OpenBlobs()
	if err != nil {
		return res, err
	}
	defer blobs.Close()

	var files []changed
	binaries, excluded := 0, 0
	for _, c := range diff {
		x := changed{change: c}
		// what was left out by the settings was never graded, so it counts as new when it moves
		if c.OldBlob != "" && c.Status != 'A' && c.Status != 'C' && (c.NewBlob == "" || !cfg.Excluded(c.Old)) {
			b, _, err := blobs.Read(c.OldBlob)
			if err != nil {
				return res, err
			}
			x.old = file(c.Old, b)
		}
		if c.NewBlob != "" {
			if cfg.Excluded(c.New) {
				excluded++
				continue
			}
			b, big, err := blobs.Read(c.NewBlob)
			if err != nil {
				return res, err
			}
			x.new, x.big = file(c.New, b), big
			if big {
				x.new.Content = []byte{}
			}
		}
		files = append(files, x)
	}
	if excluded > 0 {
		res.Notes = append(res.Notes, count(excluded, "file")+" left out by the settings.")
	}

	// Scan both sides. A finding is new when it was not in the old version, which
	// also catches a problem caused by a deleted line.
	in := make([]finding.File, 0, 2*len(files))
	for _, f := range files {
		in = append(in, f.old, f.new)
	}
	var lock sync.Mutex
	more, err := repo.OpenBlobs() // its own reader, since many files are followed at once
	if err != nil {
		return res, err
	}
	defer more.Close()
	was, err := commitTree(repo, more, &lock, base)
	if err != nil {
		return res, err
	}
	is, err := commitTree(repo, more, &lock, head)
	if err != nil {
		return res, err
	}
	before, after := was.project(), is.project()
	all := scanAll(in, func(i int) *taint.Project {
		if i%2 == 0 {
			return before
		}
		return after
	})
	gradedN, unchecked := 0, 0
	gone := pool{}
	var fresh, away []finding.Finding
	for i, f := range files {
		was, now := all[2*i], all[2*i+1]
		have := pool{}
		for _, x := range was.fs {
			have.add(x)
		}
		var open map[string]bool // routes that made no check before this push either
		for _, x := range now.fs {
			if x.RuleID == "G308" && len(f.old.Content) > 0 {
				if open == nil {
					open = before.Unchecked(f.old)
				}
				if open[strings.TrimSpace(x.Snippet)] {
					continue
				}
			}
			if !have.take(x) {
				fresh = append(fresh, x)
			} else if f.change.Old != "" && f.change.Old != x.Path { // the file has a new name
				o := x
				o.Path = f.change.Old
				res.Edited = append(res.Edited, finding.Edited{Was: o, Now: x})
			}
		}
		for k, l := range have {
			gone[k] = append(gone[k], l...)
		}
		if len(have) > 0 {
			is := pool{}
			for _, x := range now.fs {
				is.add(x)
			}
			for _, x := range was.fs {
				if !is.take(x) && !finding.IsTest(x.Path) {
					away = append(away, x)
				}
			}
		}
		if f.change.NewBlob == "" {
			if f.change.NewMode == "120000" || f.change.NewMode == "160000" {
				res.Skipped = append(res.Skipped, finding.Skipped{Path: f.change.New, Reason: "a link, not a file"})
			}
			continue
		}
		if f.new.IsBinary() {
			binaries++
			if graded(f.new.Lang) {
				unchecked++
				gradedN++
				res.Skipped = append(res.Skipped, finding.Skipped{Path: f.new.Path, Reason: "looks binary"})
			}
			continue
		}
		res.Files++
		res.Lines += len(f.change.Added)
		if graded(f.new.Lang) {
			gradedN++
		}
		switch {
		case f.big:
			res.Skipped = append(res.Skipped, finding.Skipped{Path: f.new.Path, Reason: fmt.Sprintf("over %d MB", gitx.MaxBlob>>20)})
			if graded(f.new.Lang) {
				unchecked++
			}
		case now.note != "":
			res.Skipped = append(res.Skipped, finding.Skipped{Path: f.new.Path, Reason: now.note + "; the other checks ran"})
			unchecked++
		case otherCode[strings.ToLower(path.Ext(f.new.Path))]:
			res.Skipped = append(res.Skipped, finding.Skipped{Path: f.new.Path, Reason: "no rules for this language yet; checked for secrets only"})
		}
	}
	if binaries > 0 {
		res.Notes = append(res.Notes, count(binaries, "binary file")+" not checked.")
	}
	var found []finding.Finding
	moved := pool{}
	var shifted []finding.Finding
	for _, x := range fresh { // the same line taken out of another file has only moved
		if !gone.take(x) {
			found = append(found, x)
		} else {
			moved.add(x)
			shifted = append(shifted, x)
		}
	}
	for _, x := range away {
		if !moved.take(x) {
			res.Fixed = append(res.Fixed, x)
			continue
		}
		for i, y := range shifted {
			if key(x) == key(y) {
				res.Edited = append(res.Edited, finding.Edited{Was: x, Now: y})
				shifted = append(shifted[:i:i], shifted[i+1:]...)
				break
			}
		}
	}
	found = append(found, removed(files, before, is.file)...)

	// Unchanged files that call changed code: a push can make them dangerous.
	users, cut := callers(repo, head, before, after, is, files)
	if cut {
		res.Notes = append(res.Notes, fmt.Sprintf("Only the first %d files that use the changed code were checked again.", maxCallers))
	}
	var twice []finding.File
	for _, p := range users {
		if f, ok := is.file(p); ok && !cfg.Excluded(p) {
			twice = append(twice, f, f)
		}
	}
	again := scanAll(twice, func(i int) *taint.Project {
		if i%2 == 0 {
			return before
		}
		return after
	})
	var called []finding.File
	for i := 0; i < len(again); i += 2 {
		have := pool{}
		for _, x := range again[i].fs {
			have.add(x)
		}
		for _, x := range again[i+1].fs {
			if have.take(x) {
				continue
			}
			x.Message += " This file did not change; code that it calls did."
			found = append(found, x)
		}
		is := pool{}
		for _, x := range again[i+1].fs {
			is.add(x)
		}
		for _, x := range again[i].fs {
			if !is.take(x) && !finding.IsTest(x.Path) {
				res.Fixed = append(res.Fixed, x)
			}
		}
		called = append(called, twice[i])
	}

	fixed, edited := really(res.Fixed, found)
	res.Fixed, res.Edited = fixed, append(res.Edited, edited...)

	hist, n, missed, err := history(repo, blobs, head, base, old, main, p.ToMain || p.Exact, cfg, all, files)
	if err != nil {
		return res, err
	}
	found = append(found, hist...)
	res.Notes = append(res.Notes, n...)
	if missed && gradedN > 0 {
		unchecked++
	}

	var comments []suppress.Comment
	for _, f := range files {
		comments = append(comments, suppress.Parse(code(f.new))...)
	}
	for _, f := range called { // only those that count; the others are not this push's business
		for _, c := range suppress.Parse(code(f)) {
			for _, x := range found {
				if x.Path == f.Path && x.Line == c.Target {
					comments = append(comments, c)
					break
				}
			}
		}
	}
	trusted := map[string]bool{}
	text := map[string]finding.File{}
	for _, f := range called {
		text[f.Path] = f
	}
	for _, f := range files {
		text[f.new.Path] = f.new
		p := f.change.Old
		if !hasIgnore(f.new.Content) {
			continue
		}
		if b, ok := repo.Show(trust, p); ok {
			was := file(p, b)
			for _, c := range suppress.Parse(code(was)) {
				was.Path = f.new.Path
				trusted[commentKey(was, c)] = true
			}
		}
	}
	for _, f := range called {
		for _, c := range suppress.Parse(code(f)) {
			trusted[commentKey(f, c)] = true
		}
	}
	finish(&res, found, comments, func(ig finding.Ignored) bool { return trusted[ignoreKey(ig, comments, text)] }, cfg, bl, p.Now, grade.Input{Graded: gradedN, Unchecked: unchecked})
	return res, nil
}

// really drops the problems that are not gone but only look different now: the
// line was edited, and it is reported again.
func really(fixed, found []finding.Finding) (out []finding.Finding, edited []finding.Edited) {
	again := map[string][]finding.Finding{}
	for _, x := range found {
		k := x.RuleID + "\x00" + x.Path
		again[k] = append(again[k], x)
	}
	for _, x := range fixed {
		k := x.RuleID + "\x00" + x.Path
		if l := again[k]; len(l) > 0 {
			edited = append(edited, finding.Edited{Was: x, Now: l[0]})
			again[k] = l[1:]
			continue
		}
		out = append(out, x)
	}
	finding.Sort(out)
	return out, edited
}

func hasIgnore(b []byte) bool { return bytes.Contains(b, []byte("assay:ignore")) }

// commentKey ties an ignore comment to the line it was accepted for, so that a
// copy of the comment does not silence something else.
func commentKey(f finding.File, c suppress.Comment) string {
	line := ""
	if l := f.Lines(); c.Target >= 1 && c.Target <= len(l) {
		line = strings.Join(strings.Fields(l[c.Target-1]), " ")
	}
	return f.Path + "\x00" + strings.Join(c.Rules, ",") + "\x00" + c.Reason + "\x00" + line
}

// mergedMain says whether commits from the main branch came in between old and head.
func mergedMain(repo gitx.Repo, main, old, head string) bool {
	mb := repo.MergeBase(main, head)
	return mb != "" && !repo.IsAncestor(mb, old)
}

// history looks for secrets in every commit of the push. One that is added and
// then deleted is still in the history, and still has to be revoked.
func history(repo gitx.Repo, blobs *gitx.Blobs, head, base, old, main string, toMain bool, cfg suppress.Config, final []scanned, files []changed) (out []finding.Finding, notes []string, missed bool, err error) {
	var not []string
	for _, c := range []string{old, main} {
		// on a push to main in CI, origin/main already is the push itself
		if c != "" && !(toMain && c == main && (old != "" || c == head)) {
			not = append(not, c)
		}
	}
	if len(not) == 0 && base != gitx.EmptyTree {
		not = append(not, base)
	}
	commits, more, err := repo.Commits(head, not, maxCommits)
	if err != nil {
		return nil, nil, false, err
	}
	if more {
		missed = true
		notes = append(notes, fmt.Sprintf("Only the newest %d commits were searched for deleted secrets.", maxCommits))
	}
	seen := map[string]bool{}
	for i := range files { // in the final state already: reported there, or there before the push
		for _, s := range []scanned{final[2*i], final[2*i+1]} {
			for _, x := range s.fs {
				seen[key(x)] = true
			}
		}
	}
	big := 0
	done := map[string]bool{}
	for _, c := range commits {
		ch, err := repo.CommitDiff(c)
		if err != nil {
			return nil, nil, false, err
		}
		for _, f := range ch {
			if f.NewBlob == "" || f.NewBlob == f.OldBlob || done[f.New+f.NewBlob] || cfg.Excluded(f.New) {
				continue
			}
			done[f.New+f.NewBlob] = true
			b, large, err := blobs.Read(f.NewBlob)
			if err != nil {
				return nil, nil, false, err
			}
			if large {
				big++
				continue
			}
			wide := isUTF16(b) // git shows no lines for these, so every line counts
			if len(f.Added) == 0 && !wide {
				continue
			}
			src := file(f.New, b)
			lines := src.Lines()
			for _, x := range findSecrets(src) {
				if !wide && !f.Added[x.Line] {
					continue
				}
				x.Raw = lines[x.Line-1]
				if seen[key(x)] {
					continue
				}
				seen[key(x)] = true
				x.Commit = c
				x.Message += " It was deleted again later in this push, but it is still in the history."
				out = append(out, x)
			}
		}
	}
	if big > 0 {
		missed = true
		notes = append(notes, count(big, "large file")+" in the history not searched for secrets.")
	}
	return out, notes, missed, nil
}

// pool holds findings of the old version, to tell new ones from old. A finding
// that has become worse is new: the same line counts for more once it moves out
// of a test folder.
type pool map[string][]finding.Severity

func (p pool) add(f finding.Finding) { p[key(f)] = append(p[key(f)], f.Severity) }

func (p pool) take(f finding.Finding) bool {
	l := p[key(f)]
	best := -1
	for i, s := range l {
		if s >= f.Severity && (best < 0 || s < l[best]) {
			best = i
		}
	}
	if best < 0 {
		return false
	}
	p[key(f)] = append(l[:best:best], l[best+1:]...)
	return true
}

func key(f finding.Finding) string { return f.RuleID + "\x00" + f.LineText() }

func settings(repo gitx.Repo, trust, head, pass string, lost bool) (suppress.Config, suppress.Baseline, []string, error) {
	var notes []string
	from := trust
	if trust == "" && lost {
		notes = append(notes, "The commit before this push could not be found, so the default settings were used and everything was graded. In GitHub Actions, check out with fetch-depth: 0.")
	} else if trust == "" {
		from = head // a first push has nothing older to go by
		if _, ok := repo.Show(head, ConfigFile); ok {
			notes = append(notes, "First push: "+ConfigFile+" was taken from the push itself, as there is no main branch yet.")
		}
	}
	raw, _ := repo.Show(from, ConfigFile)
	cfg, err := suppress.ReadConfig(raw)
	if err != nil {
		return cfg, suppress.Baseline{}, nil, err
	}
	var bl suppress.Baseline
	if b, ok := repo.Show(from, BaselineFile); ok {
		if bl, err = suppress.ReadBaseline(b); err != nil {
			return cfg, bl, nil, fmt.Errorf("%s: %w", BaselineFile, err)
		}
	}
	if trust != "" {
		for _, f := range []string{ConfigFile, BaselineFile} {
			a, okA := repo.Show(trust, f)
			b, okB := repo.Show(head, f)
			if okA != okB || !bytes.Equal(a, b) {
				notes = append(notes, "This push changes "+f+". The version on the main branch was used.")
			}
		}
	}
	if err := raise(&cfg, pass); err != nil {
		return cfg, bl, nil, err
	}
	return cfg, bl, notes, nil
}

func raise(cfg *suppress.Config, pass string) error {
	if pass == "" {
		return nil
	}
	pass = strings.ToUpper(pass)
	if len(pass) != 1 || pass < "A" || pass > "D" {
		return fmt.Errorf("the pass mark must be A, B, C or D, not %q", pass)
	}
	cfg.Pass = min(cfg.Pass, pass)
	return nil
}

// finish applies settings, ignore comments and the baseline, then grades.
// trusted says whether an ignore comment was there before the push; it is nil
// when a whole folder is graded, where every comment counts.
func finish(res *finding.Result, found []finding.Finding, comments []suppress.Comment, trusted func(finding.Ignored) bool, cfg suppress.Config, bl suppress.Baseline, now time.Time, in grade.Input) {
	if now.IsZero() {
		now = time.Now()
	}
	finding.Sort(found)
	var rest []finding.Finding // removed protections and old secrets are not tied to a file's text
	var at []int
	for i, f := range found {
		if f.Fingerprint == "" {
			rest, at = append(rest, f), append(at, i)
		}
	}
	finding.SetFingerprints(rest)
	for k, i := range at {
		found[i].Fingerprint = rest[k].Fingerprint
	}
	var fs []finding.Finding
	off := map[string]int{}
	for _, f := range found {
		if cfg.Off[f.RuleID] {
			off[f.RuleID]++
			continue
		}
		if s, ok := cfg.Levels[f.RuleID]; ok {
			f.Severity = s
		}
		if cfg.Accept[f.Fingerprint] {
			res.Ignored = append(res.Ignored, finding.Ignored{Finding: f, Reason: "accepted in " + ConfigFile, Source: "baseline"})
			continue
		}
		fs = append(fs, f)
	}
	for _, id := range sorted(off) {
		res.Notes = append(res.Notes, fmt.Sprintf("%s is switched off in the settings; it would have reported %s.", id, count(off[id], "problem")))
	}
	kept, old := bl.Apply(fs)
	res.Ignored = append(res.Ignored, old...)
	ap := suppress.Apply(kept, comments, now)
	fs = ap.Kept
	for _, ig := range ap.Ignored {
		if ig.Finding.Severity >= finding.High && trusted != nil && !trusted(ig) {
			fs = append(fs, ig.Finding)
			res.Notes = append(res.Notes, fmt.Sprintf("%s:%d: the ignore comment for %s came with this push, so it does not count for a %s problem. To accept it, a reviewer adds %q to \"accept\" in %s on the main branch.",
				ig.Finding.Path, ig.Finding.Line, ig.Finding.RuleID, ig.Finding.Severity, ig.Finding.Fingerprint, ConfigFile))
			continue
		}
		res.Ignored = append(res.Ignored, ig)
	}
	res.Notes = append(res.Notes, ap.Problems...)
	finding.Sort(fs)
	if fs == nil {
		fs = []finding.Finding{}
	}
	res.Findings = fs
	in.Findings, in.Whole = fs, trusted == nil
	res.Score, res.Grade, res.Why = grade.Of(in)
	res.Pass = grade.Passes(res.Grade, cfg.Pass)
	if res.Grade != "-" {
		res.Why += " The pass mark is " + cfg.Pass + "."
	}
}

func ignoreKey(ig finding.Ignored, cs []suppress.Comment, text map[string]finding.File) string {
	for _, c := range cs {
		if c.Path == ig.Finding.Path && c.Target == ig.Finding.Line && c.Reason == ig.Reason {
			for _, r := range c.Rules {
				if r == ig.Finding.RuleID {
					return commentKey(text[c.Path], c)
				}
			}
		}
	}
	return ""
}

// GradeFolder grades every file in a folder as it is on disk.
func GradeFolder(dir, pass string, now time.Time) (finding.Result, error) {
	res, _, err := gradeFolder(dir, pass, now)
	return res, err
}

// MakeBaseline returns a baseline of everything found in a folder now.
func MakeBaseline(dir string) (suppress.Baseline, error) {
	_, found, err := gradeFolder(dir, "", time.Now())
	return suppress.NewBaseline(found), err
}

func gradeFolder(dir, pass string, now time.Time) (finding.Result, []finding.Finding, error) {
	return gradeWith(dir, pass, now, nil)
}

// folder reads the files of a folder. Links cannot lead out of it.
type folder struct{ root *os.Root }

func (r folder) read(name string) (b []byte, big, link bool, err error) {
	st, err := r.root.Lstat(name)
	if err != nil {
		return nil, false, false, err
	}
	if !st.Mode().IsRegular() {
		return nil, false, true, nil
	}
	if st.Size() > gitx.MaxBlob {
		return nil, true, false, nil
	}
	f, err := r.root.Open(name)
	if err != nil {
		return nil, false, false, err
	}
	defer f.Close()
	b, err = io.ReadAll(io.LimitReader(f, gitx.MaxBlob+1))
	return b, false, false, err
}

// gradeWith grades a folder as if the files in over had that text.
func gradeWith(dir, pass string, now time.Time, over map[string][]byte) (finding.Result, []finding.Finding, error) {
	res := finding.Result{Tool: "assay", Version: Version, Scope: "whole repo", Findings: []finding.Finding{}, Ignored: []finding.Ignored{}, Skipped: []finding.Skipped{}, Notes: []string{}}
	names, err := list(dir)
	if err != nil {
		return res, nil, err
	}
	root, err := os.OpenRoot(dir) // links cannot lead out of the folder
	if err != nil {
		return res, nil, err
	}
	defer root.Close()
	read := func(name string) (b []byte, big, link bool, err error) {
		if b, ok := over[name]; ok {
			return b, false, false, nil
		}
		return folder{root}.read(name)
	}
	raw, _, _, _ := read(ConfigFile)
	cfg, err := suppress.ReadConfig(raw)
	if err != nil {
		return res, nil, err
	}
	if err := raise(&cfg, pass); err != nil {
		return res, nil, err
	}
	var bl suppress.Baseline
	if b, _, _, err := read(BaselineFile); err == nil && len(b) > 0 {
		if bl, err = suppress.ReadBaseline(b); err != nil {
			return res, nil, fmt.Errorf("%s: %w", BaselineFile, err)
		}
	}
	var files []finding.File
	in := grade.Input{}
	binaries, excluded := 0, 0
	for _, n := range names {
		if cfg.Excluded(n) {
			excluded++
			continue
		}
		b, big, link, err := read(n)
		if os.IsNotExist(err) || link {
			continue
		}
		f := file(n, b)
		if err != nil || big {
			why := fmt.Sprintf("over %d MB", gitx.MaxBlob>>20)
			if err != nil {
				why = "could not be read"
			}
			res.Skipped = append(res.Skipped, finding.Skipped{Path: n, Reason: why})
			if graded(f.Lang) {
				in.Graded++
				in.Unchecked++
			}
			continue
		}
		if f.IsBinary() {
			binaries++
			continue
		}
		files = append(files, f)
	}
	if excluded > 0 {
		res.Notes = append(res.Notes, count(excluded, "file")+" left out by the settings.")
	}
	if binaries > 0 {
		res.Notes = append(res.Notes, count(binaries, "binary file")+" not checked.")
	}
	var found []finding.Finding
	var comments []suppress.Comment
	ids := map[string]string{}
	content := map[string][]byte{}
	for _, f := range files {
		ids[f.Path], content[f.Path] = f.Path, f.Content
	}
	all := newTree(ids, func(p, _ string) ([]byte, bool) { b, ok := content[p]; return b, ok }).project()
	for i, s := range scanAll(files, func(int) *taint.Project { return all }) {
		f := files[i]
		res.Files++
		res.Lines += bytes.Count(f.Content, []byte("\n"))
		if graded(f.Lang) {
			in.Graded++
		}
		if s.note != "" {
			res.Skipped = append(res.Skipped, finding.Skipped{Path: f.Path, Reason: s.note + "; the other checks ran"})
			in.Unchecked++
		} else if otherCode[strings.ToLower(path.Ext(f.Path))] {
			res.Skipped = append(res.Skipped, finding.Skipped{Path: f.Path, Reason: "no rules for this language yet; checked for secrets only"})
		}
		found = append(found, s.fs...)
		comments = append(comments, suppress.Parse(code(f))...)
	}
	finish(&res, found, comments, nil, cfg, bl, now, in)
	return res, found, nil
}

func list(dir string) ([]string, error) {
	if top, err := gitx.Top(dir); err == nil {
		a, _ := filepath.EvalSymlinks(dir)
		b, _ := filepath.EvalSymlinks(top)
		if a, _ = filepath.Abs(a); a == b {
			return gitx.Repo{Dir: dir}.Files()
		}
	}
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); p != dir && (n == ".git" || n == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err == nil {
			out = append(out, filepath.ToSlash(rel))
		}
		return err
	})
	return out, err
}

func short(s string) string {
	if s == gitx.EmptyTree {
		return "nothing"
	}
	return s[:min(len(s), 7)]
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func sorted(m map[string]int) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
