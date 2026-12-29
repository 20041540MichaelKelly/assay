// Package finding holds the types every part of Assay shares.
// It is the contract between packages: change it with care.
package finding

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Severity orders findings from Info (lowest) to Critical (highest).
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var sevNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return sevNames[s]
}

// ParseSeverity reads a severity name, ignoring case.
func ParseSeverity(s string) (Severity, error) {
	for i, n := range sevNames {
		if strings.EqualFold(n, strings.TrimSpace(s)) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (want info, low, medium, high or critical)", s)
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (s *Severity) UnmarshalJSON(b []byte) error {
	var n string
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	v, err := ParseSeverity(n)
	*s = v
	return err
}

// Step is one hop of a data-flow trace, from where untrusted input enters
// to where it does damage.
type Step struct {
	Path string `json:"path,omitempty"` // only when the hop is in another file
	Line int    `json:"line"`
	Note string `json:"note"`
}

// Repair is a change that was tried on a copy: graded again, the problem was
// gone and nothing new had come in.
type Repair struct {
	File string `json:"file"`           // where the change goes; the damage can be done in another file
	Did  string `json:"did"`            // "sends the value as a query parameter …"
	Then string `json:"then,omitempty"` // what a person still has to look at
	Diff string `json:"diff"`
}

// Finding is one problem at one place.
type Finding struct {
	RuleID      string   `json:"ruleId"`
	Title       string   `json:"title"`
	Message     string   `json:"message"`
	Fix         string   `json:"fix"`
	Severity    Severity `json:"severity"`
	CWE         string   `json:"cwe"`   // "CWE-89"
	OWASP       string   `json:"owasp"` // "A05:2025"
	Path        string   `json:"path"`  // slash separated, relative to the repo root
	Line        int      `json:"line"`  // 1-based
	Column      int      `json:"column"`
	Snippet     string   `json:"snippet"` // the offending line, trimmed; never a raw secret
	Trace       []Step   `json:"trace,omitempty"`
	Repair      *Repair  `json:"repair,omitempty"` // a change that takes it away
	Fingerprint string   `json:"fingerprint"`
	Commit      string   `json:"commit,omitempty"` // set when found in history rather than the final state
	Raw         string   `json:"-"`                // the line as written, for telling secrets apart; never printed
}

// Ignored is a finding somebody chose to silence, and why.
type Ignored struct {
	Finding Finding `json:"finding"`
	Reason  string  `json:"reason"`
	Source  string  `json:"source"` // "comment" or "baseline"
}

// Skipped is a file that was not checked, and why. It is always shown, so a
// good grade never hides something that was not looked at.
type Skipped struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Edited is a problem whose line was changed without solving it.
type Edited struct{ Was, Now Finding }

// Result is everything a report needs.
type Result struct {
	Tool     string    `json:"tool"`    // "assay"
	Version  string    `json:"version"` // "0.1.0"
	Scope    string    `json:"scope"`   // "push 1a2b3c4..5d6e7f8" or "whole repo"
	Grade    string    `json:"grade"`   // "A" "B" "C" "D" "F", or "-" when nothing could be graded
	Score    int       `json:"score"`   // 0-100
	Pass     bool      `json:"pass"`
	Why      string    `json:"why"` // one sentence: what decided the grade
	Files    int       `json:"files"`
	Lines    int       `json:"lines"`
	Findings []Finding `json:"findings"`
	Fixed    []Finding `json:"fixed,omitempty"` // problems that were there before the push and are gone now
	Edited   []Edited  `json:"-"`               // problems that are still there, on a line that changed
	Ignored  []Ignored `json:"ignored"`
	Skipped  []Skipped `json:"skipped"`
	Notes    []string  `json:"notes"` // e.g. "this push edits .assay.json; the old settings were used"
}

// File is one file handed to a scanner.
type File struct {
	Path    string
	Lang    string // see LangOf
	Content []byte
}

// Scanner looks at one file. It must be safe to call from many goroutines, must
// never panic whatever the content is, and must return findings in line order.
type Scanner interface {
	Name() string
	Scan(File) []Finding
}

// LangOf names the language of a path: "js" (all of js, jsx, ts, tsx, mjs, cjs, mts, cts),
// "python", "go", "sql", "prisma", "yaml", "json", "docker", "shell", "env", "html",
// "sfc" (Vue, Svelte and Astro components), or "" for anything else.
func LangOf(p string) string {
	base := strings.ToLower(path.Base(p))
	switch {
	case base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile"):
		return "docker"
	case base == ".env" || strings.HasPrefix(base, ".env."):
		return "env"
	}
	switch path.Ext(base) {
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts":
		return "js"
	case ".py":
		return "python"
	case ".go":
		return "go"
	case ".sql":
		return "sql"
	case ".prisma":
		return "prisma"
	case ".yml", ".yaml":
		return "yaml"
	case ".json":
		return "json"
	case ".sh", ".bash":
		return "shell"
	case ".html", ".htm":
		return "html"
	case ".vue", ".svelte", ".astro":
		return "sfc"
	}
	return ""
}

var testDirs = map[string]bool{"test": true, "tests": true, "__tests__": true, "__mocks__": true, "mock": true, "mocks": true, "spec": true, "specs": true, "fixture": true, "fixtures": true,
	"testdata": true, "e2e": true, "example": true, "examples": true, "playwright": true, "cypress": true, "testing": true}

// IsTest says whether a path is test or example code, which does not run in
// production. It goes by whole folder names and the usual file name endings, so
// "latest/" and "special.ts" do not count.
func IsTest(p string) bool {
	parts := strings.Split(strings.ToLower(p), "/")
	for _, d := range parts[:len(parts)-1] {
		if testDirs[d] {
			return true
		}
	}
	b := parts[len(parts)-1]
	for _, w := range []string{".test.", ".spec.", ".e2e.", ".mock.", ".fixture.", ".stories.", "_test.", "-spec.", "_spec."} {
		if strings.Contains(b, w) {
			return true
		}
	}
	return strings.HasPrefix(b, "test_") || b == "conftest.py"
}

// IsDoc says whether a path is documentation.
func IsDoc(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".md", ".mdx", ".rst", ".adoc":
		return true
	}
	return false
}

var reOthers = regexp.MustCompile(`(?:^|/)(?:node_modules|bower_components|jspm_packages|vendor|third_party|site-packages)/`)

// IsOthers says whether a path is in a copy of other people's code.
func IsOthers(p string) bool { return reOthers.MatchString(p) }

// Lines splits content into lines without their endings.
func (f File) Lines() []string {
	c := bytes.ReplaceAll(f.Content, []byte("\r\n"), []byte("\n"))
	return strings.Split(string(c), "\n")
}

// IsBinary reports whether the content looks binary (a NUL in the first 8000 bytes).
func (f File) IsBinary() bool {
	n := min(len(f.Content), 8000)
	return bytes.IndexByte(f.Content[:n], 0) >= 0
}

// Sort orders findings worst first, then by path, line, column and rule.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		return a.RuleID < b.RuleID
	})
}

// LineText is the finding's line with its spacing evened out.
func (f Finding) LineText() string {
	t := f.Raw
	if t == "" {
		t = f.Snippet
	}
	return strings.Join(strings.Fields(t), " ")
}

// SetFingerprints gives each finding an ID that survives lines moving about:
// it hashes the rule, the path and the line's text, not the line number.
// Identical lines in one file are told apart by their order. For secrets it
// uses the raw line, because two different tokens look the same once hidden,
// and accepting one must not accept the other.
func SetFingerprints(fs []Finding) {
	seen := map[string]int{}
	for i := range fs {
		key := fs[i].RuleID + "\x00" + fs[i].Path + "\x00" + fs[i].LineText()
		n := seen[key]
		seen[key]++
		h := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d", key, n)))
		fs[i].Fingerprint = hex.EncodeToString(h[:8])
	}
}
