// Package gitx reads what a push contains, using the git program. Everything it
// reads may be hostile: names are taken NUL-separated, refs are resolved to
// commit IDs before use, and no hook, filter or diff driver from the repo runs.
package gitx

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Repo is a git repository on disk.
type Repo struct{ Dir string }

// MaxBlob is the largest file that is read.
const MaxBlob = 2 << 20

// EmptyTree stands for "nothing there before".
const EmptyTree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

var reSHA = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
var reZero = regexp.MustCompile(`^0+$`)

// attrs turns off .gitattributes: marking a file "binary" there would hide it
// from the diff. Git before 2.41 cannot do that, so there every file is
// compared as text.
var attrs = sync.OnceValue(func() bool {
	return exec.Command("git", "--attr-source="+EmptyTree, "version").Run() == nil
})

func (r Repo) cmd(args ...string) *exec.Cmd {
	base := []string{"-c", "core.quotePath=false", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "color.ui=false", "-c", "diff.renameLimit=2000"}
	if attrs() {
		base = append([]string{"--attr-source=" + EmptyTree}, base...)
	}
	c := exec.Command("git", append(base, args...)...)
	c.Dir = r.Dir
	c.Env = append(os.Environ(), "LC_ALL=C", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_EXTERNAL_DIFF=", "GIT_PAGER=cat", "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1")
	return c
}

func (r Repo) run(args ...string) ([]byte, error) {
	c := r.cmd(args...)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("git %s: %s", args[0], msg)
	}
	return out.Bytes(), nil
}

func (r Repo) line(args ...string) (string, error) {
	b, err := r.run(args...)
	return strings.TrimSpace(string(b)), err
}

// Commit resolves a name to a commit ID.
func (r Repo) Commit(name string) (string, error) {
	if name == "" || reZero.MatchString(name) {
		return "", errors.New("no commit given")
	}
	s, err := r.line("rev-parse", "--verify", "--quiet", "--end-of-options", name+"^{commit}")
	if err != nil || !reSHA.MatchString(s) {
		return "", fmt.Errorf("%q is not a commit here (in GitHub Actions, check out with fetch-depth: 0)", name)
	}
	return s, nil
}

// MergeBase returns the best common ancestor, or "" when there is none.
func (r Repo) MergeBase(a, b string) string {
	s, err := r.line("merge-base", a, b)
	if err != nil || !reSHA.MatchString(s) {
		return ""
	}
	return s
}

// IsAncestor says whether a is b or comes before it.
func (r Repo) IsAncestor(a, b string) bool {
	return r.cmd("merge-base", "--is-ancestor", a, b).Run() == nil
}

var mainNames = []string{"main", "master", "develop", "trunk"}

// AnyTip is DefaultTip for a remote that was never fetched: it falls back on
// the main branch of another remote, origin first.
func (r Repo) AnyTip(remote, branch string) string {
	if s := r.DefaultTip(remote, branch); s != "" {
		return s
	}
	names := []string{"origin", "upstream"}
	if s, err := r.line("remote"); err == nil {
		names = append(names, strings.Fields(s)...)
	}
	for _, n := range names {
		if s := r.DefaultTip(n, branch); s != "" {
			return s
		}
		if s := r.DefaultTip(n, ""); s != "" {
			return s
		}
	}
	return ""
}

// DefaultTip finds the commit the remote's main branch points at, or "".
func (r Repo) DefaultTip(remote, branch string) string {
	if remote == "" {
		remote = "origin"
	}
	var names []string
	if branch != "" {
		names = append(names, "refs/remotes/"+remote+"/"+branch)
	} else {
		if s, err := r.line("symbolic-ref", "--quiet", "refs/remotes/"+remote+"/HEAD"); err == nil && s != "" {
			names = append(names, s)
		}
		for _, n := range mainNames {
			names = append(names, "refs/remotes/"+remote+"/"+n)
		}
	}
	for _, n := range names {
		if s, err := r.Commit(n); err == nil {
			return s
		}
	}
	return ""
}

// Commits lists the commits reachable from head but from none of not, oldest
// first. more says that there were over max of them.
func (r Repo) Commits(head string, not []string, max int) (list []string, more bool, err error) {
	args := []string{"rev-list", "--topo-order", "--max-count=" + strconv.Itoa(max+1), head}
	if len(not) > 0 {
		args = append(append(args, "--not"), not...)
	}
	b, err := r.run(append(args, "--")...)
	if err != nil {
		return nil, false, err
	}
	list = strings.Fields(string(b))
	if len(list) > max {
		list, more = list[:max], true
	}
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	return list, more, nil
}

// Change is one file a diff touches.
// Moment is one commit in a line of commits.
type Moment struct {
	Commit, Parent string // Parent is "" for the first commit of all
	Time           time.Time
	Subject        string
}

// Line lists the last max commits on the way to head, oldest first. Of a merge
// it follows the first parent only, so a branch counts as the one commit that
// brought it in. more says that there are older ones.
func (r Repo) Line(head string, max int) (list []Moment, more bool, err error) {
	b, err := r.run("log", "--first-parent", "--format=%H%x00%P%x00%ct%x00%s", "-n", strconv.Itoa(max+1), head, "--")
	if err != nil {
		return nil, false, err
	}
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		f := strings.SplitN(l, "\x00", 4)
		if len(f) != 4 {
			continue
		}
		m := Moment{Commit: f[0], Subject: f[3]}
		m.Parent, _, _ = strings.Cut(f[1], " ")
		if n, err := strconv.ParseInt(f[2], 10, 64); err == nil {
			m.Time = time.Unix(n, 0).UTC()
		}
		list = append(list, m)
	}
	if len(list) > max {
		list, more = list[:max], true
	}
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	return list, more, nil
}

type Change struct {
	Status           byte // A, M, D, R, C, T
	Old, New         string
	OldBlob, NewBlob string // "" when there is none, or it is not a normal file
	NewMode          string
	Added            map[int]bool // line numbers in the new file
	Removed          []Removed
}

// Removed is a line that is gone, and where in the new file it was.
type Removed struct {
	Text string
	Near int
}

// Diff compares two trees. base may be EmptyTree.
func (r Repo) Diff(base, head string) ([]Change, error) {
	return r.diff("diff-tree", "-r", "--no-commit-id", "--raw", "-p", "-z", "-U0", "-M", "--full-index", "--no-abbrev", "--no-ext-diff", "--no-textconv", "--no-color", "--ignore-submodules=all", base, head, "--")
}

// CommitDiff is what one commit itself changed. For a merge that is only what
// was changed by hand while merging.
func (r Repo) CommitDiff(commit string) ([]Change, error) {
	return r.diff("show", "--format=", "--remerge-diff", "--raw", "-p", "-z", "-U0", "-M", "--full-index", "--no-abbrev", "--no-ext-diff", "--no-textconv", "--no-color", "--ignore-submodules=all", commit, "--")
}

func (r Repo) diff(args ...string) ([]Change, error) {
	if !attrs() {
		args = append([]string{args[0], "--text"}, args[1:]...)
	}
	b, err := r.run(args...)
	if err != nil {
		return nil, err
	}
	return parse(b)
}

func parse(b []byte) ([]Change, error) {
	var out []Change
	blob := func(mode, sha string) string {
		if !strings.HasPrefix(mode, "100") || reZero.MatchString(sha) { // links and submodules are not files
			return ""
		}
		return sha
	}
	b = bytes.TrimLeft(b, "\n")
	for len(b) > 0 && b[0] == ':' {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			return nil, errors.New("git diff: cut short")
		}
		f := strings.Fields(string(b[1:i]))
		b = b[i+1:]
		if len(f) != 5 || f[4] == "" {
			return nil, errors.New("git diff: unexpected output")
		}
		next := func() string {
			i := bytes.IndexByte(b, 0)
			if i < 0 {
				return ""
			}
			s := string(b[:i])
			b = b[i+1:]
			return s
		}
		c := Change{Status: f[4][0], OldBlob: blob(f[0], f[2]), NewBlob: blob(f[1], f[3]), NewMode: f[1], Added: map[int]bool{}}
		c.Old = next()
		c.New = c.Old
		if c.Status == 'R' || c.Status == 'C' {
			c.New = next()
		}
		out = append(out, c)
	}
	b = bytes.TrimLeft(b, "\x00\n")
	// The patch lists the same files in the same order. Each hunk says how many
	// lines it has, so a line of code that looks like a header is never read as one.
	k := -1
	for len(b) > 0 {
		line := b
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			line, b = b[:i], b[i+1:]
		} else {
			b = nil
		}
		if bytes.HasPrefix(line, []byte("diff --git ")) {
			k++
			if k >= len(out) {
				return nil, errors.New("git diff: more files in the patch than in the list")
			}
			continue
		}
		if !bytes.HasPrefix(line, []byte("@@ -")) || k < 0 {
			continue
		}
		oldN, newAt, newN, ok := hunk(string(line))
		if !ok {
			return nil, errors.New("git diff: unexpected hunk")
		}
		near := newAt
		for oldN > 0 || newN > 0 {
			if len(b) == 0 {
				return nil, errors.New("git diff: cut short")
			}
			var l []byte
			if i := bytes.IndexByte(b, '\n'); i >= 0 {
				l, b = b[:i], b[i+1:]
			} else {
				l, b = b, nil
			}
			if len(l) == 0 {
				return nil, errors.New("git diff: unexpected line")
			}
			switch l[0] {
			case '-':
				out[k].Removed = append(out[k].Removed, Removed{Text: string(l[1:]), Near: max(near, 1)})
				oldN--
			case '+':
				out[k].Added[newAt] = true
				newAt++
				newN--
			case '\\':
			default:
				return nil, errors.New("git diff: unexpected line")
			}
		}
	}
	return out, nil
}

var reHunk = regexp.MustCompile(`^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

func hunk(s string) (oldN, newAt, newN int, ok bool) {
	m := reHunk.FindStringSubmatch(s)
	if m == nil {
		return
	}
	num := func(s string) int {
		if s == "" {
			return 1
		}
		n, _ := strconv.Atoi(s)
		return n
	}
	return num(m[1]), num(m[2]), num(m[3]), true
}

// Blobs reads many files by ID in one go.
type Blobs struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader

	stopped bool
}

// OpenBlobs starts a reader. Close it when done.
func (r Repo) OpenBlobs() (*Blobs, error) {
	c := r.cmd("cat-file", "--batch")
	in, err := c.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := c.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	return &Blobs{cmd: c, in: in, out: bufio.NewReaderSize(out, 1<<16)}, nil
}

// Read returns a file's content. big is true, and the content nil, when it is over MaxBlob.
func (b *Blobs) Read(id string) (content []byte, big bool, err error) {
	if !reSHA.MatchString(id) {
		return nil, false, errors.New("not a blob ID")
	}
	b.stopped = true // unless it gets to the end of the answer
	if _, err := io.WriteString(b.in, id+"\n"); err != nil {
		return nil, false, err
	}
	head, err := b.out.ReadString('\n')
	if err != nil {
		return nil, false, err
	}
	f := strings.Fields(head)
	if len(f) != 3 {
		b.stopped = false
		return nil, false, fmt.Errorf("git has no content for %s", id)
	}
	n, err := strconv.ParseInt(f[2], 10, 64)
	if err != nil {
		return nil, false, err
	}
	if n > MaxBlob || f[1] != "blob" {
		_, err = io.CopyN(io.Discard, b.out, n+1)
		b.stopped = err != nil
		return nil, true, err
	}
	content = make([]byte, n)
	if _, err := io.ReadFull(b.out, content); err != nil {
		return nil, false, err
	}
	_, err = b.out.ReadByte()
	b.stopped = err != nil
	return content, false, err
}

// Stopped says that the reader broke off in the middle, so it cannot go on.
func (b *Blobs) Stopped() bool { return b.stopped }

// Close stops the reader.
func (b *Blobs) Close() { b.in.Close(); b.cmd.Wait() }

// Show returns one file of a commit, and whether it is there.
func (r Repo) Show(commit, path string) ([]byte, bool) {
	if commit == "" || commit == EmptyTree {
		return nil, false
	}
	s, err := r.line("rev-parse", "--verify", "--quiet", "--end-of-options", commit+":"+path)
	if err != nil || !reSHA.MatchString(s) {
		return nil, false
	}
	bl, err := r.OpenBlobs()
	if err != nil {
		return nil, false
	}
	defer bl.Close()
	c, big, err := bl.Read(s)
	return c, err == nil && !big
}

// Files lists the files of the working folder that git tracks or would track.
func (r Repo) Files() ([]string, error) {
	b, err := r.run("ls-files", "-z", "-c", "-o", "--exclude-standard")
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, s := range strings.Split(string(b), "\x00") {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

// Top returns the root folder of the repository that holds dir.
func Top(dir string) (string, error) {
	return Repo{dir}.line("rev-parse", "--show-toplevel")
}

// DefaultBranch names the remote's main branch, or "" when it is not known.
func (r Repo) DefaultBranch(remote string) string {
	if s, err := r.line("symbolic-ref", "--quiet", "refs/remotes/"+remote+"/HEAD"); err == nil && s != "" {
		return strings.TrimPrefix(s, "refs/remotes/"+remote+"/")
	}
	for _, n := range mainNames {
		if _, err := r.Commit("refs/remotes/" + remote + "/" + n); err == nil {
			return n
		}
	}
	return ""
}

// Tree lists every normal file of a commit with its blob ID.
func (r Repo) Tree(commit string) (map[string]string, error) {
	out := map[string]string{}
	if commit == EmptyTree {
		return out, nil
	}
	b, err := r.run("ls-tree", "-r", "-z", "--full-tree", commit)
	if err != nil {
		return nil, err
	}
	for _, e := range strings.Split(string(b), "\x00") {
		meta, path, ok := strings.Cut(e, "\t")
		f := strings.Fields(meta)
		if ok && len(f) == 3 && strings.HasPrefix(f[0], "100") {
			out[path] = f[2]
		}
	}
	return out, nil
}

// Mentioning lists the code files of a commit that contain one of the words.
func (r Repo) Mentioning(commit string, words []string) []string {
	if len(words) == 0 {
		return nil
	}
	args := []string{"grep", "-l", "-z", "-I", "-w", "-F"}
	for _, w := range words {
		args = append(args, "-e", w)
	}
	args = append(args, commit, "--", "*.ts", "*.tsx", "*.js", "*.jsx", "*.mjs", "*.cjs", "*.mts", "*.vue", "*.svelte", "*.astro", "*.py", "*.go")
	b, err := r.run(args...)
	if err != nil {
		return nil // no match
	}
	var out []string
	for _, l := range strings.Split(string(b), "\x00") {
		if _, p, ok := strings.Cut(l, ":"); ok {
			out = append(out, p)
		}
	}
	return out
}
