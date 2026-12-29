package main

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
	"github.com/20041540MichaelKelly/assay/internal/report"
)

// pushRef is one line git gives the pre-push hook on stdin.
type pushRef struct {
	local, localSHA, remote, remoteSHA string
}

// parsePushLines reads git's lines. Nothing at all is an empty list; any line
// without exactly four fields is an error.
func parsePushLines(s string) ([]pushRef, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []pushRef
	for i, line := range strings.Split(strings.TrimSuffix(s, "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) != 4 {
			return nil, fmt.Errorf("line %d of the push is not \"<local ref> <local sha> <remote ref> <remote sha>\"", i+1)
		}
		out = append(out, pushRef{f[0], f[1], f[2], f[3]})
	}
	return out, nil
}

// zeroSHA says whether a commit ID is the all-zero ID git uses for "none".
func zeroSHA(s string) bool {
	return s != "" && strings.Trim(s, "0") == ""
}

// cmdPush grades each ref of a push, as the pre-push hook passes them in.
func cmdPush(args []string, env func(string) string, stdin io.Reader, stdout, stderr io.Writer, dir string) int {
	var remote string
	fl := newFlagSet("push")
	fl.StringVar(&remote, "remote", "", "name of the remote being pushed to")
	pos, code := parseFlags(fl, args, stdout, stderr)
	if code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return failf(stderr, "push takes no arguments, but got %q; see assay help", pos[0])
	}
	if remote == "" {
		return failf(stderr, "push needs --remote NAME; see assay help")
	}
	var data []byte
	if stdin != nil {
		b, err := io.ReadAll(stdin)
		if err != nil {
			return failf(stderr, "cannot read git's lines: %v", err)
		}
		data = b
	}
	lines, err := parsePushLines(string(data))
	if err != nil {
		return failf(stderr, "%v", err)
	}

	// One entry per distinct push. A deleted ref has nothing to grade.
	var refs []pushRef
	seen := map[string]bool{}
	for _, l := range lines {
		if zeroSHA(l.localSHA) {
			continue
		}
		key := l.localSHA + " " + l.remoteSHA
		if seen[key] {
			continue
		}
		seen[key] = true
		refs = append(refs, l)
	}
	if len(refs) == 0 {
		return exitPass
	}

	repo := gitx.Repo{Dir: dir}
	if err := openRepo(dir); err != nil {
		return failf(stderr, "%v", err)
	}
	mainBranch := repo.DefaultBranch(remote)
	color := useColor(stdout, env, &options{format: "terminal"})

	failed, broken := false, false
	for _, r := range refs {
		if len(refs) > 1 {
			fmt.Fprintf(stdout, "%s -> %s\n", show(r.local), show(r.remote))
		}
		var toMain bool
		if mainBranch != "" {
			toMain = r.remote == "refs/heads/"+mainBranch
		} else {
			toMain = r.remote == "refs/heads/main" || r.remote == "refs/heads/master"
		}
		base := r.remoteSHA
		if zeroSHA(base) {
			base = ""
		}
		res, err := engine.GradePush(repo, engine.Push{Base: base, Head: r.localSHA, Remote: remote, ToMain: toMain, Now: time.Now()})
		if err != nil {
			failf(stderr, "%s: %v", show(r.remote), err)
			broken = true
			continue
		}
		if err := report.Terminal(stdout, res, color); err != nil {
			failf(stderr, "cannot write the report: %v", err)
			broken = true
			continue
		}
		if !res.Pass {
			failed = true
		}
	}
	switch {
	case broken:
		return exitError
	case failed:
		fmt.Fprintln(stderr, "assay: push stopped: the grade is below the pass mark. assay fix --push offers repairs. git push --no-verify skips this check, but not the one on GitHub.")
		return exitBelow
	}
	return exitPass
}
