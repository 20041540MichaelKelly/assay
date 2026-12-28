package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	hookName   = "pre-push"
	hookMarker = "# assay pre-push hook"
	hookBody   = "#!/bin/sh\n" + hookMarker + `
if ! command -v assay >/dev/null 2>&1; then
	echo "assay: not found, so this push was not graded and was stopped." >&2
	echo "Install it:      go install ` + installURL + `" >&2
	echo "Or remove this:  rm \"$0\"" >&2
	exit 1
fi
exec assay push --remote "$1"
`
	installURL = "github.com/20041540MichaelKelly/assay/cmd/assay@latest"
)

// hooksFolder asks git where its hooks live. It runs git directly, because the
// gitx package turns hooks off.
func hooksFolder(dir string) (string, error) {
	cmd := exec.Command("git", "rev-parse", "--git-path", "hooks")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s is not inside a git repository", dir)
	}
	p := strings.TrimRight(string(out), "\r\n")
	if p == "" {
		return "", errors.New("git did not say where the hooks are")
	}
	return resolve(dir, p), nil
}

// hasMarker says whether a hook file is one that Assay wrote.
func hasMarker(b []byte) bool {
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == hookMarker {
			return true
		}
	}
	return false
}

// onPath says whether an assay program is found in the PATH given.
func onPath(pathEnv string) bool {
	for _, d := range filepath.SplitList(pathEnv) {
		if d == "" {
			continue
		}
		st, err := os.Stat(filepath.Join(d, "assay"))
		if err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return true
		}
	}
	return false
}

// cmdHook installs or removes the pre-push hook.
func cmdHook(args []string, env func(string) string, stdout, stderr io.Writer, dir string) int {
	if len(args) == 0 {
		return failf(stderr, "hook needs install or uninstall; see assay help")
	}
	sub, rest := args[0], args[1:]
	if sub != "install" && sub != "uninstall" {
		return failf(stderr, "hook needs install or uninstall, not %q; see assay help", sub)
	}
	fl := newFlagSet("hook " + sub)
	pos, code := parseFlags(fl, rest, stdout, stderr)
	if code >= 0 {
		return code
	}
	if len(pos) > 0 {
		return failf(stderr, "hook %s takes no arguments, but got %q", sub, pos[0])
	}
	folder, err := hooksFolder(dir)
	if err != nil {
		return failf(stderr, "%v", err)
	}
	hook := filepath.Join(folder, hookName)
	st, statErr := os.Lstat(hook)
	exists := statErr == nil
	if statErr != nil && !os.IsNotExist(statErr) {
		return failf(stderr, "cannot look at %s: %v", hook, statErr)
	}

	if sub == "uninstall" {
		if !exists {
			fmt.Fprintf(stdout, "There is no pre-push hook at %s; nothing to remove.\n", hook)
			return exitPass
		}
		b, err := readHook(hook, st)
		if err != nil {
			return failf(stderr, "%v", err)
		}
		if !hasMarker(b) {
			return failf(stderr, "the pre-push hook at %s is not Assay's, so it was not changed", hook)
		}
		if err := os.Remove(hook); err != nil {
			return failf(stderr, "cannot remove %s: %v", hook, err)
		}
		fmt.Fprintf(stdout, "Removed the pre-push hook at %s.\n", hook)
		return exitPass
	}

	// install
	if exists {
		b, err := readHook(hook, st)
		if err != nil {
			return failf(stderr, "%v", err)
		}
		if !hasMarker(b) {
			return failf(stderr, "a pre-push hook already exists at %s and it is not Assay's, so it was not changed. To run Assay from it, add this line to it: assay push --remote \"$1\"", hook)
		}
	}
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return failf(stderr, "cannot create %s: %v", folder, err)
	}
	if err := os.WriteFile(hook, []byte(hookBody), 0o755); err != nil {
		return failf(stderr, "cannot write %s: %v", hook, err)
	}
	if err := os.Chmod(hook, 0o755); err != nil {
		return failf(stderr, "cannot make %s executable: %v", hook, err)
	}
	if !onPath(env("PATH")) {
		fmt.Fprintf(stderr, "assay: the pre-push hook is at %s, but assay is not on your PATH, so pushes will stop until it is. Install it with: go install %s\n", hook, installURL)
		return exitPass
	}
	fmt.Fprintf(stdout, "Installed the pre-push hook at %s.\n", hook)
	return exitPass
}

// readHook reads an existing hook file, refusing links, which could lead
// anywhere.
func readHook(path string, st os.FileInfo) ([]byte, error) {
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file, so it was not changed", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %v", path, err)
	}
	return bytes.Clone(b), nil
}
