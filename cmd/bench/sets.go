package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// set is a public collection of holes that were found in real code.
type set struct {
	name, title, link string
	source, commit    string // the repository that lists the holes, and which version of it
	list              func(dir string) ([]hole, error)
	fetch             func(h hole, dir string) error // puts the code with and without the hole in the bare repository dir
}

// hole is one entry of a collection.
type hole struct {
	id     string // its CVE number, or its name in the collection
	places []place
	repo   string // where the project is, and the commits before and after the repair
	before string
	after  string // empty when nobody repaired it
	pkg    string // or the package on npm; before and after are versions then
}

// place is a line that has a hole in it.
type place struct {
	Path string `json:"path"`
	Line int    `json:"line"`
}

var sets = []set{
	{
		name: "projects", title: "OpenSSF CVE Benchmark", link: "https://github.com/ossf-cve-benchmark/ossf-cve-benchmark",
		source: "https://github.com/ossf-cve-benchmark/ossf-cve-benchmark", commit: "91c59fd54b2b768c0f310bb0027d2ac59cdf74d4",
		list: listProjects, fetch: fetchProject,
	},
	{
		name: "packages", title: "SecBench.js", link: "https://github.com/cristianstaicu/SecBench.js",
		source: "https://github.com/cristianstaicu/SecBench.js", commit: "5d362353550a8baa42bba34edd26e5fb86d41b60",
		list: listPackages, fetch: fetchPackage,
	},
}

// open fetches the list of a collection when it is not there yet, and reads it.
func (s set) open(data string) ([]hole, error) {
	dir := filepath.Join(data, path.Base(s.source))
	if _, err := os.Stat(filepath.Join(dir, ".ok")); err != nil {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
		for _, a := range [][]string{{"init", "-q"}, {"fetch", "-q", "--depth", "1", s.source, s.commit}, {"checkout", "-q", s.commit}} {
			if err := git(dir, a...); err != nil {
				return nil, err
			}
		}
		if err := os.WriteFile(filepath.Join(dir, ".ok"), nil, 0o644); err != nil {
			return nil, err
		}
	}
	return s.list(dir)
}

func listProjects(dir string) (out []hole, err error) {
	err = readAll(filepath.Join(dir, "CVEs", "*.json"), func(_ string, b []byte) error {
		var x struct {
			CVE, Repository string
			PrePatch        struct {
				Commit     string
				Weaknesses []struct {
					Location struct {
						File string
						Line int
					}
				}
			}
			PostPatch struct{ Commit string }
		}
		if err := json.Unmarshal(b, &x); err != nil {
			return err
		}
		h := hole{id: x.CVE, repo: x.Repository, before: x.PrePatch.Commit, after: x.PostPatch.Commit}
		for _, w := range x.PrePatch.Weaknesses {
			h.places = append(h.places, place{strings.TrimPrefix(w.Location.File, "/"), w.Location.Line})
		}
		out = append(out, h)
		return nil
	})
	return out, err
}

var (
	reVersion = regexp.MustCompile(`^[=^~\s]*(\d+\.\d+\.\d+[-.\w]*)\s*$`)
	reSink    = regexp.MustCompile(`^([^\s:]+):(\d+):\d+`)
)

// listPackages leaves out the entries that do not say where the hole is, and
// the ones that are in the first collection too.
func listPackages(dir string) (out []hole, err error) {
	first := map[string]bool{}
	names, err := filepath.Glob(filepath.Join(filepath.Dir(dir), "ossf-cve-benchmark", "CVEs", "*.json"))
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		first[strings.TrimSuffix(filepath.Base(n), ".json")] = true
	}
	for _, kind := range []string{"code-injection", "command-injection", "path-traversal", "prototype-pollution", "redos"} {
		err = readAll(filepath.Join(dir, kind, "*", "package.json"), func(p string, b []byte) error {
			var x struct {
				ID           string
				Dependencies map[string]string
				FixedVersion string
				Sink         string
			}
			if err := json.Unmarshal(b, &x); err != nil {
				return err
			}
			at := reSink.FindStringSubmatch(x.Sink)
			if at == nil || first[strings.TrimSpace(x.ID)] {
				return nil
			}
			h := hole{id: kind + ":" + filepath.Base(filepath.Dir(p))}
			for name, v := range x.Dependencies { // some also ask for a helper of the test
				if m := reVersion.FindStringSubmatch(v); m != nil && name != "sleep" && name != "@babel/highlight" {
					h.pkg, h.before = name, m[1]
				}
			}
			if h.pkg == "" {
				return nil
			}
			if m := reVersion.FindStringSubmatch(x.FixedVersion); m != nil {
				h.after = m[1]
			}
			line, _ := strconv.Atoi(at[2])
			h.places = []place{{at[1], line}}
			out = append(out, h)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func readAll(glob string, each func(path string, b []byte) error) error {
	paths, err := filepath.Glob(glob)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		return fmt.Errorf("nothing at %s", glob)
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err == nil {
			err = each(p, b)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

func git(dir string, args ...string) error { return gitIn(dir, nil, args...) }

func gitIn(dir string, in io.Reader, args ...string) error {
	c := exec.Command("git", args...)
	c.Dir, c.Stdin = dir, in
	c.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1")
	if b, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("git %s: %w: %s", args[0], err, bytes.TrimSpace(b))
	}
	return nil
}

func fetchProject(h hole, dir string) error {
	for _, c := range []string{h.before, h.after} {
		if err := git(dir, "fetch", "-q", "--depth", "1", h.repo, c); err != nil {
			return err
		}
	}
	return nil
}

// fetchPackage makes one commit of each version of a package.
func fetchPackage(h hole, dir string) error {
	for _, v := range [][2]string{{"before", h.before}, {"after", h.after}} {
		if v[1] == "" {
			continue
		}
		files, err := download(h.pkg, v[1])
		if err != nil {
			if v[0] == "after" && errors.Is(err, errGone) { // the entry names a repair that was never released
				continue
			}
			return err
		}
		names := make([]string, 0, len(files))
		for n := range files {
			names = append(names, n)
		}
		sort.Strings(names)
		var b bytes.Buffer
		fmt.Fprintf(&b, "commit refs/heads/%s\ncommitter bench <bench@localhost> 0 +0000\ndata 0\n", v[0])
		for _, n := range names {
			fmt.Fprintf(&b, "M 100644 inline %s\ndata %d\n", n, len(files[n]))
			b.Write(files[n])
			b.WriteByte('\n')
		}
		if err := gitIn(dir, &b, "fast-import", "--quiet", "--force"); err != nil {
			return err
		}
	}
	return nil
}

var errGone = errors.New("it is not on npm")

// download reads a package from npm. Nothing in it is run.
func download(name, version string) (map[string][]byte, error) {
	at := "https://registry.npmjs.org/" + name + "/-/" + path.Base(name) + "-" + version + ".tgz"
	var res *http.Response
	var err error
	for try := range 4 {
		if try > 0 {
			time.Sleep(time.Duration(try) * 2 * time.Second)
		}
		if res, err = http.Get(at); err == nil && res.StatusCode < 500 && res.StatusCode != http.StatusTooManyRequests {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%s: %w", at, errGone)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", at, res.Status)
	}
	z, err := gzip.NewReader(res.Body)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for in := tar.NewReader(z); ; {
		e, err := in.Next()
		if errors.Is(err, io.EOF) {
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		_, n, _ := strings.Cut(strings.TrimPrefix(e.Name, "./"), "/") // all of it is in one folder
		if e.Typeflag != tar.TypeReg || n == "" || n != path.Clean(n) || strings.HasPrefix(n, "../") || strings.ContainsAny(n, "\"\n\\") || strings.Contains("/"+n+"/", "/.git/") {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(in, 10<<20))
		if err != nil {
			return nil, err
		}
		files[n] = b
	}
}
