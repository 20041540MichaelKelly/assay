package engine

import (
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/gitx"
	"github.com/20041540MichaelKelly/assay/internal/taint"
)

// tree reads the files of one commit, or of a folder, for following values
// from one file into another.
type tree struct {
	mu    sync.Mutex
	blobs map[string]string // path → blob ID
	dirs  map[string][]string
	read  func(path, id string) ([]byte, bool)
	files map[string]finding.File
}

func newTree(blobs map[string]string, read func(path, id string) ([]byte, bool)) *tree {
	t := &tree{blobs: blobs, dirs: map[string][]string{}, read: read, files: map[string]finding.File{}}
	for p := range blobs {
		d := path.Dir(p)
		t.dirs[d] = append(t.dirs[d], path.Base(p))
	}
	for _, l := range t.dirs {
		sort.Strings(l)
	}
	return t
}

func (t *tree) file(p string) (finding.File, bool) {
	id, ok := t.blobs[p]
	if !ok {
		return finding.File{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if f, ok := t.files[p]; ok {
		return f, f.Content != nil
	}
	b, ok := t.read(p, id)
	f := file(p, b)
	if !ok || f.IsBinary() {
		f.Content = nil
	}
	t.files[p] = f
	return f, f.Content != nil
}

func (t *tree) project() *taint.Project {
	return &taint.Project{Read: t.file, List: func(d string) []string { return t.dirs[d] }, Files: t.paths}
}

func (t *tree) paths() []string {
	out := make([]string, 0, len(t.blobs))
	for p := range t.blobs {
		out = append(out, p)
	}
	return out
}

// commitTree reads a commit's files through one git process.
func commitTree(repo gitx.Repo, blobs *gitx.Blobs, lock *sync.Mutex, commit string) (*tree, error) {
	ids, err := repo.Tree(commit)
	if err != nil {
		return nil, err
	}
	return newTree(ids, func(_, id string) ([]byte, bool) {
		lock.Lock()
		defer lock.Unlock()
		b, big, err := blobs.Read(id)
		return b, err == nil && !big
	}), nil
}

const (
	maxCallers = 300  // unchanged files looked at again
	maxLook    = 5000 // files whose imports are read to find them
)

// callers finds unchanged files that use a changed one, where the change
// altered what its functions do with their arguments. A push can make old code
// dangerous without touching it.
func callers(repo gitx.Repo, head string, before, after *taint.Project, newTree *tree, files []changed) (paths []string, more bool) {
	touched := map[string]bool{}
	var changedPaths []string
	for _, c := range files {
		touched[c.change.New] = true
		if l := c.new.Lang; l == "js" || l == "sfc" || l == "python" || l == "go" {
			if len(c.new.Content) > 0 && !finding.IsTest(c.new.Path) {
				changedPaths = append(changedPaths, c.new.Path)
			}
		}
	}
	old := map[string]finding.File{}
	for _, c := range files {
		old[c.new.Path] = c.old
	}
	seen := map[string]bool{}
	for round := 0; round < 2 && len(changedPaths) > 0; round++ {
		words := map[string]bool{}
		targets := map[string]bool{} // files, and folders for Go
		var look []string
		folder := func(d string) { // files nearby may import it without naming it: "..", "."
			for dir, names := range newTree.dirs {
				if dir == d || d == "." || strings.HasPrefix(dir, d+"/") {
					for _, n := range names {
						if finding.LangOf(n) == "js" || finding.LangOf(n) == "sfc" || finding.LangOf(n) == "python" || finding.LangOf(n) == "go" {
							look = append(look, path.Join(dir, n))
						}
					}
				}
			}
		}
		for _, p := range changedPaths {
			f, ok := newTree.file(p)
			if !ok || f.IsBundle() {
				continue
			}
			was, known := old[p]
			if !known {
				was = f
			}
			if before.Shape(was) == after.Shape(f) {
				continue
			}
			if f.Lang == "go" {
				d := path.Dir(p)
				targets[d] = true
				if d == "." { // the module's root package goes by the module's own name
					folder(d)
				} else {
					words[path.Base(d)] = true
					look = append(look, goFiles(newTree, d)...)
				}
				continue
			}
			targets[p] = true
			w := strings.TrimSuffix(path.Base(p), path.Ext(p))
			if w == "index" || w == "__init__" {
				folder(path.Dir(p))
				w = path.Base(path.Dir(p))
			}
			if w != "." {
				words[w] = true
			}
		}
		if len(targets) == 0 {
			break
		}
		var list []string
		for w := range words {
			list = append(list, w)
		}
		sort.Strings(list)
		if len(list) > 200 {
			list, more = list[:200], true
		}
		look = append(look, repo.Mentioning(head, list)...)
		sort.Strings(look)
		if len(look) > maxLook {
			look, more = look[:maxLook], true
		}
		var next []string
		for _, p := range look {
			if touched[p] || seen[p] || finding.IsTest(p) {
				continue
			}
			f, ok := newTree.file(p)
			if !ok {
				continue
			}
			for _, x := range after.Imports(f) {
				if targets[x] {
					seen[p] = true
					next = append(next, p)
					break
				}
			}
		}
		if len(paths)+len(next) > maxCallers {
			next, more = next[:maxCallers-len(paths)], true
		}
		paths = append(paths, next...)
		changedPaths = next
	}
	return paths, more
}

func goFiles(t *tree, d string) (out []string) {
	for _, n := range t.dirs[d] {
		if strings.HasSuffix(n, ".go") {
			out = append(out, path.Join(d, n))
		}
	}
	return
}
