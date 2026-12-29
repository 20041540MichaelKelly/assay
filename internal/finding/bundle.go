package finding

import "regexp"

var (
	reBuilt = regexp.MustCompile(`(?:^|/)(?:_app/immutable|\.next/static|\.svelte-kit/output|dist/assets|build/static/js)/`)
	reOut   = regexp.MustCompile(`(?:^|/)(?:build|dist|out|vendor|public|static|assets)/|\.min\.[cm]?js$|[.-][0-9a-fA-F]{8,}\.[cm]?js$`)
)

// IsBundle says whether a file is the output of a bundler. Its names are gone
// and its lines run on for pages, so the rules see patterns that are not there.
// It is listed as not fully checked, and that keeps the grade at B.
func (f File) IsBundle() bool {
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
