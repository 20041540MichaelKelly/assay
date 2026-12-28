package suppress

import "strings"

// Excluded reports whether a path matches one of the exclude patterns.
//
//	*.min.js       that file name in any folder
//	docs/          everything below any folder called docs
//	web/docs/      everything below that one folder
//	src/*/a?.go    the whole path; * and ? stay within one name
//	src/**/a.go    ** is any number of folders, including none
func (c Config) Excluded(path string) bool {
	names := split(path)
	if len(names) == 0 {
		return false
	}
	for _, p := range c.Exclude {
		if matchPath(compile(p), names) {
			return true
		}
	}
	return false
}

// split cuts a path into names. "" and "." name nothing and are dropped.
func split(path string) [][]rune {
	var out [][]rune
	for _, s := range strings.Split(path, "/") {
		if s != "" && s != "." {
			out = append(out, []rune(s))
		}
	}
	return out
}

var folders = []rune("**")

func isFolders(name []rune) bool { return string(name) == "**" }

// compile rewrites a pattern so that it always describes a whole path.
func compile(p string) [][]rune {
	names := split(p)
	if len(names) == 0 {
		return nil
	}
	below := strings.HasSuffix(p, "/")
	if !strings.Contains(strings.TrimSuffix(p, "/"), "/") {
		names = append([][]rune{folders}, names...)
	}
	// "vendor/**" is what lies below vendor, not a file called vendor.
	if below {
		names = append(names, folders)
	}
	if isFolders(names[len(names)-1]) {
		names = append(names, []rune("*"))
	}
	return names
}

func matchPath(pattern, path [][]rune) bool {
	return glob(len(pattern), len(path),
		func(p int) bool { return isFolders(pattern[p]) },
		func(p, t int) bool { return matchName(pattern[p], path[t]) })
}

func matchName(pattern, name []rune) bool {
	return glob(len(pattern), len(name),
		func(p int) bool { return pattern[p] == '*' },
		func(p, t int) bool { return pattern[p] == '?' || pattern[p] == name[t] })
}

// glob matches n pattern items against m text items, where a star item stands
// for any run of text items. When it gets stuck only the last star is tried
// again, one item longer: an earlier star could not do better. So the work is
// at most n times m, however many stars there are.
func glob(n, m int, star func(p int) bool, same func(p, t int) bool) bool {
	p, t := 0, 0
	last, from := -1, 0
	for t < m {
		switch {
		case p < n && star(p):
			last, from = p, t
			p++
		case p < n && same(p, t):
			p++
			t++
		case last >= 0:
			from++
			p, t = last+1, from
		default:
			return false
		}
	}
	for p < n && star(p) {
		p++
	}
	return p == n
}

// excludesAll reports whether a pattern leaves nothing worth checking. That is
// more than the obvious "*" and "**": "?*", "**/**" and "*/" do it too. A
// pattern with nothing but wildcards in it is tried on a deep path with long
// names; if it matches that, it matches as good as everything.
func excludesAll(p string) bool {
	if strings.Trim(p, "/.") == "" && !strings.Contains(p, "..") {
		return true
	}
	names, longest := compile(p), 0
	for _, n := range names {
		if strings.Trim(string(n), "*?") != "" {
			return false
		}
		longest = max(longest, len(n))
	}
	long := []rune(strings.Repeat("x", longest+1))
	path := make([][]rune, len(names)+1)
	for i := range path {
		path[i] = long
	}
	return matchPath(names, path)
}
