package main

import (
	"sort"
	"time"

	"github.com/20041540MichaelKelly/assay/internal/engine"
	"github.com/20041540MichaelKelly/assay/internal/finding"
)

// push is a change to grade: the files before it and after it, by path.
type push struct {
	Before map[string]string `json:"before"`
	After  map[string]string `json:"after"`
}

// graded is the grade of a push, with what the page needs to draw the change.
type graded struct {
	finding.Result
	Added map[string][]int `json:"added"` // new lines, by path
	Cut   map[string][]int `json:"cut"`   // for each line that is gone, where it was
}

// repair is a change that was graded again, with the file it leaves behind.
type repair struct {
	engine.Repair
	After string `json:"after"`
}

// findRepair looks for a repair of one problem that holds up.
func findRepair(files map[string]string, id string) *repair {
	r, ok := engine.FixText(files, id)
	if !ok {
		return nil
	}
	return &repair{r, r.After}
}

func gradePush(p push, now time.Time) graded {
	g := graded{engine.GradeText(p.Before, p.After, now), map[string][]int{}, map[string][]int{}}
	for path, text := range p.After {
		old, there := p.Before[path]
		if there && old == text {
			continue
		}
		added, cut := engine.Changed(old, text)
		for n := range added {
			g.Added[path] = append(g.Added[path], n)
		}
		sort.Ints(g.Added[path])
		for _, r := range cut {
			g.Cut[path] = append(g.Cut[path], r.Near)
		}
	}
	return g
}
