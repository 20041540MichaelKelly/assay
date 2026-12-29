//go:build !js

package main

import (
	"embed"
	"fmt"
	"path"
	"strings"
	"time"
)

//go:embed examples/*.txtar
var exampleFiles embed.FS

// example is one push to try in the page, graded when the page is built, so
// that there is something to see before the engine has arrived.
type example struct {
	Name string `json:"name"`
	push
	Result  graded             `json:"result"`
	Repairs map[string]*repair `json:"repairs"` // by fingerprint

	want string // the rules it has to set off
}

func examples(now time.Time) ([]example, error) {
	list, err := exampleFiles.ReadDir("examples")
	if err != nil {
		return nil, err
	}
	var out []example
	for _, f := range list {
		b, err := exampleFiles.ReadFile(path.Join("examples", f.Name()))
		if err != nil {
			return nil, err
		}
		e, err := parseExample(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name(), err)
		}
		e.Result = gradePush(e.push, now)
		e.Repairs = map[string]*repair{}
		for _, f := range e.Result.Findings {
			e.Repairs[f.Fingerprint] = findRepair(e.After, f.Fingerprint)
		}
		out = append(out, e)
	}
	return out, nil
}

// parseExample reads one example: its name, the rules it sets off, and the
// files before and after the push. A file that is only there before stays as it is.
func parseExample(s string) (example, error) {
	e := example{push: push{Before: map[string]string{}, After: map[string]string{}}}
	head, rest, _ := strings.Cut(strings.ReplaceAll(s, "\r\n", "\n"), "\n-- ")
	name, want, ok := strings.Cut(head, "\nwant: ")
	if !ok || rest == "" {
		return e, fmt.Errorf("it needs a name, a line with want: and files")
	}
	e.Name, e.want = name, strings.TrimSpace(want)
	for _, part := range strings.Split("\n-- "+rest, "\n-- ")[1:] {
		title, text, ok := strings.Cut(part, " --\n")
		if !ok {
			return e, fmt.Errorf("a file has no name")
		}
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n" // the cut took it
		}
		if p, ok := strings.CutPrefix(title, "before/"); ok {
			e.Before[p] = text
		} else if p, ok := strings.CutPrefix(title, "after/"); ok {
			e.After[p] = text
		} else {
			return e, fmt.Errorf("%s stands neither in before/ nor in after/", title)
		}
	}
	for p, text := range e.Before {
		if _, ok := e.After[p]; !ok {
			e.After[p] = text
		}
	}
	return e, nil
}
