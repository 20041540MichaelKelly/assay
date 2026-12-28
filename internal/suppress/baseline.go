package suppress

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

const baselineVersion = 1

// Baseline lists the findings that were already in the repo when Assay arrived.
type Baseline struct{ Entries map[string]Entry } // by fingerprint

// Entry says what a fingerprint stood for.
type Entry struct {
	Rule string `json:"rule"`
	Path string `json:"path"`
}

// isSecret reports whether a rule is about secrets. A leaked secret has to be
// replaced however old it is, so these are never waved through in bulk.
func isSecret(rule string) bool {
	return strings.HasPrefix(rule, "S") || strings.HasPrefix(rule, "s")
}

// NewBaseline lists the given findings, secrets left out.
func NewBaseline(fs []finding.Finding) Baseline {
	b := Baseline{Entries: map[string]Entry{}}
	for _, f := range fs {
		if f.Fingerprint != "" && !isSecret(f.RuleID) {
			b.Entries[f.Fingerprint] = Entry{Rule: f.RuleID, Path: f.Path}
		}
	}
	return b
}

// ReadBaseline reads what Bytes wrote, and refuses anything else.
func ReadBaseline(b []byte) (Baseline, error) {
	out := Baseline{Entries: map[string]Entry{}}
	version := 0
	err := object(b, func(name string, v json.RawMessage) error {
		switch name {
		case "version":
			if json.Unmarshal(v, &version) != nil || version != baselineVersion {
				return fmt.Errorf("version %s is not supported (want %d)", short(string(v)), baselineVersion)
			}
			return nil
		case "findings":
			return object(v, func(id string, v json.RawMessage) error {
				e, err := readEntry(v)
				out.Entries[id] = e
				if err != nil {
					return fmt.Errorf("finding %s: %w", short(id), err)
				}
				return nil
			})
		}
		return fmt.Errorf("unknown field %s", short(name))
	})
	if err == nil && version == 0 {
		err = errors.New("version is missing")
	}
	if err != nil {
		return Baseline{Entries: map[string]Entry{}}, fmt.Errorf("baseline: %w", err)
	}
	return out, nil
}

func readEntry(b []byte) (Entry, error) {
	var e Entry
	err := object(b, func(name string, v json.RawMessage) error {
		switch name {
		case "rule":
			return text(name, v, &e.Rule)
		case "path":
			return text(name, v, &e.Path)
		}
		return fmt.Errorf("unknown field %s", short(name))
	})
	return e, err
}

// Bytes is the baseline as a JSON file, always in the same order.
func (b Baseline) Bytes() []byte {
	file := struct {
		Version  int              `json:"version"`
		Findings map[string]Entry `json:"findings"`
	}{baselineVersion, b.Entries}
	if file.Findings == nil {
		file.Findings = map[string]Entry{}
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out) // ends with a newline
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(file) // strings and a number in memory: nothing here can fail
	return out.Bytes()
}

// Apply splits findings into kept and ignored. Each finding comes out exactly
// once, in the order given.
func (b Baseline) Apply(fs []finding.Finding) (kept []finding.Finding, ignored []finding.Ignored) {
	kept, ignored = []finding.Finding{}, []finding.Ignored{}
	for _, f := range fs {
		e, ok := b.Entries[f.Fingerprint]
		if ok && f.Fingerprint != "" && !isSecret(f.RuleID) && e.Rule == f.RuleID && e.Path == f.Path {
			ignored = append(ignored, finding.Ignored{Finding: f, Reason: "already there when Assay was added", Source: "baseline"})
		} else {
			kept = append(kept, f)
		}
	}
	return kept, ignored
}
