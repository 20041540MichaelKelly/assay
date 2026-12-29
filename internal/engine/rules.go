package engine

import (
	"sort"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/redos"
	"github.com/20041540MichaelKelly/assay/internal/rules"
	"github.com/20041540MichaelKelly/assay/internal/secrets"
	"github.com/20041540MichaelKelly/assay/internal/taint"
)

// Rules lists everything Assay looks for, in order of its ID.
func Rules() []finding.Finding {
	out := append(taint.Rules(), redos.Rule())
	out = append(out, secrets.Rules()...)
	for _, r := range rules.All() {
		out = append(out, finding.Finding{RuleID: r.ID, Title: r.Title, Severity: r.Severity, CWE: r.CWE})
	}
	for _, p := range protections {
		out = append(out, finding.Finding{RuleID: p.id, Title: p.title, Message: p.msg, Fix: p.fix, Severity: p.sev, CWE: p.cwe, OWASP: p.owasp})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].RuleID < out[j].RuleID })
	return out
}
