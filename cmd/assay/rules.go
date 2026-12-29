package main

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/20041540MichaelKelly/assay/internal/engine"
)

// listRules prints every rule, sorted by ID.
func listRules(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSeverity\tCWE\tTitle")
	for _, r := range engine.Rules() {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.RuleID, r.Severity, r.CWE, r.Title)
	}
	return tw.Flush()
}
