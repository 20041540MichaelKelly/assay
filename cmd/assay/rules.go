package main

import (
	"fmt"
	"io"
	"sort"
	"text/tabwriter"

	"github.com/20041540MichaelKelly/assay/internal/finding"
	"github.com/20041540MichaelKelly/assay/internal/redos"
	"github.com/20041540MichaelKelly/assay/internal/rules"
	"github.com/20041540MichaelKelly/assay/internal/taint"
)

type ruleRow struct {
	id    string
	sev   finding.Severity
	cwe   string
	title string
}

// secretRules are listed here because the secrets package keeps its table private.
var secretRules = []ruleRow{
	{"S001", finding.Critical, "CWE-798", "AWS access key ID"},
	{"S002", finding.Critical, "CWE-798", "AWS secret access key"},
	{"S003", finding.Critical, "CWE-798", "GitHub token"},
	{"S004", finding.Critical, "CWE-798", "Slack token or webhook"},
	{"S005", finding.Critical, "CWE-798", "Stripe live secret key"},
	{"S006", finding.High, "CWE-798", "Google API key"},
	{"S007", finding.Critical, "CWE-798", "AI provider API key"},
	{"S008", finding.Critical, "CWE-798", "npm access token"},
	{"S009", finding.Critical, "CWE-321", "Private key"},
	{"S010", finding.High, "CWE-798", "Password in a URL"},
	{"S100", finding.High, "CWE-798", "Hard-coded password or secret"},
}

// protectionRules are the checks that flag removed protections. They are
// listed here because the engine package keeps its table private.
var protectionRules = []ruleRow{
	{"G301", finding.High, "CWE-862", "Login or permission check removed"},
	{"G302", finding.High, "CWE-352", "Protection against forged requests removed"},
	{"G303", finding.Medium, "CWE-20", "Cleaning of user input removed"},
	{"G304", finding.Medium, "CWE-307", "Rate limit removed"},
	{"G305", finding.Medium, "CWE-693", "Security headers removed"},
	{"G306", finding.High, "CWE-862", "Row level security removed"},
	{"G307", finding.High, "CWE-693", "Security check removed from CI"},
	{"G308", finding.Medium, "CWE-862", "Route without the login check its neighbours have"},
}

// listRules prints every rule, sorted by ID.
func listRules(w io.Writer) error {
	var all []ruleRow
	for _, r := range rules.All() {
		all = append(all, ruleRow{r.ID, r.Severity, r.CWE, r.Title})
	}
	for _, f := range taint.Rules() {
		all = append(all, ruleRow{f.RuleID, f.Severity, f.CWE, f.Title})
	}
	hang := redos.Rule()
	all = append(all, ruleRow{hang.RuleID, hang.Severity, hang.CWE, hang.Title})
	all = append(all, secretRules...)
	all = append(all, protectionRules...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].id < all[j].id })

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSeverity\tCWE\tTitle")
	for _, r := range all {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.id, r.sev, r.cwe, r.title)
	}
	return tw.Flush()
}
