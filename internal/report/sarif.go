package report

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

// GitHub's limits on rule text are 255 characters for a name and 1024 for a description.
const (
	maxRuleName = 250
	maxRuleText = 1000
)

type (
	sarifLog struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	sarifRun struct {
		Tool    sarifTool     `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	sarifDriver struct {
		Name    string      `json:"name"`
		Version string      `json:"version"`
		Rules   []sarifRule `json:"rules"`
	}
	sarifRule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name"`
		ShortDescription sarifText      `json:"shortDescription"`
		FullDescription  sarifText      `json:"fullDescription"`
		Help             sarifText      `json:"help"`
		Properties       sarifRuleProps `json:"properties"`
	}
	sarifRuleProps struct {
		Tags             []string `json:"tags"`
		SecuritySeverity string   `json:"security-severity"`
	}
	sarifText struct {
		Text string `json:"text"`
	}
	sarifResult struct {
		RuleID              string             `json:"ruleId"`
		RuleIndex           int                `json:"ruleIndex"`
		Level               string             `json:"level"`
		Message             sarifText          `json:"message"`
		Locations           []sarifLocation    `json:"locations"`
		PartialFingerprints map[string]string  `json:"partialFingerprints"`
		CodeFlows           []sarifCodeFlow    `json:"codeFlows,omitempty"`
		Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	}
	sarifLocation struct {
		PhysicalLocation sarifPhysical `json:"physicalLocation"`
		Message          *sarifText    `json:"message,omitempty"`
	}
	sarifPhysical struct {
		ArtifactLocation sarifArtifact `json:"artifactLocation"`
		Region           sarifRegion   `json:"region"`
	}
	sarifArtifact struct {
		URI string `json:"uri"`
	}
	sarifRegion struct {
		StartLine   int `json:"startLine"`
		StartColumn int `json:"startColumn,omitempty"`
	}
	sarifCodeFlow struct {
		ThreadFlows []sarifThreadFlow `json:"threadFlows"`
	}
	sarifThreadFlow struct {
		Locations []sarifFlowStep `json:"locations"`
	}
	sarifFlowStep struct {
		Location sarifLocation `json:"location"`
	}
	sarifSuppression struct {
		Kind          string `json:"kind"`
		Justification string `json:"justification"`
	}
)

// SARIF writes a SARIF 2.1.0 log for GitHub code scanning.
func SARIF(w io.Writer, r finding.Result) error {
	fs := sorted(r.Findings)
	all := slices.Clone(fs)
	for _, ig := range r.Ignored {
		all = append(all, ig.Finding)
	}
	rules, index := sarifRules(all)

	results := make([]sarifResult, 0, len(all))
	for _, f := range fs {
		results = append(results, sarifResultOf(f, index))
	}
	for _, ig := range r.Ignored {
		res := sarifResultOf(ig.Finding, index)
		kind := "external"
		if ig.Source == "comment" {
			kind = "inSource"
		}
		res.Suppressions = []sarifSuppression{{Kind: kind, Justification: ig.Reason}}
		results = append(results, res)
	}

	return writeJSON(w, sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "Assay", Version: r.Version, Rules: rules}},
			Results: results,
		}},
	})
}

// sarifRules describes each rule once, by its worst finding, and says where each one is in the list.
func sarifRules(fs []finding.Finding) ([]sarifRule, map[string]int) {
	worst := map[string]finding.Finding{}
	cwes := map[string][]string{}
	for _, f := range fs {
		if w, ok := worst[f.RuleID]; !ok || f.Severity > w.Severity {
			worst[f.RuleID] = f
		}
		if c := strings.ToLower(strings.TrimSpace(f.CWE)); c != "" {
			cwes[f.RuleID] = append(cwes[f.RuleID], "external/cwe/"+c)
		}
	}
	rules := make([]sarifRule, 0, len(worst))
	index := make(map[string]int, len(worst))
	for _, id := range slices.Sorted(maps.Keys(worst)) {
		f := worst[id]
		slices.Sort(cwes[id])
		title := first(f.Title, id)
		index[id] = len(rules)
		rules = append(rules, sarifRule{
			ID:               id,
			Name:             cut(title, maxRuleName),
			ShortDescription: sarifText{cut(title, maxRuleText)},
			FullDescription:  sarifText{cut(first(f.Message, title), maxRuleText)},
			Help:             sarifText{first(f.Fix, f.Message, title)},
			Properties: sarifRuleProps{
				Tags:             append([]string{"security"}, slices.Compact(cwes[id])...),
				SecuritySeverity: securitySeverity(f.Severity),
			},
		})
	}
	return rules, index
}

func sarifResultOf(f finding.Finding, index map[string]int) sarifResult {
	uri := sarifArtifact{relativeURI(f.Path)}
	res := sarifResult{
		RuleID:    f.RuleID,
		RuleIndex: index[f.RuleID],
		Level:     sarifLevel(f.Severity),
		Message:   sarifText{first(f.Message, f.Title, f.RuleID)},
		Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
			ArtifactLocation: uri,
			Region:           sarifRegion{StartLine: max(1, f.Line), StartColumn: max(1, f.Column)},
		}}},
		PartialFingerprints: map[string]string{"assay/v1": f.Fingerprint},
	}
	if len(f.Trace) > 0 {
		steps := make([]sarifFlowStep, 0, len(f.Trace))
		for i, s := range f.Trace {
			where := uri
			if s.Path != "" {
				where = sarifArtifact{relativeURI(s.Path)}
			}
			steps = append(steps, sarifFlowStep{sarifLocation{
				PhysicalLocation: sarifPhysical{ArtifactLocation: where, Region: sarifRegion{StartLine: max(1, s.Line)}},
				Message:          &sarifText{first(s.Note, fmt.Sprintf("Step %d", i+1))},
			}})
		}
		res.CodeFlows = []sarifCodeFlow{{ThreadFlows: []sarifThreadFlow{{Locations: steps}}}}
	}
	return res
}

func sarifLevel(s finding.Severity) string {
	switch s {
	case finding.Critical, finding.High:
		return "error"
	case finding.Medium:
		return "warning"
	}
	return "note"
}

func securitySeverity(s finding.Severity) string {
	switch s {
	case finding.Critical:
		return "9.5"
	case finding.High:
		return "8.0"
	case finding.Medium:
		return "5.5"
	case finding.Low:
		return "3.0"
	}
	return "1.0"
}

// relativeURI percent-encodes every byte that is not plainly safe. Encoding ":"
// and dropping leading slashes means a path can never be read as having a
// scheme ("javascript:x") or a host ("//evil.example/x").
func relativeURI(p string) string {
	var b strings.Builder
	for _, c := range []byte(strings.TrimLeft(p, "/")) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', strings.IndexByte("-._~/", c) >= 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
