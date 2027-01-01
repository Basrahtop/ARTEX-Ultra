package sast

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/security/policy"
)

// sarifDocument captures the SARIF 2.1.0 subset emitted by Semgrep, CodeQL,
// gosec, Bandit, Trivy, and clang/sarif-tools.
type sarifDocument struct {
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifToolComponent `json:"driver"`
}

type sarifToolComponent struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	ShortDescription     *sarifMessage     `json:"shortDescription"`
	FullDescription      *sarifMessage     `json:"fullDescription"`
	HelpURI              string            `json:"helpUri"`
	DefaultConfiguration *sarifRuleConfig  `json:"defaultConfiguration"`
	Properties           map[string]any    `json:"properties"`
	Relationships        []sarifRelation   `json:"relationships"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifRelation struct {
	Target *sarifRelationTarget `json:"target"`
}

type sarifRelationTarget struct {
	ID string `json:"id"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           *int              `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	CodeFlows           []sarifCodeFlow   `json:"codeFlows"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation"`
	Message          *sarifMessage          `json:"message"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation *sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int            `json:"startLine"`
	EndLine     int            `json:"endLine"`
	StartColumn int            `json:"startColumn"`
	EndColumn   int            `json:"endColumn"`
	Snippet     *sarifSnippet  `json:"snippet"`
}

type sarifSnippet struct {
	Text string `json:"text"`
}

type sarifCodeFlow struct {
	ThreadFlows []sarifThreadFlow `json:"threadFlows"`
}

type sarifThreadFlow struct {
	Locations []sarifThreadFlowLocation `json:"locations"`
}

type sarifThreadFlowLocation struct {
	Location *sarifLocation `json:"location"`
}

// ParseSARIF parses and normalizes a SARIF 2.1.0 document. Untrusted text
// fields (messages, snippets, data-flow annotations) are screened via
// security/policy.ScanContent so prompt-injection payloads hidden inside
// analyzed source code are explicitly flagged as tainted.
func ParseSARIF(raw []byte, fallbackTool string) ([]Issue, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty SARIF payload")
	}
	if len(raw) > MaxSARIFBytes {
		return nil, fmt.Errorf("SARIF payload exceeds %d byte limit", MaxSARIFBytes)
	}
	var doc sarifDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("invalid SARIF JSON: %w", err)
	}
	if len(doc.Runs) == 0 {
		return []Issue{}, nil
	}

	seen := map[string]bool{}
	issues := make([]Issue, 0, 64)

	for _, run := range doc.Runs {
		toolName := strings.TrimSpace(run.Tool.Driver.Name)
		if toolName == "" {
			toolName = strings.TrimSpace(fallbackTool)
		}
		if toolName == "" {
			toolName = "sarif"
		}
		rulesByID := make(map[string]sarifRule, len(run.Tool.Driver.Rules))
		for _, r := range run.Tool.Driver.Rules {
			if r.ID != "" {
				rulesByID[r.ID] = r
			}
		}

		for _, res := range run.Results {
			if len(issues) >= MaxIssuesPerScan {
				break
			}
			var rule *sarifRule
			if res.RuleIndex != nil && *res.RuleIndex >= 0 && *res.RuleIndex < len(run.Tool.Driver.Rules) {
				r := run.Tool.Driver.Rules[*res.RuleIndex]
				rule = &r
			} else if r, ok := rulesByID[res.RuleID]; ok {
				rule = &r
			}

			ruleID := strings.TrimSpace(res.RuleID)
			if ruleID == "" && rule != nil {
				ruleID = strings.TrimSpace(rule.ID)
			}
			if ruleID == "" {
				ruleID = "unknown-rule"
			}

			filePath, startLine, endLine, startCol, endCol, snippet := extractPrimaryLocation(res.Locations)
			msg := strings.TrimSpace(res.Message.Text)
			if msg == "" {
				msg = strings.TrimSpace(res.Message.Markdown)
			}
			if msg == "" && rule != nil && rule.ShortDescription != nil {
				msg = strings.TrimSpace(rule.ShortDescription.Text)
			}
			if msg == "" {
				msg = ruleID
			}

			tags, cwes, score, propSev, confidence := extractMetadata(rule, res)
			cwes = append(cwes, ExtractCWEs(ruleID, msg)...)
			cwes = dedupeStrings(cwes)
			primaryCWE := ""
			if len(cwes) > 0 {
				primaryCWE = cwes[0]
			}

			rawLevel := res.Level
			if rawLevel == "" && rule != nil && rule.DefaultConfiguration != nil {
				rawLevel = rule.DefaultConfiguration.Level
			}
			if propSev != "" {
				rawLevel = propSev
			}
			sev := NormalizeSeverity(rawLevel, score)

			flow := extractCodeFlow(res.CodeFlows)
			fp := ComputeFingerprint(toolName, ruleID, filePath, startLine, primaryCWE)
			if seen[fp] {
				continue
			}
			seen[fp] = true

			ruleName := ""
			helpURI := ""
			if rule != nil {
				ruleName = strings.TrimSpace(rule.Name)
				helpURI = strings.TrimSpace(rule.HelpURI)
			}

			iss := Issue{
				Fingerprint: fp,
				Tool:        toolName,
				RuleID:      ruleID,
				RuleName:    ruleName,
				CWE:         primaryCWE,
				CWEList:     cwes,
				Severity:    sev,
				Confidence:  confidence,
				FilePath:    filePath,
				StartLine:   startLine,
				EndLine:     endLine,
				StartCol:    startCol,
				EndCol:      endCol,
				Message:     truncateText(msg, 2000),
				Snippet:     truncateText(snippet, 2000),
				DataFlow:    flow,
				Tags:        tags,
				HelpURI:     helpURI,
			}
			applyTaintCheck(&iss)
			issues = append(issues, iss)
		}
	}

	sortIssues(issues)
	return issues, nil
}

func extractPrimaryLocation(locs []sarifLocation) (filePath string, startLine, endLine, startCol, endCol int, snippet string) {
	if len(locs) == 0 || locs[0].PhysicalLocation == nil {
		return "", 0, 0, 0, 0, ""
	}
	pl := locs[0].PhysicalLocation
	if pl.ArtifactLocation != nil {
		filePath = sanitizeArtifactURI(pl.ArtifactLocation.URI)
	}
	if pl.Region != nil {
		startLine = max(pl.Region.StartLine, 0)
		endLine = max(pl.Region.EndLine, 0)
		startCol = max(pl.Region.StartColumn, 0)
		endCol = max(pl.Region.EndColumn, 0)
		if pl.Region.Snippet != nil {
			snippet = strings.TrimSpace(pl.Region.Snippet.Text)
		}
	}
	return
}

func extractCodeFlow(flows []sarifCodeFlow) []FlowStep {
	if len(flows) == 0 {
		return nil
	}
	var out []FlowStep
	const maxSteps = 32
	for _, cf := range flows {
		for _, tf := range cf.ThreadFlows {
			for _, tfl := range tf.Locations {
				if len(out) >= maxSteps {
					return out
				}
				if tfl.Location == nil || tfl.Location.PhysicalLocation == nil {
					continue
				}
				pl := tfl.Location.PhysicalLocation
				step := FlowStep{Step: len(out) + 1}
				if pl.ArtifactLocation != nil {
					step.FilePath = sanitizeArtifactURI(pl.ArtifactLocation.URI)
				}
				if pl.Region != nil {
					step.StartLine = max(pl.Region.StartLine, 0)
					step.EndLine = max(pl.Region.EndLine, 0)
					step.StartCol = max(pl.Region.StartColumn, 0)
					if pl.Region.Snippet != nil {
						step.Snippet = truncateText(strings.TrimSpace(pl.Region.Snippet.Text), 400)
					}
				}
				if tfl.Location.Message != nil {
					step.Message = truncateText(strings.TrimSpace(tfl.Location.Message.Text), 400)
				}
				out = append(out, step)
			}
			// Keep the first concrete thread flow per finding to avoid explosion.
			if len(out) > 0 {
				return out
			}
		}
	}
	return out
}

func extractMetadata(rule *sarifRule, res sarifResult) (tags []string, cwes []string, score float64, propSev, confidence string) {
	collectProps := func(m map[string]any) {
		if len(m) == 0 {
			return
		}
		if rawTags, ok := m["tags"].([]any); ok {
			for _, t := range rawTags {
				if s, ok := t.(string); ok && strings.TrimSpace(s) != "" {
					tags = append(tags, strings.TrimSpace(s))
					cwes = append(cwes, ExtractCWEs(s)...)
				}
			}
		}
		if rawCWE, ok := m["cwe"]; ok {
			switch v := rawCWE.(type) {
			case string:
				cwes = append(cwes, ExtractCWEs(v)...)
			case []any:
				for _, item := range v {
					if s, ok := item.(string); ok {
						cwes = append(cwes, ExtractCWEs(s)...)
					}
				}
			}
		}
		if s := parseFloatProp(m["security-severity"]); s > score {
			score = s
		}
		if s := parseFloatProp(m["cvss"]); s > score {
			score = s
		}
		if sv, ok := m["severity"].(string); ok && strings.TrimSpace(sv) != "" && propSev == "" {
			propSev = strings.TrimSpace(sv)
		}
		if cf, ok := m["precision"].(string); ok && strings.TrimSpace(cf) != "" && confidence == "" {
			confidence = strings.ToLower(strings.TrimSpace(cf))
		}
		if cf, ok := m["confidence"].(string); ok && strings.TrimSpace(cf) != "" && confidence == "" {
			confidence = strings.ToLower(strings.TrimSpace(cf))
		}
	}
	if rule != nil {
		collectProps(rule.Properties)
		for _, rel := range rule.Relationships {
			if rel.Target != nil {
				cwes = append(cwes, ExtractCWEs(rel.Target.ID)...)
			}
		}
	}
	collectProps(res.Properties)
	return dedupeStrings(tags), dedupeStrings(cwes), score, propSev, confidence
}

func parseFloatProp(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		if err == nil {
			return f
		}
	}
	return 0
}

func sanitizeArtifactURI(uri string) string {
	s := strings.TrimSpace(uri)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(s), "file://") {
		if u, err := url.Parse(s); err == nil {
			s = u.Path
		}
	}
	if unescaped, err := url.PathUnescape(s); err == nil {
		s = unescaped
	}
	s = strings.ReplaceAll(s, "\\", "/")
	s = filepath.ToSlash(filepath.Clean(s))
	s = strings.TrimPrefix(s, "./")
	return s
}

func applyTaintCheck(iss *Issue) {
	var b strings.Builder
	b.WriteString(iss.Message)
	if iss.Snippet != "" {
		b.WriteByte('\n')
		b.WriteString(iss.Snippet)
	}
	for _, step := range iss.DataFlow {
		if step.Message != "" {
			b.WriteByte('\n')
			b.WriteString(step.Message)
		}
		if step.Snippet != "" {
			b.WriteByte('\n')
			b.WriteString(step.Snippet)
		}
	}
	assess := policy.ScanContent(b.String())
	if len(assess.Signals) > 0 {
		iss.Tainted = true
		iss.TaintReason = assess.Reason
	}
}

func sortIssues(issues []Issue) {
	sort.SliceStable(issues, func(i, j int) bool {
		ri, rj := SeverityRank(issues[i].Severity), SeverityRank(issues[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if issues[i].FilePath != issues[j].FilePath {
			return issues[i].FilePath < issues[j].FilePath
		}
		if issues[i].StartLine != issues[j].StartLine {
			return issues[i].StartLine < issues[j].StartLine
		}
		return issues[i].RuleID < issues[j].RuleID
	})
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func truncateText(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "…"
}
