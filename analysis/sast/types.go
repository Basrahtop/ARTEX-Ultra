// Package sast implements an enterprise-grade static application security
// testing (SAST) and CWE analysis engine. It normalizes SARIF 2.1.0 and native
// analyzer diagnostics (Semgrep, CodeQL, gosec, Bandit, Cppcheck, clang-tidy,
// Trivy), provides bounded cross-function code slicing for LLM-assisted triage,
// and screens untrusted repository content for prompt-injection taint.
package sast

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MaxSARIFBytes bounds untrusted SARIF/XML/JSON diagnostic payloads to prevent
// memory exhaustion on malformed or adversarial inputs.
const MaxSARIFBytes = 32 << 20 // 32 MiB

// MaxIssuesPerScan caps normalized findings per scan so runaway rulesets cannot
// overwhelm storage or downstream consumers.
const MaxIssuesPerScan = 5000

// AnalyzerInfo reports the availability and version of one static analyzer on
// the current host/container.
type AnalyzerInfo struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Languages   []string `json:"languages"`
	Installed   bool     `json:"installed"`
	BinaryPath  string   `json:"binary_path,omitempty"`
	Version     string   `json:"version,omitempty"`
	OutputMode  string   `json:"output_mode"` // sarif | xml | text | json
	Description string   `json:"description"`
}

// FlowStep is one node along a cross-function taint/data-flow trace (mapped
// from SARIF codeFlows[].threadFlows[].locations[]).
type FlowStep struct {
	Step      int    `json:"step"`
	FilePath  string `json:"file_path"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line,omitempty"`
	StartCol  int    `json:"start_col,omitempty"`
	Message   string `json:"message,omitempty"`
	Snippet   string `json:"snippet,omitempty"`
}

// Issue is one deduplicated, normalized static analysis finding.
type Issue struct {
	Fingerprint string     `json:"fingerprint"`
	Tool        string     `json:"tool"`
	RuleID      string     `json:"rule_id"`
	RuleName    string     `json:"rule_name,omitempty"`
	CWE         string     `json:"cwe,omitempty"`      // canonical "CWE-79", etc.
	CWEList     []string   `json:"cwe_list,omitempty"` // all extracted CWEs
	Severity    string     `json:"severity"`           // critical | high | medium | low | info
	Confidence  string     `json:"confidence,omitempty"`
	FilePath    string     `json:"file_path"`
	StartLine   int        `json:"start_line"`
	EndLine     int        `json:"end_line,omitempty"`
	StartCol    int        `json:"start_col,omitempty"`
	EndCol      int        `json:"end_col,omitempty"`
	Message     string     `json:"message"`
	Snippet     string     `json:"snippet,omitempty"`
	DataFlow    []FlowStep `json:"data_flow,omitempty"`
	Tags        []string   `json:"tags,omitempty"`
	HelpURI     string     `json:"help_uri,omitempty"`
	Tainted     bool       `json:"tainted,omitempty"`
	TaintReason string     `json:"taint_reason,omitempty"`
}

// AnalyzerRun records the execution telemetry for one analyzer inside a scan.
type AnalyzerRun struct {
	Analyzer   string `json:"analyzer"`
	Status     string `json:"status"` // succeeded | skipped | failed
	IssueCount int    `json:"issue_count"`
	DurationMs int64  `json:"duration_ms"`
	ExitCode   int    `json:"exit_code,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ScanSummary aggregates severity and CWE counts across normalized issues.
type ScanSummary struct {
	Total        int            `json:"total"`
	BySeverity   map[string]int `json:"by_severity"`
	ByTool       map[string]int `json:"by_tool"`
	ByCWE        map[string]int `json:"by_cwe"`
	TaintedCount int            `json:"tainted_count"`
}

// ScanOptions controls one SAST scan execution.
type ScanOptions struct {
	TargetDir  string        `json:"target_dir"`
	Analyzers  []string      `json:"analyzers,omitempty"` // empty = auto-select installed applicable analyzers
	CodeQLDB   string        `json:"codeql_db,omitempty"` // optional prebuilt CodeQL DB path
	CodeQLLang string        `json:"codeql_lang,omitempty"`
	Timeout    time.Duration `json:"-"`
	MaxIssues  int           `json:"max_issues,omitempty"`
}

// ScanResult is the structured outcome of running one or more analyzers.
type ScanResult struct {
	TargetDir    string        `json:"target_dir"`
	StartedAt    time.Time     `json:"started_at"`
	CompletedAt  time.Time     `json:"completed_at"`
	AnalyzerRuns []AnalyzerRun `json:"analyzer_runs"`
	Issues       []Issue       `json:"issues"`
	Summary      ScanSummary   `json:"summary"`
}

// CodeLine is one 1-indexed line in a bounded code slice.
type CodeLine struct {
	Number int    `json:"number"`
	Text   string `json:"text"`
}

// CallerRef is one cross-file or in-file call site referencing the enclosing
// symbol of a static finding.
type CallerRef struct {
	FilePath string `json:"file_path"`
	Line     int    `json:"line"`
	Text     string `json:"text"`
}

// CodeSlice is a bounded, taint-checked code context window around a finding.
type CodeSlice struct {
	FilePath          string      `json:"file_path"`
	StartLine         int         `json:"start_line"`
	EndLine           int         `json:"end_line"`
	FocusLine         int         `json:"focus_line"`
	EnclosingFunction string      `json:"enclosing_function,omitempty"`
	Lines             []CodeLine  `json:"lines"`
	Callers           []CallerRef `json:"callers,omitempty"`
	Tainted           bool        `json:"tainted"`
	TaintReason       string      `json:"taint_reason,omitempty"`
}

var cwePattern = regexp.MustCompile(`(?i)\bCWE[-_:\s]?0*(\d{1,5})\b`)

// ExtractCWEs extracts and canonicalizes all CWE identifiers ("CWE-89", etc.)
// from arbitrary rule metadata strings in stable order without duplicates.
func ExtractCWEs(inputs ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, in := range inputs {
		if in == "" {
			continue
		}
		for _, m := range cwePattern.FindAllStringSubmatch(in, -1) {
			if len(m) < 2 {
				continue
			}
			n, err := strconv.Atoi(m[1])
			if err != nil || n <= 0 {
				continue
			}
			canon := fmt.Sprintf("CWE-%d", n)
			if !seen[canon] {
				seen[canon] = true
				out = append(out, canon)
			}
		}
	}
	return out
}

// NormalizeSeverity maps SARIF levels, tool severities, or CVSS numeric scores
// into the canonical five-level scale: critical, high, medium, low, info.
func NormalizeSeverity(raw string, securityScore float64) string {
	if securityScore >= 9.0 {
		return "critical"
	}
	if securityScore >= 7.0 {
		return "high"
	}
	if securityScore >= 4.0 {
		return "medium"
	}
	if securityScore > 0 {
		return "low"
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "crit", "blocker":
		return "critical"
	case "high", "error", "err", "severe":
		return "high"
	case "medium", "moderate", "warning", "warn":
		return "medium"
	case "low", "minor":
		return "low"
	default:
		return "info"
	}
}

// SeverityRank returns a sortable rank (higher = more severe).
func SeverityRank(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}

// ComputeFingerprint produces a stable, tool-scoped deduplication key.
func ComputeFingerprint(tool, ruleID, filePath string, startLine int, cwe string) string {
	raw := strings.ToLower(strings.TrimSpace(tool)) + "|" +
		strings.TrimSpace(ruleID) + "|" +
		strings.ReplaceAll(strings.TrimSpace(filePath), "\\", "/") + "|" +
		strconv.Itoa(startLine) + "|" +
		strings.ToUpper(strings.TrimSpace(cwe))
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

// BuildSummary computes aggregate counts over normalized issues.
func BuildSummary(issues []Issue) ScanSummary {
	sum := ScanSummary{
		Total: len(issues),
		BySeverity: map[string]int{
			"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
		},
		ByTool: map[string]int{},
		ByCWE:  map[string]int{},
	}
	for _, iss := range issues {
		sev := NormalizeSeverity(iss.Severity, 0)
		sum.BySeverity[sev]++
		if iss.Tool != "" {
			sum.ByTool[iss.Tool]++
		}
		if iss.CWE != "" {
			sum.ByCWE[iss.CWE]++
		}
		if iss.Tainted {
			sum.TaintedCount++
		}
	}
	return sum
}
