package intelqa

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ExtractedIOC is one normalized indicator or reference extracted from an advisory.
type ExtractedIOC struct {
	Type  string `json:"type"` // ip | domain | url | sha256 | sha1 | md5 | cve | cwe | attack_technique
	Value string `json:"value"`
}

// SearchableChunk is the input shape for BM25 ranking over stored chunks.
type SearchableChunk struct {
	DocumentID   int64  `json:"document_id"`
	DocumentName string `json:"document_name,omitempty"`
	Seq          int    `json:"seq"`
	SectionTitle string `json:"section_title"`
	Content      string `json:"content"`
	Tainted      bool   `json:"tainted"`
}

// RankedChunk is a scored retrieval match with its exact citation handle.
type RankedChunk struct {
	Citation     string  `json:"citation"` // e.g. "[doc:12#chunk:4]"
	DocumentID   int64   `json:"document_id"`
	DocumentName string  `json:"document_name,omitempty"`
	Seq          int     `json:"seq"`
	SectionTitle string  `json:"section_title"`
	Score        float64 `json:"score"`
	Snippet      string  `json:"snippet"`
	Tainted      bool    `json:"tainted"`
}

// CitationAudit reports whether every [doc:X#chunk:Y] citation in an answer is
// backed by the retrieved evidence set.
type CitationAudit struct {
	TotalCount int      `json:"total_count"`
	Valid      []string `json:"valid"`
	Invalid    []string `json:"invalid"`
	Grounded   bool     `json:"grounded"`
}

// TimelineEvent is one source-cited chronological entry in a threat timeline.
type TimelineEvent struct {
	Timestamp  string   `json:"timestamp"` // RFC3339 or YYYY-MM-DD
	Summary    string   `json:"summary"`
	Actors     []string `json:"actors,omitempty"`
	Techniques []string `json:"techniques,omitempty"`
	Citations  []string `json:"citations"`
	Uncited    bool     `json:"uncited,omitempty"`
}

var (
	sha256Re = regexp.MustCompile(`\b[a-fA-F0-9]{64}\b`)
	sha1Re   = regexp.MustCompile(`\b[a-fA-F0-9]{40}\b`)
	md5Re    = regexp.MustCompile(`\b[a-fA-F0-9]{32}\b`)
	cveRe    = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)
	cweRe    = regexp.MustCompile(`(?i)\bCWE-\d{1,5}\b`)
	attackRe = regexp.MustCompile(`\bT1\d{3}(?:\.\d{3})?\b`)
	urlRe    = regexp.MustCompile(`(?i)\b(?:https?|hxxps?)(?:\[:\]|:)//(?:\[\.\]|\[:\]|[^\s"'<>)\[\]]){4,240}`)
	ipv4Re   = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\[\.\]|\.)){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	domainRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\[\.\]|\.)){1,5}[a-z]{2,16}\b`)
	citeRe   = regexp.MustCompile(`\[doc:(\d+)#chunk:(\d+)\]`)
	tokenRe  = regexp.MustCompile(`[a-zA-Z0-9_.-]{2,}`)
)

var nonDomainTLDs = map[string]bool{
	"go": true, "py": true, "js": true, "ts": true, "tsx": true, "jsx": true,
	"json": true, "yaml": true, "yml": true, "toml": true, "xml": true, "html": true,
	"txt": true, "md": true, "pdf": true, "csv": true, "log": true, "sql": true,
	"exe": true, "dll": true, "so": true, "dylib": true, "bin": true, "elf": true,
	"zip": true, "tar": true, "gz": true, "sh": true, "bat": true, "ps1": true,
	"c": true, "h": true, "cpp": true, "rs": true, "java": true, "php": true,
}

// ExtractIndicators extracts defanged and fanged IOCs, CVEs, CWEs, and MITRE
// ATT&CK technique IDs with deduplication and false-positive filtering.
func ExtractIndicators(text string) []ExtractedIOC {
	const maxTotal = 500
	seen := map[string]bool{}
	var out []ExtractedIOC
	add := func(typ, val string) {
		if len(out) >= maxTotal {
			return
		}
		key := typ + ":" + val
		if val == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ExtractedIOC{Type: typ, Value: val})
	}

	// Track hex strings already captured by longer hash formats so SHA-256
	// substrings are never double-reported as SHA-1/MD5.
	longerHashes := map[string]bool{}
	for _, m := range sha256Re.FindAllString(text, -1) {
		v := strings.ToLower(m)
		longerHashes[v] = true
		add("sha256", v)
	}
	for _, m := range sha1Re.FindAllString(text, -1) {
		v := strings.ToLower(m)
		if !isHashSubstring(v, longerHashes) {
			longerHashes[v] = true
			add("sha1", v)
		}
	}
	for _, m := range md5Re.FindAllString(text, -1) {
		v := strings.ToLower(m)
		if !isHashSubstring(v, longerHashes) {
			add("md5", v)
		}
	}

	for _, m := range cveRe.FindAllString(text, -1) {
		add("cve", strings.ToUpper(m))
	}
	for _, m := range cweRe.FindAllString(text, -1) {
		add("cwe", strings.ToUpper(m))
	}
	for _, m := range attackRe.FindAllString(text, -1) {
		add("attack_technique", strings.ToUpper(m))
	}

	for _, m := range urlRe.FindAllString(text, -1) {
		refanged := refang(m)
		refanged = strings.TrimRight(refanged, ".,;:)")
		add("url", refanged)
	}
	for _, m := range ipv4Re.FindAllString(text, -1) {
		ip := refang(m)
		if ip == "0.0.0.0" || ip == "127.0.0.1" || ip == "255.255.255.255" {
			continue
		}
		add("ip", ip)
	}
	for _, m := range domainRe.FindAllString(text, -1) {
		d := strings.ToLower(refang(m))
		parts := strings.Split(d, ".")
		if len(parts) < 2 {
			continue
		}
		tld := parts[len(parts)-1]
		if nonDomainTLDs[tld] {
			continue
		}
		add("domain", d)
	}
	return out
}

func refang(s string) string {
	r := strings.NewReplacer(
		"hxxps://", "https://",
		"hxxp://", "http://",
		"HXXPS://", "https://",
		"HXXP://", "http://",
		"[:]", ":",
		"[.]", ".",
		"(.)", ".",
	)
	return r.Replace(s)
}

func isHashSubstring(sub string, longer map[string]bool) bool {
	for full := range longer {
		if len(full) > len(sub) && strings.Contains(full, sub) {
			return true
		}
	}
	return false
}

// RankChunksBM25 scores candidate chunks against query using Okapi BM25
// (k1=1.5, b=0.75) plus exact phrase boost and returns the top-limit results.
func RankChunksBM25(query string, chunks []SearchableChunk, limit int) []RankedChunk {
	if limit <= 0 {
		limit = 10
	}
	qTokens := tokenize(query)
	if len(qTokens) == 0 || len(chunks) == 0 {
		return []RankedChunk{}
	}

	N := float64(len(chunks))
	docTokens := make([][]string, len(chunks))
	docFreq := map[string]int{}
	totalLen := 0

	for i, ch := range chunks {
		toks := tokenize(ch.SectionTitle + " " + ch.Content)
		docTokens[i] = toks
		totalLen += len(toks)
		seen := map[string]bool{}
		for _, t := range toks {
			if !seen[t] {
				seen[t] = true
				docFreq[t]++
			}
		}
	}
	avgDL := float64(totalLen) / N
	if avgDL <= 0 {
		avgDL = 1
	}

	const k1 = 1.5
	const b = 0.75
	lowerQuery := strings.ToLower(strings.TrimSpace(query))

	ranked := make([]RankedChunk, 0, len(chunks))
	for i, ch := range chunks {
		tf := map[string]int{}
		for _, t := range docTokens[i] {
			tf[t]++
		}
		dl := float64(len(docTokens[i]))
		score := 0.0
		for _, qt := range qTokens {
			f := float64(tf[qt])
			if f == 0 {
				continue
			}
			df := float64(docFreq[qt])
			idf := math.Log(1.0 + (N-df+0.5)/(df+0.5))
			score += idf * ((f * (k1 + 1.0)) / (f + k1*(1.0-b+b*(dl/avgDL))))
		}
		if score <= 0 {
			continue
		}
		if len(lowerQuery) >= 4 && strings.Contains(strings.ToLower(ch.Content), lowerQuery) {
			score *= 1.35
		}
		ranked = append(ranked, RankedChunk{
			Citation:     FormatCitation(ch.DocumentID, ch.Seq),
			DocumentID:   ch.DocumentID,
			DocumentName: ch.DocumentName,
			Seq:          ch.Seq,
			SectionTitle: ch.SectionTitle,
			Score:        math.Round(score*1000) / 1000,
			Snippet:      buildSnippet(ch.Content, qTokens, 360),
			Tainted:      ch.Tainted,
		})
	}

	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].Score != ranked[j].Score {
			return ranked[i].Score > ranked[j].Score
		}
		if ranked[i].DocumentID != ranked[j].DocumentID {
			return ranked[i].DocumentID < ranked[j].DocumentID
		}
		return ranked[i].Seq < ranked[j].Seq
	})
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	return ranked
}

// FormatCitation returns the canonical provenance handle for one chunk.
func FormatCitation(docID int64, seq int) string {
	return fmt.Sprintf("[doc:%d#chunk:%d]", docID, seq)
}

// VerifyCitations checks every [doc:X#chunk:Y] reference inside an answer
// against the set of actually retrieved citations.
func VerifyCitations(answer string, validRefs map[string]bool) CitationAudit {
	matches := citeRe.FindAllString(answer, -1)
	seen := map[string]bool{}
	audit := CitationAudit{Valid: []string{}, Invalid: []string{}}
	for _, m := range matches {
		if seen[m] {
			continue
		}
		seen[m] = true
		if validRefs[m] {
			audit.Valid = append(audit.Valid, m)
		} else {
			audit.Invalid = append(audit.Invalid, m)
		}
	}
	audit.TotalCount = len(audit.Valid) + len(audit.Invalid)
	audit.Grounded = audit.TotalCount > 0 && len(audit.Invalid) == 0
	return audit
}

// NormalizeTimeline validates timestamps, flags uncited events, and orders
// timeline entries chronologically.
func NormalizeTimeline(events []TimelineEvent) ([]TimelineEvent, error) {
	if len(events) == 0 {
		return nil, errors.New("timeline must contain at least one event")
	}
	type parsed struct {
		t  time.Time
		ev TimelineEvent
	}
	items := make([]parsed, 0, len(events))
	for i, ev := range events {
		ts := strings.TrimSpace(ev.Timestamp)
		if ts == "" {
			return nil, fmt.Errorf("event %d missing timestamp", i+1)
		}
		parsedTime, err := parseEventTime(ts)
		if err != nil {
			return nil, fmt.Errorf("event %d invalid timestamp %q: %w", i+1, ts, err)
		}
		summary := strings.TrimSpace(ev.Summary)
		if summary == "" {
			return nil, fmt.Errorf("event %d missing summary", i+1)
		}
		ev.Timestamp = ts
		ev.Summary = summary
		ev.Uncited = len(ev.Citations) == 0
		items = append(items, parsed{t: parsedTime, ev: ev})
	}
	sort.SliceStable(items, func(i, j int) bool {
		return items[i].t.Before(items[j].t)
	})
	out := make([]TimelineEvent, len(items))
	for i, it := range items {
		out[i] = it.ev
	}
	return out, nil
}

func parseEventTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02", "2006-01"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("expected RFC3339, YYYY-MM-DD, or YYYY-MM")
}

func tokenize(s string) []string {
	matches := tokenRe.FindAllString(strings.ToLower(s), -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		m = strings.Trim(m, ".-_")
		if len(m) >= 2 {
			out = append(out, m)
		}
	}
	return out
}

func buildSnippet(content string, qTokens []string, maxLen int) string {
	lower := strings.ToLower(content)
	bestPos := 0
	for _, qt := range qTokens {
		if idx := strings.Index(lower, qt); idx >= 0 {
			bestPos = idx
			break
		}
	}
	start := bestPos - maxLen/3
	if start < 0 {
		start = 0
	}
	end := start + maxLen
	if end > len(content) {
		end = len(content)
	}
	snippet := strings.TrimSpace(content[start:end])
	if start > 0 {
		snippet = "…" + snippet
	}
	if end < len(content) {
		snippet += "…"
	}
	return snippet
}
