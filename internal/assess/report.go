// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strings"
	"text/tabwriter"
)

// SARIF 2.1.0 constants for CBOM algorithm assessment.
const (
	SARIFSchemaURI   = "https://json.schemastore.org/sarif-2.1.0.json"
	SARIFVersion     = "2.1.0"
	SARIFToolName    = "cagility"
	SARIFToolInfoURI = "https://github.com/omarharoun/cagility"

	SARIFRuleDeprecatedClassical = "cagility/assess-deprecated-classical"
	SARIFRuleQuantumVulnerable   = "cagility/assess-quantum-vulnerable"
	SARIFRuleUnknown             = "cagility/assess-unknown"
)

// FormatJSON renders r as deterministic pretty-printed JSON with a trailing newline.
func FormatJSON(r *Report) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("assessment report must not be nil")
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal assessment JSON: %w", err)
	}
	return append(data, '\n'), nil
}

// WriteJSON writes the assessment report as formatted JSON to w.
func WriteJSON(w io.Writer, r *Report) error {
	data, err := FormatJSON(r)
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write assessment JSON: %w", err)
	}
	return nil
}

// WriteTable writes a human-readable tabular assessment summary to w.
func WriteTable(w io.Writer, r *Report) error {
	if r == nil {
		return fmt.Errorf("assessment report must not be nil")
	}

	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "ASSET\tTYPE\tSTATUS\tCITATION\tMIGRATION\tLOCATIONS"); err != nil {
		return err
	}
	for _, a := range r.Assessments {
		migration := dashIfEmpty(a.MigrationTarget)
		locs := formatLocationsSummary(a)
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			a.Name, a.AssetType, a.Status, a.Citation, migration, locs); err != nil {
			return err
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	_, err := fmt.Fprintf(
		w,
		"\nSummary: total=%d deprecated-classical=%d quantum-vulnerable=%d unknown=%d classical-adequate=%d pq-hybrid-or-standardized=%d\n%s\n",
		r.Summary.Total,
		r.Summary.DeprecatedClassical,
		r.Summary.QuantumVulnerable,
		r.Summary.Unknown,
		r.Summary.ClassicalAdequate,
		r.Summary.PQHybridOrStandardized,
		r.Note,
	)
	return err
}

// FormatMarkdown renders r as a GitHub-flavored Markdown assessment report.
func FormatMarkdown(r *Report) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("assessment report must not be nil")
	}

	var b strings.Builder
	b.WriteString("# cagility CBOM Algorithm Assessment\n\n")
	if r.InputSource != "" {
		fmt.Fprintf(&b, "- **Input CBOM:** `%s` (CycloneDX `%s`)\n\n", escapeMD(r.InputSource), escapeMD(r.CBOMSpecVersion))
	} else {
		fmt.Fprintf(&b, "- **CBOM SpecVersion:** CycloneDX `%s`\n\n", escapeMD(r.CBOMSpecVersion))
	}

	b.WriteString("## Overview\n\n")
	b.WriteString("| Classification | Count |\n")
	b.WriteString("| --- | ---: |\n")
	fmt.Fprintf(&b, "| Total cryptographic assets | %d |\n", r.Summary.Total)
	fmt.Fprintf(&b, "| `deprecated-classical` | %d |\n", r.Summary.DeprecatedClassical)
	fmt.Fprintf(&b, "| `quantum-vulnerable` | %d |\n", r.Summary.QuantumVulnerable)
	fmt.Fprintf(&b, "| `unknown` | %d |\n", r.Summary.Unknown)
	fmt.Fprintf(&b, "| `classical-adequate` | %d |\n", r.Summary.ClassicalAdequate)
	fmt.Fprintf(&b, "| `pq-hybrid-or-standardized` | %d |\n\n", r.Summary.PQHybridOrStandardized)

	b.WriteString("## Assets\n\n")
	if len(r.Assessments) == 0 {
		b.WriteString("No cryptographic assets found in CBOM.\n\n")
	} else {
		b.WriteString("| Asset | Type | Status | Citation | Migration Target | Context |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, a := range r.Assessments {
			fmt.Fprintf(
				&b,
				"| `%s` | %s | `%s` | %s | %s | %s |\n",
				escapeMD(a.Name),
				escapeMD(a.AssetType),
				escapeMD(string(a.Status)),
				escapeMD(a.Citation),
				escapeMD(dashIfEmpty(a.MigrationTarget)),
				escapeMD(formatLocationsSummary(a)),
			)
		}
		b.WriteString("\n")
	}

	b.WriteString(r.Note)
	b.WriteString("\n")
	return []byte(b.String()), nil
}

// WriteMarkdown writes the Markdown assessment report to w.
func WriteMarkdown(w io.Writer, r *Report) error {
	data, err := FormatMarkdown(r)
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write assessment Markdown: %w", err)
	}
	return nil
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool      `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties *sarifRunProps `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name"`
	ShortDescription     sarifMessage    `json:"shortDescription"`
	FullDescription      sarifMessage    `json:"fullDescription"`
	Help                 sarifMessage    `json:"help"`
	DefaultConfiguration sarifRuleConfig `json:"defaultConfiguration"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

type sarifRunProps struct {
	Note    string  `json:"note"`
	Summary Summary `json:"summary"`
}

// FormatSARIF renders r as a deterministic SARIF 2.1.0 JSON document.
func FormatSARIF(r *Report) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("assessment report must not be nil")
	}

	fallbackURI := sanitizeArtifactURI(r.InputSource)
	results := make([]sarifResult, 0)

	for _, a := range r.Assessments {
		ruleID, level, include := sarifRuleForStatus(a.Status)
		if !include {
			continue
		}

		msg := fmt.Sprintf("CBOM asset %q (%s) classified as %s (%s): %s", a.Name, a.AssetType, a.Status, a.Citation, a.Rationale)
		if a.MigrationTarget != "" {
			msg += fmt.Sprintf(" Recommended target: %s.", a.MigrationTarget)
		}

		locURI := fallbackURI
		startLine := 1
		if len(a.Locations) > 0 && a.Locations[0].File != "" {
			locURI = sanitizeArtifactURI(a.Locations[0].File)
			if a.Locations[0].Line > 0 {
				startLine = a.Locations[0].Line
			}
		}

		fp := sarifFingerprint(ruleID, a.BOMRef, a.Name, locURI, startLine)
		props := map[string]any{
			"status":   string(a.Status),
			"citation": a.Citation,
			"source":   a.Source,
		}
		if len(a.Services) > 0 {
			props["services"] = a.Services
		}

		results = append(results, sarifResult{
			RuleID:  ruleID,
			Level:   level,
			Message: sarifMessage{Text: msg},
			Locations: []sarifLocation{
				{
					PhysicalLocation: &sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: locURI},
						Region:           &sarifRegion{StartLine: startLine},
					},
					LogicalLocations: []sarifLogicalLocation{
						{
							Name:               a.Name,
							FullyQualifiedName: a.BOMRef,
							Kind:               "cryptographic-asset",
						},
					},
				},
			},
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": fp,
			},
			Properties: props,
		})
	}

	log := sarifLog{
		Schema:  SARIFSchemaURI,
		Version: SARIFVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           SARIFToolName,
						Version:        r.ToolVersion,
						InformationURI: SARIFToolInfoURI,
						Rules:          sarifRules(),
					},
				},
				Results: results,
				Properties: &sarifRunProps{
					Note:    r.Note,
					Summary: r.Summary,
				},
			},
		},
	}

	data, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal assessment SARIF: %w", err)
	}
	return append(data, '\n'), nil
}

// WriteSARIF writes the SARIF 2.1.0 assessment document to w.
func WriteSARIF(w io.Writer, r *Report) error {
	data, err := FormatSARIF(r)
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write assessment SARIF: %w", err)
	}
	return nil
}

func sarifRuleForStatus(status Status) (ruleID, level string, include bool) {
	switch status {
	case StatusDeprecatedClassical:
		return SARIFRuleDeprecatedClassical, "error", true
	case StatusQuantumVulnerable:
		return SARIFRuleQuantumVulnerable, "warning", true
	case StatusUnknown:
		return SARIFRuleUnknown, "warning", true
	default:
		return "", "", false
	}
}

func sarifRules() []sarifRule {
	return []sarifRule{
		{
			ID:               SARIFRuleDeprecatedClassical,
			Name:             "DeprecatedClassicalCryptography",
			ShortDescription: sarifMessage{Text: "CBOM lists a deprecated classical algorithm or protocol."},
			FullDescription:  sarifMessage{Text: "Algorithm or protocol is disallowed under current NIST SP 800-131A / RFC 8996 guidance (e.g. MD5, SHA-1, RC4, 3DES, RSA < 2048-bit, TLS 1.0/1.1)."},
			Help:             sarifMessage{Text: "Replace deprecated algorithms with approved post-quantum or 256-bit classical primitives."},
			DefaultConfiguration: sarifRuleConfig{
				Level: "error",
			},
		},
		{
			ID:               SARIFRuleQuantumVulnerable,
			Name:             "QuantumVulnerableCryptography",
			ShortDescription: sarifMessage{Text: "CBOM lists a quantum-vulnerable public-key algorithm or TLS 1.2 protocol."},
			FullDescription:  sarifMessage{Text: "Classical asymmetric cryptography (RSA, ECDSA, EdDSA, ECDH, DH) is vulnerable to cryptographically relevant quantum computers under NIST IR 8547 and CNSA 2.0 timelines."},
			Help:             sarifMessage{Text: "Plan migration to standardized ML-KEM / hybrid X25519MLKEM768 key exchange and ML-DSA signatures."},
			DefaultConfiguration: sarifRuleConfig{
				Level: "warning",
			},
		},
		{
			ID:               SARIFRuleUnknown,
			Name:             "UnrecognizedCryptographicAsset",
			ShortDescription: sarifMessage{Text: "CBOM contains an unrecognized cryptographic asset."},
			FullDescription:  sarifMessage{Text: "The asset could not be matched to the embedded algorithm registry and fails closed as unknown."},
			Help:             sarifMessage{Text: "Inspect the component name and cryptoProperties in the CBOM to verify what algorithm is deployed."},
			DefaultConfiguration: sarifRuleConfig{
				Level: "warning",
			},
		},
	}
}

func sarifFingerprint(parts ...any) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = fmt.Fprintf(h, "%v|", p)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func sanitizeArtifactURI(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "-" || trimmed == "stdin" {
		return "cbom.json"
	}
	slash := filepath.ToSlash(trimmed)
	for strings.HasPrefix(slash, "./") {
		slash = strings.TrimPrefix(slash, "./")
	}
	for strings.HasPrefix(slash, "../") {
		slash = strings.TrimPrefix(slash, "../")
	}
	slash = strings.TrimPrefix(slash, "/")
	cleaned := path.Clean(slash)
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "..") {
		return "cbom.json"
	}
	return cleaned
}

func formatLocationsSummary(a AssetAssessment) string {
	var parts []string
	if len(a.Locations) > 0 {
		first := a.Locations[0]
		if first.Line > 0 {
			parts = append(parts, fmt.Sprintf("%s:%d", first.File, first.Line))
		} else if first.File != "" {
			parts = append(parts, first.File)
		}
		if len(a.Locations) > 1 {
			parts = append(parts, fmt.Sprintf("+%d more", len(a.Locations)-1))
		}
	}
	if len(a.Services) > 0 {
		parts = append(parts, "svc:"+strings.Join(a.Services, ","))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func escapeMD(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}
