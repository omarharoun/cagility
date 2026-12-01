// SPDX-License-Identifier: Apache-2.0

package prbot

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// cbomDocument models the subset of CycloneDX CBOM JSON needed to locate code findings.
type cbomDocument struct {
	Metadata   *cbomMetadata   `json:"metadata,omitempty"`
	Components []cbomComponent `json:"components,omitempty"`
}

type cbomMetadata struct {
	Component *cbomComponent `json:"component,omitempty"`
}

type cbomComponent struct {
	BOMRef           string           `json:"bom-ref,omitempty"`
	Type             string           `json:"type,omitempty"`
	Name             string           `json:"name,omitempty"`
	Version          string           `json:"version,omitempty"`
	Evidence         *cbomEvidence    `json:"evidence,omitempty"`
	CryptoProperties *cbomCryptoProps `json:"cryptoProperties,omitempty"`
	Properties       []cbomProperty   `json:"properties,omitempty"`
	Components       []cbomComponent  `json:"components,omitempty"`
}

type cbomEvidence struct {
	Occurrences []cbomOccurrence `json:"occurrences,omitempty"`
}

type cbomOccurrence struct {
	BOMRef            string `json:"bom-ref,omitempty"`
	Location          string `json:"location,omitempty"`
	Line              *int   `json:"line,omitempty"`
	Offset            *int   `json:"offset,omitempty"`
	Symbol            string `json:"symbol,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type cbomCryptoProps struct {
	AssetType string `json:"assetType,omitempty"`
}

type cbomProperty struct {
	Name  string `json:"name,omitempty"`
	Value string `json:"value,omitempty"`
}

type codeOccurrence struct {
	ComponentName     string
	ComponentBOMRef   string
	OccurrenceBOMRef  string
	Location          string
	Line              int
	Symbol            string
	AdditionalContext string
}

// parseCBOMOccurrences reads a CycloneDX CBOM JSON document and returns all
// evidence occurrences referencing files.
func parseCBOMOccurrences(cbomPath string) ([]codeOccurrence, error) {
	data, err := os.ReadFile(cbomPath) //nolint:gosec // cbomPath is explicitly supplied by caller scope/options
	if err != nil {
		return nil, fmt.Errorf("read cbom %q: %w", cbomPath, err)
	}

	var doc cbomDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse cbom %q: %w", cbomPath, err)
	}

	var out []codeOccurrence
	var walk func(comp cbomComponent)
	walk = func(comp cbomComponent) {
		if comp.Evidence != nil {
			for _, occ := range comp.Evidence.Occurrences {
				loc := strings.TrimSpace(occ.Location)
				if loc == "" {
					continue
				}
				line := 0
				if occ.Line != nil && *occ.Line > 0 {
					line = *occ.Line
				}
				out = append(out, codeOccurrence{
					ComponentName:     strings.TrimSpace(comp.Name),
					ComponentBOMRef:   strings.TrimSpace(comp.BOMRef),
					OccurrenceBOMRef:  strings.TrimSpace(occ.BOMRef),
					Location:          loc,
					Line:              line,
					Symbol:            strings.TrimSpace(occ.Symbol),
					AdditionalContext: strings.TrimSpace(occ.AdditionalContext),
				})
			}
		}
		for _, child := range comp.Components {
			walk(child)
		}
	}

	if doc.Metadata != nil && doc.Metadata.Component != nil {
		walk(*doc.Metadata.Component)
	}
	for _, comp := range doc.Components {
		walk(comp)
	}

	return out, nil
}

type goModInfo struct {
	ModulePath string
	GoVersion  string
}

// readGoModInfo reads go.mod in repoDir (if present) and extracts the module path and Go version.
func readGoModInfo(repoDir string) (goModInfo, bool, error) {
	if strings.TrimSpace(repoDir) == "" {
		return goModInfo{}, false, nil
	}
	goModPath := filepath.Join(repoDir, "go.mod")
	data, err := os.ReadFile(goModPath) //nolint:gosec // repoDir is validated by Discover/Plan
	if err != nil {
		if os.IsNotExist(err) {
			return goModInfo{}, false, nil
		}
		return goModInfo{}, false, fmt.Errorf("read go.mod %q: %w", goModPath, err)
	}
	return parseGoMod(data), true, nil
}

func parseGoMod(data []byte) goModInfo {
	var info goModInfo
	lines := strings.Split(string(data), "\n")
	for _, rawLine := range lines {
		line := rawLine
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "module":
			if info.ModulePath == "" {
				info.ModulePath = fields[1]
			}
		case "go":
			if info.GoVersion == "" {
				info.GoVersion = fields[1]
			}
		}
	}
	return info
}

// findRepoRoot walks upward from startDir looking for go.mod or .git.
// If neither is found, it returns startDir.
func findRepoRoot(startDir string) string {
	abs, err := filepath.Abs(startDir)
	if err != nil {
		return filepath.Clean(startDir)
	}
	info, err := os.Stat(abs)
	if err == nil && !info.IsDir() {
		abs = filepath.Dir(abs)
	}

	cur := abs
	for {
		if _, err := os.Stat(filepath.Join(cur, "go.mod")); err == nil {
			return cur
		}
		if _, err := os.Stat(filepath.Join(cur, ".git")); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		cur = parent
	}
}

func resolveWithinRepo(repoDir, targetPath string) (absPath string, relPath string, err error) {
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return "", "", fmt.Errorf("resolve repo dir %q: %w", repoDir, err)
	}
	cleanTarget := strings.TrimSpace(targetPath)
	if cleanTarget == "" {
		return "", "", fmt.Errorf("empty file path")
	}

	var candidate string
	if filepath.IsAbs(cleanTarget) {
		candidate = filepath.Clean(cleanTarget)
	} else {
		candidate = filepath.Clean(filepath.Join(absRepo, cleanTarget))
	}

	rel, err := filepath.Rel(absRepo, candidate)
	if err != nil {
		return "", "", fmt.Errorf("resolve relative path for %q: %w", targetPath, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("path %q escapes repository root %q", targetPath, absRepo)
	}
	if slices.Contains(strings.Split(filepath.ToSlash(rel), "/"), ".git") {
		return "", "", fmt.Errorf("path %q points inside .git directory", targetPath)
	}
	return candidate, filepath.ToSlash(rel), nil
}
