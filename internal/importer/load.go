// SPDX-License-Identifier: Apache-2.0

// Package importer parses CBOMkit CycloneDX CBOM documents and merges them with
// live cagility probe CBOMs into a single deterministic CycloneDX 1.7 inventory.
package importer

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

// LoadCBOM parses a CycloneDX 1.6 or 1.7 JSON CBOM document into a BOM struct.
func LoadCBOM(data []byte) (*cdx.BOM, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("parse CycloneDX CBOM: empty input")
	}

	var bom cdx.BOM
	dec := cdx.NewBOMDecoder(bytes.NewReader(data), cdx.BOMFileFormatJSON)
	if err := dec.Decode(&bom); err != nil {
		return nil, fmt.Errorf("decode CycloneDX CBOM JSON: %w", err)
	}

	if bom.BOMFormat != "CycloneDX" {
		return nil, fmt.Errorf("unsupported BOM format %q: expected CycloneDX", bom.BOMFormat)
	}
	if bom.SpecVersion != cdx.SpecVersion1_6 && bom.SpecVersion != cdx.SpecVersion1_7 {
		return nil, fmt.Errorf("unsupported CycloneDX specVersion %q: expected 1.6 or 1.7", bom.SpecVersion.String())
	}

	return &bom, nil
}

// LoadCBOMFile reads and parses a CycloneDX 1.6 or 1.7 JSON CBOM file from disk.
func LoadCBOMFile(path string) (*cdx.BOM, error) {
	cleaned := filepath.Clean(path)
	data, err := os.ReadFile(cleaned) //nolint:gosec // caller-supplied CBOM file path is intentional
	if err != nil {
		return nil, fmt.Errorf("read CBOM file %s: %w", cleaned, err)
	}
	bom, err := LoadCBOM(data)
	if err != nil {
		return nil, fmt.Errorf("load CBOM file %s: %w", cleaned, err)
	}
	return bom, nil
}
