// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/omarharoun/cagility/internal/cbom"
	"github.com/omarharoun/cagility/internal/importer"
)

type importOptions struct {
	cbomkit []string
	live    string
	out     string
}

func newImportCmd(cfg *cliConfig) *cobra.Command {
	var opts importOptions

	cmd := &cobra.Command{
		Use:   "import",
		Short: "Merge live probe CBOM and CBOMkit CycloneDX outputs into one validated CBOM",
		Example: `  # Merge a live probe CBOM with a CBOMkit static scan
  cagility import --live ./out/cbom.json --cbomkit ./cbomkit.json --out ./merged-cbom.json

  # Merge multiple CBOMkit files and write to stdout
  cagility import --cbomkit ./service-a.json --cbomkit ./service-b.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runImport(cmd, &opts, cfg)
		},
	}

	flags := cmd.Flags()
	flags.StringSliceVar(&opts.cbomkit, "cbomkit", nil, "Path(s) to CBOMkit CycloneDX JSON file(s) (repeatable)")
	flags.StringVar(&opts.live, "live", "", "Optional path to live cagility CycloneDX CBOM JSON file")
	flags.StringVar(&opts.out, "out", "", "Output file path for merged CBOM JSON (writes to stdout if omitted)")

	return cmd
}

func runImport(cmd *cobra.Command, opts *importOptions, cfg *cliConfig) error {
	cbomkitPaths := make([]string, 0, len(opts.cbomkit))
	for _, raw := range opts.cbomkit {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			cbomkitPaths = append(cbomkitPaths, trimmed)
		}
	}
	if len(cbomkitPaths) == 0 {
		return fmt.Errorf("at least one --cbomkit file is required")
	}

	var liveJSON []byte
	if livePath := strings.TrimSpace(opts.live); livePath != "" {
		data, err := readInputFile(livePath)
		if err != nil {
			return fmt.Errorf("read --live CBOM: %w", err)
		}
		liveJSON = data
	}

	importedJSON := make([][]byte, 0, len(cbomkitPaths))
	for _, p := range cbomkitPaths {
		data, err := readInputFile(p)
		if err != nil {
			return fmt.Errorf("read --cbomkit file %s: %w", p, err)
		}
		importedJSON = append(importedJSON, data)
	}

	mergeOpts := []importer.Option{
		importer.WithToolVersion(EffectiveVersion()),
	}
	if cfg != nil && cfg.now != nil {
		mergeOpts = append(mergeOpts, importer.WithTimestamp(cfg.now().UTC()))
	}

	merged, err := importer.MergeJSON(liveJSON, importedJSON, mergeOpts...)
	if err != nil {
		return fmt.Errorf("merge CBOMs: %w", err)
	}

	if err := cbom.ValidateJSON(merged); err != nil {
		return fmt.Errorf("validate merged CBOM: %w", err)
	}

	if outPath := strings.TrimSpace(opts.out); outPath != "" {
		if err := writeOutputFile(outPath, merged); err != nil {
			return err
		}
		return nil
	}

	_, err = cmd.OutOrStdout().Write(merged)
	return err
}
