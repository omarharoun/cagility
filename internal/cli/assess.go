// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/omarharoun/cagility/internal/assess"
)

type assessOptions struct {
	cbomPath string
	format   string
	outDir   string
	failOn   string
	strict   bool
}

func newAssessCmd(_ *cliConfig) *cobra.Command {
	opts := assessOptions{
		format: formatTable,
		failOn: string(assess.FailDeprecated),
	}

	cmd := &cobra.Command{
		Use:   "assess [cbom.json]",
		Short: "Classify cryptographic algorithms and protocols in a CycloneDX 1.6/1.7 CBOM",
		Example: `  # Assess a live or merged CycloneDX CBOM file
  cagility assess ./out/cbom.json

  # Fail CI if any quantum-vulnerable algorithm is present and emit SARIF 2.1.0
  cagility assess ./out/cbom.json --fail-on quantum-vulnerable --format sarif

  # Pipe merged CBOM output from cagility import into assess
  cagility import --live ./out/cbom.json --cbomkit ./cbomkit.json | cagility assess --cbom - --format markdown`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAssess(cmd, args, &opts)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&opts.cbomPath, "cbom", "", "Path to CycloneDX 1.6/1.7 CBOM JSON file, or '-' to read from stdin")
	flags.StringVar(&opts.format, "format", formatTable, "Stdout output format (table, json, markdown, sarif)")
	flags.StringVar(&opts.outDir, "out", "", "Optional output directory for assessment.json, assessment.md, and assessment.sarif")
	flags.StringVar(&opts.failOn, "fail-on", string(assess.FailDeprecated), "Exit with code 1 when assets match threshold (deprecated, quantum-vulnerable, none)")
	flags.BoolVar(&opts.strict, "strict", false, "Exit with code 2 when unrecognized algorithms remain unknown (if exit code 1 did not trigger)")

	return cmd
}

func runAssess(cmd *cobra.Command, args []string, opts *assessOptions) error {
	outputFormat, err := parseAssessFormat(opts.format)
	if err != nil {
		return err
	}
	failOn, err := assess.ParseFailThreshold(opts.failOn)
	if err != nil {
		return err
	}

	flagPath := strings.TrimSpace(opts.cbomPath)
	var argPath string
	if len(args) > 0 {
		argPath = strings.TrimSpace(args[0])
	}
	if flagPath != "" && argPath != "" {
		return fmt.Errorf("pass a positional CBOM path or --cbom, not both")
	}

	inputPath := flagPath
	if inputPath == "" {
		inputPath = argPath
	}
	if inputPath == "" {
		return fmt.Errorf("provide a CBOM path (or '-' for stdin) via positional argument or --cbom")
	}

	var data []byte
	inputSource := inputPath
	if inputPath == "-" {
		inputSource = "stdin"
		data, err = io.ReadAll(cmd.InOrStdin())
		if err != nil {
			return fmt.Errorf("read CBOM from stdin: %w", err)
		}
	} else {
		data, err = readInputFile(inputPath)
		if err != nil {
			return fmt.Errorf("read CBOM %s: %w", inputPath, err)
		}
	}

	rep, err := assess.EvaluateJSON(
		data,
		assess.WithToolVersion(EffectiveVersion()),
		assess.WithInputSource(inputSource),
	)
	if err != nil {
		return fmt.Errorf("assess CBOM: %w", err)
	}

	if outDir := strings.TrimSpace(opts.outDir); outDir != "" {
		if err := writeAssessOutputs(outDir, rep); err != nil {
			return err
		}
	}

	if err := writeAssessStdout(cmd.OutOrStdout(), outputFormat, rep); err != nil {
		return err
	}

	if code := assess.ExitCode(rep, failOn, opts.strict); code != ExitPass {
		return exitCodeError{code: code}
	}
	return nil
}

func parseAssessFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", formatTable:
		return formatTable, nil
	case formatJSON:
		return formatJSON, nil
	case formatMarkdown:
		return formatMarkdown, nil
	case formatSARIF:
		return formatSARIF, nil
	default:
		return "", fmt.Errorf("unsupported --format %q: expected table, json, markdown, or sarif", raw)
	}
}

func writeAssessOutputs(outDir string, rep *assess.Report) error {
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return fmt.Errorf("create output directory %s: %w", outDir, err)
	}

	jsonBytes, err := assess.FormatJSON(rep)
	if err != nil {
		return err
	}
	if err := writeOutputFile(filepath.Join(outDir, "assessment.json"), jsonBytes); err != nil {
		return err
	}

	mdBytes, err := assess.FormatMarkdown(rep)
	if err != nil {
		return err
	}
	if err := writeOutputFile(filepath.Join(outDir, "assessment.md"), mdBytes); err != nil {
		return err
	}

	sarifBytes, err := assess.FormatSARIF(rep)
	if err != nil {
		return err
	}
	return writeOutputFile(filepath.Join(outDir, "assessment.sarif"), sarifBytes)
}

func writeAssessStdout(w io.Writer, format string, rep *assess.Report) error {
	switch format {
	case formatTable:
		return assess.WriteTable(w, rep)
	case formatJSON:
		return assess.WriteJSON(w, rep)
	case formatMarkdown:
		return assess.WriteMarkdown(w, rep)
	case formatSARIF:
		return assess.WriteSARIF(w, rep)
	default:
		return fmt.Errorf("unsupported output format %q", format)
	}
}
