// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/omarharoun/cagility/internal/cbom"
	"github.com/omarharoun/cagility/internal/discover"
	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/policy"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/report"
	"github.com/omarharoun/cagility/internal/runner"
	"github.com/omarharoun/cagility/internal/selftest"
)

const (
	formatTable    = "table"
	formatJSON     = "json"
	formatMarkdown = "markdown"
	formatSARIF    = "sarif"
)

type verifyOptions struct {
	targets         string
	kube            bool
	kubeContext     string
	namespaces      []string
	policyPath      string
	outDir          string
	format          string
	strict          bool
	redactHostnames bool
	skipSelfTest    bool
	concurrency     int
	timeout         time.Duration
}

type verifyJSONOutput struct {
	Note         string              `json:"note"`
	Observations []model.Observation `json:"observations"`
	Findings     []model.Finding     `json:"findings"`
}

func newVerifyCmd(cfg *cliConfig) *cobra.Command {
	opts := verifyOptions{
		format:      formatTable,
		concurrency: runner.DefaultConcurrency,
		timeout:     runner.DefaultProbeTimeout,
	}

	cmd := &cobra.Command{
		Use:   "verify [host[:port] ...]",
		Short: "Probe TLS 1.3 endpoints and evaluate post-quantum key-exchange policy",
		Example: `  # Probe endpoints directly (default port 443)
  cagility verify example.com api.example.com:8443

  # Pipe newline-delimited targets or YAML from stdin
  printf "example.com\napi.example.com:8443\n" | cagility verify --targets -

  # Evaluate policy and emit SARIF 2.1.0 for GitHub Code Scanning
  cagility verify --targets targets.yaml --policy policy.yaml --format sarif

  # Read-only Kubernetes discovery using default kubeconfig or in-cluster config
  cagility verify --kube --namespaces payments --out ./out`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runVerify(cmd, args, &opts, cfg)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&opts.targets, "targets", "", "Path to YAML targets file, or '-' to read YAML or host[:port] lines from stdin")
	flags.BoolVar(&opts.kube, "kube", false, "Enable read-only Kubernetes target discovery using default kubeconfig or in-cluster config")
	flags.StringVar(&opts.kubeContext, "kube-context", "", "Kubernetes context for read-only target discovery")
	flags.StringSliceVar(&opts.namespaces, "namespaces", nil, "Comma-separated namespace allowlist")
	flags.StringVar(&opts.policyPath, "policy", "", "Path to YAML policy file")
	flags.StringVar(&opts.outDir, "out", "", "Output directory for observations.jsonl, findings.json, cbom.json, findings.sarif, and summary.md")
	flags.StringVar(&opts.format, "format", formatTable, "Stdout output format (table, json, markdown, sarif)")
	flags.BoolVar(&opts.strict, "strict", false, "Exit with code 2 when any observation or finding is unknown")
	flags.BoolVar(&opts.redactHostnames, "redact-hostnames", false, "Replace hostnames and service names with a salted hash in all outputs")
	flags.BoolVar(&opts.skipSelfTest, "skip-selftest", false, "Skip startup hybrid TLS self-test (for debugging only)")
	flags.IntVar(&opts.concurrency, "concurrency", runner.DefaultConcurrency, "Maximum number of concurrent probes")
	flags.DurationVar(&opts.timeout, "timeout", runner.DefaultProbeTimeout, "Per-probe handshake timeout")

	return cmd
}

func runVerify(cmd *cobra.Command, args []string, opts *verifyOptions, cfg *cliConfig) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	targetsPath := strings.TrimSpace(opts.targets)
	kubeContext := strings.TrimSpace(opts.kubeContext)
	hasPositional := len(args) > 0
	hasTargets := targetsPath != ""
	hasKube := opts.kube || kubeContext != "" || cmd.Flags().Changed("kube-context")

	sourceCount := 0
	if hasPositional {
		sourceCount++
	}
	if hasTargets {
		sourceCount++
	}
	if hasKube {
		sourceCount++
	}
	if sourceCount == 0 {
		return fmt.Errorf("specify target host(s), --targets <file|->, --kube, or --kube-context <context>")
	}
	if sourceCount > 1 {
		return fmt.Errorf("specify only one target source: positional arguments, --targets, or --kube/--kube-context")
	}

	outputFormat, err := parseVerifyFormat(opts.format)
	if err != nil {
		return err
	}
	if opts.concurrency <= 0 {
		return fmt.Errorf("--concurrency must be positive, got %d", opts.concurrency)
	}
	if opts.timeout <= 0 {
		return fmt.Errorf("--timeout must be positive, got %s", opts.timeout)
	}

	checkGoRuntimeCompat(cfg.goVersion, cmd.ErrOrStderr())

	if opts.skipSelfTest {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "warning: --skip-selftest is set; skipping startup TLS hybrid self-test")
	} else {
		stOpts := make([]selftest.Option, 0, 1+len(cfg.selfTestOpts))
		stOpts = append(stOpts, selftest.WithProbeOptions(probe.WithProbeVersion(ProbeVersionString())))
		stOpts = append(stOpts, cfg.selfTestOpts...)
		if err := selftest.Run(ctx, stOpts...); err != nil {
			return fmt.Errorf("startup self-test failed: %w", err)
		}
	}

	targets, err := discoverTargets(ctx, args, hasTargets, targetsPath, kubeContext, opts.namespaces, cmd.InOrStdin(), cfg.kubeLoader)
	if err != nil {
		return err
	}

	nowFn := cfg.now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	probeFn := func(probeCtx context.Context, target model.Target, mode model.ProbeMode) (model.Observation, error) {
		pOpts := make([]probe.Option, 0, 2+len(cfg.probeOpts))
		pOpts = append(pOpts,
			probe.WithProbeVersion(ProbeVersionString()),
			probe.WithClock(nowFn),
		)
		pOpts = append(pOpts, cfg.probeOpts...)
		return probe.Run(probeCtx, target, mode, pOpts...)
	}

	observations, err := runner.Run(
		ctx,
		targets,
		model.AllProbeModes(),
		probeFn,
		runner.WithConcurrency(opts.concurrency),
		runner.WithProbeTimeout(opts.timeout),
		runner.WithNamespaces(opts.namespaces),
		runner.WithClock(nowFn),
	)
	if err != nil {
		return fmt.Errorf("run probes: %w", err)
	}

	observations = probe.ApplyCrossModeFlags(observations)
	report.SortObservations(observations)

	var findings []model.Finding
	if policyPath := strings.TrimSpace(opts.policyPath); policyPath != "" {
		policies, err := policy.LoadFile(policyPath)
		if err != nil {
			return err
		}
		findings, err = policy.Evaluate(policies, observations, nowFn().UTC())
		if err != nil {
			return fmt.Errorf("evaluate policy: %w", err)
		}
		report.SortFindings(findings)
	}

	if opts.redactHostnames {
		redactor, err := report.NewRedactor(cfg.redactSalt)
		if err != nil {
			return fmt.Errorf("initialize hostname redactor: %w", err)
		}
		// Redact findings before observations so finding reasons still match original hostnames.
		findings = redactor.RedactFindings(findings, observations)
		observations = redactor.RedactObservations(observations)
		report.SortObservations(observations)
		report.SortFindings(findings)
	}

	sarifOpts := report.SARIFOptions{
		ToolVersion: EffectiveVersion(),
		ArtifactURI: sarifArtifactURI(opts.policyPath, targetsPath),
	}

	if outDir := strings.TrimSpace(opts.outDir); outDir != "" {
		if err := writeVerifyOutputs(outDir, observations, findings, nowFn().UTC(), sarifOpts); err != nil {
			return err
		}
	}

	if err := writeVerifyStdout(cmd.OutOrStdout(), outputFormat, observations, findings, sarifOpts); err != nil {
		return err
	}

	code := report.ExitCode(observations, findings, opts.strict)
	if code != ExitPass {
		return exitCodeError{code: code}
	}
	return nil
}

func parseVerifyFormat(raw string) (string, error) {
	format := strings.ToLower(strings.TrimSpace(raw))
	if format == "" {
		return formatTable, nil
	}
	switch format {
	case formatTable, formatJSON, formatMarkdown, formatSARIF:
		return format, nil
	default:
		return "", fmt.Errorf("invalid --format %q (expected table, json, markdown, or sarif)", raw)
	}
}

func sarifArtifactURI(policyPath, targetsPath string) string {
	if p := strings.TrimSpace(policyPath); p != "" {
		return p
	}
	if t := strings.TrimSpace(targetsPath); t != "" && t != "-" {
		return t
	}
	return "targets.yaml"
}

func writeVerifyStdout(
	w io.Writer,
	format string,
	observations []model.Observation,
	findings []model.Finding,
	sarifOpts report.SARIFOptions,
) error {
	switch format {
	case formatTable:
		if err := report.WriteSummaryTable(w, observations, findings); err != nil {
			return fmt.Errorf("write summary table: %w", err)
		}
		return nil
	case formatJSON:
		obsOut := observations
		if obsOut == nil {
			obsOut = []model.Observation{}
		}
		findingsOut := findings
		if findingsOut == nil {
			findingsOut = []model.Finding{}
		}
		payload := verifyJSONOutput{
			Note:         report.FixedHybridWording,
			Observations: obsOut,
			Findings:     findingsOut,
		}
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal verify JSON output: %w", err)
		}
		data = append(data, '\n')
		if _, err := w.Write(data); err != nil {
			return fmt.Errorf("write verify JSON output: %w", err)
		}
		return nil
	case formatMarkdown:
		if err := report.WriteMarkdown(w, observations, findings); err != nil {
			return fmt.Errorf("write markdown summary: %w", err)
		}
		return nil
	case formatSARIF:
		if err := report.WriteSARIF(w, observations, findings, sarifOpts); err != nil {
			return fmt.Errorf("write SARIF output: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported --format %q", format)
	}
}

func discoverTargets(
	ctx context.Context,
	positionalArgs []string,
	fromTargetsFlag bool,
	targetsPath string,
	kubeContext string,
	namespaces []string,
	stdin io.Reader,
	kubeLoader KubeClientLoader,
) ([]model.Target, error) {
	if len(positionalArgs) > 0 {
		targets, err := discover.ParseTargetArgs(positionalArgs)
		if err != nil {
			return nil, err
		}
		if len(namespaces) > 0 {
			targets = discover.FilterByNamespaces(targets, namespaces)
		}
		return targets, nil
	}

	if fromTargetsFlag {
		var (
			targets []model.Target
			err     error
		)
		if targetsPath == "-" {
			targets, err = discover.FromReader(stdin)
		} else {
			targets, err = discover.FromFile(targetsPath)
		}
		if err != nil {
			return nil, err
		}
		if len(namespaces) > 0 {
			targets = discover.FilterByNamespaces(targets, namespaces)
		}
		return targets, nil
	}

	if kubeLoader == nil {
		kubeLoader = discover.LoadKubeClients
	}
	kubeClient, dynClient, err := kubeLoader(kubeContext)
	if err != nil {
		return nil, err
	}
	targets, err := discover.FromKubernetes(ctx, kubeClient, dynClient, discover.KubeOptions{
		Namespaces: namespaces,
	})
	if err != nil {
		return nil, err
	}
	return targets, nil
}

func writeVerifyOutputs(
	outDir string,
	observations []model.Observation,
	findings []model.Finding,
	timestamp time.Time,
	sarifOpts report.SARIFOptions,
) error {
	cleanDir := filepath.Clean(outDir)
	if err := os.MkdirAll(cleanDir, 0o750); err != nil {
		return fmt.Errorf("create output directory %s: %w", cleanDir, err)
	}

	if err := writeScopedFile(cleanDir, "observations.jsonl", func(w io.Writer) error {
		return report.WriteObservationsJSONL(w, observations)
	}); err != nil {
		return err
	}

	if err := writeScopedFile(cleanDir, "findings.json", func(w io.Writer) error {
		return report.WriteFindingsJSON(w, findings)
	}); err != nil {
		return err
	}

	if err := writeScopedFile(cleanDir, "cbom.json", func(w io.Writer) error {
		return cbom.Write(
			w,
			observations,
			cbom.WithToolVersion(EffectiveVersion()),
			cbom.WithTimestamp(timestamp),
		)
	}); err != nil {
		return err
	}

	if err := writeScopedFile(cleanDir, "findings.sarif", func(w io.Writer) error {
		return report.WriteSARIF(w, observations, findings, sarifOpts)
	}); err != nil {
		return err
	}

	if err := writeScopedFile(cleanDir, "summary.md", func(w io.Writer) error {
		return report.WriteMarkdown(w, observations, findings)
	}); err != nil {
		return err
	}

	return nil
}

func writeScopedFile(outDir, name string, writeFn func(io.Writer) error) (err error) {
	if filepath.Base(name) != name || name == "." || name == ".." {
		return fmt.Errorf("invalid output filename %q", name)
	}
	targetPath := filepath.Join(outDir, name)
	// #nosec G304 -- targetPath is strictly scoped to a validated filename inside --out.
	f, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open output file %s: %w", targetPath, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close output file %s: %w", targetPath, cerr)
		}
	}()
	if err := writeFn(f); err != nil {
		return fmt.Errorf("write output file %s: %w", targetPath, err)
	}
	return nil
}
