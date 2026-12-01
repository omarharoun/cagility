// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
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

type verifyOptions struct {
	targets         string
	kubeContext     string
	namespaces      []string
	policyPath      string
	outDir          string
	strict          bool
	redactHostnames bool
	skipSelfTest    bool
	concurrency     int
	timeout         time.Duration
}

func newVerifyCmd(cfg *cliConfig) *cobra.Command {
	opts := verifyOptions{
		concurrency: runner.DefaultConcurrency,
		timeout:     runner.DefaultProbeTimeout,
	}

	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Probe TLS 1.3 endpoints and evaluate post-quantum key-exchange policy",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runVerify(cmd, &opts, cfg)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&opts.targets, "targets", "", "Path to YAML targets file")
	flags.StringVar(&opts.kubeContext, "kube-context", "", "Kubernetes context for read-only target discovery")
	flags.StringSliceVar(&opts.namespaces, "namespaces", nil, "Comma-separated namespace allowlist")
	flags.StringVar(&opts.policyPath, "policy", "", "Path to YAML policy file")
	flags.StringVar(&opts.outDir, "out", "", "Output directory for observations.jsonl, findings.json, and cbom.json")
	flags.BoolVar(&opts.strict, "strict", false, "Exit with code 2 when any observation or finding is unknown")
	flags.BoolVar(&opts.redactHostnames, "redact-hostnames", false, "Replace hostnames and service names with a salted hash in all outputs")
	flags.BoolVar(&opts.skipSelfTest, "skip-selftest", false, "Skip startup hybrid TLS self-test (for debugging only)")
	flags.IntVar(&opts.concurrency, "concurrency", runner.DefaultConcurrency, "Maximum number of concurrent probes")
	flags.DurationVar(&opts.timeout, "timeout", runner.DefaultProbeTimeout, "Per-probe handshake timeout")

	return cmd
}

func runVerify(cmd *cobra.Command, opts *verifyOptions, cfg *cliConfig) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	targetsPath := strings.TrimSpace(opts.targets)
	kubeContext := strings.TrimSpace(opts.kubeContext)
	hasTargets := targetsPath != ""
	hasKube := kubeContext != "" || cmd.Flags().Changed("kube-context")

	if !hasTargets && !hasKube {
		return fmt.Errorf("either --targets or --kube-context is required")
	}
	if hasTargets && hasKube {
		return fmt.Errorf("specify either --targets or --kube-context, not both")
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

	targets, err := discoverTargets(ctx, hasTargets, targetsPath, kubeContext, opts.namespaces, cfg.kubeLoader)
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

	if outDir := strings.TrimSpace(opts.outDir); outDir != "" {
		if err := writeVerifyOutputs(outDir, observations, findings, nowFn().UTC()); err != nil {
			return err
		}
	}

	if err := report.WriteSummaryTable(cmd.OutOrStdout(), observations, findings); err != nil {
		return fmt.Errorf("write summary table: %w", err)
	}

	code := report.ExitCode(observations, findings, opts.strict)
	if code != ExitPass {
		return exitCodeError{code: code}
	}
	return nil
}

func discoverTargets(
	ctx context.Context,
	fromFile bool,
	targetsPath string,
	kubeContext string,
	namespaces []string,
	kubeLoader KubeClientLoader,
) ([]model.Target, error) {
	if fromFile {
		targets, err := discover.FromFile(targetsPath)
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
			cbom.WithToolVersion(Version),
			cbom.WithTimestamp(timestamp),
		)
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
