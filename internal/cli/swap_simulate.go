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

	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/report"
	"github.com/omarharoun/cagility/internal/runner"
	"github.com/omarharoun/cagility/internal/selftest"
	"github.com/omarharoun/cagility/internal/swap"
)

type swapSimulateOptions struct {
	retire          string
	targets         string
	kubeContext     string
	namespaces      []string
	outDir          string
	redactHostnames bool
	skipSelfTest    bool
	concurrency     int
	timeout         time.Duration
}

func newSwapSimulateCmd(cfg *cliConfig) *cobra.Command {
	opts := swapSimulateOptions{
		concurrency: runner.DefaultConcurrency,
		timeout:     runner.DefaultProbeTimeout,
	}

	cmd := &cobra.Command{
		Use:   "swap-simulate",
		Short: "Simulate retiring a TLS key-exchange group without modifying server configuration",
		Example: `  # Simulate retiring X25519 against targets in a YAML file
  cagility swap-simulate --retire X25519 --targets targets.yaml --out ./out

  # Simulate retiring X25519 across a Kubernetes cluster with redacted hostnames
  cagility swap-simulate --retire X25519 --kube-context prod --namespaces payments --redact-hostnames`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSwapSimulate(cmd, &opts, cfg)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&opts.retire, "retire", "", "Key-exchange group name or codepoint to retire (e.g. X25519)")
	flags.StringVar(&opts.targets, "targets", "", "Path to YAML targets file")
	flags.StringVar(&opts.kubeContext, "kube-context", "", "Kubernetes context for read-only target discovery")
	flags.StringSliceVar(&opts.namespaces, "namespaces", nil, "Comma-separated namespace allowlist")
	flags.StringVar(&opts.outDir, "out", "", "Output directory for swap-simulation.json")
	flags.BoolVar(&opts.redactHostnames, "redact-hostnames", false, "Replace hostnames and service names with a salted hash in all outputs")
	flags.BoolVar(&opts.skipSelfTest, "skip-selftest", false, "Skip startup hybrid TLS self-test (for debugging only)")
	flags.IntVar(&opts.concurrency, "concurrency", runner.DefaultConcurrency, "Maximum number of concurrent simulation probes")
	flags.DurationVar(&opts.timeout, "timeout", runner.DefaultProbeTimeout, "Per-probe handshake timeout")

	return cmd
}

func runSwapSimulate(cmd *cobra.Command, opts *swapSimulateOptions, cfg *cliConfig) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	retire := strings.TrimSpace(opts.retire)
	if retire == "" {
		return fmt.Errorf("--retire is required")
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

	var (
		goVersion    string
		selfTestOpts []selftest.Option
		kubeLoader   KubeClientLoader
		redactSalt   []byte
	)
	if cfg != nil {
		goVersion = cfg.goVersion
		selfTestOpts = cfg.selfTestOpts
		kubeLoader = cfg.kubeLoader
		redactSalt = cfg.redactSalt
	}

	checkGoRuntimeCompat(goVersion, cmd.ErrOrStderr())

	if opts.skipSelfTest {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "warning: --skip-selftest is set; skipping startup TLS hybrid self-test")
	} else {
		stOpts := make([]selftest.Option, 0, 1+len(selfTestOpts))
		stOpts = append(stOpts, selftest.WithProbeOptions(probe.WithProbeVersion(ProbeVersionString())))
		stOpts = append(stOpts, selfTestOpts...)
		if err := selftest.Run(ctx, stOpts...); err != nil {
			return fmt.Errorf("startup self-test failed: %w", err)
		}
	}

	targets, err := discoverTargets(ctx, nil, hasTargets, targetsPath, kubeContext, opts.namespaces, cmd.InOrStdin(), kubeLoader)
	if err != nil {
		return err
	}

	swapOpts := []swap.Option{
		swap.WithConcurrency(opts.concurrency),
		swap.WithProbeTimeout(opts.timeout),
		swap.WithClock(clockFunc(cfg)),
	}
	if len(opts.namespaces) > 0 {
		swapOpts = append(swapOpts, swap.WithNamespaces(opts.namespaces))
	}
	if cfg != nil && len(cfg.probeOpts) > 0 {
		swapOpts = append(swapOpts, swap.WithProbeOptions(cfg.probeOpts...))
	}

	rep, err := swap.Simulate(ctx, targets, retire, swapOpts...)
	if err != nil {
		return fmt.Errorf("simulate swap retiring %q: %w", retire, err)
	}

	if opts.redactHostnames {
		rep, err = redactSwapReport(rep, redactSalt)
		if err != nil {
			return err
		}
	}

	if outDir := strings.TrimSpace(opts.outDir); outDir != "" {
		cleanDir := filepath.Clean(outDir)
		if err := os.MkdirAll(cleanDir, 0o750); err != nil {
			return fmt.Errorf("create output directory %s: %w", cleanDir, err)
		}
		if err := writeScopedFile(cleanDir, "swap-simulation.json", func(w io.Writer) error {
			return swap.WriteJSON(w, rep)
		}); err != nil {
			return err
		}
	}

	if err := swap.WriteSummaryTable(cmd.OutOrStdout(), rep); err != nil {
		return fmt.Errorf("write swap summary table: %w", err)
	}
	return nil
}

func redactSwapReport(rep swap.Report, salt []byte) (swap.Report, error) {
	redactor, err := report.NewRedactor(salt)
	if err != nil {
		return swap.Report{}, fmt.Errorf("initialize hostname redactor: %w", err)
	}

	synthetic := make([]model.Observation, len(rep.Results))
	for i, res := range rep.Results {
		synthetic[i] = model.Observation{
			Target: res.Target,
			Error:  res.Error,
		}
	}
	redactedObs := redactor.RedactObservations(synthetic)

	out := rep
	out.Results = make([]swap.Result, len(rep.Results))
	for i, res := range rep.Results {
		r := res
		r.Target = redactedObs[i].Target
		r.Error = redactedObs[i].Error
		if res.NegotiatedGroup != nil {
			ng := *res.NegotiatedGroup
			r.NegotiatedGroup = &ng
		}
		out.Results[i] = r
	}
	swap.SortResults(out.Results)
	return out, nil
}
