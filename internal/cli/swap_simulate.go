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

	"github.com/omarharoun/cagility/internal/runner"
	"github.com/omarharoun/cagility/internal/swap"
)

type swapSimulateOptions struct {
	retire      string
	targets     string
	kubeContext string
	namespaces  []string
	outDir      string
	concurrency int
	timeout     time.Duration
}

func newSwapSimulateCmd(cfg *cliConfig) *cobra.Command {
	opts := swapSimulateOptions{
		concurrency: runner.DefaultConcurrency,
		timeout:     runner.DefaultProbeTimeout,
	}

	cmd := &cobra.Command{
		Use:   "swap-simulate",
		Short: "Simulate retiring a TLS key-exchange group without modifying server configuration",
		Args:  cobra.NoArgs,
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

	var kubeLoader KubeClientLoader
	if cfg != nil {
		kubeLoader = cfg.kubeLoader
	}
	targets, err := discoverTargets(ctx, hasTargets, targetsPath, kubeContext, opts.namespaces, kubeLoader)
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
