// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/adapter/opensslpolicy"
	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/planner"
	"github.com/omarharoun/cagility/internal/probe"
)

type applyOptions struct {
	planPath    string
	mode        string
	approve     string
	allowDirect bool
	outPath     string
	outDir      string
	postcheck   bool
	kubeContext string
}

func newApplyCmd(cfg *cliConfig) *cobra.Command {
	opts := applyOptions{
		mode: string(adapter.ModePR),
	}

	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Execute a rollout plan in pr or approved direct mode with optional postcheck and auto-rollback",
		Example: `  # Emit reviewable patches/manifests (default pr mode)
  cagility apply --plan rollout-plan.json --out-dir ./pr-artifacts --out receipt.json

  # Apply directly to a cluster with explicit approval and postcheck
  cagility apply --plan rollout-plan.json --mode direct --allow-direct --approve oncall@example.com --postcheck --kube-context prod`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runApply(cmd, &opts, cfg)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&opts.planPath, "plan", "", "Path to RolloutPlan JSON produced by cagility plan")
	flags.StringVar(&opts.mode, "mode", string(adapter.ModePR), "Apply mode: pr or direct")
	flags.StringVar(&opts.approve, "approve", "", "Approver identity (required when --mode direct)")
	flags.BoolVar(&opts.allowDirect, "allow-direct", false, "Explicitly permit direct live changes when --mode direct is set")
	flags.StringVar(&opts.outPath, "out", "", "Output file path for ExecutionReport / receipts JSON (writes to stdout if omitted)")
	flags.StringVar(&opts.outDir, "out-dir", "", "Output directory for PR patches, manifests, and bundles in pr mode")
	flags.BoolVar(&opts.postcheck, "postcheck", false, "Run post-apply re-probe verification and roll back automatically on failure")
	flags.StringVar(&opts.kubeContext, "kube-context", "", "Kubernetes context for direct cluster resource updates")

	return cmd
}

func runApply(cmd *cobra.Command, opts *applyOptions, cfg *cliConfig) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	planPath := strings.TrimSpace(opts.planPath)
	if planPath == "" {
		return fmt.Errorf("--plan is required")
	}

	rawMode := strings.ToLower(strings.TrimSpace(opts.mode))
	effectiveMode := adapter.ApplyMode(rawMode)
	if effectiveMode != adapter.ModePR && effectiveMode != adapter.ModeDirect {
		return fmt.Errorf("unsupported --mode %q (expected pr or direct)", opts.mode)
	}

	approver := strings.TrimSpace(opts.approve)
	allowDirect := false
	if effectiveMode == adapter.ModeDirect {
		if !opts.allowDirect {
			return fmt.Errorf("direct apply mode requires --allow-direct")
		}
		if approver == "" {
			return fmt.Errorf("direct apply mode requires a non-empty --approve identity")
		}
		allowDirect = true
	}

	data, err := readInputFile(planPath)
	if err != nil {
		return err
	}
	var rollout planner.RolloutPlan
	if err := json.Unmarshal(data, &rollout); err != nil {
		return fmt.Errorf("parse rollout plan %s: %w", planPath, err)
	}

	outDir := strings.TrimSpace(opts.outDir)
	needsKube := false
	rollout.Mode = effectiveMode
	if approver != "" {
		rollout.Approver = approver
	}

	for wi := range rollout.Waves {
		for si := range rollout.Waves[wi].Steps {
			step := &rollout.Waves[wi].Steps[si]
			if effectiveMode == adapter.ModeDirect && step.Adapter == opensslpolicy.AdapterName {
				return fmt.Errorf("openssl-policy adapter does not support ModeDirect: host OpenSSL changes require --mode pr")
			}
			step.Mode = effectiveMode
			step.Plan.Mode = effectiveMode
			if approver != "" {
				step.Plan.Approver = approver
			}
			if outDir != "" {
				if step.Plan.Metadata == nil {
					step.Plan.Metadata = make(map[string]string)
				}
				step.Plan.Metadata["outputDir"] = outDir
			}
			if stepNeedsKube(step) {
				needsKube = true
			}
		}
	}

	kubeContext := strings.TrimSpace(opts.kubeContext)
	loadKube := kubeContext != "" || cmd.Flags().Changed("kube-context") || (needsKube && cfg != nil && cfg.kubeLoader != nil)
	reg, err := buildAdapterRegistry(cfg, kubeContext, loadKube, outDir, allowDirect)
	if err != nil {
		return err
	}

	nowFn := clockFunc(cfg)
	runPostcheck := effectiveMode == adapter.ModeDirect
	if cmd.Flags().Changed("postcheck") {
		runPostcheck = opts.postcheck
	}

	var probeOpts []probe.Option
	probeOpts = append(probeOpts,
		probe.WithProbeVersion(ProbeVersionString()),
		probe.WithClock(nowFn),
	)
	if cfg != nil && len(cfg.probeOpts) > 0 {
		probeOpts = append(probeOpts, cfg.probeOpts...)
	}

	execOpts := []planner.ExecuteOption{
		planner.WithAdapterRegistry(reg),
		planner.WithClock(nowFn),
		planner.WithPQOnlyProbe(func(probeCtx context.Context, target model.Target) (model.Observation, error) {
			return probe.Run(probeCtx, target, model.ProbeModePQOnly, probeOpts...)
		}),
		planner.WithPostcheckProbe(func(probeCtx context.Context, target model.Target, mode model.ProbeMode) (model.Observation, error) {
			return probe.Run(probeCtx, target, mode, probeOpts...)
		}),
		planner.WithPostcheck(runPostcheck),
	}
	if cfg != nil && len(cfg.plannerOpts) > 0 {
		execOpts = append(execOpts, cfg.plannerOpts...)
	}

	execReport, execErr := planner.Execute(ctx, rollout, execOpts...)

	encoded, encErr := json.MarshalIndent(execReport, "", "  ")
	if encErr != nil {
		return fmt.Errorf("marshal execution report: %w", encErr)
	}
	encoded = append(encoded, '\n')

	if outPath := strings.TrimSpace(opts.outPath); outPath != "" {
		if writeErr := writeOutputFile(outPath, encoded); writeErr != nil {
			if execErr != nil {
				return fmt.Errorf("%w (also failed writing report: %v)", execErr, writeErr)
			}
			return writeErr
		}
		if execErr == nil {
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "applied plan %s (%d step(s), mode=%s) -> %s\n",
				execReport.PlanID, len(execReport.Steps), execReport.Mode, outPath)
			return err
		}
	} else if execErr == nil {
		if _, writeErr := cmd.OutOrStdout().Write(encoded); writeErr != nil {
			return writeErr
		}
	}

	return execErr
}

func stepNeedsKube(step *planner.Step) bool {
	if step == nil {
		return false
	}
	loc := step.Plan.Metadata["location"]
	return strings.HasPrefix(loc, "configmap:") ||
		strings.HasPrefix(loc, "mesh:") ||
		strings.HasPrefix(step.AssetID, "istio:configmap:") ||
		strings.HasPrefix(step.AssetID, "consul:mesh:")
}
