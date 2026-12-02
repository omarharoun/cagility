// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/planner"
)

type rollbackOptions struct {
	receiptPath string
	kubeContext string
}

func newRollbackCmd(cfg *cliConfig) *cobra.Command {
	var opts rollbackOptions

	cmd := &cobra.Command{
		Use:   "rollback",
		Short: "Restore prior configuration state from an apply receipt or execution report",
		Example: `  # Roll back changes using an apply execution report
  cagility rollback --receipt ./apply-report.json

  # Roll back cluster resources using a specific Kubernetes context
  cagility rollback --receipt ./receipt.json --kube-context prod`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runRollback(cmd, &opts, cfg)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&opts.receiptPath, "receipt", "", "Path to Receipt, []Receipt, or ExecutionReport JSON")
	flags.StringVar(&opts.kubeContext, "kube-context", "", "Kubernetes context for rolling back cluster resources")

	return cmd
}

func runRollback(cmd *cobra.Command, opts *rollbackOptions, cfg *cliConfig) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	receiptPath := strings.TrimSpace(opts.receiptPath)
	if receiptPath == "" {
		return fmt.Errorf("--receipt is required")
	}

	data, err := readInputFile(receiptPath)
	if err != nil {
		return err
	}

	receipts, err := parseRollbackReceipts(data)
	if err != nil {
		return fmt.Errorf("parse receipts %s: %w", receiptPath, err)
	}
	if len(receipts) == 0 {
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "no receipts requiring rollback")
		return err
	}

	needsKube := false
	for _, r := range receipts {
		if receiptNeedsKube(r) {
			needsKube = true
			break
		}
	}

	kubeContext := strings.TrimSpace(opts.kubeContext)
	loadKube := kubeContext != "" || cmd.Flags().Changed("kube-context") || (needsKube && cfg != nil && cfg.kubeLoader != nil)
	reg, err := buildAdapterRegistry(cfg, kubeContext, loadKube, "", false)
	if err != nil {
		return err
	}

	rolledBack := 0
	for i := len(receipts) - 1; i >= 0; i-- {
		r := receipts[i]
		adp, ok := reg.Get(r.Adapter)
		if !ok {
			return fmt.Errorf("unknown adapter %q in receipt %q", r.Adapter, r.ID)
		}
		if err := adp.Rollback(ctx, r); err != nil {
			return fmt.Errorf("rollback receipt %q (%s): %w", r.ID, r.Adapter, err)
		}
		rolledBack++
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "rolled back %d receipt(s)\n", rolledBack)
	return err
}

func parseRollbackReceipts(data []byte) ([]adapter.Receipt, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty receipt file")
	}

	if trimmed[0] == '[' {
		var list []adapter.Receipt
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, err
		}
		return list, nil
	}

	var report planner.ExecutionReport
	if err := json.Unmarshal(trimmed, &report); err == nil && (report.PlanID != "" || len(report.Steps) > 0 || len(report.Waves) > 0) {
		var out []adapter.Receipt
		for _, step := range report.Steps {
			if step.Receipt != nil && !step.RolledBack {
				out = append(out, *step.Receipt)
			}
		}
		return out, nil
	}

	var single adapter.Receipt
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, err
	}
	if single.Adapter == "" && single.ID == "" {
		return nil, fmt.Errorf("JSON does not contain a Receipt or ExecutionReport")
	}
	return []adapter.Receipt{single}, nil
}

func receiptNeedsKube(r adapter.Receipt) bool {
	loc := r.Metadata["location"]
	return strings.HasPrefix(loc, "configmap:") ||
		strings.HasPrefix(loc, "mesh:") ||
		strings.HasPrefix(r.AssetID, "istio:configmap:") ||
		strings.HasPrefix(r.AssetID, "consul:mesh:") ||
		r.PriorState["configmap.json"] != "" ||
		r.PriorState["mesh.crd.json"] != ""
}
