// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/adapter/consul"
	"github.com/omarharoun/cagility/internal/adapter/istio"
	"github.com/omarharoun/cagility/internal/adapter/opensslpolicy"
	"github.com/omarharoun/cagility/internal/adapter/prbot"
	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/planner"
	"github.com/omarharoun/cagility/internal/policy"
)

type planOptions struct {
	findingsPath         string
	observationsPath     string
	policyPath           string
	adapterName          string
	manifestDir          string
	kubeContext          string
	repoDir              string
	hostConfig           string
	cbomPath             string
	allowUnknownVersions bool
	batchSize            int
	outPath              string
}

func newPlanCmd(cfg *cliConfig) *cobra.Command {
	opts := planOptions{
		batchSize: planner.DefaultBatchSize,
	}

	cmd := &cobra.Command{
		Use:   "plan",
		Short: "Build a deterministic, wave-ordered rollout plan for an enforcement adapter",
		Example: `  # Build a wave-ordered Istio rollout plan from local manifests and findings
  cagility plan --adapter istio --manifest-dir ./manifests --findings ./out/findings.json --out ./plan.json

  # Plan OpenSSL host policy changes from an OpenSSL config file
  cagility plan --adapter openssl-policy --host-config /etc/ssl/openssl.cnf --out ./plan.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPlan(cmd, &opts, cfg)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&opts.findingsPath, "findings", "", "Path to findings.json (optional; if omitted, plans from discovered adapter assets)")
	flags.StringVar(&opts.observationsPath, "observations", "", "Path to observations.jsonl (paired with --findings or --policy)")
	flags.StringVar(&opts.policyPath, "policy", "", "Path to YAML policy file")
	flags.StringVar(&opts.adapterName, "adapter", "", "Enforcement adapter (istio, consul, openssl-policy, pr-bot)")
	flags.StringVar(&opts.manifestDir, "manifest-dir", "", "Directory containing Istio or Consul configuration/manifest files")
	flags.StringVar(&opts.kubeContext, "kube-context", "", "Kubernetes context for cluster Istio or Consul discovery")
	flags.StringVar(&opts.repoDir, "repo", "", "Path to target Go repository for pr-bot")
	flags.StringVar(&opts.hostConfig, "host-config", "", "Path to OpenSSL or Consul host configuration file/directory")
	flags.StringVar(&opts.cbomPath, "cbom", "", "Path to CycloneDX CBOM JSON file for pr-bot code findings")
	flags.BoolVar(&opts.allowUnknownVersions, "allow-unknown-versions", false, "Allow component versions absent from compat.yaml")
	flags.IntVar(&opts.batchSize, "batch-size", planner.DefaultBatchSize, "Maximum steps per production rollout wave")
	flags.StringVar(&opts.outPath, "out", "", "Output path for RolloutPlan JSON (writes to stdout if omitted)")

	return cmd
}

func runPlan(cmd *cobra.Command, opts *planOptions, cfg *cliConfig) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	adapterName := strings.TrimSpace(opts.adapterName)
	if adapterName == "" {
		return fmt.Errorf("--adapter is required (istio, consul, openssl-policy, pr-bot)")
	}
	if opts.batchSize <= 0 {
		return fmt.Errorf("--batch-size must be positive, got %d", opts.batchSize)
	}

	adp, scope, err := buildPlanAdapter(cfg, opts, adapterName, cmd.Flags().Changed("kube-context"))
	if err != nil {
		return err
	}

	assets, err := adp.Discover(ctx, scope)
	if err != nil {
		return fmt.Errorf("discover %s assets: %w", adapterName, err)
	}

	var policies []policy.Policy
	if policyPath := strings.TrimSpace(opts.policyPath); policyPath != "" {
		policies, err = policy.LoadFile(policyPath)
		if err != nil {
			return err
		}
	}

	nowFn := clockFunc(cfg)
	findings, observations, err := resolvePlanInputs(opts, assets, policies, nowFn)
	if err != nil {
		return err
	}

	reg := adapter.NewRegistry()
	if err := reg.Register(adp); err != nil {
		return err
	}

	rollout, err := planner.BuildPlan(ctx, planner.Input{
		Findings:             findings,
		Observations:         observations,
		Assets:               assets,
		Policies:             policies,
		Adapters:             reg,
		BatchSize:            opts.batchSize,
		Mode:                 adapter.ModePR,
		AllowUnknownVersions: opts.allowUnknownVersions,
		Now:                  nowFn,
	})
	if err != nil {
		return fmt.Errorf("build rollout plan: %w", err)
	}

	data, err := json.MarshalIndent(rollout, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal rollout plan: %w", err)
	}
	data = append(data, '\n')

	if outPath := strings.TrimSpace(opts.outPath); outPath != "" {
		if err := writeOutputFile(outPath, data); err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s -> %s\n", rollout.Summary, outPath)
		return err
	}

	if _, err := cmd.OutOrStdout().Write(data); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s\n", rollout.Summary)
	return nil
}

func buildPlanAdapter(
	cfg *cliConfig,
	opts *planOptions,
	adapterName string,
	kubeChanged bool,
) (adapter.Adapter, adapter.Scope, error) {
	nowFn := clockFunc(cfg)
	kubeContext := strings.TrimSpace(opts.kubeContext)
	hasKube := kubeContext != "" || kubeChanged

	switch adapterName {
	case istio.AdapterName:
		istioOpts := []istio.Option{istio.WithClock(nowFn)}
		if hasKube {
			kc, _, err := loadKubeClients(cfg, kubeContext)
			if err != nil {
				return nil, adapter.Scope{}, fmt.Errorf("load kubernetes client: %w", err)
			}
			istioOpts = append(istioOpts, istio.WithKubeClient(kc))
		}
		if dir := strings.TrimSpace(opts.manifestDir); dir != "" {
			istioOpts = append(istioOpts, istio.WithManifestDir(dir))
		}
		if p := strings.TrimSpace(opts.hostConfig); p != "" {
			istioOpts = append(istioOpts, istio.WithManifestPaths(p))
		}
		return istio.New(istioOpts...), adapter.Scope{KubeContext: kubeContext}, nil

	case consul.AdapterName:
		consulOpts := []consul.Option{consul.WithClock(nowFn)}
		if hasKube {
			_, dc, err := loadKubeClients(cfg, kubeContext)
			if err != nil {
				return nil, adapter.Scope{}, fmt.Errorf("load kubernetes dynamic client: %w", err)
			}
			consulOpts = append(consulOpts, consul.WithDynamicClient(dc))
		}
		if dir := strings.TrimSpace(opts.manifestDir); dir != "" {
			consulOpts = append(consulOpts, consul.WithConfigDir(dir))
		}
		if p := strings.TrimSpace(opts.hostConfig); p != "" {
			consulOpts = append(consulOpts, consul.WithConfigPaths(p))
		}
		return consul.New(consulOpts...), adapter.Scope{KubeContext: kubeContext}, nil

	case opensslpolicy.AdapterName:
		var scope adapter.Scope
		if p := strings.TrimSpace(opts.hostConfig); p != "" {
			scope.Paths = []string{p}
		} else if dir := strings.TrimSpace(opts.manifestDir); dir != "" {
			scope.Paths = []string{dir}
		}
		return opensslpolicy.New(opensslpolicy.WithClock(nowFn)), scope, nil

	case prbot.AdapterName:
		prOpts := []prbot.Option{prbot.WithClock(nowFn)}
		if repo := strings.TrimSpace(opts.repoDir); repo != "" {
			prOpts = append(prOpts, prbot.WithRepoDir(repo))
		}
		if cbomPath := strings.TrimSpace(opts.cbomPath); cbomPath != "" {
			prOpts = append(prOpts, prbot.WithCBOMPath(cbomPath))
		}
		return prbot.New(prOpts...), adapter.Scope{}, nil

	default:
		return nil, adapter.Scope{}, fmt.Errorf("unsupported adapter %q (expected istio, consul, openssl-policy, or pr-bot)", adapterName)
	}
}

func resolvePlanInputs(
	opts *planOptions,
	assets []adapter.Asset,
	policies []policy.Policy,
	nowFn func() time.Time,
) ([]model.Finding, []model.Observation, error) {
	findingsPath := strings.TrimSpace(opts.findingsPath)
	obsPath := strings.TrimSpace(opts.observationsPath)

	var observations []model.Observation
	if obsPath != "" {
		loadedObs, err := loadObservationsJSONL(obsPath)
		if err != nil {
			return nil, nil, err
		}
		observations = loadedObs
	} else if findingsPath != "" {
		candidate := filepath.Join(filepath.Dir(findingsPath), "observations.jsonl")
		if _, err := os.Stat(candidate); err == nil {
			loadedObs, loadErr := loadObservationsJSONL(candidate)
			if loadErr != nil {
				return nil, nil, loadErr
			}
			observations = loadedObs
		} else {
			return nil, nil, fmt.Errorf("--observations is required when --findings is provided")
		}
	}

	if findingsPath != "" {
		findings, err := loadFindingsJSON(findingsPath)
		if err != nil {
			return nil, nil, err
		}
		return findings, observations, nil
	}

	if obsPath != "" {
		if len(policies) > 0 {
			findings, err := policy.Evaluate(policies, observations, nowFn().UTC())
			if err != nil {
				return nil, nil, fmt.Errorf("evaluate policy: %w", err)
			}
			return findings, observations, nil
		}
		var findings []model.Finding
		for _, obs := range observations {
			if obs.ProbeMode == model.ProbeModePQOffered && obs.Outcome != model.OutcomeNegotiatedHybrid {
				findings = append(findings, model.Finding{
					ID:            model.ComputeFindingID(obs.ID, "default", "kex-hybrid-required"),
					ObservationID: obs.ID,
					PolicyID:      "default",
					RuleID:        "kex-hybrid-required",
					Status:        model.StatusFail,
					Severity:      "high",
					Reason:        fmt.Sprintf("target %s has outcome %s instead of hybrid", obs.Target.DisplayName(), obs.Outcome),
				})
			}
		}
		return findings, observations, nil
	}

	// Asset discovery mode: synthesize observations and failing findings from discovered assets.
	ts := nowFn().UTC()
	findings := make([]model.Finding, 0, len(assets))
	observations = make([]model.Observation, 0, len(assets))
	for _, asset := range assets {
		target := targetFromAsset(asset)
		obsID := model.ComputeObservationID(target, model.ProbeModePQOffered, ts, model.DefaultIDBucket)
		obs := model.Observation{
			ID:           obsID,
			Target:       target,
			ProbeMode:    model.ProbeModePQOffered,
			Outcome:      model.OutcomeNegotiatedClassical,
			ObservedAt:   ts,
			ProbeVersion: ProbeVersionString(),
		}
		if len(asset.CurrentGroups) > 0 {
			obs.NegotiatedGroup = &model.NegotiatedGroup{
				Name: asset.CurrentGroups[0],
			}
		}
		observations = append(observations, obs)
		findings = append(findings, model.Finding{
			ID:            model.ComputeFindingID(obsID, "discovery", "kex-hybrid-required"),
			ObservationID: obsID,
			PolicyID:      "discovery",
			RuleID:        "kex-hybrid-required",
			Status:        model.StatusFail,
			Severity:      "high",
			Reason:        fmt.Sprintf("discovered %s asset %s requires hybrid key-exchange configuration", asset.Adapter, asset.ID),
		})
	}
	return findings, observations, nil
}

func targetFromAsset(a adapter.Asset) model.Target {
	host := strings.TrimSpace(a.Target)
	port := 0
	if h, pStr, err := net.SplitHostPort(host); err == nil {
		if p, convErr := strconv.Atoi(pStr); convErr == nil {
			host = h
			port = p
		}
	}
	if host == "" {
		host = a.Location
	}
	if host == "" {
		host = a.ID
	}
	if port == 0 && (a.Adapter == istio.AdapterName || a.Adapter == consul.AdapterName) {
		port = 443
	}
	return model.Target{
		Host:      host,
		Port:      port,
		Namespace: a.Namespace,
		Service:   a.Service,
		Labels:    maps.Clone(a.Labels),
	}
}

func loadFindingsJSON(path string) ([]model.Finding, error) {
	data, err := readInputFile(path)
	if err != nil {
		return nil, err
	}
	var findings []model.Finding
	if err := json.Unmarshal(data, &findings); err != nil {
		return nil, fmt.Errorf("parse findings JSON %s: %w", path, err)
	}
	return findings, nil
}

func loadObservationsJSONL(path string) ([]model.Observation, error) {
	data, err := readInputFile(path)
	if err != nil {
		return nil, err
	}
	var out []model.Observation
	scanner := bufio.NewScanner(bytes.NewReader(data))
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var obs model.Observation
		if err := json.Unmarshal(line, &obs); err != nil {
			return nil, fmt.Errorf("parse observation line %d in %s: %w", lineNum, path, err)
		}
		out = append(out, obs)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan observations %s: %w", path, err)
	}
	return out, nil
}
