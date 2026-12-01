// SPDX-License-Identifier: Apache-2.0

package planner

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/compat"
	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/probe"
)

// ExecuteOption configures how Execute runs a RolloutPlan.
type ExecuteOption func(*executeConfig)

type executeConfig struct {
	registry        *adapter.Registry
	adapters        []adapter.Adapter
	compatReg       *compat.Registry
	pqOnlyProbe     PQOnlyProbeFunc
	postcheckProbe  PostcheckProbeFunc
	postcheckSet    bool
	postcheckEnable bool
	probeTimeout    time.Duration
	now             func() time.Time
	continueOnError bool
}

func defaultExecuteConfig() executeConfig {
	return executeConfig{
		pqOnlyProbe: func(ctx context.Context, target model.Target) (model.Observation, error) {
			return probe.Run(ctx, target, model.ProbeModePQOnly)
		},
		postcheckProbe: func(ctx context.Context, target model.Target, mode model.ProbeMode) (model.Observation, error) {
			return probe.Run(ctx, target, mode)
		},
		probeTimeout: probe.DefaultTimeout,
		now:          func() time.Time { return time.Now().UTC() },
	}
}

// WithAdapterRegistry configures the adapter registry used by Execute to invoke Apply and Rollback.
func WithAdapterRegistry(reg *adapter.Registry) ExecuteOption {
	return func(c *executeConfig) {
		if reg != nil {
			c.registry = reg
		}
	}
}

// WithAdapters registers one or more adapters for use during Execute.
func WithAdapters(adapters ...adapter.Adapter) ExecuteOption {
	return func(c *executeConfig) {
		for _, a := range adapters {
			if a != nil {
				c.adapters = append(c.adapters, a)
			}
		}
	}
}

// WithCompatRegistry overrides the compatibility registry used during execution prechecks.
func WithCompatRegistry(reg *compat.Registry) ExecuteOption {
	return func(c *executeConfig) {
		if reg != nil {
			c.compatReg = reg
		}
	}
}

// WithPQOnlyProbe overrides the probe function used for pq-only dependency prechecks.
func WithPQOnlyProbe(fn PQOnlyProbeFunc) ExecuteOption {
	return func(c *executeConfig) {
		if fn != nil {
			c.pqOnlyProbe = fn
		}
	}
}

// WithPostcheckProbe overrides the postcheck probe function and enables postcheck verification.
func WithPostcheckProbe(fn PostcheckProbeFunc) ExecuteOption {
	return func(c *executeConfig) {
		if fn != nil {
			c.postcheckProbe = fn
			c.postcheckSet = true
			c.postcheckEnable = true
		}
	}
}

// WithPostcheck explicitly enables or disables postcheck verification after Apply.
func WithPostcheck(enabled bool) ExecuteOption {
	return func(c *executeConfig) {
		c.postcheckSet = true
		c.postcheckEnable = enabled
	}
}

// WithProbeTimeout sets the per-probe context timeout used during prechecks and postchecks.
func WithProbeTimeout(d time.Duration) ExecuteOption {
	return func(c *executeConfig) {
		if d > 0 {
			c.probeTimeout = d
		}
	}
}

// WithClock overrides the clock used to timestamp ExecutionReport entries.
func WithClock(now func() time.Time) ExecuteOption {
	return func(c *executeConfig) {
		if now != nil {
			c.now = now
		}
	}
}

// WithContinueOnError controls whether Execute proceeds to subsequent steps and waves
// after a step fails or rolls back. Defaults to false (fail-safe stop).
func WithContinueOnError(cont bool) ExecuteOption {
	return func(c *executeConfig) {
		c.continueOnError = cont
	}
}

// Execute runs a RolloutPlan wave by wave, executing prechecks, adapter Apply, optional
// post-apply re-probes, and automatic adapter Rollback on any postcheck failure.
func Execute(ctx context.Context, plan RolloutPlan, opts ...ExecuteOption) (ExecutionReport, error) {
	if ctx == nil {
		return ExecutionReport{}, errors.New("execute context must not be nil")
	}

	cfg := defaultExecuteConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	report := ExecutionReport{
		PlanID:    plan.ID,
		Mode:      adapter.EffectiveMode(plan.Mode),
		StartedAt: cfg.now().UTC(),
		Succeeded: true,
	}

	if err := ctx.Err(); err != nil {
		report.Succeeded = false
		report.CompletedAt = cfg.now().UTC()
		return report, fmt.Errorf("execute rollout plan: %w", err)
	}

	compatReg := cfg.compatReg
	if compatReg == nil {
		var err error
		compatReg, err = compat.Default()
		if err != nil {
			report.Succeeded = false
			report.CompletedAt = cfg.now().UTC()
			return report, fmt.Errorf("load default compat registry: %w", err)
		}
	}

	runPostcheck := report.Mode == adapter.ModeDirect
	if cfg.postcheckSet {
		runPostcheck = cfg.postcheckEnable
	}

	var stepErrs []error
	halted := false

	for _, wave := range plan.Waves {
		if halted {
			break
		}
		waveRes := WaveResult{
			Number:      wave.Number,
			Name:        wave.Name,
			Environment: wave.Environment,
			Succeeded:   true,
		}

		for _, step := range wave.Steps {
			if err := ctx.Err(); err != nil {
				waveRes.Succeeded = false
				report.Succeeded = false
				stepErrs = append(stepErrs, fmt.Errorf("execute wave %d step %s: %w", wave.Number, step.ID, err))
				halted = true
				break
			}

			stepRes, stepErr := executeStep(ctx, cfg, compatReg, step, runPostcheck)
			waveRes.Steps = append(waveRes.Steps, stepRes)
			report.Steps = append(report.Steps, stepRes)

			if stepErr != nil {
				waveRes.Succeeded = false
				report.Succeeded = false
				stepErrs = append(stepErrs, stepErr)
				if !cfg.continueOnError {
					halted = true
					break
				}
			}
		}

		report.Waves = append(report.Waves, waveRes)
	}

	report.CompletedAt = cfg.now().UTC()
	if len(stepErrs) > 0 {
		return report, errors.Join(stepErrs...)
	}
	return report, nil
}

func executeStep(
	ctx context.Context,
	cfg executeConfig,
	compatReg *compat.Registry,
	step Step,
	runPostcheck bool,
) (StepResult, error) {
	res := StepResult{
		StepID:  step.ID,
		Wave:    step.Wave,
		Order:   step.Order,
		Adapter: step.Adapter,
		AssetID: step.AssetID,
		Target:  step.TargetAddress,
	}
	if res.Target == "" {
		res.Target = step.Target.DisplayName()
	}

	precheckRes, preErr := runStepPrechecks(ctx, cfg, compatReg, step)
	res.Precheck = precheckRes
	if preErr != nil {
		res.Status = StepFailed
		res.Error = preErr.Error()
		return res, fmt.Errorf("step %s (%s) precheck: %w", step.ID, res.Target, preErr)
	}

	adp, ok := lookupAdapter(cfg, step.Adapter)
	if !ok {
		err := fmt.Errorf("adapter %q not registered", step.Adapter)
		res.Status = StepFailed
		res.Error = err.Error()
		return res, fmt.Errorf("step %s (%s): %w", step.ID, res.Target, err)
	}

	receipt, err := adp.Apply(ctx, step.Plan)
	if err != nil {
		res.Status = StepFailed
		res.Error = err.Error()
		return res, fmt.Errorf("step %s (%s) apply: %w", step.ID, res.Target, err)
	}
	res.Receipt = &receipt

	if !runPostcheck {
		res.Status = StepSucceeded
		return res, nil
	}

	postRes, postErr := runStepPostcheck(ctx, cfg, step)
	res.Postcheck = postRes
	if postErr == nil {
		res.Status = StepSucceeded
		return res, nil
	}

	// Any postcheck failure triggers automatic rollback using the exact Apply receipt.
	if rbErr := adp.Rollback(ctx, receipt); rbErr != nil {
		res.Status = StepFailed
		res.RolledBack = false
		res.RollbackError = rbErr.Error()
		res.Error = fmt.Sprintf("postcheck failed: %v; rollback failed: %v", postErr, rbErr)
		return res, fmt.Errorf("step %s (%s) postcheck failed (%w) and rollback failed (%v)",
			step.ID, res.Target, postErr, rbErr)
	}

	res.Status = StepRolledBack
	res.RolledBack = true
	res.Error = postErr.Error()
	return res, fmt.Errorf("step %s (%s) postcheck failed (rolled back): %w", step.ID, res.Target, postErr)
}

func runStepPrechecks(
	ctx context.Context,
	cfg executeConfig,
	compatReg *compat.Registry,
	step Step,
) (PrecheckResult, error) {
	out := PrecheckResult{
		Passed: true,
	}

	groupsToCheck := step.DesiredGroups
	if len(groupsToCheck) == 0 {
		groupsToCheck = step.Plan.DesiredGroups
	}

	if step.Component != "" || len(step.CompatChecks) == 0 {
		for _, grp := range groupsToCheck {
			chk, err := compatReg.Check(step.Component, step.ComponentVersion, grp)
			if err != nil {
				out.Passed = false
				out.Error = err.Error()
				return out, err
			}
			out.CompatChecks = append(out.CompatChecks, chk)
			if err := evaluateCompatStatus(chk, step.Plan.AllowUnknownVersions); err != nil {
				out.Passed = false
				out.Error = err.Error()
				return out, err
			}
		}
	} else {
		out.CompatChecks = append(out.CompatChecks, step.CompatChecks...)
		for _, chk := range step.CompatChecks {
			if err := evaluateCompatStatus(chk, step.Plan.AllowUnknownVersions); err != nil {
				out.Passed = false
				out.Error = err.Error()
				return out, err
			}
		}
	}

	for _, dep := range step.DependencyTargets {
		probeCtx, cancel := context.WithTimeout(ctx, cfg.probeTimeout)
		obs, err := cfg.pqOnlyProbe(probeCtx, dep)
		cancel()
		if err != nil {
			out.Passed = false
			out.Error = fmt.Sprintf("dependency %s pq-only probe error: %v", dep.DisplayName(), err)
			return out, fmt.Errorf("dependency %s pq-only probe: %w", dep.DisplayName(), err)
		}
		out.DependencyProbes = append(out.DependencyProbes, obs)
		if obs.Outcome != model.OutcomeNegotiatedHybrid {
			err := fmt.Errorf("dependency %s pq-only probe outcome %q (expected %q)",
				dep.DisplayName(), obs.Outcome, model.OutcomeNegotiatedHybrid)
			out.Passed = false
			out.Error = err.Error()
			return out, err
		}
	}

	return out, nil
}

func evaluateCompatStatus(chk compat.CheckResult, allowUnknown bool) error {
	switch chk.Status {
	case compat.StatusSupported:
		return nil
	case compat.StatusUnsupported:
		return fmt.Errorf("compat unsupported for %s %s group %s: %s",
			chk.Component, chk.Version, chk.Group, chk.Reason)
	case compat.StatusUnknown:
		if allowUnknown {
			return nil
		}
		return fmt.Errorf("compat unknown for %s %s group %s: %s",
			chk.Component, chk.Version, chk.Group, chk.Reason)
	default:
		return fmt.Errorf("unexpected compat status %q for group %s", chk.Status, chk.Group)
	}
}

func runStepPostcheck(ctx context.Context, cfg executeConfig, step Step) (PostcheckResult, error) {
	out := PostcheckResult{
		Executed: true,
	}

	pqCtx, pqCancel := context.WithTimeout(ctx, cfg.probeTimeout)
	pqObs, err := cfg.postcheckProbe(pqCtx, step.Target, model.ProbeModePQOffered)
	pqCancel()
	if err != nil {
		out.Error = fmt.Sprintf("pq-offered probe failed: %v", err)
		return out, fmt.Errorf("pq-offered postcheck probe: %w", err)
	}
	out.PQOffered = &pqObs

	if pqObs.Outcome != model.OutcomeNegotiatedHybrid {
		err := fmt.Errorf("postcheck pq-offered outcome is %q (expected %q)",
			pqObs.Outcome, model.OutcomeNegotiatedHybrid)
		out.Error = err.Error()
		return out, err
	}

	clCtx, clCancel := context.WithTimeout(ctx, cfg.probeTimeout)
	clObs, clErr := cfg.postcheckProbe(clCtx, step.Target, model.ProbeModeClassicalOnly)
	clCancel()
	if clErr == nil {
		out.Classical = &clObs
	}

	if step.KeepFallback && step.PriorClassicalOutcome != model.OutcomeHandshakeFailed {
		if clErr != nil {
			err := fmt.Errorf("classical-only postcheck probe error: %w", clErr)
			out.Error = err.Error()
			return out, err
		}
		if clObs.Outcome != model.OutcomeNegotiatedClassical && clObs.Outcome != model.OutcomeNegotiatedHybrid {
			err := fmt.Errorf("new classical-only failure after apply: outcome %q", clObs.Outcome)
			out.Error = err.Error()
			return out, err
		}
	}

	out.Passed = true
	out.Note = PassingHybridNote
	return out, nil
}

func lookupAdapter(cfg executeConfig, name string) (adapter.Adapter, bool) {
	trimmed := strings.TrimSpace(name)
	for _, a := range cfg.adapters {
		if strings.EqualFold(a.Name(), trimmed) {
			return a, true
		}
	}
	if cfg.registry != nil {
		if a, ok := cfg.registry.Get(trimmed); ok {
			return a, true
		}
	}
	return nil, false
}
