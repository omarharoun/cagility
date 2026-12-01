// SPDX-License-Identifier: Apache-2.0

package planner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/compat"
	"github.com/omarharoun/cagility/internal/groups"
	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/policy"
)

// BuildPlan deterministically constructs a wave-ordered, reversible RolloutPlan from failing
// policy findings, probe observations, and discovered adapter assets.
// BuildPlan is pure and performs no disk or network writes.
func BuildPlan(ctx context.Context, in Input) (RolloutPlan, error) {
	if ctx == nil {
		return RolloutPlan{}, errors.New("planner context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return RolloutPlan{}, fmt.Errorf("build rollout plan: %w", err)
	}

	mode := adapter.EffectiveMode(in.Mode)
	if mode != adapter.ModePR && mode != adapter.ModeDirect {
		return RolloutPlan{}, fmt.Errorf("unsupported apply mode %q", in.Mode)
	}

	batchSize := in.BatchSize
	if batchSize <= 0 {
		batchSize = DefaultBatchSize
	}

	compatReg := in.Compat
	if compatReg == nil {
		var err error
		compatReg, err = compat.Default()
		if err != nil {
			return RolloutPlan{}, fmt.Errorf("load default compat registry: %w", err)
		}
	}

	for i, p := range in.Policies {
		if err := policy.Validate(p); err != nil {
			return RolloutPlan{}, fmt.Errorf("validate policy %d (%q): %w", i, p.Metadata.Name, err)
		}
	}

	nowFn := in.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	createdAt := nowFn().UTC()

	obsByID := make(map[string]model.Observation, len(in.Observations))
	classicalByTarget := make(map[string]model.Outcome, len(in.Observations))
	for _, obs := range in.Observations {
		obsByID[obs.ID] = obs
		if obs.ProbeMode == model.ProbeModeClassicalOnly {
			classicalByTarget[obs.Target.CanonicalKey()] = obs.Outcome
		}
	}

	failing := make([]model.Finding, 0, len(in.Findings))
	for _, f := range in.Findings {
		if f.Status == model.StatusFail {
			failing = append(failing, f)
		}
	}
	slices.SortStableFunc(failing, func(a, b model.Finding) int {
		return strings.Compare(a.ID, b.ID)
	})

	itemsByAsset := make(map[string]*plannedItem)
	var unmatched []UnmatchedTarget

	for _, f := range failing {
		obs, ok := obsByID[f.ObservationID]
		if !ok {
			return RolloutPlan{}, fmt.Errorf("finding %q references missing observation %q", f.ID, f.ObservationID)
		}

		matchedAssets := matchAssetsForTarget(obs.Target, in.Assets)
		if len(matchedAssets) == 0 {
			unmatched = append(unmatched, UnmatchedTarget{
				FindingID:     f.ID,
				ObservationID: f.ObservationID,
				Target:        obs.Target,
				Reason:        "no discovered adapter asset matches target",
			})
			continue
		}

		for _, asset := range matchedAssets {
			key := assetUniqueKey(asset)
			existing, exists := itemsByAsset[key]
			if exists {
				if !slices.Contains(existing.findingIDs, f.ID) {
					existing.findingIDs = append(existing.findingIDs, f.ID)
				}
				continue
			}

			lifetimeRaw, lifetimeHours, err := resolveDataLifetime(obs.Target, asset)
			if err != nil {
				return RolloutPlan{}, fmt.Errorf("asset %q target %s: %w", asset.ID, obs.Target.DisplayName(), err)
			}

			deps := collectDependencies(obs.Target, asset, in.Dependencies)
			itemsByAsset[key] = &plannedItem{
				target:                obs.Target,
				asset:                 asset,
				findingIDs:            []string{f.ID},
				dataLifetime:          lifetimeRaw,
				dataLifetimeHours:     lifetimeHours,
				exposure:              resolveExposure(obs.Target, asset),
				nonProd:               isNonProduction(obs.Target, asset),
				priorClassicalOutcome: classicalByTarget[obs.Target.CanonicalKey()],
				dependencyTargets:     deps,
			}
		}
	}

	var nonProdItems []plannedItem
	var prodItems []plannedItem
	for _, item := range itemsByAsset {
		slices.Sort(item.findingIDs)
		if item.nonProd {
			nonProdItems = append(nonProdItems, *item)
		} else {
			prodItems = append(prodItems, *item)
		}
	}

	slices.SortStableFunc(nonProdItems, comparePlannedItems)
	slices.SortStableFunc(prodItems, comparePlannedItems)

	type waveBucket struct {
		env   string
		items []plannedItem
	}
	var buckets []waveBucket
	if len(nonProdItems) > 0 {
		buckets = append(buckets, waveBucket{
			env:   EnvNonProduction,
			items: nonProdItems,
		})
	}
	for start := 0; start < len(prodItems); start += batchSize {
		end := min(start+batchSize, len(prodItems))
		buckets = append(buckets, waveBucket{
			env:   EnvProduction,
			items: prodItems[start:end],
		})
	}

	waves := make([]Wave, 0, len(buckets))
	totalSteps := 0
	for i, b := range buckets {
		waveNum := i + 1
		waveName := fmt.Sprintf("wave-%d-%s", waveNum, b.env)
		steps := make([]Step, 0, len(b.items))
		for j, item := range b.items {
			if err := ctx.Err(); err != nil {
				return RolloutPlan{}, fmt.Errorf("build rollout plan: %w", err)
			}

			step, err := buildStep(ctx, in, compatReg, mode, waveNum, j+1, item)
			if err != nil {
				return RolloutPlan{}, err
			}
			steps = append(steps, step)
			totalSteps++
		}
		waves = append(waves, Wave{
			Number:      waveNum,
			Name:        waveName,
			Environment: b.env,
			Steps:       steps,
		})
	}

	slices.SortStableFunc(unmatched, func(a, b UnmatchedTarget) int {
		if c := strings.Compare(a.Target.CanonicalKey(), b.Target.CanonicalKey()); c != 0 {
			return c
		}
		return strings.Compare(a.FindingID, b.FindingID)
	})

	return RolloutPlan{
		ID:        computeRolloutPlanID(mode, batchSize, waves),
		CreatedAt: createdAt,
		Mode:      mode,
		Approver:  in.Approver,
		BatchSize: batchSize,
		Waves:     waves,
		Unmatched: unmatched,
		Summary: fmt.Sprintf("planned %d step(s) across %d wave(s) in %s mode (%d unmatched)",
			totalSteps, len(waves), mode, len(unmatched)),
	}, nil
}

func buildStep(
	ctx context.Context,
	in Input,
	compatReg *compat.Registry,
	mode adapter.ApplyMode,
	waveNum int,
	order int,
	item plannedItem,
) (Step, error) {
	desiredGroups, keepFallback, err := resolveDesiredGroups(in.Policies, item.target)
	if err != nil {
		return Step{}, fmt.Errorf("resolve desired groups for %s: %w", item.target.DisplayName(), err)
	}

	compatChecks, err := validateCompat(compatReg, item.asset, desiredGroups, in.AllowUnknownVersions)
	if err != nil {
		return Step{}, err
	}

	if in.Adapters == nil {
		return Step{}, fmt.Errorf("adapter registry is required to plan asset %q (%s)", item.asset.ID, item.asset.Adapter)
	}
	adp, ok := in.Adapters.Get(item.asset.Adapter)
	if !ok {
		return Step{}, fmt.Errorf("adapter %q not registered for asset %q", item.asset.Adapter, item.asset.ID)
	}

	desired := adapter.Desired{
		Asset:                item.asset,
		Groups:               slices.Clone(desiredGroups),
		KeepFallback:         keepFallback,
		Mode:                 mode,
		Approver:             in.Approver,
		AllowUnknownVersions: in.AllowUnknownVersions,
		OutputDir:            in.OutputDir,
	}

	adpPlan, err := adp.Plan(ctx, desired)
	if err != nil {
		return Step{}, fmt.Errorf("adapter %s plan failed for asset %q: %w", item.asset.Adapter, item.asset.ID, err)
	}

	prechecks := mergePrechecks(compatChecks, item.dependencyTargets, adpPlan.Prechecks, in.AllowUnknownVersions)
	riskLevel := strings.TrimSpace(adpPlan.RiskLevel)
	if riskLevel == "" {
		if item.nonProd {
			riskLevel = "low"
		} else {
			riskLevel = "medium"
		}
	}
	rollbackSummary := strings.TrimSpace(adpPlan.RollbackSummary)
	if rollbackSummary == "" {
		rollbackSummary = fmt.Sprintf("Restore prior %s configuration from apply receipt", item.asset.Adapter)
	}

	return Step{
		ID:                    computeStepID(waveNum, order, item.asset, desiredGroups, mode),
		Wave:                  waveNum,
		Order:                 order,
		Adapter:               item.asset.Adapter,
		AssetID:               item.asset.ID,
		Component:             item.asset.Component,
		ComponentVersion:      item.asset.ComponentVersion,
		Target:                item.target,
		TargetAddress:         item.target.DisplayName(),
		Exposure:              item.exposure,
		DataLifetime:          item.dataLifetime,
		DataLifetimeHours:     item.dataLifetimeHours,
		FindingIDs:            slices.Clone(item.findingIDs),
		DesiredGroups:         desiredGroups,
		KeepFallback:          keepFallback,
		Mode:                  mode,
		Diff:                  adpPlan.Diff,
		RiskLevel:             riskLevel,
		Prechecks:             prechecks,
		CompatChecks:          compatChecks,
		RollbackSummary:       rollbackSummary,
		DependencyTargets:     slices.Clone(item.dependencyTargets),
		PriorClassicalOutcome: item.priorClassicalOutcome,
		Plan:                  adpPlan,
	}, nil
}

func validateCompat(
	compatReg *compat.Registry,
	asset adapter.Asset,
	desiredGroups []string,
	allowUnknown bool,
) ([]compat.CheckResult, error) {
	checks := make([]compat.CheckResult, 0, len(desiredGroups))
	for _, grp := range desiredGroups {
		res, err := compatReg.Check(asset.Component, asset.ComponentVersion, grp)
		if err != nil {
			return nil, fmt.Errorf("compat check for asset %q (%s %s) group %s: %w",
				asset.ID, asset.Component, asset.ComponentVersion, grp, err)
		}
		switch res.Status {
		case compat.StatusSupported:
		case compat.StatusUnsupported:
			return nil, fmt.Errorf("compat check failed for asset %q (%s %s) group %s: %s",
				asset.ID, asset.Component, asset.ComponentVersion, grp, res.Reason)
		case compat.StatusUnknown:
			if !allowUnknown {
				return nil, fmt.Errorf("compat check refused unknown version for asset %q (%s %s) group %s: %s",
					asset.ID, asset.Component, asset.ComponentVersion, grp, res.Reason)
			}
		default:
			return nil, fmt.Errorf("unexpected compat status %q for asset %q", res.Status, asset.ID)
		}
		checks = append(checks, res)
	}
	return checks, nil
}

func resolveDesiredGroups(policies []policy.Policy, target model.Target) ([]string, bool, error) {
	defaultDesired := []string{DefaultHybridGroup, DefaultFallbackGroup}
	if len(policies) == 0 {
		return defaultDesired, true, nil
	}

	pol, matched := policy.SelectPolicy(policies, target)
	if !matched {
		return defaultDesired, true, nil
	}

	forbidClassical := false
	var hybridOnlyAllowed []string

	for _, rule := range pol.Spec.Rules {
		for _, denied := range rule.Require.DeniedGroups {
			grp, err := resolveGroupName(denied)
			if err != nil {
				return nil, false, fmt.Errorf("policy %q rule %q deniedGroups: %w", pol.Metadata.Name, rule.ID, err)
			}
			if strings.EqualFold(grp.Name, DefaultFallbackGroup) || grp.Codepoint == 29 {
				forbidClassical = true
			}
		}

		if len(rule.Require.AllowedGroups) > 0 {
			allHybrid := true
			var allowedHybrids []string
			for _, allowed := range rule.Require.AllowedGroups {
				grp, err := resolveGroupName(allowed)
				if err != nil {
					return nil, false, fmt.Errorf("policy %q rule %q allowedGroups: %w", pol.Metadata.Name, rule.ID, err)
				}
				if !grp.Hybrid {
					allHybrid = false
				} else {
					allowedHybrids = append(allowedHybrids, grp.Name)
				}
			}
			if allHybrid && len(allowedHybrids) > 0 {
				forbidClassical = true
				if len(hybridOnlyAllowed) == 0 {
					hybridOnlyAllowed = allowedHybrids
				}
			}
		}
	}

	if !forbidClassical {
		return defaultDesired, true, nil
	}
	if len(hybridOnlyAllowed) > 0 && !slices.Contains(hybridOnlyAllowed, DefaultHybridGroup) {
		return []string{hybridOnlyAllowed[0]}, false, nil
	}
	return []string{DefaultHybridGroup}, false, nil
}

func resolveGroupName(raw string) (groups.Group, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return groups.Group{}, errors.New("empty group specification")
	}
	if g, ok := groups.LookupByName(trimmed); ok {
		return g, nil
	}
	if strings.HasPrefix(trimmed, "0x") || strings.HasPrefix(trimmed, "0X") {
		val, err := strconv.ParseUint(trimmed[2:], 16, 16)
		if err != nil {
			return groups.Group{}, fmt.Errorf("invalid hex codepoint %q: %w", raw, err)
		}
		g, _ := groups.Lookup(uint16(val))
		return g, nil
	}
	if val, err := strconv.ParseUint(trimmed, 10, 16); err == nil {
		g, _ := groups.Lookup(uint16(val))
		return g, nil
	}
	return groups.Group{}, fmt.Errorf("unknown group %q", raw)
}

func matchAssetsForTarget(target model.Target, assets []adapter.Asset) []adapter.Asset {
	candidates := targetMatchStrings(target)
	var matched []adapter.Asset
	for _, a := range assets {
		if assetMatchesTarget(a, target, candidates) {
			matched = append(matched, a)
		}
	}
	return matched
}

func targetMatchStrings(t model.Target) []string {
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	add(t.CanonicalKey())
	add(t.DisplayName())
	add(t.Address())
	if t.Port <= 0 && t.Host != "" {
		add(t.Host)
	}
	if sni := t.EffectiveSNI(); sni != "" && t.Port > 0 {
		add(net.JoinHostPort(sni, strconv.Itoa(t.Port)))
	}
	if t.Service != "" && t.Namespace != "" {
		add(fmt.Sprintf("%s.%s.svc", t.Service, t.Namespace))
	}
	return out
}

func assetMatchesTarget(asset adapter.Asset, target model.Target, candidates []string) bool {
	assetTarget := strings.TrimSpace(asset.Target)
	for _, c := range candidates {
		if strings.EqualFold(assetTarget, c) {
			return true
		}
	}
	if asset.Namespace != "" && asset.Service != "" &&
		strings.EqualFold(asset.Namespace, target.Namespace) &&
		strings.EqualFold(asset.Service, target.Service) {
		if assetTarget == "" {
			return true
		}
		if _, portStr, err := net.SplitHostPort(assetTarget); err == nil {
			if port, convErr := strconv.Atoi(portStr); convErr == nil {
				return port == target.Port
			}
		}
		return true
	}
	return false
}

func assetUniqueKey(a adapter.Asset) string {
	if a.ID != "" {
		return a.Adapter + "|" + a.ID
	}
	return a.Adapter + "|" + a.Target + "|" + a.Namespace + "|" + a.Service
}

func collectDependencies(target model.Target, asset adapter.Asset, depMap map[string][]model.Target) []model.Target {
	if len(depMap) == 0 {
		return nil
	}
	keys := []string{
		asset.ID,
		asset.Target,
		target.CanonicalKey(),
		target.DisplayName(),
		target.Address(),
	}
	for _, k := range keys {
		if k == "" {
			continue
		}
		if deps, ok := depMap[k]; ok && len(deps) > 0 {
			return slices.Clone(deps)
		}
	}
	return nil
}

func mergePrechecks(
	compatChecks []compat.CheckResult,
	deps []model.Target,
	adapterPrechecks []adapter.Precheck,
	allowUnknown bool,
) []adapter.Precheck {
	out := make([]adapter.Precheck, 0, len(compatChecks)+len(adapterPrechecks)+1)
	for _, c := range compatChecks {
		out = append(out, adapter.Precheck{
			Kind:        "compat",
			Description: fmt.Sprintf("%s (%s): %s", c.Group, c.Status, c.Reason),
			Required:    !allowUnknown,
		})
	}
	if len(deps) > 0 {
		out = append(out, adapter.Precheck{
			Kind:        "pq-only-dependency-probe",
			Description: fmt.Sprintf("probe %d dependency target(s) in pq-only mode", len(deps)),
			Required:    true,
		})
	}
	for _, ap := range adapterPrechecks {
		if ap.Kind == "compat" && len(compatChecks) > 0 {
			continue
		}
		out = append(out, ap)
	}
	return out
}

func computeStepID(wave int, order int, asset adapter.Asset, desiredGroups []string, mode adapter.ApplyMode) string {
	raw := fmt.Sprintf("%d|%d|%s|%s|%s|%s",
		wave, order, asset.Adapter, asset.ID, strings.Join(desiredGroups, ","), mode)
	sum := sha256.Sum256([]byte(raw))
	return "step-" + hex.EncodeToString(sum[:8])
}

func computeRolloutPlanID(mode adapter.ApplyMode, batchSize int, waves []Wave) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%d", mode, batchSize)
	for _, w := range waves {
		fmt.Fprintf(&b, "|w%d", w.Number)
		for _, s := range w.Steps {
			fmt.Fprintf(&b, ":%s", s.ID)
		}
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "plan-" + hex.EncodeToString(sum[:8])
}
