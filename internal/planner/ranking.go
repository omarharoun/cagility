// SPDX-License-Identifier: Apache-2.0

package planner

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/model"
)

const (
	hoursPerDay   = 24.0
	hoursPerWeek  = 7.0 * hoursPerDay
	hoursPerMonth = 30.0 * hoursPerDay
	hoursPerYear  = 365.0 * hoursPerDay
)

var nonProdNamespaces = map[string]struct{}{
	"dev":     {},
	"staging": {},
	"stage":   {},
	"test":    {},
	"qa":      {},
	"sandbox": {},
	"preview": {},
}

// ParseDataLifetime parses a data confidentiality lifetime label (e.g., "10y", "5y", "180d",
// "30d", "4w", "24h", or numeric years like "10" or "2.5") into hours for comparison.
// Empty or whitespace-only values return 0. Negative or unrecognized values return an error.
func ParseDataLifetime(raw string) (float64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}

	lower := strings.ToLower(s)
	idx := 0
	dotSeen := false
	for idx < len(lower) {
		ch := lower[idx]
		if ch >= '0' && ch <= '9' {
			idx++
			continue
		}
		if ch == '.' && !dotSeen {
			dotSeen = true
			idx++
			continue
		}
		break
	}

	if idx == 0 {
		return 0, fmt.Errorf("invalid data-lifetime %q: missing numeric value", raw)
	}

	numStr := lower[:idx]
	unit := strings.TrimSpace(lower[idx:])

	val, err := strconv.ParseFloat(numStr, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid data-lifetime %q: %w", raw, err)
	}
	if val < 0 {
		return 0, fmt.Errorf("invalid data-lifetime %q: must be non-negative", raw)
	}

	switch unit {
	case "", "y", "yr", "yrs", "year", "years":
		return val * hoursPerYear, nil
	case "mo", "mon", "month", "months":
		return val * hoursPerMonth, nil
	case "w", "wk", "wks", "week", "weeks":
		return val * hoursPerWeek, nil
	case "d", "day", "days":
		return val * hoursPerDay, nil
	case "h", "hr", "hrs", "hour", "hours":
		return val, nil
	case "m", "min", "mins", "minute", "minutes":
		return val / 60.0, nil
	default:
		return 0, fmt.Errorf("invalid data-lifetime %q: unsupported unit %q", raw, unit)
	}
}

func effectiveLabels(target model.Target, asset adapter.Asset) map[string]string {
	if len(target.Labels) == 0 && len(asset.Labels) == 0 {
		return nil
	}
	merged := make(map[string]string, len(asset.Labels)+len(target.Labels))
	for k, v := range asset.Labels {
		merged[k] = v
	}
	for k, v := range target.Labels {
		merged[k] = v
	}
	return merged
}

func resolveDataLifetime(target model.Target, asset adapter.Asset) (string, float64, error) {
	labels := effectiveLabels(target, asset)
	raw := strings.TrimSpace(labels[DataLifetimeLabel])
	if raw == "" {
		return "", 0, nil
	}
	hours, err := ParseDataLifetime(raw)
	if err != nil {
		return "", 0, err
	}
	return raw, hours, nil
}

func resolveExposure(target model.Target, asset adapter.Asset) string {
	candidates := []string{
		asset.Exposure,
	}
	labels := effectiveLabels(target, asset)
	if labels != nil {
		candidates = append(candidates, labels[ExposureLabel], labels["exposure"])
	}
	for _, c := range candidates {
		norm := strings.ToLower(strings.TrimSpace(c))
		switch norm {
		case ExposureExternal:
			return ExposureExternal
		case ExposureInternal:
			return ExposureInternal
		}
	}
	return ExposureInternal
}

func exposureRank(exposure string) int {
	switch strings.ToLower(strings.TrimSpace(exposure)) {
	case ExposureExternal:
		return 0
	case ExposureInternal:
		return 1
	default:
		return 2
	}
}

func effectiveNamespace(target model.Target, asset adapter.Asset) string {
	if ns := strings.TrimSpace(asset.Namespace); ns != "" {
		return ns
	}
	return strings.TrimSpace(target.Namespace)
}

func isNonProduction(target model.Target, asset adapter.Asset) bool {
	ns := strings.ToLower(effectiveNamespace(target, asset))
	if _, ok := nonProdNamespaces[ns]; ok {
		return true
	}

	labels := effectiveLabels(target, asset)
	if env, ok := labels[EnvLabel]; ok {
		envNorm := strings.ToLower(strings.TrimSpace(env))
		if envNorm != "" && envNorm != "prod" && envNorm != "production" {
			return true
		}
	}
	return false
}

type plannedItem struct {
	target                model.Target
	asset                 adapter.Asset
	findingIDs            []string
	dataLifetime          string
	dataLifetimeHours     float64
	exposure              string
	nonProd               bool
	priorClassicalOutcome model.Outcome
	dependencyTargets     []model.Target
}

func comparePlannedItems(a, b plannedItem) int {
	// Higher data lifetime first (descending).
	if c := cmp.Compare(b.dataLifetimeHours, a.dataLifetimeHours); c != 0 {
		return c
	}
	// External exposure before internal.
	if c := cmp.Compare(exposureRank(a.exposure), exposureRank(b.exposure)); c != 0 {
		return c
	}
	// Canonical target tie-breaker, then adapter and asset ID.
	return cmp.Or(
		strings.Compare(a.target.CanonicalKey(), b.target.CanonicalKey()),
		strings.Compare(a.asset.Adapter, b.asset.Adapter),
		strings.Compare(a.asset.ID, b.asset.ID),
	)
}
