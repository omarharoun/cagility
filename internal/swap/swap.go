// SPDX-License-Identifier: Apache-2.0

// Package swap simulates retiring a TLS key-exchange group without modifying
// live server configuration, predicting connection outcomes before a swap.
package swap

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/omarharoun/cagility/internal/groups"
	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/runner"
)

// FixedHybridWording is the required phrasing when reporting hybrid group negotiation.
const FixedHybridWording = "server selects hybrid for PQ-capable clients"

// Outcome classifies the predicted effect of retiring a key-exchange group on a target.
type Outcome string

// Supported swap simulation outcomes.
const (
	OutcomeWillSucceed Outcome = "will-succeed"
	OutcomeWillFail    Outcome = "will-fail"
	OutcomeUnknown     Outcome = "unknown"
)

// DefaultBaselineCurves returns the default ordered TLS 1.3 key-exchange curves
// offered before filtering out the retired group.
func DefaultBaselineCurves() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519MLKEM768,
		tls.X25519,
		tls.CurveP256,
	}
}

// Option configures a swap simulation run.
type Option func(*options)

type options struct {
	baselineCurves []tls.CurveID
	registry       *groups.Registry
	now            func() time.Time
	probeOpts      []probe.Option
	runnerOpts     []runner.Option
	concurrency    int
	probeTimeout   time.Duration
	namespaces     []string
}

func defaultOptions() options {
	return options{
		baselineCurves: DefaultBaselineCurves(),
		now:            func() time.Time { return time.Now().UTC() },
	}
}

// WithBaselineCurves overrides the baseline ordered curve list from which
// the retired group is excluded.
func WithBaselineCurves(curves []tls.CurveID) Option {
	cloned := slices.Clone(curves)
	return func(o *options) {
		o.baselineCurves = cloned
	}
}

// WithRegistry overrides the group registry used to resolve group names and codepoints.
func WithRegistry(reg *groups.Registry) Option {
	return func(o *options) {
		if reg != nil {
			o.registry = reg
		}
	}
}

// WithClock overrides the clock used for report timestamps and probe observations.
func WithClock(now func() time.Time) Option {
	return func(o *options) {
		if now != nil {
			o.now = now
		}
	}
}

// WithConcurrency overrides the maximum number of concurrent simulation probes.
func WithConcurrency(n int) Option {
	return func(o *options) {
		o.concurrency = n
	}
}

// WithProbeTimeout overrides the per-probe timeout during simulation.
func WithProbeTimeout(d time.Duration) Option {
	return func(o *options) {
		o.probeTimeout = d
	}
}

// WithNamespaces restricts simulation to targets in the given namespace allowlist.
func WithNamespaces(namespaces []string) Option {
	cloned := slices.Clone(namespaces)
	return func(o *options) {
		o.namespaces = cloned
	}
}

// WithProbeOptions appends probe options (for example custom dialers) to each probe.
func WithProbeOptions(opts ...probe.Option) Option {
	cloned := slices.Clone(opts)
	return func(o *options) {
		o.probeOpts = append(o.probeOpts, cloned...)
	}
}

// WithRunnerOptions appends runner options to the underlying concurrent probe runner.
func WithRunnerOptions(opts ...runner.Option) Option {
	cloned := slices.Clone(opts)
	return func(o *options) {
		o.runnerOpts = append(o.runnerOpts, cloned...)
	}
}

// Summary counts simulation outcomes across all evaluated targets.
type Summary struct {
	Total       int `json:"total"`
	WillSucceed int `json:"willSucceed"`
	WillFail    int `json:"willFail"`
	Unknown     int `json:"unknown"`
}

// Result records the predicted impact of retiring a group on one target.
type Result struct {
	Target          model.Target           `json:"target"`
	Outcome         Outcome                `json:"outcome"`
	ProbeOutcome    model.Outcome          `json:"probeOutcome"`
	NegotiatedGroup *model.NegotiatedGroup `json:"negotiatedGroup,omitempty"`
	TLSVersion      string                 `json:"tlsVersion,omitempty"`
	CipherSuite     string                 `json:"cipherSuite,omitempty"`
	ObservationID   string                 `json:"observationId,omitempty"`
	Error           string                 `json:"error,omitempty"`
}

// Report captures the complete result of a swap simulation run.
type Report struct {
	RetiredGroup   groups.Group `json:"retiredGroup"`
	BaselineCurves []string     `json:"baselineCurves"`
	OfferedCurves  []string     `json:"offeredCurves"`
	GeneratedAt    time.Time    `json:"generatedAt"`
	Summary        Summary      `json:"summary"`
	Results        []Result     `json:"results"`
}

// Simulate probes each target with retireGroup removed from the offered ClientHello curves
// and classifies whether connections will succeed, fail, or remain unknown after retiring it.
// Simulate performs read-only TLS handshakes and writes no configuration.
func Simulate(ctx context.Context, targets []model.Target, retireGroup string, opts ...Option) (Report, error) {
	if ctx == nil {
		return Report{}, errors.New("simulation context must not be nil")
	}

	cfg := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if cfg.registry == nil {
		reg, err := groups.Default()
		if err != nil {
			return Report{}, fmt.Errorf("load default group registry: %w", err)
		}
		cfg.registry = reg
	}

	retired, err := resolveGroup(cfg.registry, retireGroup)
	if err != nil {
		return Report{}, err
	}

	if len(cfg.baselineCurves) == 0 {
		return Report{}, errors.New("baseline curve list must not be empty")
	}

	filtered := filterCurves(cfg.baselineCurves, retired.Codepoint)
	if len(filtered) == 0 {
		return Report{}, fmt.Errorf("no curves remain after retiring %s (%s)", retired.Name, retired.Hex)
	}

	probeOpts := make([]probe.Option, 0, len(cfg.probeOpts)+3)
	probeOpts = append(probeOpts,
		probe.WithRegistry(cfg.registry),
		probe.WithClock(cfg.now),
	)
	probeOpts = append(probeOpts, cfg.probeOpts...)
	// Apply filtered curve preferences last so callers cannot accidentally bypass retirement.
	probeOpts = append(probeOpts, probe.WithCurvePreferences(filtered))

	runnerOpts := make([]runner.Option, 0, len(cfg.runnerOpts)+4)
	if cfg.concurrency > 0 {
		runnerOpts = append(runnerOpts, runner.WithConcurrency(cfg.concurrency))
	}
	if cfg.probeTimeout > 0 {
		runnerOpts = append(runnerOpts, runner.WithProbeTimeout(cfg.probeTimeout))
	}
	if len(cfg.namespaces) > 0 {
		runnerOpts = append(runnerOpts, runner.WithNamespaces(cfg.namespaces))
	}
	runnerOpts = append(runnerOpts, runner.WithClock(cfg.now))
	runnerOpts = append(runnerOpts, cfg.runnerOpts...)

	probeFn := func(probeCtx context.Context, target model.Target, mode model.ProbeMode) (model.Observation, error) {
		return probe.Run(probeCtx, target, mode, probeOpts...)
	}

	observations, err := runner.Run(
		ctx,
		targets,
		[]model.ProbeMode{model.ProbeModePQOffered},
		probeFn,
		runnerOpts...,
	)
	if err != nil {
		return Report{}, fmt.Errorf("run swap simulation probes: %w", err)
	}

	results := make([]Result, 0, len(observations))
	var summary Summary
	for _, obs := range observations {
		res := classifyObservation(obs)
		results = append(results, res)
		summary.Total++
		switch res.Outcome {
		case OutcomeWillSucceed:
			summary.WillSucceed++
		case OutcomeWillFail:
			summary.WillFail++
		default:
			summary.Unknown++
		}
	}
	SortResults(results)

	return Report{
		RetiredGroup:   retired,
		BaselineCurves: formatCurveNames(cfg.registry, cfg.baselineCurves),
		OfferedCurves:  formatCurveNames(cfg.registry, filtered),
		GeneratedAt:    cfg.now().UTC(),
		Summary:        summary,
		Results:        results,
	}, nil
}

func resolveGroup(reg *groups.Registry, raw string) (groups.Group, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return groups.Group{}, errors.New("retired group must not be empty")
	}

	if g, ok := reg.LookupByName(trimmed); ok {
		return g, nil
	}

	// Accept Go crypto/tls CurveP256 alias for IANA P-256.
	if strings.EqualFold(trimmed, "CurveP256") {
		if g, ok := reg.Lookup(uint16(tls.CurveP256)); ok {
			return g, nil
		}
	}

	// Accept decimal IANA codepoints (e.g. "29", "4588") as specified.
	if cp, err := strconv.ParseUint(trimmed, 10, 16); err == nil {
		if g, ok := reg.Lookup(uint16(cp)); ok {
			return g, nil
		}
		return groups.Group{}, fmt.Errorf("unknown retired group codepoint %d", cp)
	}

	return groups.Group{}, fmt.Errorf("unknown retired group %q", trimmed)
}

func filterCurves(baseline []tls.CurveID, retireCodepoint uint16) []tls.CurveID {
	out := make([]tls.CurveID, 0, len(baseline))
	for _, c := range baseline {
		if uint16(c) == retireCodepoint {
			continue
		}
		out = append(out, c)
	}
	return out
}

func formatCurveNames(reg *groups.Registry, curves []tls.CurveID) []string {
	out := make([]string, 0, len(curves))
	for _, c := range curves {
		grp, _ := reg.Lookup(uint16(c))
		out = append(out, grp.Name)
	}
	return out
}

func classifyObservation(obs model.Observation) Result {
	res := Result{
		Target:        cloneTarget(obs.Target),
		ProbeOutcome:  obs.Outcome,
		TLSVersion:    obs.TLSVersion,
		CipherSuite:   obs.CipherSuite,
		ObservationID: obs.ID,
		Error:         obs.Error,
	}
	if obs.NegotiatedGroup != nil {
		ng := *obs.NegotiatedGroup
		res.NegotiatedGroup = &ng
	}

	switch obs.Outcome {
	case model.OutcomeNegotiatedHybrid, model.OutcomeNegotiatedClassical:
		res.Outcome = OutcomeWillSucceed
	case model.OutcomeHandshakeFailed:
		res.Outcome = OutcomeWillFail
	case model.OutcomeUnreachable, model.OutcomeUnknown:
		res.Outcome = OutcomeUnknown
	default:
		res.Outcome = OutcomeUnknown
	}
	return res
}

func cloneTarget(t model.Target) model.Target {
	if t.Labels != nil {
		t.Labels = maps.Clone(t.Labels)
	}
	return t
}

// SortResults sorts simulation results deterministically by Target.CanonicalKey().
func SortResults(results []Result) {
	slices.SortFunc(results, func(a, b Result) int {
		return strings.Compare(a.Target.CanonicalKey(), b.Target.CanonicalKey())
	})
}

// WriteJSON writes the swap simulation report as deterministic, pretty-printed JSON.
func WriteJSON(w io.Writer, r Report) error {
	if w == nil {
		return errors.New("output writer must not be nil")
	}
	cloned := cloneReport(r)
	SortResults(cloned.Results)

	data, err := json.MarshalIndent(cloned, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal swap simulation report: %w", err)
	}
	data = append(data, '\n')
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write swap simulation report: %w", err)
	}
	return nil
}

// WriteSummaryTable writes a deterministic, aligned terminal summary table of swap simulation results.
func WriteSummaryTable(w io.Writer, r Report) error {
	if w == nil {
		return errors.New("output writer must not be nil")
	}
	results := slices.Clone(r.Results)
	SortResults(results)

	if _, err := fmt.Fprintf(
		w,
		"Swap simulation retiring %s (%s); offered curves: %s\n",
		r.RetiredGroup.Name,
		r.RetiredGroup.Hex,
		strings.Join(r.OfferedCurves, ", "),
	); err != nil {
		return fmt.Errorf("write swap summary header: %w", err)
	}

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "TARGET\tSIMULATION\tPROBE_OUTCOME\tFALLBACK_GROUP\tNOTES"); err != nil {
		return fmt.Errorf("write swap table header: %w", err)
	}

	for _, res := range results {
		groupStr := formatNegotiatedGroup(res.NegotiatedGroup)
		notesStr := formatNotes(res)
		if _, err := fmt.Fprintf(
			tw,
			"%s\t%s\t%s\t%s\t%s\n",
			res.Target.DisplayName(),
			res.Outcome,
			res.ProbeOutcome,
			groupStr,
			notesStr,
		); err != nil {
			return fmt.Errorf("write swap table row for %s: %w", res.Target.DisplayName(), err)
		}
	}

	if err := tw.Flush(); err != nil {
		return fmt.Errorf("flush swap table: %w", err)
	}

	if _, err := fmt.Fprintf(
		w,
		"\nSummary: total=%d will-succeed=%d will-fail=%d unknown=%d\nNote: %s.\n",
		r.Summary.Total,
		r.Summary.WillSucceed,
		r.Summary.WillFail,
		r.Summary.Unknown,
		FixedHybridWording,
	); err != nil {
		return fmt.Errorf("write swap summary footer: %w", err)
	}
	return nil
}

func cloneReport(r Report) Report {
	out := r
	out.RetiredGroup.Components = slices.Clone(r.RetiredGroup.Components)
	out.BaselineCurves = slices.Clone(r.BaselineCurves)
	out.OfferedCurves = slices.Clone(r.OfferedCurves)
	if r.Results == nil {
		out.Results = []Result{}
	} else {
		out.Results = make([]Result, len(r.Results))
		for i, res := range r.Results {
			res.Target = cloneTarget(res.Target)
			if res.NegotiatedGroup != nil {
				ng := *res.NegotiatedGroup
				res.NegotiatedGroup = &ng
			}
			out.Results[i] = res
		}
	}
	return out
}

func formatNegotiatedGroup(g *model.NegotiatedGroup) string {
	if g == nil || g.Name == "" {
		return "-"
	}
	if g.Codepoint != "" {
		return fmt.Sprintf("%s (%s)", g.Name, g.Codepoint)
	}
	return g.Name
}

func formatNotes(res Result) string {
	var parts []string
	if res.ProbeOutcome == model.OutcomeNegotiatedHybrid {
		parts = append(parts, FixedHybridWording)
	}
	if res.Error != "" {
		parts = append(parts, strings.Join(strings.Fields(res.Error), " "))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "; ")
}
