// SPDX-License-Identifier: Apache-2.0

package planner_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/planner"
	"github.com/omarharoun/cagility/internal/policy"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/testutil"
)

type mockAdapter struct {
	name          string
	mu            sync.Mutex
	planCalls     int
	applyCalls    int
	rollbackCalls int
	planErr       error
	applyErr      error
	rollbackErr   error
	onApply       func(ctx context.Context, plan adapter.Plan) (adapter.Receipt, error)
	onRollback    func(ctx context.Context, r adapter.Receipt) error
}

func (m *mockAdapter) Name() string { return m.name }

func (m *mockAdapter) Discover(context.Context, adapter.Scope) ([]adapter.Asset, error) {
	return nil, nil
}

func (m *mockAdapter) Plan(_ context.Context, desired adapter.Desired) (adapter.Plan, error) {
	m.mu.Lock()
	m.planCalls++
	m.mu.Unlock()
	if m.planErr != nil {
		return adapter.Plan{}, m.planErr
	}
	before := strings.Join(desired.Asset.CurrentGroups, ",")
	after := strings.Join(desired.Groups, ",")
	diff := adapter.UnifiedDiff(desired.Asset.Location, before+"\n", after+"\n")
	return adapter.Plan{
		ID:                   "adp-plan-" + desired.Asset.ID,
		Adapter:              m.name,
		AssetID:              desired.Asset.ID,
		Target:               desired.Asset.Target,
		Mode:                 adapter.EffectiveMode(desired.Mode),
		Approver:             desired.Approver,
		DesiredGroups:        slices.Clone(desired.Groups),
		Diff:                 diff,
		RiskLevel:            "medium",
		RollbackSummary:      fmt.Sprintf("Restore groups [%s] on %s", before, desired.Asset.Target),
		AllowUnknownVersions: desired.AllowUnknownVersions,
		Prechecks: []adapter.Precheck{
			{Kind: "adapter-state", Description: "verify asset manifest exists", Required: true},
		},
	}, nil
}

func (m *mockAdapter) Apply(ctx context.Context, plan adapter.Plan) (adapter.Receipt, error) {
	m.mu.Lock()
	m.applyCalls++
	m.mu.Unlock()
	if m.applyErr != nil {
		return adapter.Receipt{}, m.applyErr
	}
	if m.onApply != nil {
		return m.onApply(ctx, plan)
	}
	return adapter.Receipt{
		ID:        "rcpt-" + plan.ID,
		PlanID:    plan.ID,
		Adapter:   m.name,
		AssetID:   plan.AssetID,
		Target:    plan.Target,
		Mode:      plan.Mode,
		Approver:  plan.Approver,
		AppliedAt: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC),
		Changed:   true,
	}, nil
}

func (m *mockAdapter) Rollback(ctx context.Context, r adapter.Receipt) error {
	m.mu.Lock()
	m.rollbackCalls++
	m.mu.Unlock()
	if m.rollbackErr != nil {
		return m.rollbackErr
	}
	if m.onRollback != nil {
		return m.onRollback(ctx, r)
	}
	return nil
}

func (m *mockAdapter) stats() (plans, applies, rollbacks int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.planCalls, m.applyCalls, m.rollbackCalls
}

func makeTestTarget(ns, svc string, port int, labels map[string]string) model.Target {
	return model.Target{
		Host:      svc + "." + ns + ".svc",
		Port:      port,
		Namespace: ns,
		Service:   svc,
		Labels:    labels,
	}
}

func makeClassicalObs(t model.Target) model.Observation {
	return model.Observation{
		ID:         model.ComputeObservationID(t, model.ProbeModePQOffered, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), model.DefaultIDBucket),
		Target:     t,
		ProbeMode:  model.ProbeModePQOffered,
		TLSVersion: "1.3",
		NegotiatedGroup: &model.NegotiatedGroup{
			Name:      "X25519",
			Codepoint: "0x001D",
		},
		Outcome:      model.OutcomeNegotiatedClassical,
		ObservedAt:   time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		ProbeVersion: "cagility/test",
	}
}

func makeFailFinding(obs model.Observation, policyID, ruleID string) model.Finding {
	return model.Finding{
		ID:            model.ComputeFindingID(obs.ID, policyID, ruleID),
		ObservationID: obs.ID,
		PolicyID:      policyID,
		RuleID:        ruleID,
		Status:        model.StatusFail,
		Severity:      "high",
		Reason:        "server negotiated classical group X25519 instead of a hybrid group",
	}
}

func makeIstioAsset(t model.Target, exposure string, labels map[string]string) adapter.Asset {
	return adapter.Asset{
		ID:               "istio:" + t.Namespace + "/" + t.Service,
		Adapter:          "istio",
		Kind:             "Gateway",
		Target:           t.DisplayName(),
		Namespace:        t.Namespace,
		Service:          t.Service,
		Labels:           labels,
		Exposure:         exposure,
		Component:        "istio",
		ComponentVersion: "1.25.0",
		CurrentGroups:    []string{"X25519"},
		Location:         "manifests/" + t.Namespace + "/" + t.Service + ".yaml",
	}
}

func newRegistryWith(adapters ...adapter.Adapter) *adapter.Registry {
	reg := adapter.NewRegistry()
	for _, a := range adapters {
		if err := reg.Register(a); err != nil {
			panic(err)
		}
	}
	return reg
}

func TestParseDataLifetime(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		raw     string
		want    float64
		wantErr bool
	}{
		{name: "empty is zero", raw: "", want: 0},
		{name: "whitespace is zero", raw: "   ", want: 0},
		{name: "ten years", raw: "10y", want: 10 * 365 * 24},
		{name: "five years", raw: "5y", want: 5 * 365 * 24},
		{name: "numeric years", raw: "3", want: 3 * 365 * 24},
		{name: "decimal years", raw: "2.5", want: 2.5 * 365 * 24},
		{name: "days 180d", raw: "180d", want: 180 * 24},
		{name: "days 30d", raw: "30d", want: 30 * 24},
		{name: "weeks", raw: "2w", want: 14 * 24},
		{name: "months", raw: "6mo", want: 180 * 24},
		{name: "hours", raw: "48h", want: 48},
		{name: "negative fails", raw: "-5y", wantErr: true},
		{name: "non numeric fails", raw: "forever", wantErr: true},
		{name: "unknown unit fails", raw: "10z", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := planner.ParseDataLifetime(tc.raw)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ParseDataLifetime(%q) error = %v, wantErr=%v", tc.raw, err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.want {
				t.Errorf("ParseDataLifetime(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestBuildPlanRankingAndPurity(t *testing.T) {
	t.Parallel()

	targets := []model.Target{
		makeTestTarget("payments", "absent-int", 8443, nil),
		makeTestTarget("payments", "short-30d", 8443, map[string]string{planner.DataLifetimeLabel: "30d"}),
		makeTestTarget("payments", "mid-180d", 8443, map[string]string{planner.DataLifetimeLabel: "180d"}),
		makeTestTarget("payments", "long-5y-int", 8443, map[string]string{planner.DataLifetimeLabel: "5y"}),
		makeTestTarget("payments", "long-5y-ext", 8443, map[string]string{planner.DataLifetimeLabel: "5y"}),
		makeTestTarget("payments", "longest-10y", 8443, map[string]string{planner.DataLifetimeLabel: "10y"}),
		makeTestTarget("payments", "numeric-2y", 8443, map[string]string{planner.DataLifetimeLabel: "2"}),
		makeTestTarget("payments", "absent-ext", 8443, nil),
	}

	exposures := map[string]string{
		"absent-int":  planner.ExposureInternal,
		"short-30d":   planner.ExposureExternal,
		"mid-180d":    planner.ExposureInternal,
		"long-5y-int": planner.ExposureInternal,
		"long-5y-ext": planner.ExposureExternal,
		"longest-10y": planner.ExposureInternal,
		"numeric-2y":  planner.ExposureInternal,
		"absent-ext":  planner.ExposureExternal,
	}

	var obs []model.Observation
	var findings []model.Finding
	var assets []adapter.Asset
	for _, tgt := range targets {
		o := makeClassicalObs(tgt)
		obs = append(obs, o)
		findings = append(findings, makeFailFinding(o, "pol", "rule-1"))
		assets = append(assets, makeIstioAsset(tgt, exposures[tgt.Service], tgt.Labels))
	}

	// Pass findings in reversed order to prove deterministic ranking.
	slices.Reverse(findings)

	adp := &mockAdapter{name: "istio"}
	fixedNow := func() time.Time { return time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC) }

	plan, err := planner.BuildPlan(context.Background(), planner.Input{
		Findings:     findings,
		Observations: obs,
		Assets:       assets,
		Adapters:     newRegistryWith(adp),
		BatchSize:    10,
		Now:          fixedNow,
	})
	if err != nil {
		t.Fatalf("BuildPlan failed: %v", err)
	}

	if len(plan.Waves) != 1 {
		t.Fatalf("expected 1 production wave, got %d", len(plan.Waves))
	}

	var gotServices []string
	for _, s := range plan.Waves[0].Steps {
		gotServices = append(gotServices, s.Target.Service)
	}

	wantServices := []string{
		"longest-10y", // 10y
		"long-5y-ext", // 5y + external
		"long-5y-int", // 5y + internal
		"numeric-2y",  // 2y
		"mid-180d",    // 180d
		"short-30d",   // 30d
		"absent-ext",  // 0 + external
		"absent-int",  // 0 + internal
	}
	if diff := cmp.Diff(wantServices, gotServices); diff != "" {
		t.Errorf("ranking order mismatch (-want +got):\n%s", diff)
	}

	_, applies, rollbacks := adp.stats()
	if applies != 0 || rollbacks != 0 {
		t.Errorf("BuildPlan must be pure, got applies=%d rollbacks=%d", applies, rollbacks)
	}

	// Verify determinism on repeated call.
	plan2, err := planner.BuildPlan(context.Background(), planner.Input{
		Findings:     findings,
		Observations: obs,
		Assets:       assets,
		Adapters:     newRegistryWith(adp),
		BatchSize:    10,
		Now:          fixedNow,
	})
	if err != nil {
		t.Fatalf("second BuildPlan failed: %v", err)
	}
	if diff := cmp.Diff(plan, plan2); diff != "" {
		t.Errorf("BuildPlan is not deterministic (-first +second):\n%s", diff)
	}
}

func TestBuildPlanNonProdAndProdBatchWaves(t *testing.T) {
	t.Parallel()

	targets := []model.Target{
		makeTestTarget("dev", "svc-dev", 443, nil),
		makeTestTarget("staging", "svc-staging", 443, nil),
		makeTestTarget("stage", "svc-stage", 443, nil),
		makeTestTarget("test", "svc-test", 443, nil),
		makeTestTarget("qa", "svc-qa", 443, nil),
		makeTestTarget("sandbox", "svc-sandbox", 443, nil),
		makeTestTarget("preview", "svc-preview", 443, nil),
		makeTestTarget("payments", "svc-uat-label", 443, map[string]string{"env": "uat"}),
		// 7 production targets (split into BatchSize=3 -> waves of 3, 3, 1)
		makeTestTarget("payments", "prod-1", 443, map[string]string{"env": "prod", planner.DataLifetimeLabel: "10y"}),
		makeTestTarget("payments", "prod-2", 443, map[string]string{"env": "prod", planner.DataLifetimeLabel: "9y"}),
		makeTestTarget("payments", "prod-3", 443, map[string]string{"env": "prod", planner.DataLifetimeLabel: "8y"}),
		makeTestTarget("edge", "prod-4", 443, map[string]string{planner.DataLifetimeLabel: "7y"}),
		makeTestTarget("edge", "prod-5", 443, map[string]string{planner.DataLifetimeLabel: "6y"}),
		makeTestTarget("checkout", "prod-6", 443, map[string]string{"env": "prod", planner.DataLifetimeLabel: "5y"}),
		makeTestTarget("checkout", "prod-7", 443, map[string]string{"env": "prod", planner.DataLifetimeLabel: "4y"}),
	}

	var obs []model.Observation
	var findings []model.Finding
	var assets []adapter.Asset
	for _, tgt := range targets {
		o := makeClassicalObs(tgt)
		obs = append(obs, o)
		findings = append(findings, makeFailFinding(o, "pol", "rule-1"))
		assets = append(assets, makeIstioAsset(tgt, planner.ExposureInternal, tgt.Labels))
	}

	plan, err := planner.BuildPlan(context.Background(), planner.Input{
		Findings:     findings,
		Observations: obs,
		Assets:       assets,
		Adapters:     newRegistryWith(&mockAdapter{name: "istio"}),
		BatchSize:    3,
	})
	if err != nil {
		t.Fatalf("BuildPlan failed: %v", err)
	}

	if len(plan.Waves) != 4 {
		t.Fatalf("expected 4 waves (1 non-prod + 3 prod batches), got %d", len(plan.Waves))
	}

	if plan.Waves[0].Number != 1 || plan.Waves[0].Environment != planner.EnvNonProduction || len(plan.Waves[0].Steps) != 8 {
		t.Errorf("Wave 1 unexpected: num=%d env=%s steps=%d",
			plan.Waves[0].Number, plan.Waves[0].Environment, len(plan.Waves[0].Steps))
	}
	if plan.Waves[1].Number != 2 || plan.Waves[1].Environment != planner.EnvProduction || len(plan.Waves[1].Steps) != 3 {
		t.Errorf("Wave 2 unexpected: num=%d env=%s steps=%d",
			plan.Waves[1].Number, plan.Waves[1].Environment, len(plan.Waves[1].Steps))
	}
	if plan.Waves[2].Number != 3 || plan.Waves[2].Environment != planner.EnvProduction || len(plan.Waves[2].Steps) != 3 {
		t.Errorf("Wave 3 unexpected: num=%d env=%s steps=%d",
			plan.Waves[2].Number, plan.Waves[2].Environment, len(plan.Waves[2].Steps))
	}
	if plan.Waves[3].Number != 4 || plan.Waves[3].Environment != planner.EnvProduction || len(plan.Waves[3].Steps) != 1 {
		t.Errorf("Wave 4 unexpected: num=%d env=%s steps=%d",
			plan.Waves[3].Number, plan.Waves[3].Environment, len(plan.Waves[3].Steps))
	}

	// Verify default BatchSize is 5 when omitted.
	planDefault, err := planner.BuildPlan(context.Background(), planner.Input{
		Findings:     findings,
		Observations: obs,
		Assets:       assets,
		Adapters:     newRegistryWith(&mockAdapter{name: "istio"}),
	})
	if err != nil {
		t.Fatalf("BuildPlan default batch size failed: %v", err)
	}
	if planDefault.BatchSize != planner.DefaultBatchSize {
		t.Errorf("BatchSize = %d, want %d", planDefault.BatchSize, planner.DefaultBatchSize)
	}
	if len(planDefault.Waves) != 3 || len(planDefault.Waves[1].Steps) != 5 || len(planDefault.Waves[2].Steps) != 2 {
		t.Errorf("default batching unexpected: waves=%d", len(planDefault.Waves))
	}
}

func TestBuildPlanFallbackPolicy(t *testing.T) {
	t.Parallel()

	tDenied := makeTestTarget("strict-ns", "svc-denied", 443, nil)
	tAllowedHybridOnly := makeTestTarget("hybrid-only-ns", "svc-hybrid-only", 443, nil)
	tKeepFallback := makeTestTarget("normal-ns", "svc-fallback", 443, nil)

	targets := []model.Target{tDenied, tAllowedHybridOnly, tKeepFallback}
	var obs []model.Observation
	var findings []model.Finding
	var assets []adapter.Asset
	for _, tgt := range targets {
		o := makeClassicalObs(tgt)
		obs = append(obs, o)
		findings = append(findings, makeFailFinding(o, "pol", "rule-1"))
		assets = append(assets, makeIstioAsset(tgt, planner.ExposureInternal, nil))
	}

	policies := []policy.Policy{
		{
			APIVersion: policy.APIVersionV1Alpha1,
			Kind:       policy.KindPolicy,
			Metadata:   policy.Metadata{Name: "forbid-x25519"},
			Spec: policy.Spec{
				Selector: policy.Selector{Namespaces: []string{"strict-ns"}},
				Rules: []policy.Rule{
					{
						ID: "deny-classical",
						Require: policy.RuleRequirement{
							KeyExchange:  policy.KeyExchangeHybrid,
							DeniedGroups: []string{"X25519"},
						},
					},
				},
			},
		},
		{
			APIVersion: policy.APIVersionV1Alpha1,
			Kind:       policy.KindPolicy,
			Metadata:   policy.Metadata{Name: "hybrid-allowed-only"},
			Spec: policy.Spec{
				Selector: policy.Selector{Namespaces: []string{"hybrid-only-ns"}},
				Rules: []policy.Rule{
					{
						ID: "allow-only-hybrid",
						Require: policy.RuleRequirement{
							AllowedGroups: []string{"X25519MLKEM768", "SecP256r1MLKEM768"},
						},
					},
				},
			},
		},
		{
			APIVersion: policy.APIVersionV1Alpha1,
			Kind:       policy.KindPolicy,
			Metadata:   policy.Metadata{Name: "require-hybrid-default"},
			Spec: policy.Spec{
				Selector: policy.Selector{Namespaces: []string{"normal-ns"}},
				Rules: []policy.Rule{
					{
						ID: "hybrid-pref",
						Require: policy.RuleRequirement{
							KeyExchange: policy.KeyExchangeHybrid,
						},
					},
				},
			},
		},
	}

	plan, err := planner.BuildPlan(context.Background(), planner.Input{
		Findings:     findings,
		Observations: obs,
		Assets:       assets,
		Policies:     policies,
		Adapters:     newRegistryWith(&mockAdapter{name: "istio"}),
	})
	if err != nil {
		t.Fatalf("BuildPlan failed: %v", err)
	}

	stepsByService := make(map[string]planner.Step)
	for _, w := range plan.Waves {
		for _, s := range w.Steps {
			stepsByService[s.Target.Service] = s
		}
	}

	if s := stepsByService["svc-denied"]; s.KeepFallback || !slices.Equal(s.DesiredGroups, []string{"X25519MLKEM768"}) {
		t.Errorf("svc-denied KeepFallback=%v DesiredGroups=%v, want false [X25519MLKEM768]", s.KeepFallback, s.DesiredGroups)
	}
	if s := stepsByService["svc-hybrid-only"]; s.KeepFallback || !slices.Equal(s.DesiredGroups, []string{"X25519MLKEM768"}) {
		t.Errorf("svc-hybrid-only KeepFallback=%v DesiredGroups=%v, want false [X25519MLKEM768]", s.KeepFallback, s.DesiredGroups)
	}
	if s := stepsByService["svc-fallback"]; !s.KeepFallback || !slices.Equal(s.DesiredGroups, []string{"X25519MLKEM768", "X25519"}) {
		t.Errorf("svc-fallback KeepFallback=%v DesiredGroups=%v, want true [X25519MLKEM768 X25519]", s.KeepFallback, s.DesiredGroups)
	}
}

func TestBuildPlanCompatRefusal(t *testing.T) {
	t.Parallel()

	tgt := makeTestTarget("payments", "api", 443, nil)
	obs := makeClassicalObs(tgt)
	finding := makeFailFinding(obs, "pol", "rule-1")

	tests := []struct {
		name                 string
		component            string
		version              string
		allowUnknownVersions bool
		wantErr              bool
	}{
		{
			name:                 "unknown version refused by default",
			component:            "istio",
			version:              "dev-snapshot",
			allowUnknownVersions: false,
			wantErr:              true,
		},
		{
			name:                 "unknown component refused by default",
			component:            "custom-proxy",
			version:              "1.0.0",
			allowUnknownVersions: false,
			wantErr:              true,
		},
		{
			name:                 "unknown version allowed with override",
			component:            "istio",
			version:              "dev-snapshot",
			allowUnknownVersions: true,
			wantErr:              false,
		},
		{
			name:                 "unsupported version always refused even with override",
			component:            "istio",
			version:              "1.24.0",
			allowUnknownVersions: true,
			wantErr:              true,
		},
		{
			name:                 "supported version succeeds",
			component:            "istio",
			version:              "1.25.0",
			allowUnknownVersions: false,
			wantErr:              false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			asset := makeIstioAsset(tgt, planner.ExposureExternal, nil)
			asset.Component = tc.component
			asset.ComponentVersion = tc.version

			_, err := planner.BuildPlan(context.Background(), planner.Input{
				Findings:             []model.Finding{finding},
				Observations:         []model.Observation{obs},
				Assets:               []adapter.Asset{asset},
				Adapters:             newRegistryWith(&mockAdapter{name: "istio"}),
				AllowUnknownVersions: tc.allowUnknownVersions,
			})
			if (err != nil) != tc.wantErr {
				t.Errorf("BuildPlan() error = %v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestExecutePrecheckDependencyFailureHaltsRollout(t *testing.T) {
	t.Parallel()

	tStaging := makeTestTarget("staging", "gw-staging", 443, nil)
	tProd := makeTestTarget("payments", "gw-prod", 443, nil)
	depTarget := model.Target{Host: "upstream-db.payments.svc", Port: 5432, Namespace: "payments", Service: "upstream-db"}

	obs1 := makeClassicalObs(tStaging)
	obs2 := makeClassicalObs(tProd)
	f1 := makeFailFinding(obs1, "pol", "rule-1")
	f2 := makeFailFinding(obs2, "pol", "rule-1")

	a1 := makeIstioAsset(tStaging, planner.ExposureInternal, nil)
	a2 := makeIstioAsset(tProd, planner.ExposureExternal, nil)

	adp := &mockAdapter{name: "istio"}
	plan, err := planner.BuildPlan(context.Background(), planner.Input{
		Findings:     []model.Finding{f1, f2},
		Observations: []model.Observation{obs1, obs2},
		Assets:       []adapter.Asset{a1, a2},
		Adapters:     newRegistryWith(adp),
		Mode:         adapter.ModePR,
		Dependencies: map[string][]model.Target{
			a1.ID: {depTarget},
		},
	})
	if err != nil {
		t.Fatalf("BuildPlan failed: %v", err)
	}

	report, execErr := planner.Execute(
		context.Background(),
		plan,
		planner.WithAdapters(adp),
		planner.WithPQOnlyProbe(func(_ context.Context, target model.Target) (model.Observation, error) {
			return model.Observation{
				Target:    target,
				ProbeMode: model.ProbeModePQOnly,
				Outcome:   model.OutcomeHandshakeFailed,
				Error:     "peer does not support X25519MLKEM768",
			}, nil
		}),
	)
	if execErr == nil {
		t.Fatal("expected Execute to fail on dependency precheck")
	}
	if report.Succeeded {
		t.Error("expected report.Succeeded == false")
	}
	if len(report.Steps) != 1 {
		t.Fatalf("expected rollout to halt after wave 1 failure, got %d executed steps", len(report.Steps))
	}
	if report.Steps[0].Precheck.Passed {
		t.Error("expected precheck.Passed == false")
	}
	if report.Steps[0].Status != planner.StepFailed {
		t.Errorf("step status = %q, want %q", report.Steps[0].Status, planner.StepFailed)
	}

	_, applies, _ := adp.stats()
	if applies != 0 {
		t.Errorf("Apply should not be called when precheck fails, got applies=%d", applies)
	}
}

// mutableTLSServer runs a local TLS 1.3 server whose CurvePreferences can be mutated atomically
// by a test adapter during Apply and restored during Rollback.
type mutableTLSServer struct {
	listener net.Listener
	host     string
	port     int
	mu       sync.RWMutex
	curves   []tls.CurveID
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

func startMutableTLSServer(t *testing.T, initialCurves []tls.CurveID) *mutableTLSServer {
	t.Helper()

	gen, err := testutil.GenerateSelfSignedCert(testutil.CertConfig{
		KeyType: testutil.CertKeyECDSAP256,
	})
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("SplitHostPort: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("Atoi: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv := &mutableTLSServer{
		listener: ln,
		host:     host,
		port:     port,
		curves:   slices.Clone(initialCurves),
		cancel:   cancel,
	}

	baseCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{gen.Certificate},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			curves := srv.Curves()
			return &tls.Config{
				MinVersion:       tls.VersionTLS13,
				Certificates:     []tls.Certificate{gen.Certificate},
				CurvePreferences: curves,
			}, nil
		},
	}

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					return
				}
				continue
			}
			srv.wg.Add(1)
			go func(c net.Conn) {
				defer srv.wg.Done()
				tlsConn := tls.Server(c, baseCfg)
				defer func() {
					_ = tlsConn.Close()
				}()
				hsCtx, hsCancel := context.WithTimeout(ctx, 5*time.Second)
				defer hsCancel()
				if err := tlsConn.HandshakeContext(hsCtx); err != nil {
					return
				}
				_ = tlsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
				var buf [1]byte
				_, _ = tlsConn.Read(buf[:])
			}(conn)
		}
	}()

	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		srv.wg.Wait()
	})

	return srv
}

func (s *mutableTLSServer) Curves() []tls.CurveID {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.curves)
}

func (s *mutableTLSServer) SetCurves(curves []tls.CurveID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.curves = slices.Clone(curves)
}

func parseCurveNames(names []string) ([]tls.CurveID, error) {
	out := make([]tls.CurveID, 0, len(names))
	for _, n := range names {
		switch n {
		case "X25519MLKEM768":
			out = append(out, tls.X25519MLKEM768)
		case "SecP256r1MLKEM768":
			out = append(out, tls.SecP256r1MLKEM768)
		case "SecP384r1MLKEM1024":
			out = append(out, tls.SecP384r1MLKEM1024)
		case "X25519":
			out = append(out, tls.X25519)
		case "P-256", "CurveP256":
			out = append(out, tls.CurveP256)
		default:
			return nil, fmt.Errorf("unknown curve %q", n)
		}
	}
	return out, nil
}

func formatCurveNames(curves []tls.CurveID) []string {
	out := make([]string, 0, len(curves))
	for _, c := range curves {
		switch c {
		case tls.X25519MLKEM768:
			out = append(out, "X25519MLKEM768")
		case tls.SecP256r1MLKEM768:
			out = append(out, "SecP256r1MLKEM768")
		case tls.SecP384r1MLKEM1024:
			out = append(out, "SecP384r1MLKEM1024")
		case tls.X25519:
			out = append(out, "X25519")
		case tls.CurveP256:
			out = append(out, "P-256")
		default:
			out = append(out, fmt.Sprintf("0x%04X", uint16(c)))
		}
	}
	return out
}

func TestV03GateLiveTLSServerApplyAndAutoRollback(t *testing.T) {
	t.Parallel()

	hybridPolicy := policy.Policy{
		APIVersion: policy.APIVersionV1Alpha1,
		Kind:       policy.KindPolicy,
		Metadata:   policy.Metadata{Name: "require-hybrid"},
		Spec: policy.Spec{
			Rules: []policy.Rule{
				{
					ID:       "kex-hybrid-required",
					Require:  policy.RuleRequirement{KeyExchange: policy.KeyExchangeHybrid},
					Severity: "high",
				},
			},
		},
	}

	t.Run("successful apply switches live server curves and passes postcheck", func(t *testing.T) {
		t.Parallel()

		srv := startMutableTLSServer(t, []tls.CurveID{tls.X25519})
		target := model.Target{
			Host:      srv.host,
			Port:      srv.port,
			SNI:       "localhost",
			Namespace: "payments",
			Service:   "checkout-gw",
		}

		// Live baseline probes via real probe.Run.
		pqObs, err := probe.Run(context.Background(), target, model.ProbeModePQOffered)
		if err != nil {
			t.Fatalf("baseline pq-offered probe failed: %v", err)
		}
		if pqObs.Outcome != model.OutcomeNegotiatedClassical {
			t.Fatalf("baseline pq-offered outcome = %q, want negotiated-classical", pqObs.Outcome)
		}
		clObs, err := probe.Run(context.Background(), target, model.ProbeModeClassicalOnly)
		if err != nil {
			t.Fatalf("baseline classical-only probe failed: %v", err)
		}

		findings, err := policy.Evaluate([]policy.Policy{hybridPolicy}, []model.Observation{pqObs}, time.Now().UTC())
		if err != nil {
			t.Fatalf("policy.Evaluate: %v", err)
		}
		if len(findings) != 1 || findings[0].Status != model.StatusFail {
			t.Fatalf("expected 1 failing finding, got %+v", findings)
		}

		asset := adapter.Asset{
			ID:               "istio:payments/checkout-gw",
			Adapter:          "istio",
			Kind:             "Gateway",
			Target:           target.Address(),
			Namespace:        target.Namespace,
			Service:          target.Service,
			Exposure:         planner.ExposureExternal,
			Component:        "istio",
			ComponentVersion: "1.25.0",
			CurrentGroups:    formatCurveNames(srv.Curves()),
			Location:         "manifests/checkout-gw.yaml",
		}

		liveAdapter := &mockAdapter{
			name: "istio",
			onApply: func(_ context.Context, p adapter.Plan) (adapter.Receipt, error) {
				prior := strings.Join(formatCurveNames(srv.Curves()), ",")
				nextCurves, err := parseCurveNames(p.DesiredGroups)
				if err != nil {
					return adapter.Receipt{}, err
				}
				srv.SetCurves(nextCurves)
				return adapter.Receipt{
					ID:         "rcpt-live-ok",
					PlanID:     p.ID,
					Adapter:    "istio",
					AssetID:    p.AssetID,
					Target:     p.Target,
					Mode:       p.Mode,
					Approver:   p.Approver,
					AppliedAt:  time.Now().UTC(),
					Changed:    true,
					PriorState: map[string]string{"curves": prior},
					NewState:   map[string]string{"curves": strings.Join(p.DesiredGroups, ",")},
				}, nil
			},
			onRollback: func(_ context.Context, r adapter.Receipt) error {
				priorList := strings.Split(r.PriorState["curves"], ",")
				priorCurves, err := parseCurveNames(priorList)
				if err != nil {
					return err
				}
				srv.SetCurves(priorCurves)
				return nil
			},
		}

		plan, err := planner.BuildPlan(context.Background(), planner.Input{
			Findings:     findings,
			Observations: []model.Observation{pqObs, clObs},
			Assets:       []adapter.Asset{asset},
			Policies:     []policy.Policy{hybridPolicy},
			Adapters:     newRegistryWith(liveAdapter),
			Mode:         adapter.ModeDirect,
			Approver:     "platform-oncall",
		})
		if err != nil {
			t.Fatalf("BuildPlan failed: %v", err)
		}

		// Execute with default real probe.Run postcheck (no mocked probe).
		report, err := planner.Execute(context.Background(), plan, planner.WithAdapters(liveAdapter))
		if err != nil {
			t.Fatalf("Execute failed: %v", err)
		}

		if !report.Succeeded {
			t.Fatalf("expected report.Succeeded=true, got false: %+v", report)
		}
		if len(report.Steps) != 1 {
			t.Fatalf("expected 1 step result, got %d", len(report.Steps))
		}
		sr := report.Steps[0]
		if sr.Status != planner.StepSucceeded || sr.RolledBack {
			t.Errorf("unexpected step result: status=%q rolledBack=%v err=%q", sr.Status, sr.RolledBack, sr.Error)
		}
		if !sr.Postcheck.Executed || !sr.Postcheck.Passed {
			t.Errorf("expected postcheck executed & passed, got %+v", sr.Postcheck)
		}
		if sr.Postcheck.Note != planner.PassingHybridNote {
			t.Errorf("postcheck note = %q, want %q", sr.Postcheck.Note, planner.PassingHybridNote)
		}
		if sr.Postcheck.PQOffered == nil || sr.Postcheck.PQOffered.Outcome != model.OutcomeNegotiatedHybrid {
			t.Errorf("expected postcheck pq-offered negotiated-hybrid, got %+v", sr.Postcheck.PQOffered)
		}
		wantCurves := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
		if diff := cmp.Diff(wantCurves, srv.Curves()); diff != "" {
			t.Errorf("live server curves mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("broken apply fails postcheck and automatically rolls back live server curves", func(t *testing.T) {
		t.Parallel()

		initialCurves := []tls.CurveID{tls.X25519, tls.CurveP256}
		srv := startMutableTLSServer(t, initialCurves)
		target := model.Target{
			Host:      srv.host,
			Port:      srv.port,
			SNI:       "localhost",
			Namespace: "payments",
			Service:   "broken-gw",
		}

		pqObs, err := probe.Run(context.Background(), target, model.ProbeModePQOffered)
		if err != nil {
			t.Fatalf("baseline pq-offered probe failed: %v", err)
		}
		clObs, err := probe.Run(context.Background(), target, model.ProbeModeClassicalOnly)
		if err != nil {
			t.Fatalf("baseline classical-only probe failed: %v", err)
		}
		findings, err := policy.Evaluate([]policy.Policy{hybridPolicy}, []model.Observation{pqObs}, time.Now().UTC())
		if err != nil {
			t.Fatalf("policy.Evaluate: %v", err)
		}

		asset := adapter.Asset{
			ID:               "istio:payments/broken-gw",
			Adapter:          "istio",
			Kind:             "Gateway",
			Target:           target.Address(),
			Namespace:        target.Namespace,
			Service:          target.Service,
			Exposure:         planner.ExposureExternal,
			Component:        "istio",
			ComponentVersion: "1.25.0",
			CurrentGroups:    formatCurveNames(srv.Curves()),
			Location:         "manifests/broken-gw.yaml",
		}

		// Broken Apply drops X25519MLKEM768 and leaves server on CurveP256 only.
		brokenAdapter := &mockAdapter{
			name: "istio",
			onApply: func(_ context.Context, p adapter.Plan) (adapter.Receipt, error) {
				prior := strings.Join(formatCurveNames(srv.Curves()), ",")
				srv.SetCurves([]tls.CurveID{tls.CurveP256})
				return adapter.Receipt{
					ID:         "rcpt-broken",
					PlanID:     p.ID,
					Adapter:    "istio",
					AssetID:    p.AssetID,
					Target:     p.Target,
					Mode:       p.Mode,
					Approver:   p.Approver,
					AppliedAt:  time.Now().UTC(),
					Changed:    true,
					PriorState: map[string]string{"curves": prior},
					NewState:   map[string]string{"curves": "P-256"},
				}, nil
			},
			onRollback: func(_ context.Context, r adapter.Receipt) error {
				priorList := strings.Split(r.PriorState["curves"], ",")
				priorCurves, err := parseCurveNames(priorList)
				if err != nil {
					return err
				}
				srv.SetCurves(priorCurves)
				return nil
			},
		}

		plan, err := planner.BuildPlan(context.Background(), planner.Input{
			Findings:     findings,
			Observations: []model.Observation{pqObs, clObs},
			Assets:       []adapter.Asset{asset},
			Policies:     []policy.Policy{hybridPolicy},
			Adapters:     newRegistryWith(brokenAdapter),
			Mode:         adapter.ModeDirect,
			Approver:     "platform-oncall",
		})
		if err != nil {
			t.Fatalf("BuildPlan failed: %v", err)
		}

		report, execErr := planner.Execute(context.Background(), plan, planner.WithAdapters(brokenAdapter))
		if execErr == nil {
			t.Fatal("expected Execute to return error after postcheck failure and rollback")
		}
		if report.Succeeded {
			t.Error("expected report.Succeeded == false")
		}
		if len(report.Steps) != 1 {
			t.Fatalf("expected 1 step result, got %d", len(report.Steps))
		}
		sr := report.Steps[0]
		if sr.Status != planner.StepRolledBack || !sr.RolledBack {
			t.Errorf("expected RolledBack=true and status=rolled-back, got status=%q rolledBack=%v err=%q",
				sr.Status, sr.RolledBack, sr.Error)
		}
		if !sr.Postcheck.Executed || sr.Postcheck.Passed {
			t.Errorf("expected postcheck executed & failed, got %+v", sr.Postcheck)
		}
		_, applies, rollbacks := brokenAdapter.stats()
		if applies != 1 || rollbacks != 1 {
			t.Errorf("expected applies=1 rollbacks=1, got applies=%d rollbacks=%d", applies, rollbacks)
		}
		if diff := cmp.Diff(initialCurves, srv.Curves()); diff != "" {
			t.Errorf("server curves not restored on rollback (-want +got):\n%s", diff)
		}
	})

	t.Run("dropping classical fallback when KeepFallback is true triggers auto-rollback", func(t *testing.T) {
		t.Parallel()

		initialCurves := []tls.CurveID{tls.X25519, tls.CurveP256}
		srv := startMutableTLSServer(t, initialCurves)
		target := model.Target{
			Host:      srv.host,
			Port:      srv.port,
			SNI:       "localhost",
			Namespace: "payments",
			Service:   "dropped-fallback-gw",
		}

		pqObs, err := probe.Run(context.Background(), target, model.ProbeModePQOffered)
		if err != nil {
			t.Fatalf("baseline pq-offered probe failed: %v", err)
		}
		clObs, err := probe.Run(context.Background(), target, model.ProbeModeClassicalOnly)
		if err != nil {
			t.Fatalf("baseline classical-only probe failed: %v", err)
		}
		findings, err := policy.Evaluate([]policy.Policy{hybridPolicy}, []model.Observation{pqObs}, time.Now().UTC())
		if err != nil {
			t.Fatalf("policy.Evaluate: %v", err)
		}

		asset := adapter.Asset{
			ID:               "istio:payments/dropped-fallback-gw",
			Adapter:          "istio",
			Kind:             "Gateway",
			Target:           target.Address(),
			Namespace:        target.Namespace,
			Service:          target.Service,
			Exposure:         planner.ExposureExternal,
			Component:        "istio",
			ComponentVersion: "1.25.0",
			CurrentGroups:    formatCurveNames(srv.Curves()),
			Location:         "manifests/dropped-fallback-gw.yaml",
		}

		// Broken Apply configures hybrid-only even though KeepFallback is true, breaking classical clients.
		droppedFallbackAdapter := &mockAdapter{
			name: "istio",
			onApply: func(_ context.Context, p adapter.Plan) (adapter.Receipt, error) {
				prior := strings.Join(formatCurveNames(srv.Curves()), ",")
				srv.SetCurves([]tls.CurveID{tls.X25519MLKEM768})
				return adapter.Receipt{
					ID:         "rcpt-dropped-fallback",
					PlanID:     p.ID,
					Adapter:    "istio",
					AssetID:    p.AssetID,
					Target:     p.Target,
					Mode:       p.Mode,
					Approver:   p.Approver,
					AppliedAt:  time.Now().UTC(),
					Changed:    true,
					PriorState: map[string]string{"curves": prior},
					NewState:   map[string]string{"curves": "X25519MLKEM768"},
				}, nil
			},
			onRollback: func(_ context.Context, r adapter.Receipt) error {
				priorList := strings.Split(r.PriorState["curves"], ",")
				priorCurves, err := parseCurveNames(priorList)
				if err != nil {
					return err
				}
				srv.SetCurves(priorCurves)
				return nil
			},
		}

		plan, err := planner.BuildPlan(context.Background(), planner.Input{
			Findings:     findings,
			Observations: []model.Observation{pqObs, clObs},
			Assets:       []adapter.Asset{asset},
			Policies:     []policy.Policy{hybridPolicy},
			Adapters:     newRegistryWith(droppedFallbackAdapter),
			Mode:         adapter.ModeDirect,
			Approver:     "platform-oncall",
		})
		if err != nil {
			t.Fatalf("BuildPlan failed: %v", err)
		}

		report, execErr := planner.Execute(context.Background(), plan, planner.WithAdapters(droppedFallbackAdapter))
		if execErr == nil {
			t.Fatal("expected Execute to return error when classical-only fallback breaks")
		}
		sr := report.Steps[0]
		if sr.Status != planner.StepRolledBack || !sr.RolledBack {
			t.Errorf("expected RolledBack=true, got status=%q rolledBack=%v err=%q",
				sr.Status, sr.RolledBack, sr.Error)
		}
		if diff := cmp.Diff(initialCurves, srv.Curves()); diff != "" {
			t.Errorf("server curves not restored on rollback (-want +got):\n%s", diff)
		}
	})
}
