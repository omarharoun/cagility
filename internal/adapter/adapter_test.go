// SPDX-License-Identifier: Apache-2.0

package adapter_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/adapter"
)

type stubAdapter struct {
	name string
}

func (s *stubAdapter) Name() string { return s.name }

func (s *stubAdapter) Discover(context.Context, adapter.Scope) ([]adapter.Asset, error) {
	return nil, nil
}

func (s *stubAdapter) Plan(context.Context, adapter.Desired) (adapter.Plan, error) {
	return adapter.Plan{}, nil
}

func (s *stubAdapter) Apply(context.Context, adapter.Plan) (adapter.Receipt, error) {
	return adapter.Receipt{}, nil
}

func (s *stubAdapter) Rollback(context.Context, adapter.Receipt) error {
	return nil
}

func TestValidateApplyAuth(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		mode        adapter.ApplyMode
		approver    string
		allowDirect bool
		wantErr     bool
	}{
		{
			name:        "empty mode defaults to pr without approver",
			mode:        "",
			approver:    "",
			allowDirect: false,
			wantErr:     false,
		},
		{
			name:        "explicit pr mode succeeds",
			mode:        adapter.ModePR,
			approver:    "",
			allowDirect: false,
			wantErr:     false,
		},
		{
			name:        "direct mode rejected when allowDirect is false",
			mode:        adapter.ModeDirect,
			approver:    "alice@example.com",
			allowDirect: false,
			wantErr:     true,
		},
		{
			name:        "direct mode rejected when approver is empty",
			mode:        adapter.ModeDirect,
			approver:    "",
			allowDirect: true,
			wantErr:     true,
		},
		{
			name:        "direct mode rejected when approver is whitespace",
			mode:        adapter.ModeDirect,
			approver:    "   \t\n ",
			allowDirect: true,
			wantErr:     true,
		},
		{
			name:        "direct mode allowed with allowDirect and approver",
			mode:        adapter.ModeDirect,
			approver:    "platform-oncall@example.com",
			allowDirect: true,
			wantErr:     false,
		},
		{
			name:        "unknown apply mode rejected",
			mode:        adapter.ApplyMode("canary"),
			approver:    "alice@example.com",
			allowDirect: true,
			wantErr:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := adapter.ValidateApplyAuth(tc.mode, tc.approver, tc.allowDirect)
			if (err != nil) != tc.wantErr {
				t.Errorf("ValidateApplyAuth(%q, %q, %v) error = %v, wantErr=%v",
					tc.mode, tc.approver, tc.allowDirect, err, tc.wantErr)
			}
		})
	}
}

func TestUnifiedDiff(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		path         string
		before       string
		after        string
		wantEmpty    bool
		wantContains []string
	}{
		{
			name:      "identical inputs return empty string",
			path:      "config/istio.yaml",
			before:    "a\nb\nc\n",
			after:     "a\nb\nc\n",
			wantEmpty: true,
		},
		{
			name:   "single line replacement with context",
			path:   "/manifests/mesh.yaml",
			before: "line1\nline2\necdhCurves:\n  - X25519\nline5\n",
			after:  "line1\nline2\necdhCurves:\n  - X25519MLKEM768\n  - X25519\nline5\n",
			wantContains: []string{
				"--- a/manifests/mesh.yaml\n",
				"+++ b/manifests/mesh.yaml\n",
				"@@ -1,5 +1,6 @@\n",
				" line1\n",
				"+  - X25519MLKEM768\n",
				"   - X25519\n",
			},
		},
		{
			name:   "new file from empty before",
			path:   "patches/crypto.conf",
			before: "",
			after:  "Groups = X25519MLKEM768:X25519\n",
			wantContains: []string{
				"--- a/patches/crypto.conf\n",
				"+++ b/patches/crypto.conf\n",
				"@@ -0,0 +1,1 @@\n",
				"+Groups = X25519MLKEM768:X25519\n",
			},
		},
		{
			name:   "deleted file to empty after",
			path:   "patches/old.conf",
			before: "old line\n",
			after:  "",
			wantContains: []string{
				"--- a/patches/old.conf\n",
				"+++ b/patches/old.conf\n",
				"@@ -1,1 +0,0 @@\n",
				"-old line\n",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := adapter.UnifiedDiff(tc.path, tc.before, tc.after)
			gotAgain := adapter.UnifiedDiff(tc.path, tc.before, tc.after)
			if got != gotAgain {
				t.Fatalf("UnifiedDiff is non-deterministic:\nfirst:\n%s\nsecond:\n%s", got, gotAgain)
			}
			if tc.wantEmpty {
				if got != "" {
					t.Errorf("expected empty diff, got:\n%s", got)
				}
				return
			}
			for _, sub := range tc.wantContains {
				if !strings.Contains(got, sub) {
					t.Errorf("diff missing %q:\n%s", sub, got)
				}
			}
		})
	}
}

func TestRegistry(t *testing.T) {
	t.Parallel()

	reg := adapter.NewRegistry()
	if err := reg.Register(nil); err == nil {
		t.Error("expected error registering nil adapter")
	}
	if err := reg.Register(&stubAdapter{name: ""}); err == nil {
		t.Error("expected error registering empty-named adapter")
	}

	istio := &stubAdapter{name: "istio"}
	consul := &stubAdapter{name: "consul"}
	if err := reg.Register(istio); err != nil {
		t.Fatalf("Register(istio): %v", err)
	}
	if err := reg.Register(consul); err != nil {
		t.Fatalf("Register(consul): %v", err)
	}
	if err := reg.Register(&stubAdapter{name: "istio"}); err == nil {
		t.Error("expected error registering duplicate adapter name")
	}

	got, ok := reg.Get("istio")
	if !ok || got.Name() != "istio" {
		t.Errorf("Get(istio) = (%v, %v), want istio", got, ok)
	}
	if _, ok := reg.Get("missing"); ok {
		t.Error("Get(missing) = true, want false")
	}

	wantNames := []string{"consul", "istio"}
	if diff := cmp.Diff(wantNames, reg.Names()); diff != "" {
		t.Errorf("Names() mismatch (-want +got):\n%s", diff)
	}

	list := reg.List()
	if len(list) != 2 || list[0].Name() != "consul" || list[1].Name() != "istio" {
		t.Errorf("List() unexpected order/length: %+v", list)
	}
}

func TestPlanAndReceiptJSONRoundTrip(t *testing.T) {
	t.Parallel()

	plan := adapter.Plan{
		ID:            "plan-001",
		Adapter:       "istio",
		AssetID:       "istio:payments/gateway",
		Target:        "payments-gw.payments.svc:443",
		Mode:          adapter.ModePR,
		Approver:      "platform-lead",
		DesiredGroups: []string{"X25519MLKEM768", "X25519"},
		Changes: []adapter.Change{
			{
				Path:   "manifests/istio-mesh.yaml",
				Before: "ecdhCurves: [X25519]",
				After:  "ecdhCurves: [X25519MLKEM768, X25519]",
				Diff:   "--- a/manifests/istio-mesh.yaml\n+++ b/manifests/istio-mesh.yaml\n",
			},
		},
		Diff:      "--- a/manifests/istio-mesh.yaml\n+++ b/manifests/istio-mesh.yaml\n",
		RiskLevel: "medium",
		Prechecks: []adapter.Precheck{
			{Kind: "compat", Description: "Verify Istio supports X25519MLKEM768", Required: true},
		},
		RollbackSummary:      "Restore previous ecdhCurves list",
		AllowUnknownVersions: false,
		Metadata:             map[string]string{"wave": "1"},
	}

	planBytes, err := json.Marshal(plan)
	if err != nil {
		t.Fatalf("marshal Plan: %v", err)
	}
	var decodedPlan adapter.Plan
	if err := json.Unmarshal(planBytes, &decodedPlan); err != nil {
		t.Fatalf("unmarshal Plan: %v", err)
	}
	if diff := cmp.Diff(plan, decodedPlan); diff != "" {
		t.Errorf("Plan JSON round-trip mismatch (-want +got):\n%s", diff)
	}

	receipt := adapter.Receipt{
		ID:         "rcpt-001",
		PlanID:     plan.ID,
		Adapter:    "istio",
		AssetID:    plan.AssetID,
		Target:     plan.Target,
		Mode:       adapter.ModePR,
		Approver:   plan.Approver,
		AppliedAt:  time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC),
		Changed:    true,
		PriorState: map[string]string{"manifests/istio-mesh.yaml": "ecdhCurves: [X25519]"},
		NewState:   map[string]string{"manifests/istio-mesh.yaml": "ecdhCurves: [X25519MLKEM768, X25519]"},
		Artifacts:  []string{"out/patches/plan-001.patch"},
		Metadata:   map[string]string{"prTitle": "Enable hybrid key exchange"},
	}

	receiptBytes, err := json.Marshal(receipt)
	if err != nil {
		t.Fatalf("marshal Receipt: %v", err)
	}
	var decodedReceipt adapter.Receipt
	if err := json.Unmarshal(receiptBytes, &decodedReceipt); err != nil {
		t.Fatalf("unmarshal Receipt: %v", err)
	}
	if diff := cmp.Diff(receipt, decodedReceipt); diff != "" {
		t.Errorf("Receipt JSON round-trip mismatch (-want +got):\n%s", diff)
	}
}
