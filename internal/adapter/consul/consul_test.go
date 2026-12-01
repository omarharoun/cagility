// SPDX-License-Identifier: Apache-2.0

package consul_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/adapter/consul"
)

var _ adapter.Adapter = (*consul.Adapter)(nil)

var meshGVR = schema.GroupVersionResource{
	Group:    "consul.hashicorp.com",
	Version:  "v1alpha1",
	Resource: "meshes",
}

func fixedClock() time.Time {
	return time.Date(2026, 12, 1, 14, 30, 0, 0, time.UTC)
}

func newFakeMeshClient(objs ...*unstructured.Unstructured) *dynfake.FakeDynamicClient {
	client := dynfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			meshGVR: "MeshList",
		},
	)
	for _, obj := range objs {
		if err := client.Tracker().Create(meshGVR, obj, obj.GetNamespace()); err != nil {
			panic(err)
		}
	}
	return client
}

func sampleMeshCRD(ns, name, consulVer, envoyVer string, incoming, outgoing []any) *unstructured.Unstructured {
	labels := map[string]any{}
	if consulVer != "" {
		labels["app.kubernetes.io/version"] = consulVer
	}
	annotations := map[string]any{}
	if envoyVer != "" {
		annotations["consul.hashicorp.com/envoy-version"] = envoyVer
	}

	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "consul.hashicorp.com/v1alpha1",
			"kind":       "Mesh",
			"metadata": map[string]any{
				"name":        name,
				"namespace":   ns,
				"labels":      labels,
				"annotations": annotations,
			},
			"spec": map[string]any{
				"tls": map[string]any{
					"incoming": map[string]any{
						"tlsMinVersion": "TLSv1_3",
						"ecdhCurves":    incoming,
					},
					"outgoing": map[string]any{
						"tlsMinVersion": "TLSv1_3",
						"ecdhCurves":    outgoing,
					},
				},
			},
		},
	}
}

func TestDiscoverMeshCRDAndAgentConfigs(t *testing.T) {
	t.Parallel()

	meshObj := sampleMeshCRD("consul", "consul", "1.22.0", "1.34.0", []any{"X25519"}, []any{"X25519"})
	dynClient := newFakeMeshClient(meshObj)

	a := consul.New(
		consul.WithDynamicClient(dynClient),
		consul.WithConfigDir(filepath.Join("..", "..", "..", "testdata", "adapters", "consul")),
		consul.WithConsulVersion("1.22.0"),
		consul.WithEnvoyVersion("1.34.0"),
	)
	if a.Name() != "consul" {
		t.Fatalf("Name() = %q, want %q", a.Name(), "consul")
	}

	assets, err := a.Discover(context.Background(), adapter.Scope{})
	if err != nil {
		t.Fatalf("Discover() error: %v", err)
	}
	// Expect: mesh:consul/consul + agent.hcl + agent.json + mesh-crd.yaml = 4 assets.
	if len(assets) != 4 {
		t.Fatalf("Discover() returned %d assets, want 4: %+v", len(assets), assets)
	}

	var foundCRD bool
	for _, asset := range assets {
		if asset.ID == "consul:mesh:consul/consul" {
			foundCRD = true
			if asset.ComponentVersion != "1.22.0" {
				t.Errorf("CRD ComponentVersion = %q, want 1.22.0", asset.ComponentVersion)
			}
			if asset.Metadata["envoyVersion"] != "1.34.0" {
				t.Errorf("CRD envoyVersion = %q, want 1.34.0", asset.Metadata["envoyVersion"])
			}
			if diff := cmp.Diff([]string{"X25519"}, asset.CurrentGroups); diff != "" {
				t.Errorf("CRD CurrentGroups mismatch (-want +got):\n%s", diff)
			}
		}
	}
	if !foundCRD {
		t.Fatal("missing consul:mesh:consul/consul from Discover results")
	}
}

func TestPlanPureAndEnvoyCompatRefusal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		asset       adapter.Asset
		keepFallbk  bool
		allowUnk    bool
		wantGroups  []string
		wantErrPart string
	}{
		{
			name: "supported envoy and consul with fallback",
			asset: adapter.Asset{
				ID:               "consul:mesh:consul/consul",
				Kind:             "Mesh",
				Target:           "consul/consul",
				Component:        "consul",
				ComponentVersion: "1.22.0",
				Location:         "mesh:consul/consul",
				Metadata:         map[string]string{"envoyVersion": "1.34.0"},
			},
			keepFallbk: true,
			wantGroups: []string{"X25519MLKEM768", "X25519"},
		},
		{
			name: "supported envoy without fallback",
			asset: adapter.Asset{
				ID:               "consul:mesh:consul/consul",
				Kind:             "Mesh",
				Target:           "consul/consul",
				Component:        "consul",
				ComponentVersion: "1.22.0",
				Location:         "mesh:consul/consul",
				Metadata:         map[string]string{"envoyVersion": "1.34.0"},
			},
			keepFallbk: false,
			wantGroups: []string{"X25519MLKEM768"},
		},
		{
			name: "unsupported envoy version rejected",
			asset: adapter.Asset{
				ID:               "consul:mesh:consul/consul",
				Kind:             "Mesh",
				Target:           "consul/consul",
				Component:        "consul",
				ComponentVersion: "1.22.0",
				Location:         "mesh:consul/consul",
				Metadata:         map[string]string{"envoyVersion": "1.31.2"},
			},
			keepFallbk:  true,
			allowUnk:    true, // unsupported must still fail
			wantErrPart: "envoy version check failed",
		},
		{
			name: "unknown envoy version rejected fail-closed",
			asset: adapter.Asset{
				ID:               "consul:mesh:consul/consul",
				Kind:             "Mesh",
				Target:           "consul/consul",
				Component:        "consul",
				ComponentVersion: "1.22.0",
				Location:         "mesh:consul/consul",
				Metadata:         map[string]string{},
			},
			keepFallbk:  true,
			allowUnk:    false,
			wantErrPart: "envoy version check failed closed",
		},
		{
			name: "unknown envoy version allowed with AllowUnknownVersions",
			asset: adapter.Asset{
				ID:               "consul:mesh:consul/consul",
				Kind:             "Mesh",
				Target:           "consul/consul",
				Component:        "consul",
				ComponentVersion: "1.22.0",
				Location:         "mesh:consul/consul",
				Metadata:         map[string]string{"envoyVersion": "custom-envoy"},
			},
			keepFallbk: true,
			allowUnk:   true,
			wantGroups: []string{"X25519MLKEM768", "X25519"},
		},
		{
			name: "unsupported consul version rejected",
			asset: adapter.Asset{
				ID:               "consul:mesh:consul/consul",
				Kind:             "Mesh",
				Target:           "consul/consul",
				Component:        "consul",
				ComponentVersion: "1.20.4",
				Location:         "mesh:consul/consul",
				Metadata:         map[string]string{"envoyVersion": "1.34.0"},
			},
			keepFallbk:  true,
			wantErrPart: "consul version check failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dynClient := newFakeMeshClient(sampleMeshCRD("consul", "consul", "1.22.0", "1.34.0", []any{"X25519"}, []any{"X25519"}))
			a := consul.New(consul.WithDynamicClient(dynClient), consul.WithClock(fixedClock))

			plan, err := a.Plan(context.Background(), adapter.Desired{
				Asset:                tc.asset,
				KeepFallback:         tc.keepFallbk,
				AllowUnknownVersions: tc.allowUnk,
			})
			if tc.wantErrPart != "" {
				if err == nil {
					t.Fatalf("Plan() succeeded, want error containing %q", tc.wantErrPart)
				}
				if !strings.Contains(err.Error(), tc.wantErrPart) {
					t.Fatalf("Plan() error = %q, want substring %q", err.Error(), tc.wantErrPart)
				}
				return
			}
			if err != nil {
				t.Fatalf("Plan() unexpected error: %v", err)
			}
			if diff := cmp.Diff(tc.wantGroups, plan.DesiredGroups); diff != "" {
				t.Errorf("DesiredGroups mismatch (-want +got):\n%s", diff)
			}
			if plan.Diff == "" || len(plan.Changes) != 1 {
				t.Errorf("expected non-empty diff and 1 change, got diff=%q changes=%d", plan.Diff, len(plan.Changes))
			}

			for _, act := range dynClient.Actions() {
				if act.GetVerb() != "get" && act.GetVerb() != "list" {
					t.Errorf("Plan executed non-read verb %q", act.GetVerb())
				}
			}
		})
	}
}

func TestMeshCRDModePRAuthGateIdempotencyAndRollback(t *testing.T) {
	t.Parallel()

	initialObj := sampleMeshCRD("consul", "consul", "1.22.0", "1.34.0", []any{"X25519"}, []any{"X25519", "P-256"})
	initialJSON, err := initialObj.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON initialObj: %v", err)
	}

	dynClient := newFakeMeshClient(initialObj)
	outDir := t.TempDir()

	// 1. Default ModePR writes reviewable artifacts without mutating Mesh CRD.
	prAdapter := consul.New(
		consul.WithDynamicClient(dynClient),
		consul.WithClock(fixedClock),
	)
	assets, err := prAdapter.Discover(context.Background(), adapter.Scope{Namespaces: []string{"consul"}})
	if err != nil {
		t.Fatalf("Discover() error: %v", err)
	}
	if len(assets) != 1 {
		t.Fatalf("Discover() got %d assets, want 1", len(assets))
	}

	prPlan, err := prAdapter.Plan(context.Background(), adapter.Desired{
		Asset:        assets[0],
		KeepFallback: true,
		OutputDir:    outDir,
	})
	if err != nil {
		t.Fatalf("Plan(ModePR) error: %v", err)
	}
	if prPlan.Mode != adapter.ModePR {
		t.Fatalf("Plan.Mode = %q, want %q", prPlan.Mode, adapter.ModePR)
	}

	prReceipt, err := prAdapter.Apply(context.Background(), prPlan)
	if err != nil {
		t.Fatalf("Apply(ModePR) error: %v", err)
	}
	if !prReceipt.Changed || len(prReceipt.Artifacts) != 2 {
		t.Fatalf("Apply(ModePR) unexpected receipt: %+v", prReceipt)
	}
	for _, art := range prReceipt.Artifacts {
		if _, statErr := os.Stat(art); statErr != nil {
			t.Fatalf("expected artifact %s: %v", art, statErr)
		}
	}

	// Verify cluster Mesh CRD was untouched by ModePR.
	afterPR, err := dynClient.Resource(meshGVR).Namespace("consul").Get(context.Background(), "consul", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get Mesh CRD after ModePR: %v", err)
	}
	afterPRJSON, _ := afterPR.MarshalJSON()
	if !slices.Equal(initialJSON, afterPRJSON) {
		t.Fatalf("ModePR mutated Mesh CRD:\ngot:  %s\nwant: %s", string(afterPRJSON), string(initialJSON))
	}

	// 2. ModeDirect auth gate: reject allowDirect=false and empty Approver.
	directPlanNoApprover, err := prAdapter.Plan(context.Background(), adapter.Desired{
		Asset:        assets[0],
		KeepFallback: true,
		Mode:         adapter.ModeDirect,
	})
	if err != nil {
		t.Fatalf("Plan(ModeDirect) error: %v", err)
	}
	if _, err := prAdapter.Apply(context.Background(), directPlanNoApprover); err == nil {
		t.Fatal("expected Apply(ModeDirect) error when allowDirect=false")
	}

	directAdapter := consul.New(
		consul.WithDynamicClient(dynClient),
		consul.WithClock(fixedClock),
		consul.WithAllowDirect(true),
	)
	if _, err := directAdapter.Apply(context.Background(), directPlanNoApprover); err == nil {
		t.Fatal("expected Apply(ModeDirect) error when Approver is empty")
	}

	// 3. Valid ModeDirect Apply -> idempotency -> exact Rollback round-trip.
	directPlan, err := directAdapter.Plan(context.Background(), adapter.Desired{
		Asset:        assets[0],
		KeepFallback: true,
		Mode:         adapter.ModeDirect,
		Approver:     "mesh-operator@example.com",
	})
	if err != nil {
		t.Fatalf("Plan(ModeDirect with approver) error: %v", err)
	}

	rcpt1, err := directAdapter.Apply(context.Background(), directPlan)
	if err != nil {
		t.Fatalf("Apply(ModeDirect) error: %v", err)
	}
	if !rcpt1.Changed {
		t.Fatal("first Apply(ModeDirect) Changed = false, want true")
	}

	updatedObj, err := dynClient.Resource(meshGVR).Namespace("consul").Get(context.Background(), "consul", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get Mesh CRD after Apply: %v", err)
	}
	inCurves, _, _ := unstructured.NestedStringSlice(updatedObj.Object, "spec", "tls", "incoming", "ecdhCurves")
	outCurves, _, _ := unstructured.NestedStringSlice(updatedObj.Object, "spec", "tls", "outgoing", "ecdhCurves")
	wantCurves := []string{"X25519MLKEM768", "X25519"}
	if diff := cmp.Diff(wantCurves, inCurves); diff != "" {
		t.Errorf("incoming ecdhCurves mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(wantCurves, outCurves); diff != "" {
		t.Errorf("outgoing ecdhCurves mismatch (-want +got):\n%s", diff)
	}

	// Idempotent second Apply.
	rcpt2, err := directAdapter.Apply(context.Background(), directPlan)
	if err != nil {
		t.Fatalf("second Apply(ModeDirect) error: %v", err)
	}
	if rcpt2.Changed {
		t.Fatal("second Apply(ModeDirect) Changed = true, want false")
	}

	// Exact Rollback round-trip.
	if err := directAdapter.Rollback(context.Background(), rcpt1); err != nil {
		t.Fatalf("Rollback(ModeDirect) error: %v", err)
	}
	rolledBack, err := dynClient.Resource(meshGVR).Namespace("consul").Get(context.Background(), "consul", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get Mesh CRD after Rollback: %v", err)
	}
	rolledBackJSON, err := rolledBack.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON rolledBack: %v", err)
	}
	if !slices.Equal(initialJSON, rolledBackJSON) {
		t.Fatalf("Rollback did not restore exact Mesh CRD state:\ngot:  %s\nwant: %s", string(rolledBackJSON), string(initialJSON))
	}
}

func TestAgentConfigJSONAndHCLRoundTrip(t *testing.T) {
	t.Parallel()

	fixtures := []struct {
		name         string
		file         string
		wantContains string
	}{
		{
			name:         "json agent config",
			file:         "agent.json",
			wantContains: `"X25519MLKEM768"`,
		},
		{
			name:         "hcl agent config",
			file:         "agent.hcl",
			wantContains: `["X25519MLKEM768", "X25519"]`,
		},
	}

	for _, tc := range fixtures {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srcPath := filepath.Clean(filepath.Join("..", "..", "..", "testdata", "adapters", "consul", tc.file))
			// #nosec G304 -- test fixture path under testdata/adapters/consul.
			origBytes, err := os.ReadFile(srcPath)
			if err != nil {
				t.Fatalf("read fixture %s: %v", srcPath, err)
			}

			tmpDir := t.TempDir()
			workPath := filepath.Join(tmpDir, filepath.Base(tc.file))
			// #nosec G304 G703 -- workPath is created inside t.TempDir().
			if err := os.WriteFile(workPath, origBytes, 0o600); err != nil {
				t.Fatalf("write temp config: %v", err)
			}

			a := consul.New(
				consul.WithConfigPaths(workPath),
				consul.WithConsulVersion("1.22.0"),
				consul.WithEnvoyVersion("1.34.0"),
				consul.WithAllowDirect(true),
				consul.WithClock(fixedClock),
			)

			assets, err := a.Discover(context.Background(), adapter.Scope{})
			if err != nil {
				t.Fatalf("Discover() error: %v", err)
			}
			if len(assets) != 1 {
				t.Fatalf("Discover() got %d assets, want 1", len(assets))
			}

			// Verify ModePR first does not modify workPath.
			prOut := t.TempDir()
			prPlan, err := a.Plan(context.Background(), adapter.Desired{
				Asset:        assets[0],
				KeepFallback: true,
				Mode:         adapter.ModePR,
				OutputDir:    prOut,
			})
			if err != nil {
				t.Fatalf("Plan(ModePR) error: %v", err)
			}
			prRcpt, err := a.Apply(context.Background(), prPlan)
			if err != nil {
				t.Fatalf("Apply(ModePR) error: %v", err)
			}
			if !prRcpt.Changed || len(prRcpt.Artifacts) != 2 {
				t.Fatalf("Apply(ModePR) unexpected receipt: %+v", prRcpt)
			}
			// #nosec G304 -- workPath is created inside t.TempDir().
			afterPRBytes, err := os.ReadFile(workPath)
			if err != nil {
				t.Fatalf("read after ModePR: %v", err)
			}
			if !slices.Equal(origBytes, afterPRBytes) {
				t.Fatal("ModePR modified agent config file on disk")
			}

			// Verify ModeDirect Apply -> idempotency -> exact byte-for-byte Rollback.
			directPlan, err := a.Plan(context.Background(), adapter.Desired{
				Asset:        assets[0],
				KeepFallback: true,
				Mode:         adapter.ModeDirect,
				Approver:     "infra-oncall@example.com",
			})
			if err != nil {
				t.Fatalf("Plan(ModeDirect) error: %v", err)
			}

			rcpt1, err := a.Apply(context.Background(), directPlan)
			if err != nil {
				t.Fatalf("Apply(ModeDirect) error: %v", err)
			}
			if !rcpt1.Changed {
				t.Fatal("Apply(ModeDirect) Changed = false, want true")
			}

			// #nosec G304 -- workPath is created inside t.TempDir().
			updatedBytes, err := os.ReadFile(workPath)
			if err != nil {
				t.Fatalf("read after Apply: %v", err)
			}
			if !strings.Contains(string(updatedBytes), tc.wantContains) {
				t.Fatalf("updated config missing %s:\n%s", tc.wantContains, string(updatedBytes))
			}

			rcpt2, err := a.Apply(context.Background(), directPlan)
			if err != nil {
				t.Fatalf("second Apply(ModeDirect) error: %v", err)
			}
			if rcpt2.Changed {
				t.Fatal("second Apply(ModeDirect) Changed = true, want false")
			}

			if err := a.Rollback(context.Background(), rcpt1); err != nil {
				t.Fatalf("Rollback() error: %v", err)
			}
			// #nosec G304 -- workPath is created inside t.TempDir().
			restoredBytes, err := os.ReadFile(workPath)
			if err != nil {
				t.Fatalf("read after Rollback: %v", err)
			}
			if !slices.Equal(origBytes, restoredBytes) {
				t.Fatalf("Rollback did not restore exact bytes:\ngot:\n%s\nwant:\n%s", string(restoredBytes), string(origBytes))
			}
		})
	}
}

func TestHCLInsertWhenMissingAndRollback(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	workPath := filepath.Join(tmpDir, "agent-no-curves.hcl")
	orig := "# Commented out tls_ecdh_curves = [\"P-256\"]\ndatacenter = \"dc1\"\n\ntls {\n  defaults {\n    tls_min_version = \"TLSv1_3\"\n  }\n}\n"
	// #nosec G304 G703 -- workPath is created inside t.TempDir().
	if err := os.WriteFile(workPath, []byte(orig), 0o600); err != nil {
		t.Fatalf("write hcl: %v", err)
	}

	a := consul.New(
		consul.WithConfigPaths(workPath),
		consul.WithConsulVersion("1.22.0"),
		consul.WithAllowDirect(true),
		consul.WithClock(fixedClock),
	)
	assets, err := a.Discover(context.Background(), adapter.Scope{})
	if err != nil {
		t.Fatalf("Discover() error: %v", err)
	}
	if len(assets) != 1 || len(assets[0].CurrentGroups) != 0 {
		t.Fatalf("unexpected assets: %+v", assets)
	}

	plan, err := a.Plan(context.Background(), adapter.Desired{
		Asset:        assets[0],
		KeepFallback: true,
		Mode:         adapter.ModeDirect,
		Approver:     "mesh-admin@example.com",
	})
	if err != nil {
		t.Fatalf("Plan() error: %v", err)
	}
	rcpt, err := a.Apply(context.Background(), plan)
	if err != nil {
		t.Fatalf("Apply() error: %v", err)
	}
	if !rcpt.Changed {
		t.Fatal("Apply() Changed = false, want true")
	}

	// #nosec G304 -- workPath is created inside t.TempDir().
	updated, err := os.ReadFile(workPath)
	if err != nil {
		t.Fatalf("read updated hcl: %v", err)
	}
	if !strings.Contains(string(updated), `tls_ecdh_curves = ["X25519MLKEM768", "X25519"]`) {
		t.Fatalf("updated HCL missing inserted tls_ecdh_curves:\n%s", string(updated))
	}

	if err := a.Rollback(context.Background(), rcpt); err != nil {
		t.Fatalf("Rollback() error: %v", err)
	}
	// #nosec G304 -- workPath is created inside t.TempDir().
	restored, err := os.ReadFile(workPath)
	if err != nil {
		t.Fatalf("read restored hcl: %v", err)
	}
	if string(restored) != orig {
		t.Fatalf("Rollback mismatch:\ngot:\n%s\nwant:\n%s", string(restored), orig)
	}
}
