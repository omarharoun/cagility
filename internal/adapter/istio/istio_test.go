// SPDX-License-Identifier: Apache-2.0

package istio_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kubefake "k8s.io/client-go/kubernetes/fake"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/adapter/istio"
)

var _ adapter.Adapter = (*istio.Adapter)(nil)

func fixedClock() time.Time {
	return time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
}

func TestDiscoverConfigMapsAndManifests(t *testing.T) {
	t.Parallel()

	rawMesh := "# Istio mesh config\naccessLogFile: /dev/stdout\ntlsDefaults:\n  ecdhCurves:\n    - X25519\n"
	kubeClient := kubefake.NewClientset(
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "istio",
				Namespace: "istio-system",
				Labels:    map[string]string{"istio.io/rev": "default"},
				Annotations: map[string]string{
					"cagility.example/envoy-version": "1.33.1",
				},
			},
			Data: map[string]string{
				"mesh": rawMesh,
			},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "istio-ca-root-cert",
				Namespace: "istio-system",
			},
			Data: map[string]string{
				"root-cert.pem": "not-mesh",
			},
		},
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "istiod",
				Namespace: "istio-system",
			},
			Spec: appsv1.DeploymentSpec{
				Template: corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{
							{Name: "discovery", Image: "docker.io/istio/pilot:1.25.2"},
						},
					},
				},
			},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "istio-canary",
				Namespace: "custom-mesh",
				Labels:    map[string]string{"operator.istio.io/version": "1.26.0"},
			},
			Data: map[string]string{
				"mesh": "tlsDefaults:\n  ecdhCurves:\n    - X25519MLKEM768\n    - X25519\n",
			},
		},
	)

	a := istio.New(
		istio.WithKubeClient(kubeClient),
		istio.WithManifestDir(filepath.Join("..", "..", "..", "testdata", "adapters", "istio")),
	)
	if a.Name() != "istio" {
		t.Fatalf("Name() = %q, want %q", a.Name(), "istio")
	}

	assets, err := a.Discover(context.Background(), adapter.Scope{})
	if err != nil {
		t.Fatalf("Discover() error: %v", err)
	}
	if len(assets) != 3 {
		t.Fatalf("Discover() returned %d assets, want 3: %+v", len(assets), assets)
	}

	cmAsset := assets[0]
	if cmAsset.ID != "istio:configmap:istio-system/istio" {
		t.Errorf("asset[0].ID = %q, want istio:configmap:istio-system/istio", cmAsset.ID)
	}
	if cmAsset.ComponentVersion != "1.25.2" {
		t.Errorf("asset[0].ComponentVersion = %q, want 1.25.2", cmAsset.ComponentVersion)
	}
	if cmAsset.Metadata["envoyVersion"] != "1.33.1" {
		t.Errorf("asset[0].Metadata[envoyVersion] = %q, want 1.33.1", cmAsset.Metadata["envoyVersion"])
	}
	if diff := cmp.Diff([]string{"X25519"}, cmAsset.CurrentGroups); diff != "" {
		t.Errorf("CurrentGroups mismatch (-want +got):\n%s", diff)
	}

	// Custom namespace scope should only query that namespace from cluster.
	scopedClient := kubefake.NewClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "istio-canary",
			Namespace: "custom-mesh",
			Labels:    map[string]string{"operator.istio.io/version": "1.26.0"},
		},
		Data: map[string]string{
			"mesh": "tlsDefaults:\n  ecdhCurves:\n    - X25519MLKEM768\n",
		},
	})
	scoped := istio.New(istio.WithKubeClient(scopedClient))
	scopedAssets, err := scoped.Discover(context.Background(), adapter.Scope{
		Namespaces: []string{"custom-mesh"},
	})
	if err != nil {
		t.Fatalf("scoped Discover() error: %v", err)
	}
	if len(scopedAssets) != 1 || scopedAssets[0].Namespace != "custom-mesh" {
		t.Fatalf("scoped Discover() unexpected assets: %+v", scopedAssets)
	}
}

func TestPlanPureAndCompatChecks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		asset       adapter.Asset
		keepFallbk  bool
		allowUnk    bool
		groups      []string
		wantGroups  []string
		wantErrPart string
	}{
		{
			name: "supported istio and envoy with fallback",
			asset: adapter.Asset{
				ID:               "istio:configmap:istio-system/istio",
				Kind:             "ConfigMap",
				Target:           "istio-system/istio",
				Component:        "istio",
				ComponentVersion: "1.25.2",
				Location:         "configmap:istio-system/istio",
				Metadata:         map[string]string{"envoyVersion": "1.33.1"},
			},
			keepFallbk: true,
			wantGroups: []string{"X25519MLKEM768", "X25519"},
		},
		{
			name: "supported istio without fallback",
			asset: adapter.Asset{
				ID:               "istio:configmap:istio-system/istio",
				Kind:             "ConfigMap",
				Target:           "istio-system/istio",
				Component:        "istio",
				ComponentVersion: "1.26.0",
				Location:         "configmap:istio-system/istio",
			},
			keepFallbk: false,
			wantGroups: []string{"X25519MLKEM768"},
		},
		{
			name: "unknown istio version rejected fail-closed",
			asset: adapter.Asset{
				ID:               "istio:configmap:istio-system/istio",
				Kind:             "ConfigMap",
				Target:           "istio-system/istio",
				Component:        "istio",
				ComponentVersion: "",
				Location:         "configmap:istio-system/istio",
			},
			keepFallbk:  true,
			allowUnk:    false,
			wantErrPart: "failed closed",
		},
		{
			name: "unknown istio version allowed with AllowUnknownVersions",
			asset: adapter.Asset{
				ID:               "istio:configmap:istio-system/istio",
				Kind:             "ConfigMap",
				Target:           "istio-system/istio",
				Component:        "istio",
				ComponentVersion: "custom-build",
				Location:         "configmap:istio-system/istio",
			},
			keepFallbk: true,
			allowUnk:   true,
			wantGroups: []string{"X25519MLKEM768", "X25519"},
		},
		{
			name: "unsupported istio version rejected",
			asset: adapter.Asset{
				ID:               "istio:configmap:istio-system/istio",
				Kind:             "ConfigMap",
				Target:           "istio-system/istio",
				Component:        "istio",
				ComponentVersion: "1.24.0",
				Location:         "configmap:istio-system/istio",
			},
			keepFallbk:  true,
			allowUnk:    true, // unsupported must still fail even if AllowUnknownVersions is true
			wantErrPart: "istio version check failed",
		},
		{
			name: "unsupported envoy version rejected",
			asset: adapter.Asset{
				ID:               "istio:configmap:istio-system/istio",
				Kind:             "ConfigMap",
				Target:           "istio-system/istio",
				Component:        "istio",
				ComponentVersion: "1.26.0",
				Location:         "configmap:istio-system/istio",
				Metadata:         map[string]string{"envoyVersion": "1.31.2"},
			},
			keepFallbk:  true,
			wantErrPart: "envoy version check failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kubeClient := kubefake.NewClientset(&corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: "istio", Namespace: "istio-system"},
				Data:       map[string]string{"mesh": "tlsDefaults:\n  ecdhCurves:\n    - X25519\n"},
			})
			a := istio.New(istio.WithKubeClient(kubeClient), istio.WithClock(fixedClock))

			plan, err := a.Plan(context.Background(), adapter.Desired{
				Asset:                tc.asset,
				Groups:               tc.groups,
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
				t.Errorf("expected non-empty plan diff and 1 change, got diff=%q changes=%d", plan.Diff, len(plan.Changes))
			}
			if plan.RollbackSummary == "" || len(plan.Prechecks) == 0 {
				t.Errorf("expected RollbackSummary and Prechecks to be populated")
			}

			// Verify Plan is pure (zero write verbs on kubeClient).
			for _, act := range kubeClient.Actions() {
				if act.GetVerb() != "get" && act.GetVerb() != "list" {
					t.Errorf("Plan executed non-read action %q", act.GetVerb())
				}
			}
		})
	}
}

func TestConfigMapModePRAndDirectAuthAndRollback(t *testing.T) {
	t.Parallel()

	initialMesh := "# Keep comment\naccessLogFile: /dev/stdout\ntlsDefaults:\n  minProtocolVersion: TLSV1_3\n  ecdhCurves:\n    - X25519\n"
	kubeClient := kubefake.NewClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "istio",
			Namespace: "istio-system",
			Labels:    map[string]string{"operator.istio.io/version": "1.25.2"},
		},
		Data: map[string]string{
			"mesh":         initialMesh,
			"meshNetworks": "networks: {}",
		},
	})

	// 1. Default adapter (allowDirect=false) in ModePR writes artifacts without touching cluster.
	outDir := t.TempDir()
	prAdapter := istio.New(
		istio.WithKubeClient(kubeClient),
		istio.WithClock(fixedClock),
		istio.WithInMeshCompliancePolicy(true),
	)
	assets, err := prAdapter.Discover(context.Background(), adapter.Scope{})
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
		t.Fatalf("Plan() error: %v", err)
	}
	if prPlan.Mode != adapter.ModePR {
		t.Fatalf("Plan.Mode = %q, want %q", prPlan.Mode, adapter.ModePR)
	}

	prReceipt, err := prAdapter.Apply(context.Background(), prPlan)
	if err != nil {
		t.Fatalf("Apply(ModePR) error: %v", err)
	}
	if !prReceipt.Changed || len(prReceipt.Artifacts) != 2 {
		t.Fatalf("Apply(ModePR) receipt = %+v, want Changed=true and 2 artifacts", prReceipt)
	}
	for _, art := range prReceipt.Artifacts {
		if _, statErr := os.Stat(art); statErr != nil {
			t.Fatalf("expected artifact %s to exist: %v", art, statErr)
		}
	}

	// Verify cluster ConfigMap was NOT mutated by ModePR.
	cmAfterPR, err := kubeClient.CoreV1().ConfigMaps("istio-system").Get(context.Background(), "istio", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get ConfigMap after ModePR: %v", err)
	}
	if cmAfterPR.Data["mesh"] != initialMesh {
		t.Fatalf("ModePR mutated cluster ConfigMap:\ngot:\n%s\nwant:\n%s", cmAfterPR.Data["mesh"], initialMesh)
	}

	// ModePR idempotency: second Apply returns Changed=false.
	prReceipt2, err := prAdapter.Apply(context.Background(), prPlan)
	if err != nil {
		t.Fatalf("second Apply(ModePR) error: %v", err)
	}
	if prReceipt2.Changed {
		t.Fatalf("second Apply(ModePR) Changed = true, want false")
	}

	// ModePR rollback cleans artifacts.
	if err := prAdapter.Rollback(context.Background(), prReceipt); err != nil {
		t.Fatalf("Rollback(ModePR) error: %v", err)
	}
	for _, art := range prReceipt.Artifacts {
		if _, statErr := os.Stat(art); !os.IsNotExist(statErr) {
			t.Fatalf("expected artifact %s to be removed after ModePR rollback", art)
		}
	}

	// 2. ModeDirect auth gate tests.
	directPlanNoApprover, err := prAdapter.Plan(context.Background(), adapter.Desired{
		Asset:        assets[0],
		KeepFallback: true,
		Mode:         adapter.ModeDirect,
	})
	if err != nil {
		t.Fatalf("Plan(ModeDirect) error: %v", err)
	}
	if _, err := prAdapter.Apply(context.Background(), directPlanNoApprover); err == nil {
		t.Fatal("expected error when allowDirect=false")
	}

	directAdapter := istio.New(
		istio.WithKubeClient(kubeClient),
		istio.WithClock(fixedClock),
		istio.WithAllowDirect(true),
		istio.WithInMeshCompliancePolicy(true),
	)
	if _, err := directAdapter.Apply(context.Background(), directPlanNoApprover); err == nil {
		t.Fatal("expected error when Approver is empty")
	}

	// 3. Valid ModeDirect apply -> idempotency -> exact Rollback round-trip.
	directPlan, err := directAdapter.Plan(context.Background(), adapter.Desired{
		Asset:        assets[0],
		KeepFallback: true,
		Mode:         adapter.ModeDirect,
		Approver:     "platform-oncall@example.com",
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

	cmUpdated, err := kubeClient.CoreV1().ConfigMaps("istio-system").Get(context.Background(), "istio", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get ConfigMap after ModeDirect: %v", err)
	}
	if !strings.Contains(cmUpdated.Data["mesh"], "X25519MLKEM768") || !strings.Contains(cmUpdated.Data["mesh"], "COMPLIANCE_POLICY: pqc") {
		t.Fatalf("updated mesh missing expected curves/policy:\n%s", cmUpdated.Data["mesh"])
	}
	if cmUpdated.Annotations["cagility.example/in-mesh-pqc-policy"] != "pqc" {
		t.Fatalf("expected compliance annotation on updated ConfigMap, got %v", cmUpdated.Annotations)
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

	cmRolledBack, err := kubeClient.CoreV1().ConfigMaps("istio-system").Get(context.Background(), "istio", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get ConfigMap after Rollback: %v", err)
	}
	if cmRolledBack.Data["mesh"] != initialMesh {
		t.Fatalf("Rollback ConfigMap data.mesh mismatch:\ngot:\n%q\nwant:\n%q", cmRolledBack.Data["mesh"], initialMesh)
	}
	if cmRolledBack.Data["meshNetworks"] != "networks: {}" {
		t.Fatalf("Rollback lost unrelated meshNetworks key: %v", cmRolledBack.Data)
	}
	if _, hasAnn := cmRolledBack.Annotations["cagility.example/in-mesh-pqc-policy"]; hasAnn {
		t.Fatalf("Rollback left compliance annotation behind: %v", cmRolledBack.Annotations)
	}
}

func TestManifestFileApplyAndRollbackExact(t *testing.T) {
	t.Parallel()

	fixtures := []string{
		"istio-configmap.yaml",
		"istio-operator.yaml",
	}

	for _, fname := range fixtures {
		t.Run(fname, func(t *testing.T) {
			t.Parallel()

			srcPath := filepath.Clean(filepath.Join("..", "..", "..", "testdata", "adapters", "istio", fname))
			// #nosec G304 -- test fixture path under testdata/adapters/istio.
			origBytes, err := os.ReadFile(srcPath)
			if err != nil {
				t.Fatalf("read fixture %s: %v", srcPath, err)
			}

			tmpDir := t.TempDir()
			workPath := filepath.Join(tmpDir, filepath.Base(fname))
			// #nosec G304 G703 -- test temporary path under t.TempDir().
			if err := os.WriteFile(workPath, origBytes, 0o600); err != nil {
				t.Fatalf("write temp manifest: %v", err)
			}

			a := istio.New(
				istio.WithManifestPaths(workPath),
				istio.WithAllowDirect(true),
				istio.WithClock(fixedClock),
			)

			assets, err := a.Discover(context.Background(), adapter.Scope{})
			if err != nil {
				t.Fatalf("Discover() error: %v", err)
			}
			if len(assets) != 1 {
				t.Fatalf("Discover() got %d assets, want 1", len(assets))
			}

			plan, err := a.Plan(context.Background(), adapter.Desired{
				Asset:        assets[0],
				KeepFallback: true,
				Mode:         adapter.ModeDirect,
				Approver:     "sec-ops@example.com",
			})
			if err != nil {
				t.Fatalf("Plan() error: %v", err)
			}

			// Verify Plan did not modify the file on disk.
			// #nosec G304 -- workPath is created inside t.TempDir().
			afterPlanBytes, err := os.ReadFile(workPath)
			if err != nil {
				t.Fatalf("read after Plan: %v", err)
			}
			if !slices.Equal(origBytes, afterPlanBytes) {
				t.Fatal("Plan modified manifest file on disk")
			}

			rcpt, err := a.Apply(context.Background(), plan)
			if err != nil {
				t.Fatalf("Apply() error: %v", err)
			}
			if !rcpt.Changed {
				t.Fatal("Apply() Changed = false, want true")
			}

			// #nosec G304 -- workPath is created inside t.TempDir().
			updatedBytes, err := os.ReadFile(workPath)
			if err != nil {
				t.Fatalf("read after Apply: %v", err)
			}
			if !strings.Contains(string(updatedBytes), "X25519MLKEM768") {
				t.Fatalf("updated manifest missing X25519MLKEM768:\n%s", string(updatedBytes))
			}

			// Idempotent re-apply.
			rcpt2, err := a.Apply(context.Background(), plan)
			if err != nil {
				t.Fatalf("second Apply() error: %v", err)
			}
			if rcpt2.Changed {
				t.Fatal("second Apply() Changed = true, want false")
			}

			// Exact byte-for-byte Rollback.
			if err := a.Rollback(context.Background(), rcpt); err != nil {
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

func TestPlainMeshConfigManifestRoundTrip(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	workPath := filepath.Join(tmpDir, "mesh.yaml")
	orig := "# Plain mesh config\naccessLogFile: /dev/stdout\ntlsDefaults:\n  minProtocolVersion: TLSV1_3\n  ecdhCurves:\n    - X25519\n"
	// #nosec G304 G703 -- workPath is created inside t.TempDir().
	if err := os.WriteFile(workPath, []byte(orig), 0o600); err != nil {
		t.Fatalf("write mesh.yaml: %v", err)
	}

	a := istio.New(
		istio.WithManifestPaths(workPath),
		istio.WithIstioVersion("1.26.0"),
		istio.WithAllowDirect(true),
		istio.WithInMeshCompliancePolicy(true),
		istio.WithClock(fixedClock),
	)
	assets, err := a.Discover(context.Background(), adapter.Scope{})
	if err != nil {
		t.Fatalf("Discover() error: %v", err)
	}
	if len(assets) != 1 {
		t.Fatalf("Discover() got %d assets, want 1", len(assets))
	}

	plan, err := a.Plan(context.Background(), adapter.Desired{
		Asset:        assets[0],
		KeepFallback: false,
		Mode:         adapter.ModeDirect,
		Approver:     "sec-ops@example.com",
	})
	if err != nil {
		t.Fatalf("Plan() error: %v", err)
	}
	if diff := cmp.Diff([]string{"X25519MLKEM768"}, plan.DesiredGroups); diff != "" {
		t.Fatalf("DesiredGroups mismatch (-want +got):\n%s", diff)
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
		t.Fatalf("read updated mesh.yaml: %v", err)
	}
	if !strings.Contains(string(updated), "X25519MLKEM768") || !strings.Contains(string(updated), "COMPLIANCE_POLICY: pqc") {
		t.Fatalf("updated mesh.yaml missing expected fields:\n%s", string(updated))
	}

	if err := a.Rollback(context.Background(), rcpt); err != nil {
		t.Fatalf("Rollback() error: %v", err)
	}
	// #nosec G304 -- workPath is created inside t.TempDir().
	restored, err := os.ReadFile(workPath)
	if err != nil {
		t.Fatalf("read restored mesh.yaml: %v", err)
	}
	if string(restored) != orig {
		t.Fatalf("Rollback mismatch:\ngot:\n%s\nwant:\n%s", string(restored), orig)
	}
}
