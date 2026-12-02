// SPDX-License-Identifier: Apache-2.0

package opensslpolicy_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"sigs.k8s.io/yaml"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/adapter/opensslpolicy"
)

func fixtureDir(t *testing.T) string {
	t.Helper()
	p := filepath.Join("..", "..", "..", "testdata", "adapters", "openssl")
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("locate testdata fixture %s: %v", p, err)
	}
	return p
}

func assertNoForbiddenWording(t *testing.T, label, content string) {
	t.Helper()
	lower := strings.ToLower(content)
	for _, word := range []string{"quantum-safe", "secure", "protected"} {
		if strings.Contains(lower, word) {
			t.Errorf("%s contains forbidden wording %q", label, word)
		}
	}
}

func TestRegistryAndName(t *testing.T) {
	t.Parallel()

	a := opensslpolicy.New()
	if a.Name() != "openssl-policy" {
		t.Fatalf("Name() = %q, want %q", a.Name(), "openssl-policy")
	}
	reg := adapter.NewRegistry()
	if err := reg.Register(a); err != nil {
		t.Fatalf("Register(openssl-policy): %v", err)
	}
	got, ok := reg.Get("openssl-policy")
	if !ok || got.Name() != "openssl-policy" {
		t.Fatalf("Get(openssl-policy) = (%v, %v), want registered adapter", got, ok)
	}
}

func TestDiscoverFixtureAndVersions(t *testing.T) {
	t.Parallel()

	a := opensslpolicy.New()
	assets, err := a.Discover(t.Context(), adapter.Scope{
		Paths: []string{fixtureDir(t)},
	})
	if err != nil {
		t.Fatalf("Discover(fixture): %v", err)
	}
	if len(assets) != 1 {
		t.Fatalf("len(assets) = %d, want 1", len(assets))
	}
	asset := assets[0]
	if asset.Adapter != "openssl-policy" {
		t.Errorf("Adapter = %q, want openssl-policy", asset.Adapter)
	}
	if asset.Component != "openssl" || asset.ComponentVersion != "3.5.0" {
		t.Errorf("Component/Version = %q/%q, want openssl/3.5.0", asset.Component, asset.ComponentVersion)
	}
	if diff := cmp.Diff([]string{"X25519", "P-256"}, asset.CurrentGroups); diff != "" {
		t.Errorf("CurrentGroups mismatch (-want +got):\n%s", diff)
	}
	if asset.Metadata["compatStatus"] != "supported" {
		t.Errorf("compatStatus = %q, want supported", asset.Metadata["compatStatus"])
	}
	if asset.Metadata["minProtocol"] != "TLSv1.3" {
		t.Errorf("minProtocol = %q, want TLSv1.3", asset.Metadata["minProtocol"])
	}
	if !strings.Contains(asset.Metadata["existingPmodContent"], "group = X25519 P-256") {
		t.Errorf("missing existing pmod content: %q", asset.Metadata["existingPmodContent"])
	}

	t.Run("version detector ignores LibreSSL and parses OpenSSL banner", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(tmpDir, "tls.pmod"), []byte("group = X25519\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		libre := opensslpolicy.New(opensslpolicy.WithVersionDetector(func(context.Context) (string, error) {
			return "LibreSSL 3.3.6", nil
		}))
		libreAssets, err := libre.Discover(t.Context(), adapter.Scope{Paths: []string{tmpDir}})
		if err != nil {
			t.Fatalf("Discover libre: %v", err)
		}
		if len(libreAssets) != 1 || libreAssets[0].ComponentVersion != "" {
			t.Errorf("expected empty ComponentVersion for LibreSSL, got %+v", libreAssets)
		}

		banner := opensslpolicy.New(opensslpolicy.WithVersionDetector(func(context.Context) (string, error) {
			return "OpenSSL 3.5.0 8 Apr 2025", nil
		}))
		bannerAssets, err := banner.Discover(t.Context(), adapter.Scope{Paths: []string{tmpDir}})
		if err != nil {
			t.Fatalf("Discover banner: %v", err)
		}
		if len(bannerAssets) != 1 || bannerAssets[0].ComponentVersion != "3.5.0" {
			t.Errorf("expected ComponentVersion 3.5.0, got %+v", bannerAssets)
		}
	})

	t.Run("explicit missing path returns error", func(t *testing.T) {
		t.Parallel()
		_, err := a.Discover(t.Context(), adapter.Scope{
			Paths: []string{filepath.Join(t.TempDir(), "does-not-exist")},
		})
		if err == nil {
			t.Fatal("expected error for missing explicit path")
		}
	})

	t.Run("omitted path returns error without falling back to CWD testdata", func(t *testing.T) {
		t.Parallel()
		_, err := a.Discover(t.Context(), adapter.Scope{})
		if err == nil {
			t.Fatal("expected error when no scope paths or default paths are configured")
		}
		if !strings.Contains(err.Error(), "--host-config") {
			t.Errorf("expected error to mention --host-config, got %v", err)
		}
	})
}

func TestPlanPureAndCompatRefusal(t *testing.T) {
	t.Parallel()

	a := opensslpolicy.New()
	assets, err := a.Discover(t.Context(), adapter.Scope{Paths: []string{fixtureDir(t)}})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	baseAsset := assets[0]

	t.Run("pure plan writes nothing and builds diff, pmod, and valid Ansible YAML", func(t *testing.T) {
		t.Parallel()
		outDir := t.TempDir()

		plan, err := a.Plan(t.Context(), adapter.Desired{
			Asset:        baseAsset,
			Groups:       []string{"X25519MLKEM768"},
			KeepFallback: true,
			OutputDir:    outDir,
		})
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}

		// Plan must be pure: OutputDir must remain completely empty.
		entries, err := os.ReadDir(outDir)
		if err != nil {
			t.Fatalf("ReadDir(outDir): %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("Plan wrote %d unexpected files into OutputDir", len(entries))
		}

		if diff := cmp.Diff([]string{"X25519MLKEM768", "X25519"}, plan.DesiredGroups); diff != "" {
			t.Errorf("DesiredGroups mismatch (-want +got):\n%s", diff)
		}
		if !strings.Contains(plan.Diff, "-Groups = X25519:P-256\n") || !strings.Contains(plan.Diff, "+Groups = X25519MLKEM768:X25519\n") {
			t.Errorf("unexpected openssl.cnf unified diff:\n%s", plan.Diff)
		}

		pmod := plan.Metadata["pmodContent"]
		if !strings.Contains(pmod, "group = X25519MLKEM768 X25519\n") {
			t.Errorf("unexpected .pmod content:\n%s", pmod)
		}
		assertNoForbiddenWording(t, "pmodContent", pmod)

		ansible := plan.Metadata["ansibleContent"]
		if !strings.Contains(ansible, "update-crypto-policies") || !strings.Contains(ansible, "X25519MLKEM768:X25519") {
			t.Errorf("unexpected Ansible playbook content:\n%s", ansible)
		}
		var parsedPlaybook []map[string]any
		if err := yaml.Unmarshal([]byte(ansible), &parsedPlaybook); err != nil {
			t.Fatalf("Ansible playbook is not valid YAML: %v\n%s", err, ansible)
		}
		assertNoForbiddenWording(t, "ansibleContent", ansible)
		assertNoForbiddenWording(t, "plan.Diff", plan.Diff)
	})

	t.Run("compat refuses OpenSSL below 3.5.0", func(t *testing.T) {
		t.Parallel()
		for _, ver := range []string{"3.4.0", "3.0.13", "1.1.1"} {
			oldAsset := baseAsset
			oldAsset.ComponentVersion = ver
			_, err := a.Plan(t.Context(), adapter.Desired{
				Asset:        oldAsset,
				Groups:       []string{"X25519MLKEM768"},
				KeepFallback: true,
			})
			if err == nil {
				t.Errorf("expected compat refusal for OpenSSL %s", ver)
			}
		}
	})

	t.Run("unknown version refused unless AllowUnknownVersions", func(t *testing.T) {
		t.Parallel()
		unkAsset := baseAsset
		unkAsset.ComponentVersion = ""

		if _, err := a.Plan(t.Context(), adapter.Desired{
			Asset:  unkAsset,
			Groups: []string{"X25519MLKEM768"},
		}); err == nil {
			t.Fatal("expected error for unknown OpenSSL version when AllowUnknownVersions=false")
		}

		plan, err := a.Plan(t.Context(), adapter.Desired{
			Asset:                unkAsset,
			Groups:               []string{"X25519MLKEM768"},
			KeepFallback:         true,
			AllowUnknownVersions: true,
		})
		if err != nil {
			t.Fatalf("Plan with AllowUnknownVersions=true: %v", err)
		}
		if !plan.AllowUnknownVersions {
			t.Error("expected plan.AllowUnknownVersions=true")
		}
	})
}

func TestApplyRejectsModeDirect(t *testing.T) {
	t.Parallel()

	a := opensslpolicy.New()
	assets, err := a.Discover(t.Context(), adapter.Scope{Paths: []string{fixtureDir(t)}})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	outDir := t.TempDir()
	plan, err := a.Plan(t.Context(), adapter.Desired{
		Asset:        assets[0],
		Groups:       []string{"X25519MLKEM768"},
		KeepFallback: true,
		Mode:         adapter.ModeDirect,
		Approver:     "sec-lead@example.com",
		OutputDir:    outDir,
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	if _, err := a.Apply(t.Context(), plan); err == nil {
		t.Fatal("expected Apply to reject ModeDirect unconditionally")
	}

	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatalf("ReadDir(outDir): %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("rejected ModeDirect Apply must not write files, found %d", len(entries))
	}
}

func TestApplyModePRIdempotentAndRollbackRoundTrip(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 1, 15, 30, 0, 0, time.UTC)
	a := opensslpolicy.New(opensslpolicy.WithClock(func() time.Time { return fixedNow }))

	assets, err := a.Discover(t.Context(), adapter.Scope{Paths: []string{fixtureDir(t)}})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	t.Run("fresh OutputDir apply idempotent and rollback removes created files", func(t *testing.T) {
		t.Parallel()
		outDir := t.TempDir()

		plan, err := a.Plan(t.Context(), adapter.Desired{
			Asset:        assets[0],
			Groups:       []string{"X25519MLKEM768"},
			KeepFallback: true,
			Mode:         adapter.ModePR,
			OutputDir:    outDir,
		})
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}

		rcpt1, err := a.Apply(t.Context(), plan)
		if err != nil {
			t.Fatalf("first Apply: %v", err)
		}
		if !rcpt1.Changed {
			t.Error("first Apply Changed = false, want true")
		}
		if len(rcpt1.Artifacts) != 3 {
			t.Fatalf("len(Artifacts) = %d, want 3", len(rcpt1.Artifacts))
		}

		for _, name := range []string{
			opensslpolicy.DefaultPatchFilename,
			opensslpolicy.DefaultPmodFilename,
			opensslpolicy.DefaultAnsibleFilename,
		} {
			data, err := os.ReadFile(filepath.Join(outDir, name)) //nolint:gosec // test OutputDir artifact
			if err != nil {
				t.Fatalf("read artifact %s: %v", name, err)
			}
			if len(data) == 0 {
				t.Errorf("artifact %s is empty", name)
			}
			assertNoForbiddenWording(t, name, string(data))
		}

		// Idempotent re-apply must report Changed=false.
		rcpt2, err := a.Apply(t.Context(), plan)
		if err != nil {
			t.Fatalf("second Apply: %v", err)
		}
		if rcpt2.Changed {
			t.Error("second Apply Changed = true, want false (idempotent)")
		}

		// Rollback using first receipt must remove all newly created files.
		if err := a.Rollback(t.Context(), rcpt1); err != nil {
			t.Fatalf("Rollback: %v", err)
		}
		entries, err := os.ReadDir(outDir)
		if err != nil {
			t.Fatalf("ReadDir after Rollback: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected empty OutputDir after Rollback, found %d entries", len(entries))
		}
	})

	t.Run("pre-existing files restored byte-for-byte on Rollback", func(t *testing.T) {
		t.Parallel()
		outDir := t.TempDir()

		patchPath := filepath.Join(outDir, opensslpolicy.DefaultPatchFilename)
		pmodPath := filepath.Join(outDir, opensslpolicy.DefaultPmodFilename)
		ansiblePath := filepath.Join(outDir, opensslpolicy.DefaultAnsibleFilename)

		priorPatch := []byte("prior-patch-bytes\n")
		priorEmptyPmod := []byte{}
		if err := os.WriteFile(patchPath, priorPatch, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pmodPath, priorEmptyPmod, 0o600); err != nil {
			t.Fatal(err)
		}

		plan, err := a.Plan(t.Context(), adapter.Desired{
			Asset:        assets[0],
			Groups:       []string{"X25519MLKEM768"},
			KeepFallback: true,
			OutputDir:    outDir,
		})
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}

		rcpt, err := a.Apply(t.Context(), plan)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if !rcpt.Changed {
			t.Error("Apply Changed = false, want true")
		}

		if err := a.Rollback(t.Context(), rcpt); err != nil {
			t.Fatalf("Rollback: %v", err)
		}

		gotPatch, err := os.ReadFile(patchPath) //nolint:gosec // test OutputDir artifact
		if err != nil {
			t.Fatalf("read restored patch: %v", err)
		}
		if string(gotPatch) != string(priorPatch) {
			t.Errorf("restored patch = %q, want %q", gotPatch, priorPatch)
		}

		gotPmod, err := os.ReadFile(pmodPath) //nolint:gosec // test OutputDir artifact
		if err != nil {
			t.Fatalf("read restored empty pmod: %v", err)
		}
		if len(gotPmod) != 0 {
			t.Errorf("restored pmod len = %d, want 0", len(gotPmod))
		}

		if _, err := os.Stat(ansiblePath); !os.IsNotExist(err) {
			t.Errorf("expected newly created %s to be removed on Rollback, stat err = %v", ansiblePath, err)
		}
	})
}

func TestConfigInsertionAndMissingOutputDir(t *testing.T) {
	t.Parallel()

	a := opensslpolicy.New()
	tmpDir := t.TempDir()
	cnfNoGroups := "[openssl_init]\nssl_conf = ssl_sect\n\n[system_default_sect]\nMinProtocol = TLSv1.3\n"
	cnfPath := filepath.Join(tmpDir, "openssl.cnf")
	if err := os.WriteFile(cnfPath, []byte(cnfNoGroups), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "openssl.version"), []byte("3.5.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	assets, err := a.Discover(t.Context(), adapter.Scope{Paths: []string{tmpDir}})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(assets) != 1 {
		t.Fatalf("len(assets) = %d, want 1", len(assets))
	}

	plan, err := a.Plan(t.Context(), adapter.Desired{
		Asset:        assets[0],
		Groups:       []string{"X25519MLKEM768"},
		KeepFallback: true,
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if !strings.Contains(plan.Diff, "+Groups = X25519MLKEM768:X25519\n") {
		t.Errorf("expected Groups line inserted into system_default_sect:\n%s", plan.Diff)
	}
	if _, err := a.Apply(t.Context(), plan); err == nil {
		t.Fatal("expected error when OutputDir is empty on Apply")
	}
}
