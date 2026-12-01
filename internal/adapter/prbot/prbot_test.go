// SPDX-License-Identifier: Apache-2.0

package prbot_test

import (
	"bytes"
	"context"
	"encoding/json"
	"go/format"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/adapter/prbot"
)

func fixedClock() time.Time {
	return time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
}

func TestNameAndRegistry(t *testing.T) {
	t.Parallel()

	a := prbot.New()
	if a.Name() != "pr-bot" {
		t.Fatalf("Name() = %q, want %q", a.Name(), "pr-bot")
	}

	reg := adapter.NewRegistry()
	if err := reg.Register(a); err != nil {
		t.Fatalf("Register(pr-bot): %v", err)
	}
	got, ok := reg.Get("pr-bot")
	if !ok || got.Name() != "pr-bot" {
		t.Fatalf("Registry.Get(pr-bot) = (%v, %v), want pr-bot", got, ok)
	}
}

func TestDiscoverCBOMAndAST(t *testing.T) {
	t.Parallel()

	t.Run("discovers fixture repo with CBOM occurrences and go.mod version", func(t *testing.T) {
		t.Parallel()

		repoDir := filepath.Join("..", "..", "..", "testdata", "adapters", "prbot", "sample_repo")
		cbomPath := filepath.Join("..", "..", "..", "testdata", "adapters", "prbot", "cbom.json")

		a := prbot.New()
		assets, err := a.Discover(context.Background(), adapter.Scope{
			Metadata: map[string]string{
				"repoDir":  repoDir,
				"cbomPath": cbomPath,
			},
		})
		if err != nil {
			t.Fatalf("Discover(): %v", err)
		}
		if len(assets) != 1 {
			t.Fatalf("len(assets) = %d, want 1: %+v", len(assets), assets)
		}

		got := assets[0]
		if got.Adapter != "pr-bot" {
			t.Errorf("Adapter = %q, want pr-bot", got.Adapter)
		}
		if got.Component != "go" || got.ComponentVersion != "1.27.4" {
			t.Errorf("Component/Version = (%q, %q), want (go, 1.27.4)", got.Component, got.ComponentVersion)
		}
		if got.Location != "server/tls.go:13" {
			t.Errorf("Location = %q, want server/tls.go:13", got.Location)
		}
		if diff := cmp.Diff([]string{"X25519", "P-256"}, got.CurrentGroups); diff != "" {
			t.Errorf("CurrentGroups mismatch (-want +got):\n%s", diff)
		}
		if got.Metadata["source"] != "cbom+ast" {
			t.Errorf("Metadata[source] = %q, want cbom+ast", got.Metadata["source"])
		}
		if got.Metadata["cbomComponent"] != "X25519" {
			t.Errorf("Metadata[cbomComponent] = %q, want X25519", got.Metadata["cbomComponent"])
		}
	})

	t.Run("discovers assignment and aliased tls import, skips hybrid-enabled files", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeTestFile(t, filepath.Join(dir, "go.mod"), "module example.com/test\n\ngo 1.27.4\n")
		writeTestFile(t, filepath.Join(dir, "assign.go"), `package testpkg

import gotls "crypto/tls"

func configure(cfg *gotls.Config) {
	cfg.CurvePreferences = []gotls.CurveID{gotls.X25519}
}
`)
		writeTestFile(t, filepath.Join(dir, "already_hybrid.go"), `package testpkg

import "crypto/tls"

func hybridCfg() *tls.Config {
	return &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
}
`)

		a := prbot.New()
		assets, err := a.Discover(context.Background(), adapter.Scope{
			Paths: []string{dir},
		})
		if err != nil {
			t.Fatalf("Discover(): %v", err)
		}
		if len(assets) != 1 {
			t.Fatalf("len(assets) = %d, want 1: %+v", len(assets), assets)
		}
		if assets[0].Target != "assign.go" {
			t.Errorf("Target = %q, want assign.go", assets[0].Target)
		}
		if diff := cmp.Diff([]string{"X25519"}, assets[0].CurrentGroups); diff != "" {
			t.Errorf("CurrentGroups mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("discovers multiple CurvePreferences in one file", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeTestFile(t, filepath.Join(dir, "go.mod"), "module example.com/multi\n\ngo 1.27.4\n")
		writeTestFile(t, filepath.Join(dir, "multi.go"), `package multi

import "crypto/tls"

func serverA() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
}

func serverB(c *tls.Config) {
	c.CurvePreferences = []tls.CurveID{tls.CurveP256}
}
`)

		a := prbot.New()
		assets, err := a.Discover(context.Background(), adapter.Scope{Paths: []string{dir}})
		if err != nil {
			t.Fatalf("Discover(): %v", err)
		}
		if len(assets) != 1 {
			t.Fatalf("len(assets) = %d, want 1", len(assets))
		}
		if assets[0].Metadata["lines"] != "6,10" {
			t.Errorf("Metadata[lines] = %q, want 6,10", assets[0].Metadata["lines"])
		}
		plan, err := a.Plan(context.Background(), adapter.Desired{
			Asset:        assets[0],
			Groups:       []string{"X25519MLKEM768"},
			KeepFallback: true,
		})
		if err != nil {
			t.Fatalf("Plan(): %v", err)
		}
		if len(plan.Changes) != 1 {
			t.Fatalf("len(Changes) = %d, want 1", len(plan.Changes))
		}
		if count := strings.Count(plan.Changes[0].After, "[]tls.CurveID{tls.X25519MLKEM768, tls.X25519}"); count != 2 {
			t.Errorf("expected both CurvePreferences rewritten (count=%d):\n%s", count, plan.Changes[0].After)
		}
	})

	t.Run("rejects CBOM occurrence path escaping repo", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeTestFile(t, filepath.Join(dir, "go.mod"), "module example.com/test\n\ngo 1.27.4\n")
		cbomPath := filepath.Join(dir, "cbom.json")
		writeTestFile(t, cbomPath, `{
  "components": [{
    "name": "X25519",
    "evidence": {
      "occurrences": [{"location": "../../etc/passwd.go", "line": 1}]
    }
  }]
}`)
		a := prbot.New()
		if _, err := a.Discover(context.Background(), adapter.Scope{
			Metadata: map[string]string{
				"repoDir":  dir,
				"cbomPath": cbomPath,
			},
		}); err == nil {
			t.Fatal("expected error for path escaping repository root")
		}
	})
}

func TestPlanPurityAndCompat(t *testing.T) {
	t.Parallel()

	t.Run("Plan is pure with zero disk writes and produces gofmt diff", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeTestFile(t, filepath.Join(dir, "go.mod"), "module example.com/pure\n\ngo 1.27.4\n")
		srcPath := filepath.Join(dir, "tls.go")
		origSrc := `package pure

import "crypto/tls"

// BuildConfig builds TLS settings.
func BuildConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		}, // keep comment
	}
}
`
		writeTestFile(t, srcPath, origSrc)

		a := prbot.New()
		assets, err := a.Discover(context.Background(), adapter.Scope{Paths: []string{dir}})
		if err != nil {
			t.Fatalf("Discover(): %v", err)
		}
		if len(assets) != 1 {
			t.Fatalf("len(assets) = %d, want 1", len(assets))
		}

		planFallback, err := a.Plan(context.Background(), adapter.Desired{
			Asset:        assets[0],
			Groups:       []string{"X25519MLKEM768"},
			KeepFallback: true,
		})
		if err != nil {
			t.Fatalf("Plan(KeepFallback=true): %v", err)
		}
		if len(planFallback.Changes) != 1 {
			t.Fatalf("len(Changes) = %d, want 1", len(planFallback.Changes))
		}
		afterFallback := planFallback.Changes[0].After
		if !strings.Contains(afterFallback, "[]tls.CurveID{tls.X25519MLKEM768, tls.X25519}") {
			t.Errorf("unexpected KeepFallback=true output:\n%s", afterFallback)
		}
		if !strings.Contains(afterFallback, "// keep comment") {
			t.Errorf("expected comment to be preserved:\n%s", afterFallback)
		}
		formatted, fmtErr := format.Source([]byte(afterFallback))
		if fmtErr != nil || string(formatted) != afterFallback {
			t.Errorf("rewritten Go source is not gofmt-formatted (err=%v)", fmtErr)
		}

		wantDiff := adapter.UnifiedDiff("tls.go", origSrc, afterFallback)
		if diff := cmp.Diff(wantDiff, planFallback.Diff); diff != "" {
			t.Errorf("UnifiedDiff mismatch (-want +got):\n%s", diff)
		}

		planHybridOnly, err := a.Plan(context.Background(), adapter.Desired{
			Asset:        assets[0],
			Groups:       []string{"X25519MLKEM768"},
			KeepFallback: false,
		})
		if err != nil {
			t.Fatalf("Plan(KeepFallback=false): %v", err)
		}
		afterHybridOnly := planHybridOnly.Changes[0].After
		if !strings.Contains(afterHybridOnly, "[]tls.CurveID{tls.X25519MLKEM768}") {
			t.Errorf("unexpected KeepFallback=false output:\n%s", afterHybridOnly)
		}

		// Verify zero disk mutations occurred during Plan.
		diskNow, readErr := os.ReadFile(srcPath) //nolint:gosec // srcPath is inside t.TempDir()
		if readErr != nil {
			t.Fatalf("ReadFile: %v", readErr)
		}
		if string(diskNow) != origSrc {
			t.Fatalf("Plan mutated disk file:\nwant:\n%s\ngot:\n%s", origSrc, string(diskNow))
		}
	})

	t.Run("Go version compatibility matrix", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name         string
			goDirective  string
			groups       []string
			allowUnknown bool
			wantErr      bool
		}{
			{
				name:        "supported Go 1.27.4 for X25519MLKEM768",
				goDirective: "go 1.27.4\n",
				groups:      []string{"X25519MLKEM768"},
				wantErr:     false,
			},
			{
				name:         "unsupported Go 1.22.0 fails closed even with AllowUnknownVersions",
				goDirective:  "go 1.22.0\n",
				groups:       []string{"X25519MLKEM768"},
				allowUnknown: true,
				wantErr:      true,
			},
			{
				name:        "unsupported Go 1.24.0 for SecP256r1MLKEM768 fails closed",
				goDirective: "go 1.24.0\n",
				groups:      []string{"SecP256r1MLKEM768"},
				wantErr:     true,
			},
			{
				name:         "missing go directive fails closed when AllowUnknownVersions is false",
				goDirective:  "",
				groups:       []string{"X25519MLKEM768"},
				allowUnknown: false,
				wantErr:      true,
			},
			{
				name:         "missing go directive allowed when AllowUnknownVersions is true",
				goDirective:  "",
				groups:       []string{"X25519MLKEM768"},
				allowUnknown: true,
				wantErr:      false,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				dir := t.TempDir()
				writeTestFile(t, filepath.Join(dir, "go.mod"), "module example.com/compat\n\n"+tc.goDirective)
				writeTestFile(t, filepath.Join(dir, "cfg.go"), `package compatpkg

import "crypto/tls"

func cfg(c *tls.Config) {
	c.CurvePreferences = []tls.CurveID{tls.X25519}
}
`)

				a := prbot.New()
				assets, err := a.Discover(context.Background(), adapter.Scope{Paths: []string{dir}})
				if err != nil {
					t.Fatalf("Discover(): %v", err)
				}
				if len(assets) != 1 {
					t.Fatalf("len(assets) = %d, want 1", len(assets))
				}

				_, err = a.Plan(context.Background(), adapter.Desired{
					Asset:                assets[0],
					Groups:               tc.groups,
					KeepFallback:         true,
					AllowUnknownVersions: tc.allowUnknown,
				})
				if (err != nil) != tc.wantErr {
					t.Fatalf("Plan() error = %v, wantErr=%v", err, tc.wantErr)
				}
			})
		}
	})
}

func TestApplyAuthAndModes(t *testing.T) {
	t.Parallel()

	t.Run("ModeDirect enforces allowDirect and Approver and supports idempotent Apply + Rollback", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeTestFile(t, filepath.Join(dir, "go.mod"), "module example.com/direct\n\ngo 1.27.4\n")
		srcPath := filepath.Join(dir, "tls.go")
		origBytes := []byte(`package direct

import "crypto/tls"

func cfg() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
}
`)
		writeTestFile(t, srcPath, string(origBytes))

		noDirect := prbot.New(prbot.WithClock(fixedClock))
		assets, err := noDirect.Discover(context.Background(), adapter.Scope{Paths: []string{dir}})
		if err != nil {
			t.Fatalf("Discover(): %v", err)
		}
		plan, err := noDirect.Plan(context.Background(), adapter.Desired{
			Asset:        assets[0],
			Groups:       []string{"X25519MLKEM768"},
			KeepFallback: true,
			Mode:         adapter.ModeDirect,
			Approver:     "sec-lead@example.com",
		})
		if err != nil {
			t.Fatalf("Plan(): %v", err)
		}

		// Rejected when allowDirect is false.
		if _, err := noDirect.Apply(context.Background(), plan); err == nil {
			t.Fatal("expected ModeDirect Apply without allowDirect to fail")
		}

		// Rejected when Approver is empty.
		withDirect := prbot.New(prbot.WithAllowDirect(true), prbot.WithClock(fixedClock))
		noApproverPlan := plan
		noApproverPlan.Approver = "   "
		if _, err := withDirect.Apply(context.Background(), noApproverPlan); err == nil {
			t.Fatal("expected ModeDirect Apply without approver to fail")
		}

		// Succeeds with allowDirect + Approver.
		rcpt, err := withDirect.Apply(context.Background(), plan)
		if err != nil {
			t.Fatalf("Apply(ModeDirect): %v", err)
		}
		if !rcpt.Changed {
			t.Fatal("expected Changed=true on first Apply")
		}

		updatedBytes, err := os.ReadFile(srcPath) //nolint:gosec // srcPath is inside t.TempDir()
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if !strings.Contains(string(updatedBytes), "tls.X25519MLKEM768, tls.X25519") {
			t.Fatalf("expected updated CurvePreferences, got:\n%s", string(updatedBytes))
		}

		// Idempotent second Apply.
		rcpt2, err := withDirect.Apply(context.Background(), plan)
		if err != nil {
			t.Fatalf("second Apply(ModeDirect): %v", err)
		}
		if rcpt2.Changed {
			t.Fatal("expected Changed=false on second Apply")
		}

		// Rollback restores exact bytes.
		if err := withDirect.Rollback(context.Background(), rcpt); err != nil {
			t.Fatalf("Rollback(): %v", err)
		}
		restoredBytes, err := os.ReadFile(srcPath) //nolint:gosec // srcPath is inside t.TempDir()
		if err != nil {
			t.Fatalf("ReadFile after rollback: %v", err)
		}
		if !bytes.Equal(origBytes, restoredBytes) {
			t.Fatalf("Rollback did not restore exact bytes:\nwant:\n%s\ngot:\n%s", origBytes, restoredBytes)
		}
	})

	t.Run("ModePR on non-git repo emits patch and pr-bundle.json without mutating source", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		outDir := filepath.Join(t.TempDir(), "pr-out")
		writeTestFile(t, filepath.Join(dir, "go.mod"), "module example.com/nongit\n\ngo 1.27.4\n")
		srcPath := filepath.Join(dir, "tls.go")
		origSrc := `package nongit

import "crypto/tls"

func cfg() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
}
`
		writeTestFile(t, srcPath, origSrc)

		a := prbot.New(prbot.WithClock(fixedClock))
		assets, err := a.Discover(context.Background(), adapter.Scope{Paths: []string{dir}})
		if err != nil {
			t.Fatalf("Discover(): %v", err)
		}
		plan, err := a.Plan(context.Background(), adapter.Desired{
			Asset:        assets[0],
			Groups:       []string{"X25519MLKEM768"},
			KeepFallback: true,
			OutputDir:    outDir,
		})
		if err != nil {
			t.Fatalf("Plan(): %v", err)
		}

		rcpt, err := a.Apply(context.Background(), plan)
		if err != nil {
			t.Fatalf("Apply(ModePR non-git): %v", err)
		}
		if !rcpt.Changed {
			t.Fatal("expected Changed=true")
		}
		if len(rcpt.Artifacts) != 2 {
			t.Fatalf("Artifacts = %v, want 2 files (.patch and pr-bundle.json)", rcpt.Artifacts)
		}

		// Source file must remain untouched.
		curSrc := readTestFile(t, srcPath)
		if string(curSrc) != origSrc {
			t.Fatalf("non-git ModePR mutated source file:\n%s", string(curSrc))
		}

		// Verify pr-bundle.json contents.
		bundleBytes := readTestFile(t, filepath.Join(outDir, "pr-bundle.json"))
		var bundle map[string]any
		if err := json.Unmarshal(bundleBytes, &bundle); err != nil {
			t.Fatalf("unmarshal pr-bundle.json: %v", err)
		}
		if bundle["branch"] != prbot.DefaultBranchName {
			t.Errorf("bundle[branch] = %v, want %s", bundle["branch"], prbot.DefaultBranchName)
		}

		// Idempotent second Apply.
		rcpt2, err := a.Apply(context.Background(), plan)
		if err != nil {
			t.Fatalf("second Apply(): %v", err)
		}
		if rcpt2.Changed {
			t.Fatal("expected Changed=false on second Apply")
		}

		// Rollback removes artifacts.
		if err := a.Rollback(context.Background(), rcpt); err != nil {
			t.Fatalf("Rollback(): %v", err)
		}
		for _, art := range rcpt.Artifacts {
			if _, statErr := os.Stat(art); !os.IsNotExist(statErr) {
				t.Errorf("expected artifact %q to be removed after Rollback, err=%v", art, statErr)
			}
		}
	})
}

func TestV05GateEndToEndGitRepo(t *testing.T) {
	t.Parallel()

	repoDir := t.TempDir()
	outDir := filepath.Join(t.TempDir(), "pr-artifacts")

	// Copy realistic Go module fixture into temporary git repo.
	fixtureRepo := filepath.Join("..", "..", "..", "testdata", "adapters", "prbot", "sample_repo")
	copyDir(t, fixtureRepo, repoDir)

	cbomSrc := filepath.Join("..", "..", "..", "testdata", "adapters", "prbot", "cbom.json")
	cbomPath := filepath.Join(t.TempDir(), "cbom.json")
	cbomBytes := readTestFile(t, cbomSrc)
	writeTestFile(t, cbomPath, string(cbomBytes))

	runCmd(t, repoDir, "git", "init", "-b", "main")
	runCmd(t, repoDir, "git", "config", "user.name", "Test Author")
	runCmd(t, repoDir, "git", "config", "user.email", "test@example.com")
	runCmd(t, repoDir, "git", "add", ".")
	runCmd(t, repoDir, "git", "commit", "-m", "chore: initial payments tls service")

	origCommit := strings.TrimSpace(runCmd(t, repoDir, "git", "rev-parse", "HEAD"))
	tlsFile := filepath.Join(repoDir, "server", "tls.go")
	origTLSBytes := readTestFile(t, tlsFile)

	// Verify baseline target repo tests pass before remediation.
	runCmd(t, repoDir, "go", "vet", "./...")
	runCmd(t, repoDir, "go", "test", "-race", "./...")

	a := prbot.New(prbot.WithClock(fixedClock))

	// 1. Discover from CBOM + target repository.
	assets, err := a.Discover(context.Background(), adapter.Scope{
		Metadata: map[string]string{
			"repoDir":  repoDir,
			"cbomPath": cbomPath,
		},
	})
	if err != nil {
		t.Fatalf("Discover(): %v", err)
	}
	if len(assets) != 1 {
		t.Fatalf("len(assets) = %d, want 1", len(assets))
	}
	asset := assets[0]
	if asset.Component != "go" || asset.ComponentVersion != "1.27.4" {
		t.Fatalf("unexpected asset Go version: %s %s", asset.Component, asset.ComponentVersion)
	}

	// 2. Plan (must make zero disk or git writes).
	plan, err := a.Plan(context.Background(), adapter.Desired{
		Asset:        asset,
		Groups:       []string{"X25519MLKEM768"},
		KeepFallback: true,
		OutputDir:    outDir,
	})
	if err != nil {
		t.Fatalf("Plan(): %v", err)
	}
	if plan.Mode != adapter.ModePR {
		t.Fatalf("Plan.Mode = %q, want %q", plan.Mode, adapter.ModePR)
	}
	if len(plan.Changes) != 1 || plan.Diff == "" {
		t.Fatalf("expected 1 Change and non-empty Diff, got %d", len(plan.Changes))
	}

	curBytesAfterPlan := readTestFile(t, tlsFile)
	if !bytes.Equal(origTLSBytes, curBytesAfterPlan) {
		t.Fatal("Plan modified server/tls.go on disk")
	}
	if status := strings.TrimSpace(runCmd(t, repoDir, "git", "status", "--porcelain")); status != "" {
		t.Fatalf("Plan left dirty git status: %q", status)
	}

	// 3. Apply in ModePR.
	rcpt, err := a.Apply(context.Background(), plan)
	if err != nil {
		t.Fatalf("Apply(ModePR): %v", err)
	}
	if !rcpt.Changed {
		t.Fatal("expected Changed=true on Apply")
	}

	curBranch := strings.TrimSpace(runCmd(t, repoDir, "git", "rev-parse", "--abbrev-ref", "HEAD"))
	if curBranch != prbot.DefaultBranchName {
		t.Fatalf("current git branch = %q, want %q", curBranch, prbot.DefaultBranchName)
	}
	if status := strings.TrimSpace(runCmd(t, repoDir, "git", "status", "--porcelain")); status != "" {
		t.Fatalf("expected clean git status on PR branch, got: %q", status)
	}

	// Verify CurvePreferences now leads with tls.X25519MLKEM768.
	updatedTLSBytes := readTestFile(t, tlsFile)
	if !strings.Contains(string(updatedTLSBytes), "[]tls.CurveID{tls.X25519MLKEM768, tls.X25519}") {
		t.Fatalf("expected CurvePreferences to lead with tls.X25519MLKEM768, got:\n%s", string(updatedTLSBytes))
	}

	// 4. Run target repo CI checks (go vet & go test) on the PR branch.
	runCmd(t, repoDir, "go", "vet", "./...")
	runCmd(t, repoDir, "go", "test", "-race", "./...")

	// Verify PR bundle and patch artifacts were written cleanly without banned wording.
	for _, art := range rcpt.Artifacts {
		artBytes := readTestFile(t, art)
		lower := strings.ToLower(string(artBytes))
		for _, banned := range []string{"quantum-safe", "secure", "protected"} {
			if strings.Contains(lower, banned) {
				t.Errorf("artifact %q contains banned word %q", art, banned)
			}
		}
	}

	// Verify Apply is idempotent.
	prCommit := strings.TrimSpace(runCmd(t, repoDir, "git", "rev-parse", "HEAD"))
	rcptAgain, err := a.Apply(context.Background(), plan)
	if err != nil {
		t.Fatalf("second Apply(ModePR): %v", err)
	}
	if rcptAgain.Changed {
		t.Fatal("expected Changed=false on second Apply")
	}
	if gotCommit := strings.TrimSpace(runCmd(t, repoDir, "git", "rev-parse", "HEAD")); gotCommit != prCommit {
		t.Fatalf("idempotent Apply changed HEAD from %s to %s", prCommit, gotCommit)
	}

	// 5. Rollback and verify byte-for-byte restoration and PR branch cleanup.
	if err := a.Rollback(context.Background(), rcpt); err != nil {
		t.Fatalf("Rollback(): %v", err)
	}

	restoredTLSBytes := readTestFile(t, tlsFile)
	if !bytes.Equal(origTLSBytes, restoredTLSBytes) {
		t.Fatalf("Rollback did not restore server/tls.go byte-for-byte:\nwant:\n%s\ngot:\n%s", origTLSBytes, restoredTLSBytes)
	}

	restoredBranch := strings.TrimSpace(runCmd(t, repoDir, "git", "rev-parse", "--abbrev-ref", "HEAD"))
	if restoredBranch != "main" {
		t.Fatalf("after Rollback branch = %q, want main", restoredBranch)
	}
	restoredCommit := strings.TrimSpace(runCmd(t, repoDir, "git", "rev-parse", "HEAD"))
	if restoredCommit != origCommit {
		t.Fatalf("after Rollback HEAD = %q, want %q", restoredCommit, origCommit)
	}
	if branches := strings.TrimSpace(runCmd(t, repoDir, "git", "branch", "--list", prbot.DefaultBranchName)); branches != "" {
		t.Fatalf("expected PR branch %q to be deleted, found: %q", prbot.DefaultBranchName, branches)
	}
	if status := strings.TrimSpace(runCmd(t, repoDir, "git", "status", "--porcelain")); status != "" {
		t.Fatalf("expected clean git status after Rollback, got: %q", status)
	}
	for _, art := range rcpt.Artifacts {
		if _, statErr := os.Stat(art); !os.IsNotExist(statErr) {
			t.Errorf("expected artifact %q removed after Rollback, err=%v", art, statErr)
		}
	}
}

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // test helper reading temp/fixture files
	if err != nil {
		t.Fatalf("read %q: %v", path, err)
	}
	return data
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir %q: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil { //nolint:gosec // test helper writing temp files
		t.Fatalf("write %q: %v", path, err)
	}
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		data, err := os.ReadFile(path) //nolint:gosec // test helper copying fixture files
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600) //nolint:gosec // test helper copying fixture files into t.TempDir()
	})
	if err != nil {
		t.Fatalf("copyDir(%q -> %q): %v", src, dst, err)
	}
}

func runCmd(t *testing.T, dir, bin string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), bin, args...) //nolint:gosec // test helper executing go/git in temp repo
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+os.Getenv("HOME")+"/.local/go/bin:"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s in %s failed: %v\n%s", bin, strings.Join(args, " "), dir, err, string(out))
	}
	return string(out)
}
