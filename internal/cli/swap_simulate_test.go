// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/omarharoun/cagility/internal/cli"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/report"
	"github.com/omarharoun/cagility/internal/selftest"
	"github.com/omarharoun/cagility/internal/swap"
	"github.com/omarharoun/cagility/internal/testutil"
)

func TestSwapSimulateSelfTestFailClosed(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	targetsPath := writeTestFile(t, tmpDir, "targets.yaml", "- host: 127.0.0.1\n  port: 443\n")
	outDir := filepath.Join(tmpDir, "out")

	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(
		context.Background(),
		[]string{"swap-simulate", "--retire", "X25519", "--targets", targetsPath, "--out", outDir},
		&stdout,
		&stderr,
		cli.WithSelfTestOptions(selftest.WithCurveIDHook(func(tls.CurveID) tls.CurveID {
			return 0
		})),
	)

	if code != cli.ExitError {
		t.Fatalf("expected exit code %d, got %d (stdout: %s, stderr: %s)", cli.ExitError, code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "self-test") {
		t.Fatalf("expected stderr to mention self-test failure, got %q", stderr.String())
	}
	if _, err := os.Stat(outDir); !os.IsNotExist(err) {
		t.Fatalf("expected output directory %s not to be created on self-test failure", outDir)
	}
}

func TestSwapSimulateSkipSelfTestAndGoCompatWarning(t *testing.T) {
	t.Parallel()

	cert, err := testutil.GenerateSelfSignedCert(testutil.CertConfig{KeyType: testutil.CertKeyECDSAP256})
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert.Certificate},
	})
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	tmpDir := t.TempDir()
	targetsPath := writeTestFile(t, tmpDir, "targets.yaml", fmt.Sprintf(
		"- host: %s\n  port: %d\n  sni: localhost\n",
		srv.Host(), srv.Port(),
	))

	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(
		context.Background(),
		[]string{"swap-simulate", "--retire", "X25519", "--targets", targetsPath, "--skip-selftest"},
		&stdout,
		&stderr,
		cli.WithSelfTestOptions(selftest.WithCurveIDHook(func(tls.CurveID) tls.CurveID { return 0 })),
		cli.WithGoVersion("go1.23.0"),
		cli.WithClock(fixedClock()),
	)

	if code != cli.ExitPass {
		t.Fatalf("expected exit code %d, got %d (stderr: %s)", cli.ExitPass, code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "warning:") || !strings.Contains(stderr.String(), "--skip-selftest") {
		t.Fatalf("expected stderr warning about --skip-selftest, got %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "X25519MLKEM768") {
		t.Fatalf("expected Go runtime compat warning on stderr, got %q", stderr.String())
	}
	if !strings.Contains(stdout.String(), swap.FixedHybridWording) {
		t.Fatalf("stdout missing fixed wording %q", swap.FixedHybridWording)
	}
	assertNoBannedWording(t, "swap-simulate stdout", stdout.String())
}

func TestSwapSimulateRedactHostnames(t *testing.T) {
	t.Parallel()

	cert, err := testutil.GenerateSelfSignedCert(testutil.CertConfig{KeyType: testutil.CertKeyECDSAP256})
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	hybridSrv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert.Certificate},
	})
	if err != nil {
		t.Fatalf("start hybrid server: %v", err)
	}
	t.Cleanup(func() { _ = hybridSrv.Close() })

	x25519Srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert.Certificate},
	})
	if err != nil {
		t.Fatalf("start x25519 server: %v", err)
	}
	t.Cleanup(func() { _ = x25519Srv.Close() })

	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		if strings.HasPrefix(addr, "secret-hybrid.internal:") {
			return d.DialContext(ctx, network, hybridSrv.Addr())
		}
		if strings.HasPrefix(addr, "secret-legacy.internal:") {
			return d.DialContext(ctx, network, x25519Srv.Addr())
		}
		return nil, fmt.Errorf("unexpected dial to %s", addr)
	}

	tmpDir := t.TempDir()
	targetsPath := writeTestFile(t, tmpDir, "targets.yaml", fmt.Sprintf(
		"- host: secret-hybrid.internal\n  port: %d\n  sni: secret-hybrid-sni.internal\n  namespace: payments\n  service: secret-pay-api\n"+
			"- host: secret-legacy.internal\n  port: %d\n  sni: secret-legacy-sni.internal\n  namespace: payments\n  service: secret-legacy-gw\n",
		hybridSrv.Port(), x25519Srv.Port(),
	))
	outDir := filepath.Join(tmpDir, "out")
	salt := []byte("swap-simulate-deterministic-salt")

	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(
		context.Background(),
		[]string{"swap-simulate", "--retire", "X25519", "--targets", targetsPath, "--out", outDir, "--redact-hostnames"},
		&stdout,
		&stderr,
		cli.WithClock(fixedClock()),
		cli.WithRedactSalt(salt),
		cli.WithProbeOptions(probe.WithDialer(dialer)),
	)
	if code != cli.ExitPass {
		t.Fatalf("swap-simulate --redact-hostnames failed (%d): %s", code, stderr.String())
	}

	simBytes := readTestOutput(t, outDir, "swap-simulation.json")
	var simReport swap.Report
	if err := json.Unmarshal(simBytes, &simReport); err != nil {
		t.Fatalf("unmarshal swap-simulation.json: %v", err)
	}
	if simReport.Summary.Total != 2 || simReport.Summary.WillSucceed != 1 || simReport.Summary.WillFail != 1 {
		t.Fatalf("unexpected swap summary: %+v", simReport.Summary)
	}

	redactor, err := report.NewRedactor(salt)
	if err != nil {
		t.Fatalf("new redactor: %v", err)
	}
	wantHybridHost := redactor.Pseudonym("secret-hybrid.internal")
	wantHybridSvc := redactor.Pseudonym("secret-pay-api")
	wantLegacySvc := redactor.Pseudonym("secret-legacy-gw")

	for label, content := range map[string]string{
		"stdout":               stdout.String(),
		"swap-simulation.json": string(simBytes),
	} {
		for _, secret := range []string{
			"secret-hybrid.internal",
			"secret-hybrid-sni.internal",
			"secret-pay-api",
			"secret-legacy.internal",
			"secret-legacy-sni.internal",
			"secret-legacy-gw",
		} {
			if strings.Contains(content, secret) {
				t.Errorf("%s leaked unredacted value %q", label, secret)
			}
		}
		assertNoBannedWording(t, label, content)
	}

	if !strings.Contains(string(simBytes), wantHybridHost) {
		t.Errorf("swap-simulation.json missing expected host pseudonym %q", wantHybridHost)
	}
	if !strings.Contains(string(simBytes), wantHybridSvc) || !strings.Contains(string(simBytes), wantLegacySvc) {
		t.Errorf("swap-simulation.json missing expected service pseudonyms %q / %q", wantHybridSvc, wantLegacySvc)
	}
	if !strings.Contains(stdout.String(), wantHybridSvc) || !strings.Contains(stdout.String(), wantLegacySvc) {
		t.Errorf("stdout missing expected service pseudonyms %q / %q", wantHybridSvc, wantLegacySvc)
	}
}
