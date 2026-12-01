// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bufio"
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
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	kubefake "k8s.io/client-go/kubernetes/fake"

	"github.com/omarharoun/cagility/internal/cbom"
	"github.com/omarharoun/cagility/internal/cli"
	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/report"
	"github.com/omarharoun/cagility/internal/selftest"
	"github.com/omarharoun/cagility/internal/testutil"
)

func schemaDirPath() string {
	return filepath.Join("..", "cbom", "testdata", "schemas")
}

func writeTestFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func readTestOutput(t *testing.T, outDir, name string) []byte {
	t.Helper()
	// #nosec G304 -- outDir is t.TempDir() and name is a fixed test output filename.
	data, err := os.ReadFile(filepath.Join(outDir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return data
}

func fixedClock() func() time.Time {
	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	return func() time.Time { return ts }
}

func TestVerifyAcceptance5SelfTestZeroCurveID(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	targetsPath := writeTestFile(t, tmpDir, "targets.yaml", "- host: 127.0.0.1\n  port: 443\n")
	outDir := filepath.Join(tmpDir, "out")

	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(
		context.Background(),
		[]string{"verify", "--targets", targetsPath, "--out", outDir},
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

func TestVerifyAcceptance7Scale100Targets(t *testing.T) {
	t.Parallel()

	cert, err := testutil.GenerateSelfSignedCert(testutil.CertConfig{
		KeyType: testutil.CertKeyECDSAP256,
	})
	if err != nil {
		t.Fatalf("generate shared cert: %v", err)
	}

	const totalTargets = 100
	var targetsYAML strings.Builder
	for i := range totalTargets {
		curves := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
		if i%2 == 1 {
			curves = []tls.CurveID{tls.X25519}
		}
		srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
			CurvePreferences: curves,
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			Certificates:     []tls.Certificate{cert.Certificate},
		})
		if err != nil {
			t.Fatalf("start server %d: %v", i, err)
		}
		t.Cleanup(func() {
			_ = srv.Close()
		})

		fmt.Fprintf(&targetsYAML,
			"- host: %s\n  port: %d\n  sni: localhost\n  namespace: scale\n  service: svc-%03d\n",
			srv.Host(), srv.Port(), i,
		)
	}

	tmpDir := t.TempDir()
	targetsPath := writeTestFile(t, tmpDir, "targets.yaml", targetsYAML.String())
	outDir := filepath.Join(tmpDir, "out")

	start := time.Now()
	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(
		context.Background(),
		[]string{
			"verify",
			"--targets", targetsPath,
			"--out", outDir,
			"--concurrency", "10",
			"--timeout", "5s",
		},
		&stdout,
		&stderr,
		cli.WithClock(fixedClock()),
	)
	elapsed := time.Since(start)

	if code != cli.ExitPass {
		t.Fatalf("expected exit code %d, got %d (stderr: %s)", cli.ExitPass, code, stderr.String())
	}
	if elapsed >= 2*time.Minute {
		t.Fatalf("scale run took %s, expected under 2m", elapsed)
	}
	if !strings.Contains(stdout.String(), report.FixedHybridWording) {
		t.Fatalf("stdout missing fixed wording %q", report.FixedHybridWording)
	}

	obsBytes := readTestOutput(t, outDir, "observations.jsonl")
	lineCount := 0
	scanner := bufio.NewScanner(bytes.NewReader(obsBytes))
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) != "" {
			lineCount++
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan observations.jsonl: %v", err)
	}
	const wantObservations = totalTargets * 3
	if lineCount != wantObservations {
		t.Fatalf("expected %d observations, got %d", wantObservations, lineCount)
	}

	cbomBytes := readTestOutput(t, outDir, "cbom.json")
	if err := cbom.ValidateJSONDir(cbomBytes, schemaDirPath()); err != nil {
		t.Fatalf("cbom.json schema validation failed: %v", err)
	}
}

func TestVerifyExitCodes(t *testing.T) {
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

	classicalSrv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert.Certificate},
	})
	if err != nil {
		t.Fatalf("start classical server: %v", err)
	}
	t.Cleanup(func() { _ = classicalSrv.Close() })

	nonTLSSrv, err := testutil.StartNonTLSServer("220 mock SMTP\r\n")
	if err != nil {
		t.Fatalf("start non-TLS server: %v", err)
	}
	t.Cleanup(func() { _ = nonTLSSrv.Close() })

	policyYAML := `apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: require-hybrid
spec:
  selector:
    namespaces: [payments]
  rules:
    - id: kex-hybrid-required
      require:
        keyExchange: hybrid
      severity: high
`

	tmpDir := t.TempDir()
	policyPath := writeTestFile(t, tmpDir, "policy.yaml", policyYAML)
	hybridTargets := writeTestFile(t, tmpDir, "hybrid.yaml", fmt.Sprintf(
		"- host: %s\n  port: %d\n  sni: localhost\n  namespace: payments\n  service: pay-api\n",
		hybridSrv.Host(), hybridSrv.Port(),
	))
	classicalTargets := writeTestFile(t, tmpDir, "classical.yaml", fmt.Sprintf(
		"- host: %s\n  port: %d\n  sni: localhost\n  namespace: payments\n  service: legacy-api\n",
		classicalSrv.Host(), classicalSrv.Port(),
	))
	unknownTargets := writeTestFile(t, tmpDir, "unknown.yaml", fmt.Sprintf(
		"- host: %s\n  port: %d\n  sni: localhost\n  namespace: payments\n  service: smtp-gw\n",
		nonTLSSrv.Host(), nonTLSSrv.Port(),
	))

	tests := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{
			name:     "exit 0 when policy passes",
			args:     []string{"verify", "--targets", hybridTargets, "--policy", policyPath, "--out", filepath.Join(tmpDir, "out-pass")},
			wantCode: cli.ExitPass,
		},
		{
			name:     "exit 1 when policy fails",
			args:     []string{"verify", "--targets", classicalTargets, "--policy", policyPath, "--out", filepath.Join(tmpDir, "out-fail")},
			wantCode: cli.ExitFail,
		},
		{
			name:     "exit 0 on unknown without strict",
			args:     []string{"verify", "--targets", unknownTargets, "--policy", policyPath},
			wantCode: cli.ExitPass,
		},
		{
			name:     "exit 2 on unknown with strict and policy",
			args:     []string{"verify", "--targets", unknownTargets, "--policy", policyPath, "--strict"},
			wantCode: cli.ExitUnknown,
		},
		{
			name:     "exit 2 on unknown with strict without policy",
			args:     []string{"verify", "--targets", unknownTargets, "--strict"},
			wantCode: cli.ExitUnknown,
		},
		{
			name:     "exit 3 when neither targets nor kube-context is given",
			args:     []string{"verify"},
			wantCode: cli.ExitError,
		},
		{
			name:     "exit 3 when both targets and kube-context are given",
			args:     []string{"verify", "--targets", hybridTargets, "--kube-context", "prod"},
			wantCode: cli.ExitError,
		},
		{
			name:     "exit 3 on invalid concurrency",
			args:     []string{"verify", "--targets", hybridTargets, "--concurrency", "0"},
			wantCode: cli.ExitError,
		},
		{
			name:     "exit 3 on invalid timeout",
			args:     []string{"verify", "--targets", hybridTargets, "--timeout", "0s"},
			wantCode: cli.ExitError,
		},
		{
			name:     "exit 3 on missing targets file",
			args:     []string{"verify", "--targets", filepath.Join(tmpDir, "missing.yaml")},
			wantCode: cli.ExitError,
		},
		{
			name:     "exit 3 on missing policy file",
			args:     []string{"verify", "--targets", hybridTargets, "--policy", filepath.Join(tmpDir, "missing-policy.yaml")},
			wantCode: cli.ExitError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := cli.ExecuteContext(
				context.Background(),
				tc.args,
				&stdout,
				&stderr,
				cli.WithClock(fixedClock()),
			)
			if code != tc.wantCode {
				t.Fatalf("got exit code %d, want %d (stdout: %s, stderr: %s)", code, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantCode == cli.ExitPass || tc.wantCode == cli.ExitFail || tc.wantCode == cli.ExitUnknown {
				if !strings.Contains(stdout.String(), report.FixedHybridWording) {
					t.Errorf("stdout missing fixed wording %q: %s", report.FixedHybridWording, stdout.String())
				}
			}
		})
	}
}

func TestVerifyRedactHostnamesConsistency(t *testing.T) {
	t.Parallel()

	cert, err := testutil.GenerateSelfSignedCert(testutil.CertConfig{KeyType: testutil.CertKeyECDSAP256})
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert.Certificate},
	})
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Dial via 127.0.0.1 while keeping secret hostname/SNI/service in target metadata.
	dialer := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Addr())
	}

	tmpDir := t.TempDir()
	targetsPath := writeTestFile(t, tmpDir, "targets.yaml", fmt.Sprintf(
		"- host: secret-host.payments.internal\n  port: %d\n  sni: secret-sni.payments.example\n  namespace: payments\n  service: secret-billing\n",
		srv.Port(),
	))
	policyPath := writeTestFile(t, tmpDir, "policy.yaml", `apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: require-hybrid
spec:
  selector:
    namespaces: [payments]
  rules:
    - id: kex-hybrid-required
      require:
        keyExchange: hybrid
      severity: high
`)
	outDir := filepath.Join(tmpDir, "out")
	salt := []byte("deterministic-test-salt-32-bytes")

	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(
		context.Background(),
		[]string{
			"verify",
			"--targets", targetsPath,
			"--policy", policyPath,
			"--out", outDir,
			"--redact-hostnames",
		},
		&stdout,
		&stderr,
		cli.WithClock(fixedClock()),
		cli.WithRedactSalt(salt),
		cli.WithProbeOptions(probe.WithDialer(dialer)),
	)
	if code != cli.ExitPass {
		t.Fatalf("expected exit code %d, got %d (stderr: %s)", cli.ExitPass, code, stderr.String())
	}

	obsRaw := readTestOutput(t, outDir, "observations.jsonl")
	findingsRaw := readTestOutput(t, outDir, "findings.json")
	cbomRaw := readTestOutput(t, outDir, "cbom.json")

	if err := cbom.ValidateJSONDir(cbomRaw, schemaDirPath()); err != nil {
		t.Fatalf("redacted cbom.json schema validation failed: %v", err)
	}

	redactor, err := report.NewRedactor(salt)
	if err != nil {
		t.Fatalf("new redactor: %v", err)
	}
	wantHostPseudonym := redactor.Pseudonym("secret-host.payments.internal")
	wantServicePseudonym := redactor.Pseudonym("secret-billing")

	for label, content := range map[string]string{
		"stdout":             stdout.String(),
		"observations.jsonl": string(obsRaw),
		"findings.json":      string(findingsRaw),
		"cbom.json":          string(cbomRaw),
	} {
		for _, secret := range []string{"secret-host.payments.internal", "secret-sni.payments.example", "secret-billing"} {
			if strings.Contains(content, secret) {
				t.Errorf("%s leaked unredacted value %q", label, secret)
			}
		}
	}

	// Verify consistent pseudonyms across observations, CBOM, and stdout.
	if !strings.Contains(string(obsRaw), wantHostPseudonym) {
		t.Errorf("observations.jsonl missing expected host pseudonym %q", wantHostPseudonym)
	}
	if !strings.Contains(string(obsRaw), wantServicePseudonym) {
		t.Errorf("observations.jsonl missing expected service pseudonym %q", wantServicePseudonym)
	}
	if !strings.Contains(string(cbomRaw), wantServicePseudonym) {
		t.Errorf("cbom.json missing expected service pseudonym %q", wantServicePseudonym)
	}
	if !strings.Contains(stdout.String(), wantServicePseudonym) {
		t.Errorf("stdout missing expected service pseudonym %q", stdout.String())
	}

	var parsedFindings []model.Finding
	if err := json.Unmarshal(findingsRaw, &parsedFindings); err != nil {
		t.Fatalf("unmarshal findings.json: %v", err)
	}
	if len(parsedFindings) != 1 || parsedFindings[0].Status != model.StatusPass {
		t.Fatalf("unexpected findings: %+v", parsedFindings)
	}
}

func TestVerifySkipSelfTestWarning(t *testing.T) {
	t.Parallel()

	cert, err := testutil.GenerateSelfSignedCert(testutil.CertConfig{KeyType: testutil.CertKeyECDSAP256})
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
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
		[]string{"verify", "--targets", targetsPath, "--skip-selftest"},
		&stdout,
		&stderr,
		// Stub zero CurveID on self-test to prove --skip-selftest bypassed it.
		cli.WithSelfTestOptions(selftest.WithCurveIDHook(func(tls.CurveID) tls.CurveID { return 0 })),
		cli.WithClock(fixedClock()),
	)

	if code != cli.ExitPass {
		t.Fatalf("expected exit code %d, got %d (stderr: %s)", cli.ExitPass, code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "warning:") || !strings.Contains(stderr.String(), "--skip-selftest") {
		t.Fatalf("expected stderr warning about --skip-selftest, got %q", stderr.String())
	}
}

func TestVerifyNamespaceFilterAndCrossModeFlags(t *testing.T) {
	t.Parallel()

	cert, err := testutil.GenerateSelfSignedCert(testutil.CertConfig{KeyType: testutil.CertKeyECDSAP256})
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	classicalSrv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert.Certificate},
	})
	if err != nil {
		t.Fatalf("start classical server: %v", err)
	}
	t.Cleanup(func() { _ = classicalSrv.Close() })

	proxy, err := testutil.StartSizeDroppingProxy(testutil.SizeDroppingProxyConfig{
		UpstreamAddr:        classicalSrv.Addr(),
		MaxFirstRecordBytes: 600,
	})
	if err != nil {
		t.Fatalf("start size-dropping proxy: %v", err)
	}
	t.Cleanup(func() { _ = proxy.Close() })

	tmpDir := t.TempDir()
	targetsPath := writeTestFile(t, tmpDir, "targets.yaml", fmt.Sprintf(
		"- host: %s\n  port: %d\n  sni: localhost\n  namespace: payments\n  service: middlebox\n"+
			"- host: 127.0.0.1\n  port: 1\n  namespace: ignored\n  service: excluded\n",
		proxy.Host(), proxy.Port(),
	))
	outDir := filepath.Join(tmpDir, "out")

	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(
		context.Background(),
		[]string{"verify", "--targets", targetsPath, "--namespaces", "payments", "--out", outDir},
		&stdout,
		&stderr,
		cli.WithClock(fixedClock()),
	)
	if code != cli.ExitPass {
		t.Fatalf("expected exit code %d, got %d (stderr: %s)", cli.ExitPass, code, stderr.String())
	}

	obsRaw := readTestOutput(t, outDir, "observations.jsonl")
	if strings.Contains(string(obsRaw), "excluded") {
		t.Fatalf("namespace filter did not exclude non-matching target")
	}

	var foundSizeFlag bool
	scanner := bufio.NewScanner(bytes.NewReader(obsRaw))
	for scanner.Scan() {
		var obs model.Observation
		if err := json.Unmarshal(scanner.Bytes(), &obs); err != nil {
			t.Fatalf("unmarshal observation: %v", err)
		}
		if obs.ProbeMode == model.ProbeModePQOffered {
			for _, f := range obs.Flags {
				if f == model.FlagPossibleClientHelloSizeIssue {
					foundSizeFlag = true
				}
			}
		}
	}
	if !foundSizeFlag {
		t.Fatalf("expected %q flag on pq-offered observation, got:\n%s", model.FlagPossibleClientHelloSizeIssue, string(obsRaw))
	}
}

func TestVerifyKubeContextEndToEnd(t *testing.T) {
	t.Parallel()

	cert, err := testutil.GenerateSelfSignedCert(testutil.CertConfig{KeyType: testutil.CertKeyECDSAP256})
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert.Certificate},
	})
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	//nolint:gosec // port fits int32 in test fixture
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "checkout",
			Namespace: "payments",
			Labels:    map[string]string{"tier": "1"},
		},
		Spec: corev1.ServiceSpec{
			Ports: []corev1.ServicePort{
				{Name: "https", Port: int32(srv.Port())},
			},
		},
	}

	kubeClient := kubefake.NewClientset(svc)
	scheme := runtime.NewScheme()
	dynClient := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}:      "GatewayList",
		{Group: "gateway.networking.k8s.io", Version: "v1beta1", Resource: "gateways"}: "GatewayList",
		{Group: "networking.istio.io", Version: "v1", Resource: "gateways"}:            "GatewayList",
		{Group: "networking.istio.io", Version: "v1beta1", Resource: "gateways"}:       "GatewayList",
		{Group: "networking.istio.io", Version: "v1alpha3", Resource: "gateways"}:      "GatewayList",
	})

	dialer := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Addr())
	}

	tmpDir := t.TempDir()
	outDir := filepath.Join(tmpDir, "out")
	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(
		context.Background(),
		[]string{"verify", "--kube-context", "fake-prod", "--namespaces", "payments", "--out", outDir},
		&stdout,
		&stderr,
		cli.WithClock(fixedClock()),
		cli.WithKubeClientLoader(func(kubeCtx string) (kubernetes.Interface, dynamic.Interface, error) {
			if kubeCtx != "fake-prod" {
				return nil, nil, fmt.Errorf("unexpected kube-context %q", kubeCtx)
			}
			return kubeClient, dynClient, nil
		}),
		cli.WithProbeOptions(probe.WithDialer(dialer)),
	)

	if code != cli.ExitPass {
		t.Fatalf("expected exit code %d, got %d (stderr: %s)", cli.ExitPass, code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "checkout.payments.svc") {
		t.Fatalf("stdout missing discovered service target: %s", stdout.String())
	}
	cbomRaw := readTestOutput(t, outDir, "cbom.json")
	if err := cbom.ValidateJSONDir(cbomRaw, schemaDirPath()); err != nil {
		t.Fatalf("cbom.json schema validation failed: %v", err)
	}
}

func TestVerifyGoRuntimeCompatWarning(t *testing.T) {
	t.Parallel()

	cert, err := testutil.GenerateSelfSignedCert(testutil.CertConfig{KeyType: testutil.CertKeyECDSAP256})
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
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
		[]string{"verify", "--targets", targetsPath},
		&stdout,
		&stderr,
		cli.WithClock(fixedClock()),
		cli.WithGoVersion("go1.23.0"),
	)
	if code != cli.ExitPass {
		t.Fatalf("expected exit code %d, got %d (stderr: %s)", cli.ExitPass, code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "warning:") || !strings.Contains(stderr.String(), "X25519MLKEM768") {
		t.Fatalf("expected non-fatal Go runtime compat warning on stderr, got %q", stderr.String())
	}
}
