// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	kubefake "k8s.io/client-go/kubernetes/fake"

	"github.com/omarharoun/cagility/internal/cli"
	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/policy"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/report"
	"github.com/omarharoun/cagility/internal/testutil"
)

func assertCLIOutputNoForbiddenWording(t *testing.T, label, s string) {
	t.Helper()
	lower := strings.ToLower(s)
	for _, forbidden := range []string{"quantum-safe", "secure", "protected"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("%s contains forbidden wording %q:\n%s", label, forbidden, s)
		}
	}
}

func TestVerifyPositionalTargets(t *testing.T) {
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

	var dialedCount atomic.Int64
	dialer := func(ctx context.Context, network, _ string) (net.Conn, error) {
		dialedCount.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Addr())
	}

	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(
		context.Background(),
		[]string{"verify", "example.com", "api.example.com:8443", "--format", "json"},
		&stdout,
		&stderr,
		cli.WithClock(fixedClock()),
		cli.WithProbeOptions(probe.WithDialer(dialer)),
	)
	if code != cli.ExitPass {
		t.Fatalf("expected exit code %d, got %d (stderr: %s)", cli.ExitPass, code, stderr.String())
	}

	assertCLIOutputNoForbiddenWording(t, "positional json stdout", stdout.String())

	var payload struct {
		Note         string              `json:"note"`
		Observations []model.Observation `json:"observations"`
		Findings     []model.Finding     `json:"findings"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal json stdout: %v\n%s", err, stdout.String())
	}
	if payload.Note != report.FixedHybridWording {
		t.Errorf("json note = %q, want %q", payload.Note, report.FixedHybridWording)
	}
	if len(payload.Observations) != 6 {
		t.Fatalf("len(observations) = %d, want 6", len(payload.Observations))
	}

	seenTargets := make(map[string]model.Target)
	for _, o := range payload.Observations {
		seenTargets[o.Target.Address()] = o.Target
	}
	t1, ok1 := seenTargets["example.com:443"]
	t2, ok2 := seenTargets["api.example.com:8443"]
	if !ok1 || !ok2 {
		t.Fatalf("missing expected positional targets in observations: %+v", seenTargets)
	}
	if t1.SNI != "example.com" || t2.SNI != "api.example.com" {
		t.Errorf("unexpected SNI values: %+v, %+v", t1, t2)
	}
	if dialedCount.Load() == 0 {
		t.Errorf("expected custom dialer to be called")
	}
}

func TestVerifyStdinTargetsPlainAndYAML(t *testing.T) {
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

	dialer := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Addr())
	}

	t.Run("plain lines via stdin", func(t *testing.T) {
		t.Parallel()
		stdin := strings.NewReader("# endpoints\n\nedge.example.com\napi.example.com:8443\n")
		var stdout, stderr bytes.Buffer
		code := cli.ExecuteContext(
			context.Background(),
			[]string{"verify", "--targets", "-"},
			&stdout,
			&stderr,
			cli.WithStdin(stdin),
			cli.WithClock(fixedClock()),
			cli.WithProbeOptions(probe.WithDialer(dialer)),
		)
		if code != cli.ExitPass {
			t.Fatalf("expected exit %d, got %d (stderr: %s)", cli.ExitPass, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "edge.example.com:443") || !strings.Contains(stdout.String(), "api.example.com:8443") {
			t.Errorf("stdout missing stdin targets:\n%s", stdout.String())
		}
	})

	t.Run("YAML targets via stdin with namespace filter", func(t *testing.T) {
		t.Parallel()
		stdin := strings.NewReader(`- host: pay.example.com
  port: 8443
  namespace: payments
  service: pay-api
- host: other.example.com
  port: 443
  namespace: ignored
  service: other-api
`)
		var stdout, stderr bytes.Buffer
		code := cli.ExecuteContext(
			context.Background(),
			[]string{"verify", "--targets", "-", "--namespaces", "payments"},
			&stdout,
			&stderr,
			cli.WithStdin(stdin),
			cli.WithClock(fixedClock()),
			cli.WithProbeOptions(probe.WithDialer(dialer)),
		)
		if code != cli.ExitPass {
			t.Fatalf("expected exit %d, got %d (stderr: %s)", cli.ExitPass, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "pay-api.payments.svc:8443") {
			t.Errorf("stdout missing filtered target:\n%s", stdout.String())
		}
		if strings.Contains(stdout.String(), "other-api") {
			t.Errorf("stdout should exclude ignored namespace target:\n%s", stdout.String())
		}
	})
}

func TestVerifyKubeShorthandAndFlagConflicts(t *testing.T) {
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

	//nolint:gosec // test port fits int32
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ledger",
			Namespace: "payments",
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

	var gotContext string
	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(
		context.Background(),
		[]string{"verify", "--kube", "--namespaces", "payments"},
		&stdout,
		&stderr,
		cli.WithClock(fixedClock()),
		cli.WithKubeClientLoader(func(kubeCtx string) (kubernetes.Interface, dynamic.Interface, error) {
			gotContext = kubeCtx
			return kubeClient, dynClient, nil
		}),
		cli.WithProbeOptions(probe.WithDialer(dialer)),
	)
	if code != cli.ExitPass {
		t.Fatalf("expected exit %d, got %d (stderr: %s)", cli.ExitPass, code, stderr.String())
	}
	if gotContext != "" {
		t.Errorf("--kube passed context %q, want empty string for default/in-cluster fallback", gotContext)
	}
	if !strings.Contains(stdout.String(), "ledger.payments.svc") {
		t.Errorf("stdout missing discovered service:\n%s", stdout.String())
	}

	conflicts := []struct {
		name string
		args []string
	}{
		{
			name: "positional and --targets",
			args: []string{"verify", "example.com", "--targets", "targets.yaml"},
		},
		{
			name: "positional and --kube",
			args: []string{"verify", "example.com", "--kube"},
		},
		{
			name: "positional and --kube-context",
			args: []string{"verify", "example.com", "--kube-context", "prod"},
		},
		{
			name: "--targets and --kube",
			args: []string{"verify", "--targets", "targets.yaml", "--kube"},
		},
		{
			name: "invalid --format",
			args: []string{"verify", "example.com", "--format", "xml"},
		},
		{
			name: "URL scheme positional target rejected",
			args: []string{"verify", "https://example.com"},
		},
	}

	for _, tc := range conflicts {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out, errBuf bytes.Buffer
			gotCode := cli.ExecuteContext(context.Background(), tc.args, &out, &errBuf)
			if gotCode != cli.ExitError {
				t.Fatalf("args %v: got exit code %d, want %d (stderr: %s)", tc.args, gotCode, cli.ExitError, errBuf.String())
			}
		})
	}
}

func TestVerifyFormatsAndOutDirSARIFMarkdownRedaction(t *testing.T) {
	t.Parallel()

	cert, err := testutil.GenerateSelfSignedCert(testutil.CertConfig{KeyType: testutil.CertKeyECDSAP256})
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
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

	dialer := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, classicalSrv.Addr())
	}

	tmpDir := t.TempDir()
	targetsPath := writeTestFile(t, tmpDir, "targets.yaml", fmt.Sprintf(
		"- host: secret-classical.internal.example\n  port: %d\n  sni: secret-classical.internal.example\n  namespace: payments\n  service: secret-svc\n",
		classicalSrv.Port(),
	))
	policyPath := writeTestFile(t, tmpDir, "policy.yaml", fmt.Sprintf(`apiVersion: %s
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
`, policy.APIVersionV1Alpha1))
	salt := []byte("ux-test-redaction-salt-32-bytes!")

	t.Run("--format sarif and --out writes findings.sarif and summary.md with redaction", func(t *testing.T) {
		t.Parallel()
		outDir := filepath.Join(tmpDir, "out-sarif")
		var stdout, stderr bytes.Buffer
		code := cli.ExecuteContext(
			context.Background(),
			[]string{
				"verify",
				"--targets", targetsPath,
				"--policy", policyPath,
				"--out", outDir,
				"--format", "sarif",
				"--redact-hostnames",
			},
			&stdout,
			&stderr,
			cli.WithClock(fixedClock()),
			cli.WithRedactSalt(salt),
			cli.WithProbeOptions(probe.WithDialer(dialer)),
		)
		if code != cli.ExitFail {
			t.Fatalf("expected exit %d, got %d (stderr: %s)", cli.ExitFail, code, stderr.String())
		}

		sarifFile := readTestOutput(t, outDir, "findings.sarif")
		summaryFile := readTestOutput(t, outDir, "summary.md")
		_ = readTestOutput(t, outDir, "observations.jsonl")
		_ = readTestOutput(t, outDir, "findings.json")
		_ = readTestOutput(t, outDir, "cbom.json")

		if stdout.String() != string(sarifFile) {
			t.Errorf("--format sarif stdout differs from findings.sarif")
		}

		for label, content := range map[string]string{
			"sarif":   string(sarifFile),
			"summary": string(summaryFile),
		} {
			assertCLIOutputNoForbiddenWording(t, label, content)
			for _, secret := range []string{"secret-classical.internal.example", "secret-svc"} {
				if strings.Contains(content, secret) {
					t.Errorf("%s leaked unredacted value %q", label, secret)
				}
			}
		}

		var sarifObj map[string]any
		if err := json.Unmarshal(sarifFile, &sarifObj); err != nil {
			t.Fatalf("invalid SARIF JSON: %v", err)
		}
		if sarifObj["version"] != "2.1.0" {
			t.Errorf("SARIF version = %v, want 2.1.0", sarifObj["version"])
		}
		if !strings.Contains(string(sarifFile), report.SARIFRulePolicyViolation) {
			t.Errorf("findings.sarif missing %q", report.SARIFRulePolicyViolation)
		}
		if !strings.Contains(string(summaryFile), "Note: "+report.FixedHybridWording+".") {
			t.Errorf("summary.md missing mandatory note")
		}
	})

	t.Run("--format markdown stdout matches summary.md", func(t *testing.T) {
		t.Parallel()
		outDir := filepath.Join(tmpDir, "out-md")
		var stdout, stderr bytes.Buffer
		code := cli.ExecuteContext(
			context.Background(),
			[]string{
				"verify",
				"--targets", targetsPath,
				"--policy", policyPath,
				"--out", outDir,
				"--format", "markdown",
			},
			&stdout,
			&stderr,
			cli.WithClock(fixedClock()),
			cli.WithProbeOptions(probe.WithDialer(dialer)),
		)
		if code != cli.ExitFail {
			t.Fatalf("expected exit %d, got %d (stderr: %s)", cli.ExitFail, code, stderr.String())
		}
		summaryFile := readTestOutput(t, outDir, "summary.md")
		if stdout.String() != string(summaryFile) {
			t.Errorf("--format markdown stdout differs from summary.md")
		}
		assertCLIOutputNoForbiddenWording(t, "markdown stdout", stdout.String())
	})
}

func TestHelpExamplesPresentAndClean(t *testing.T) {
	t.Parallel()

	subcommands := [][]string{
		{"--help"},
		{"verify", "--help"},
		{"import", "--help"},
		{"plan", "--help"},
		{"rollback", "--help"},
	}

	for _, args := range subcommands {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := cli.ExecuteContext(context.Background(), args, &stdout, &stderr)
			if code != cli.ExitPass {
				t.Fatalf("help %v failed with exit %d (stderr: %s)", args, code, stderr.String())
			}
			if !strings.Contains(stdout.String(), "Examples:") {
				t.Errorf("help output for %v missing Examples section:\n%s", args, stdout.String())
			}
			assertCLIOutputNoForbiddenWording(t, strings.Join(args, " "), stdout.String())
		})
	}
}
