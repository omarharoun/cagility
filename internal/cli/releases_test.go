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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/go-cmp/cmp"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	kubefake "k8s.io/client-go/kubernetes/fake"

	"github.com/omarharoun/cagility/internal/adapter/prbot"
	"github.com/omarharoun/cagility/internal/cbom"
	"github.com/omarharoun/cagility/internal/cli"
	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/planner"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/swap"
	"github.com/omarharoun/cagility/internal/testutil"
)

func assertNoBannedWording(t *testing.T, label, content string) {
	t.Helper()
	lower := strings.ToLower(content)
	for _, banned := range []string{"quantum-safe", "secure", "protected"} {
		if strings.Contains(lower, banned) {
			t.Errorf("%s contains banned wording %q", label, banned)
		}
	}
}

func TestV02GateImportCLI(t *testing.T) {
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
		t.Fatalf("start TLS server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	tmpDir := t.TempDir()
	targetsPath := writeTestFile(t, tmpDir, "targets.yaml", fmt.Sprintf(
		"- host: %s\n  port: %d\n  sni: localhost\n  namespace: payments\n  service: payments-api\n",
		srv.Host(), srv.Port(),
	))
	verifyOut := filepath.Join(tmpDir, "verify-out")

	var stdout, stderr bytes.Buffer
	if code := cli.ExecuteContext(
		context.Background(),
		[]string{"verify", "--targets", targetsPath, "--out", verifyOut},
		&stdout,
		&stderr,
		cli.WithClock(fixedClock()),
	); code != cli.ExitPass {
		t.Fatalf("verify failed with code %d: %s", code, stderr.String())
	}

	liveCBOM := filepath.Join(verifyOut, "cbom.json")
	cbomkitGo := filepath.Join("..", "..", "testdata", "cbomkit", "cbomkit-go-1.6.json")
	cbomkitGW := filepath.Join("..", "..", "testdata", "cbomkit", "cbomkit-gateway-1.7.json")
	mergedPath := filepath.Join(tmpDir, "merged-cbom.json")

	// Missing --cbomkit must fail closed with exit code 3.
	stdout.Reset()
	stderr.Reset()
	if code := cli.ExecuteContext(
		context.Background(),
		[]string{"import", "--live", liveCBOM},
		&stdout,
		&stderr,
	); code != cli.ExitError {
		t.Fatalf("expected exit %d when --cbomkit missing, got %d", cli.ExitError, code)
	}

	stdout.Reset()
	stderr.Reset()
	code := cli.ExecuteContext(
		context.Background(),
		[]string{"import", "--live", liveCBOM, "--cbomkit", cbomkitGo, "--cbomkit", cbomkitGW, "--out", mergedPath},
		&stdout,
		&stderr,
		cli.WithClock(fixedClock()),
	)
	if code != cli.ExitPass {
		t.Fatalf("import failed with code %d: %s", code, stderr.String())
	}

	// #nosec G304 -- mergedPath is in t.TempDir().
	mergedBytes, err := os.ReadFile(mergedPath)
	if err != nil {
		t.Fatalf("read merged CBOM: %v", err)
	}
	if err := cbom.ValidateJSON(mergedBytes); err != nil {
		t.Fatalf("merged CBOM failed CycloneDX 1.7 schema validation: %v", err)
	}
	assertNoBannedWording(t, "merged-cbom.json", string(mergedBytes))

	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(bytes.NewReader(mergedBytes), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatalf("decode merged CBOM: %v", err)
	}

	seenRefs := make(map[string]struct{})
	if bom.Services != nil {
		for _, svc := range *bom.Services {
			if _, dup := seenRefs[svc.BOMRef]; dup {
				t.Fatalf("duplicate service bom-ref %q", svc.BOMRef)
			}
			seenRefs[svc.BOMRef] = struct{}{}
		}
	}
	if bom.Components != nil {
		x25519Count := 0
		for _, comp := range *bom.Components {
			if _, dup := seenRefs[comp.BOMRef]; dup {
				t.Fatalf("duplicate component bom-ref %q", comp.BOMRef)
			}
			seenRefs[comp.BOMRef] = struct{}{}
			if comp.Name == "X25519" {
				x25519Count++
			}
		}
		if x25519Count != 1 {
			t.Fatalf("expected exactly 1 deduplicated X25519 component, got %d", x25519Count)
		}
	}
	if bom.Dependencies != nil {
		for _, dep := range *bom.Dependencies {
			if _, ok := seenRefs[dep.Ref]; !ok {
				t.Fatalf("dangling dependency ref %q", dep.Ref)
			}
			if dep.Dependencies != nil {
				for _, target := range *dep.Dependencies {
					if _, ok := seenRefs[target]; !ok {
						t.Fatalf("dangling dependency target %q from %q", target, dep.Ref)
					}
				}
			}
		}
	}
}

func TestV03GatePlanApplyRollbackCLI(t *testing.T) {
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
		t.Fatalf("start hybrid TLS server: %v", err)
	}
	t.Cleanup(func() { _ = hybridSrv.Close() })

	classicalSrv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert.Certificate},
	})
	if err != nil {
		t.Fatalf("start classical TLS server: %v", err)
	}
	t.Cleanup(func() { _ = classicalSrv.Close() })

	t.Run("istio cluster plan apply postcheck and rollback", func(t *testing.T) {
		t.Parallel()

		origMesh := "accessLogFile: /dev/stdout\ntlsDefaults:\n  ecdhCurves:\n    - X25519\n"
		kubeClient := kubefake.NewClientset(
			&corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "istio",
					Namespace:   "istio-system",
					Annotations: map[string]string{"cagility.io/envoy-version": "1.33.1"},
				},
				Data: map[string]string{"mesh": origMesh},
			},
			&appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: "istiod", Namespace: "istio-system"},
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{{Name: "discovery", Image: "docker.io/istio/pilot:1.25.2"}},
						},
					},
				},
			},
		)
		loaderOpt := cli.WithKubeClientLoader(func(string) (kubernetes.Interface, dynamic.Interface, error) {
			return kubeClient, nil, nil
		})
		hybridDialer := cli.WithProbeOptions(probe.WithDialer(func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, hybridSrv.Addr())
		}))

		tmpDir := t.TempDir()
		planPath := filepath.Join(tmpDir, "istio-plan.json")
		prOutDir := filepath.Join(tmpDir, "pr-out")
		prReportPath := filepath.Join(tmpDir, "pr-report.json")
		directReportPath := filepath.Join(tmpDir, "direct-report.json")

		var stdout, stderr bytes.Buffer
		if code := cli.ExecuteContext(
			context.Background(),
			[]string{"plan", "--adapter", "istio", "--kube-context", "fake-prod", "--out", planPath},
			&stdout, &stderr, cli.WithClock(fixedClock()), loaderOpt,
		); code != cli.ExitPass {
			t.Fatalf("istio plan failed (%d): %s", code, stderr.String())
		}

		// PR mode writes reviewable artifacts without mutating the cluster ConfigMap.
		stdout.Reset()
		stderr.Reset()
		if code := cli.ExecuteContext(
			context.Background(),
			[]string{"apply", "--plan", planPath, "--mode", "pr", "--out-dir", prOutDir, "--out", prReportPath},
			&stdout, &stderr, cli.WithClock(fixedClock()), loaderOpt,
		); code != cli.ExitPass {
			t.Fatalf("istio pr apply failed (%d): %s", code, stderr.String())
		}
		cmAfterPR, err := kubeClient.CoreV1().ConfigMaps("istio-system").Get(context.Background(), "istio", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get configmap after PR apply: %v", err)
		}
		if cmAfterPR.Data["mesh"] != origMesh {
			t.Fatalf("PR apply mutated ConfigMap mesh: %q", cmAfterPR.Data["mesh"])
		}

		// Direct mode without --approve must fail closed.
		stdout.Reset()
		stderr.Reset()
		if code := cli.ExecuteContext(
			context.Background(),
			[]string{"apply", "--plan", planPath, "--mode", "direct", "--kube-context", "fake-prod"},
			&stdout, &stderr, cli.WithClock(fixedClock()), loaderOpt,
		); code != cli.ExitError {
			t.Fatalf("expected direct apply without --approve to fail with %d, got %d", cli.ExitError, code)
		}

		// Approved direct mode with real hybrid postcheck succeeds and updates ConfigMap.
		stdout.Reset()
		stderr.Reset()
		if code := cli.ExecuteContext(
			context.Background(),
			[]string{"apply", "--plan", planPath, "--mode", "direct", "--allow-direct", "--approve", "platform-oncall", "--postcheck", "--kube-context", "fake-prod", "--out", directReportPath},
			&stdout, &stderr, cli.WithClock(fixedClock()), loaderOpt, hybridDialer,
		); code != cli.ExitPass {
			t.Fatalf("istio direct apply failed (%d): %s", code, stderr.String())
		}
		cmAfterDirect, err := kubeClient.CoreV1().ConfigMaps("istio-system").Get(context.Background(), "istio", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get configmap after direct apply: %v", err)
		}
		if !strings.Contains(cmAfterDirect.Data["mesh"], "X25519MLKEM768") {
			t.Fatalf("ConfigMap missing X25519MLKEM768 after direct apply:\n%s", cmAfterDirect.Data["mesh"])
		}

		// Rollback restores the original ConfigMap mesh YAML.
		stdout.Reset()
		stderr.Reset()
		if code := cli.ExecuteContext(
			context.Background(),
			[]string{"rollback", "--receipt", directReportPath, "--kube-context", "fake-prod"},
			&stdout, &stderr, cli.WithClock(fixedClock()), loaderOpt,
		); code != cli.ExitPass {
			t.Fatalf("istio rollback failed (%d): %s", code, stderr.String())
		}
		cmAfterRollback, err := kubeClient.CoreV1().ConfigMaps("istio-system").Get(context.Background(), "istio", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get configmap after rollback: %v", err)
		}
		if cmAfterRollback.Data["mesh"] != origMesh {
			t.Fatalf("rollback did not restore original ConfigMap mesh:\nwant:\n%s\ngot:\n%s", origMesh, cmAfterRollback.Data["mesh"])
		}
	})

	t.Run("consul mesh crd plan apply and rollback", func(t *testing.T) {
		t.Parallel()

		meshGVR := schema.GroupVersionResource{Group: "consul.hashicorp.com", Version: "v1alpha1", Resource: "meshes"}
		dynClient := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
			meshGVR: "MeshList",
		})
		meshObj := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "consul.hashicorp.com/v1alpha1",
				"kind":       "Mesh",
				"metadata": map[string]any{
					"name":        "consul",
					"namespace":   "consul",
					"labels":      map[string]any{"app.kubernetes.io/version": "1.22.0"},
					"annotations": map[string]any{"consul.hashicorp.com/envoy-version": "1.34.0"},
				},
				"spec": map[string]any{
					"tls": map[string]any{
						"incoming": map[string]any{"ecdhCurves": []any{"X25519"}},
						"outgoing": map[string]any{"ecdhCurves": []any{"X25519"}},
					},
				},
			},
		}
		if err := dynClient.Tracker().Create(meshGVR, meshObj, "consul"); err != nil {
			t.Fatalf("seed Mesh CRD: %v", err)
		}
		loaderOpt := cli.WithKubeClientLoader(func(string) (kubernetes.Interface, dynamic.Interface, error) {
			return nil, dynClient, nil
		})
		hybridDialer := cli.WithProbeOptions(probe.WithDialer(func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, hybridSrv.Addr())
		}))

		tmpDir := t.TempDir()
		planPath := filepath.Join(tmpDir, "consul-plan.json")
		reportPath := filepath.Join(tmpDir, "consul-report.json")

		var stdout, stderr bytes.Buffer
		if code := cli.ExecuteContext(
			context.Background(),
			[]string{"plan", "--adapter", "consul", "--kube-context", "fake-prod", "--out", planPath},
			&stdout, &stderr, cli.WithClock(fixedClock()), loaderOpt,
		); code != cli.ExitPass {
			t.Fatalf("consul plan failed (%d): %s", code, stderr.String())
		}

		stdout.Reset()
		stderr.Reset()
		if code := cli.ExecuteContext(
			context.Background(),
			[]string{"apply", "--plan", planPath, "--mode", "direct", "--allow-direct", "--approve", "mesh-admin", "--postcheck", "--kube-context", "fake-prod", "--out", reportPath},
			&stdout, &stderr, cli.WithClock(fixedClock()), loaderOpt, hybridDialer,
		); code != cli.ExitPass {
			t.Fatalf("consul direct apply failed (%d): %s", code, stderr.String())
		}

		updated, err := dynClient.Resource(meshGVR).Namespace("consul").Get(context.Background(), "consul", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get updated Mesh CRD: %v", err)
		}
		inCurves, _, _ := unstructured.NestedStringSlice(updated.Object, "spec", "tls", "incoming", "ecdhCurves")
		if diff := cmp.Diff([]string{"X25519MLKEM768", "X25519"}, inCurves); diff != "" {
			t.Fatalf("consul incoming curves mismatch (-want +got):\n%s", diff)
		}

		stdout.Reset()
		stderr.Reset()
		if code := cli.ExecuteContext(
			context.Background(),
			[]string{"rollback", "--receipt", reportPath, "--kube-context", "fake-prod"},
			&stdout, &stderr, cli.WithClock(fixedClock()), loaderOpt,
		); code != cli.ExitPass {
			t.Fatalf("consul rollback failed (%d): %s", code, stderr.String())
		}

		restored, err := dynClient.Resource(meshGVR).Namespace("consul").Get(context.Background(), "consul", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get restored Mesh CRD: %v", err)
		}
		restoredIn, _, _ := unstructured.NestedStringSlice(restored.Object, "spec", "tls", "incoming", "ecdhCurves")
		if diff := cmp.Diff([]string{"X25519"}, restoredIn); diff != "" {
			t.Fatalf("consul rollback did not restore incoming curves (-want +got):\n%s", diff)
		}
	})

	t.Run("postcheck failure triggers automatic rollback", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		manifestDir := filepath.Join(tmpDir, "manifests")
		if err := os.MkdirAll(manifestDir, 0o750); err != nil {
			t.Fatal(err)
		}
		origManifest := `apiVersion: v1
kind: ConfigMap
metadata:
  name: istio
  namespace: istio-system
  labels:
    operator.istio.io/version: 1.25.2
  annotations:
    cagility.io/envoy-version: 1.33.1
data:
  mesh: |
    tlsDefaults:
      ecdhCurves:
        - X25519
`
		manifestPath := writeTestFile(t, manifestDir, "istio-configmap.yaml", origManifest)
		planPath := filepath.Join(tmpDir, "plan.json")
		reportPath := filepath.Join(tmpDir, "failed-report.json")

		var stdout, stderr bytes.Buffer
		if code := cli.ExecuteContext(
			context.Background(),
			[]string{"plan", "--adapter", "istio", "--manifest-dir", manifestDir, "--out", planPath},
			&stdout, &stderr, cli.WithClock(fixedClock()),
		); code != cli.ExitPass {
			t.Fatalf("plan failed (%d): %s", code, stderr.String())
		}

		classicalDialer := cli.WithProbeOptions(probe.WithDialer(func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, classicalSrv.Addr())
		}))

		stdout.Reset()
		stderr.Reset()
		code := cli.ExecuteContext(
			context.Background(),
			[]string{"apply", "--plan", planPath, "--mode", "direct", "--allow-direct", "--approve", "oncall", "--postcheck", "--out", reportPath},
			&stdout, &stderr, cli.WithClock(fixedClock()), classicalDialer,
		)
		if code != cli.ExitError {
			t.Fatalf("expected exit %d on postcheck failure, got %d (stderr: %s)", cli.ExitError, code, stderr.String())
		}

		// #nosec G304 -- reportPath is in t.TempDir().
		reportBytes, err := os.ReadFile(reportPath)
		if err != nil {
			t.Fatalf("read failed report: %v", err)
		}
		var execReport planner.ExecutionReport
		if err := json.Unmarshal(reportBytes, &execReport); err != nil {
			t.Fatalf("unmarshal execution report: %v", err)
		}
		if execReport.Succeeded || len(execReport.Steps) != 1 {
			t.Fatalf("unexpected execution report: %+v", execReport)
		}
		step := execReport.Steps[0]
		if step.Status != planner.StepRolledBack || !step.RolledBack {
			t.Fatalf("expected step rolled-back, got status=%q rolledBack=%v", step.Status, step.RolledBack)
		}
		if !step.Postcheck.Executed || step.Postcheck.Passed || step.Postcheck.PQOffered == nil || step.Postcheck.PQOffered.Outcome != model.OutcomeNegotiatedClassical {
			t.Fatalf("expected real postcheck probe to observe negotiated-classical and fail, got %+v", step.Postcheck)
		}

		// #nosec G304 -- manifestPath is in t.TempDir().
		afterBytes, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatalf("read manifest after auto-rollback: %v", err)
		}
		if string(afterBytes) != origManifest {
			t.Fatalf("automatic rollback did not restore manifest:\nwant:\n%s\ngot:\n%s", origManifest, string(afterBytes))
		}
	})
}

func TestApplyDirectRequiresAllowDirectFlag(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	manifestDir := filepath.Join(tmpDir, "manifests")
	if err := os.MkdirAll(manifestDir, 0o750); err != nil {
		t.Fatal(err)
	}
	origManifest := `apiVersion: v1
kind: ConfigMap
metadata:
  name: istio
  namespace: istio-system
  labels:
    operator.istio.io/version: 1.25.2
  annotations:
    cagility.io/envoy-version: 1.33.1
data:
  mesh: |
    tlsDefaults:
      ecdhCurves:
        - X25519
`
	manifestPath := writeTestFile(t, manifestDir, "istio-configmap.yaml", origManifest)
	planPath := filepath.Join(tmpDir, "plan.json")

	var stdout, stderr bytes.Buffer
	if code := cli.ExecuteContext(
		context.Background(),
		[]string{"plan", "--adapter", "istio", "--manifest-dir", manifestDir, "--out", planPath},
		&stdout, &stderr, cli.WithClock(fixedClock()),
	); code != cli.ExitPass {
		t.Fatalf("plan failed (%d): %s", code, stderr.String())
	}

	cases := []struct {
		name string
		args []string
	}{
		{
			name: "missing allow-direct flag",
			args: []string{"apply", "--plan", planPath, "--mode", "direct", "--approve", "tester@example.com"},
		},
		{
			name: "explicit allow-direct=false",
			args: []string{"apply", "--plan", planPath, "--mode", "direct", "--allow-direct=false", "--approve", "tester@example.com"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			code := cli.ExecuteContext(
				context.Background(),
				tc.args,
				&outBuf, &errBuf, cli.WithClock(fixedClock()),
			)
			if code != cli.ExitError {
				t.Fatalf("expected exit code %d, got %d (stdout: %s, stderr: %s)", cli.ExitError, code, outBuf.String(), errBuf.String())
			}
			if !strings.Contains(errBuf.String(), "--allow-direct") {
				t.Fatalf("expected stderr to mention --allow-direct, got %q", errBuf.String())
			}

			// #nosec G304 -- manifestPath is in t.TempDir().
			afterBytes, err := os.ReadFile(manifestPath)
			if err != nil {
				t.Fatalf("read manifest after rejected apply: %v", err)
			}
			if string(afterBytes) != origManifest {
				t.Fatalf("rejected direct apply mutated target file:\nwant:\n%s\ngot:\n%s", origManifest, string(afterBytes))
			}
		})
	}
}

func TestV04GateSwapSimulateAndOpenSSLPolicyCLI(t *testing.T) {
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

	x25519OnlySrv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert.Certificate},
	})
	if err != nil {
		t.Fatalf("start x25519-only server: %v", err)
	}
	t.Cleanup(func() { _ = x25519OnlySrv.Close() })

	p256OnlySrv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.CurveP256},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert.Certificate},
	})
	if err != nil {
		t.Fatalf("start p256-only server: %v", err)
	}
	t.Cleanup(func() { _ = p256OnlySrv.Close() })

	tmpDir := t.TempDir()
	targets := []model.Target{
		{Host: hybridSrv.Host(), Port: hybridSrv.Port(), SNI: "localhost", Namespace: "prod", Service: "hybrid-svc"},
		{Host: x25519OnlySrv.Host(), Port: x25519OnlySrv.Port(), SNI: "localhost", Namespace: "prod", Service: "x25519-only"},
		{Host: p256OnlySrv.Host(), Port: p256OnlySrv.Port(), SNI: "localhost", Namespace: "prod", Service: "p256-only"},
	}
	var targetsYAML strings.Builder
	for _, tgt := range targets {
		fmt.Fprintf(&targetsYAML, "- host: %s\n  port: %d\n  sni: %s\n  namespace: %s\n  service: %s\n",
			tgt.Host, tgt.Port, tgt.SNI, tgt.Namespace, tgt.Service)
	}
	targetsPath := writeTestFile(t, tmpDir, "targets.yaml", targetsYAML.String())
	swapOutDir := filepath.Join(tmpDir, "swap-out")

	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(
		context.Background(),
		[]string{"swap-simulate", "--retire", "X25519", "--targets", targetsPath, "--out", swapOutDir},
		&stdout, &stderr, cli.WithClock(fixedClock()),
	)
	if code != cli.ExitPass {
		t.Fatalf("swap-simulate failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), swap.FixedHybridWording) {
		t.Fatalf("swap-simulate stdout missing fixed wording %q", swap.FixedHybridWording)
	}
	assertNoBannedWording(t, "swap-simulate stdout", stdout.String())

	simBytes := readTestOutput(t, swapOutDir, "swap-simulation.json")
	var simReport swap.Report
	if err := json.Unmarshal(simBytes, &simReport); err != nil {
		t.Fatalf("unmarshal swap-simulation.json: %v", err)
	}
	if simReport.Summary.Total != 3 || simReport.Summary.WillSucceed != 2 || simReport.Summary.WillFail != 1 {
		t.Fatalf("unexpected swap summary: %+v", simReport.Summary)
	}

	// Verify simulation predictions match actual handshakes with X25519 removed 100%.
	actualCurves := []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}
	for _, res := range simReport.Results {
		actualObs, err := probe.Run(context.Background(), res.Target, model.ProbeModePQOffered, probe.WithCurvePreferences(actualCurves))
		if err != nil {
			t.Fatalf("actual probe for %s: %v", res.Target.DisplayName(), err)
		}
		actualWillFail := actualObs.Outcome == model.OutcomeHandshakeFailed
		predictedWillFail := res.Outcome == swap.OutcomeWillFail
		if actualWillFail != predictedWillFail {
			t.Fatalf("target %s: predicted %s, actual probe outcome %s", res.Target.DisplayName(), res.Outcome, actualObs.Outcome)
		}
	}

	// Part 2: openssl-policy plan, ModeDirect fail-closed, ModePR artifact emission, and rollback.
	opensslFixture := filepath.Join("..", "..", "testdata", "adapters", "openssl")
	opensslPlanPath := filepath.Join(tmpDir, "openssl-plan.json")
	opensslOutDir := filepath.Join(tmpDir, "openssl-pr")
	opensslReportPath := filepath.Join(tmpDir, "openssl-report.json")

	stdout.Reset()
	stderr.Reset()
	if code := cli.ExecuteContext(
		context.Background(),
		[]string{"plan", "--adapter", "openssl-policy", "--host-config", opensslFixture, "--out", opensslPlanPath},
		&stdout, &stderr, cli.WithClock(fixedClock()),
	); code != cli.ExitPass {
		t.Fatalf("openssl-policy plan failed (%d): %s", code, stderr.String())
	}

	// ModeDirect must always fail closed for openssl-policy even with --allow-direct.
	stdout.Reset()
	stderr.Reset()
	if code := cli.ExecuteContext(
		context.Background(),
		[]string{"apply", "--plan", opensslPlanPath, "--mode", "direct", "--allow-direct", "--approve", "sec-lead"},
		&stdout, &stderr, cli.WithClock(fixedClock()),
	); code != cli.ExitError {
		t.Fatalf("expected openssl-policy ModeDirect to fail closed with %d, got %d", cli.ExitError, code)
	}

	stdout.Reset()
	stderr.Reset()
	if code := cli.ExecuteContext(
		context.Background(),
		[]string{"apply", "--plan", opensslPlanPath, "--mode", "pr", "--out-dir", opensslOutDir, "--out", opensslReportPath},
		&stdout, &stderr, cli.WithClock(fixedClock()),
	); code != cli.ExitPass {
		t.Fatalf("openssl-policy ModePR apply failed (%d): %s", code, stderr.String())
	}

	for _, name := range []string{"openssl.cnf.patch", "cagility-pq.pmod", "ansible-openssl-pq.yml"} {
		artBytes := readTestOutput(t, opensslOutDir, name)
		if len(bytes.TrimSpace(artBytes)) == 0 {
			t.Fatalf("expected non-empty artifact %s", name)
		}
		assertNoBannedWording(t, name, string(artBytes))
	}

	stdout.Reset()
	stderr.Reset()
	if code := cli.ExecuteContext(
		context.Background(),
		[]string{"rollback", "--receipt", opensslReportPath},
		&stdout, &stderr, cli.WithClock(fixedClock()),
	); code != cli.ExitPass {
		t.Fatalf("openssl-policy rollback failed (%d): %s", code, stderr.String())
	}
	for _, name := range []string{"openssl.cnf.patch", "cagility-pq.pmod", "ansible-openssl-pq.yml"} {
		if _, statErr := os.Stat(filepath.Join(opensslOutDir, name)); !os.IsNotExist(statErr) {
			t.Fatalf("expected artifact %s removed after rollback, got err=%v", name, statErr)
		}
	}
}

func TestV05GatePRBotCLI(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	repoDir := filepath.Join(tmpDir, "repo")
	copyTestDir(t, filepath.Join("..", "..", "testdata", "adapters", "prbot", "sample_repo"), repoDir)

	runTestCmd(t, repoDir, "git", "init", "-b", "main")
	runTestCmd(t, repoDir, "git", "config", "user.name", "cagility-test")
	runTestCmd(t, repoDir, "git", "config", "user.email", "cagility-test@example.com")
	runTestCmd(t, repoDir, "git", "add", ".")
	runTestCmd(t, repoDir, "git", "commit", "-m", "initial classical tls config")

	tlsPath := filepath.Join(repoDir, "server", "tls.go")
	// #nosec G304 -- tlsPath is inside t.TempDir().
	origTLSBytes, err := os.ReadFile(tlsPath)
	if err != nil {
		t.Fatalf("read original server/tls.go: %v", err)
	}

	cbomPath := filepath.Join("..", "..", "testdata", "adapters", "prbot", "cbom.json")
	planPath := filepath.Join(tmpDir, "prbot-plan.json")
	prOutDir := filepath.Join(tmpDir, "prbot-out")
	reportPath := filepath.Join(tmpDir, "prbot-report.json")

	var stdout, stderr bytes.Buffer
	if code := cli.ExecuteContext(
		context.Background(),
		[]string{"plan", "--adapter", "pr-bot", "--repo", repoDir, "--cbom", cbomPath, "--out", planPath},
		&stdout, &stderr, cli.WithClock(fixedClock()),
	); code != cli.ExitPass {
		t.Fatalf("pr-bot plan failed (%d): %s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := cli.ExecuteContext(
		context.Background(),
		[]string{"apply", "--plan", planPath, "--mode", "pr", "--out-dir", prOutDir, "--out", reportPath},
		&stdout, &stderr, cli.WithClock(fixedClock()),
	); code != cli.ExitPass {
		t.Fatalf("pr-bot apply failed (%d): %s", code, stderr.String())
	}

	curBranch := strings.TrimSpace(runTestCmd(t, repoDir, "git", "rev-parse", "--abbrev-ref", "HEAD"))
	if curBranch != prbot.DefaultBranchName {
		t.Fatalf("git branch = %q, want %q", curBranch, prbot.DefaultBranchName)
	}
	// #nosec G304 -- tlsPath is inside t.TempDir().
	updatedTLSBytes, err := os.ReadFile(tlsPath)
	if err != nil {
		t.Fatalf("read updated server/tls.go: %v", err)
	}
	if !strings.Contains(string(updatedTLSBytes), "tls.X25519MLKEM768") {
		t.Fatalf("updated server/tls.go missing tls.X25519MLKEM768:\n%s", string(updatedTLSBytes))
	}

	runTestCmd(t, repoDir, "go", "vet", "./...")
	runTestCmd(t, repoDir, "go", "test", "-race", "./...")

	stdout.Reset()
	stderr.Reset()
	if code := cli.ExecuteContext(
		context.Background(),
		[]string{"rollback", "--receipt", reportPath},
		&stdout, &stderr, cli.WithClock(fixedClock()),
	); code != cli.ExitPass {
		t.Fatalf("pr-bot rollback failed (%d): %s", code, stderr.String())
	}

	// #nosec G304 -- tlsPath is inside t.TempDir().
	restoredTLSBytes, err := os.ReadFile(tlsPath)
	if err != nil {
		t.Fatalf("read restored server/tls.go: %v", err)
	}
	if !bytes.Equal(origTLSBytes, restoredTLSBytes) {
		t.Fatalf("rollback did not restore server/tls.go byte-for-byte:\nwant:\n%s\ngot:\n%s", origTLSBytes, restoredTLSBytes)
	}
	restoredBranch := strings.TrimSpace(runTestCmd(t, repoDir, "git", "rev-parse", "--abbrev-ref", "HEAD"))
	if restoredBranch != "main" {
		t.Fatalf("restored branch = %q, want main", restoredBranch)
	}
}

func copyTestDir(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(dst, 0o750); err != nil {
		t.Fatalf("mkdir %q: %v", dst, err)
	}
	if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
		t.Fatalf("copyFS(%q -> %q): %v", src, dst, err)
	}
}

func runTestCmd(t *testing.T, dir, bin string, args ...string) string {
	t.Helper()
	// #nosec G204 -- test helper running deterministic git/go commands on temp fixture repo.
	cmd := exec.CommandContext(context.Background(), bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+os.Getenv("HOME")+"/.local/go/bin:"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s in %s failed: %v\n%s", bin, strings.Join(args, " "), dir, err, string(out))
	}
	return string(out)
}
