// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/omarharoun/cagility/internal/model"
)

func TestFromKubernetesServiceDetection(t *testing.T) {
	t.Parallel()

	httpsProto := "https"
	tlsProto := "tls"
	httpProto := "http"

	kubeClient := kubefake.NewClientset(
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "payments-api",
				Namespace: "payments",
				Labels:    map[string]string{"tier": "1"},
			},
			Spec: corev1.ServiceSpec{
				Ports: []corev1.ServicePort{
					{Name: "http", Port: 80, Protocol: corev1.ProtocolTCP},
					{Name: "https", Port: 443, Protocol: corev1.ProtocolTCP},
					{Name: "metrics-tls", Port: 9443, Protocol: corev1.ProtocolTCP},
					{Name: "grpc-backend", Port: 9090, Protocol: corev1.ProtocolTCP, AppProtocol: &tlsProto},
					{Name: "udp-tls", Port: 8443, Protocol: corev1.ProtocolUDP},
				},
			},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "edge-grpc",
				Namespace: "edge",
				Annotations: map[string]string{
					AnnotationTLSPorts: "8443,custom-tls",
				},
			},
			Spec: corev1.ServiceSpec{
				Ports: []corev1.ServicePort{
					{Name: "plain", Port: 8080, Protocol: corev1.ProtocolTCP, AppProtocol: &httpProto},
					{Name: "admin", Port: 8443, Protocol: corev1.ProtocolTCP},
					{Name: "custom-tls", Port: 7443, Protocol: corev1.ProtocolTCP},
					{Name: "https-internal", Port: 6443, Protocol: corev1.ProtocolTCP},
				},
			},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "probe-optin",
				Namespace: "payments",
				Annotations: map[string]string{
					AnnotationProbe: "true",
				},
			},
			Spec: corev1.ServiceSpec{
				Ports: []corev1.ServicePort{
					{Name: "custom", Port: 5443, Protocol: corev1.ProtocolTCP},
				},
			},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "probe-optout",
				Namespace: "payments",
				Annotations: map[string]string{
					AnnotationProbe: "false",
				},
			},
			Spec: corev1.ServiceSpec{
				Ports: []corev1.ServicePort{
					{Name: "https", Port: 443, AppProtocol: &httpsProto},
				},
			},
		},
	)

	dynClient := newFakeDynamicClientWithMissingCRDs(t)

	got, err := FromKubernetes(context.Background(), kubeClient, dynClient, KubeOptions{})
	if err != nil {
		t.Fatalf("FromKubernetes unexpected error: %v", err)
	}

	want := []model.Target{
		{Host: "edge-grpc.edge.svc", Port: 6443, Namespace: "edge", Service: "edge-grpc"},
		{Host: "edge-grpc.edge.svc", Port: 7443, Namespace: "edge", Service: "edge-grpc"},
		{Host: "edge-grpc.edge.svc", Port: 8443, Namespace: "edge", Service: "edge-grpc"},
		{Host: "payments-api.payments.svc", Port: 443, Namespace: "payments", Service: "payments-api", Labels: map[string]string{"tier": "1"}},
		{Host: "payments-api.payments.svc", Port: 9090, Namespace: "payments", Service: "payments-api", Labels: map[string]string{"tier": "1"}},
		{Host: "payments-api.payments.svc", Port: 9443, Namespace: "payments", Service: "payments-api", Labels: map[string]string{"tier": "1"}},
		{Host: "probe-optin.payments.svc", Port: 5443, Namespace: "payments", Service: "probe-optin"},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("Service discovery mismatch (-want +got):\n%s", diff)
	}
}

func TestFromKubernetesIngressGatewayAndIstio(t *testing.T) {
	t.Parallel()

	kubeClient := kubefake.NewClientset(
		&networkingv1.Ingress{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "checkout-ing",
				Namespace: "payments",
				Labels:    map[string]string{"app": "checkout"},
			},
			Spec: networkingv1.IngressSpec{
				TLS: []networkingv1.IngressTLS{
					{Hosts: []string{"checkout.example.com", "*.wildcard.example.com"}},
					{Hosts: []string{"checkout.example.com"}}, // duplicate to verify dedup
				},
			},
		},
	)

	gwAPI := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "Gateway",
			"metadata": map[string]any{
				"name":      "public-gw",
				"namespace": "edge",
				"labels":    map[string]any{"tier": "1"},
			},
			"spec": map[string]any{
				"listeners": []any{
					map[string]any{"name": "http", "protocol": "HTTP", "port": int64(80), "hostname": "http.example.com"},
					map[string]any{"name": "https", "protocol": "HTTPS", "port": int64(443), "hostname": "shop.example.com"},
					map[string]any{"name": "tls-passthrough", "protocol": "TLS", "port": int64(8443), "hostname": "tcp.example.com"},
				},
			},
			"status": map[string]any{
				"addresses": []any{
					map[string]any{"type": "IPAddress", "value": "203.0.113.10"},
				},
			},
		},
	}

	istioGW := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "networking.istio.io/v1beta1",
			"kind":       "Gateway",
			"metadata": map[string]any{
				"name":      "mesh-gw",
				"namespace": "edge",
				"labels":    map[string]any{"mesh": "istio"},
			},
			"spec": map[string]any{
				"servers": []any{
					map[string]any{
						"port":  map[string]any{"number": int64(80), "name": "http", "protocol": "HTTP"},
						"hosts": []any{"plain.example.com"},
					},
					map[string]any{
						"port":  map[string]any{"number": int64(443), "name": "https", "protocol": "HTTPS"},
						"tls":   map[string]any{"mode": "SIMPLE"},
						"hosts": []any{"payments/api.example.com", "*"},
					},
				},
			},
		},
	}

	dynClient := dynfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		allGatewayGVRListKinds(),
	)
	if err := dynClient.Tracker().Create(gatewayAPIGVRs[0], gwAPI, gwAPI.GetNamespace()); err != nil {
		t.Fatalf("seed Gateway API object: %v", err)
	}
	if err := dynClient.Tracker().Create(istioGatewayGVRs[1], istioGW, istioGW.GetNamespace()); err != nil {
		t.Fatalf("seed Istio Gateway object: %v", err)
	}
	// Simulate Istio v1 CRD absent so discovery falls back cleanly to v1beta1.
	dynClient.PrependReactor("list", "gateways", func(action k8stesting.Action) (bool, runtime.Object, error) {
		gvr := action.GetResource()
		if gvr.Group == "networking.istio.io" && gvr.Version == "v1" {
			return true, nil, &meta.NoResourceMatchError{PartialResource: gvr}
		}
		return false, nil, nil
	})

	got, err := FromKubernetes(context.Background(), kubeClient, dynClient, KubeOptions{})
	if err != nil {
		t.Fatalf("FromKubernetes unexpected error: %v", err)
	}

	want := []model.Target{
		{
			Host:      "203.0.113.10",
			Port:      443,
			SNI:       "shop.example.com",
			Namespace: "edge",
			Labels:    map[string]string{"tier": "1"},
		},
		{
			Host:      "203.0.113.10",
			Port:      8443,
			SNI:       "tcp.example.com",
			Namespace: "edge",
			Labels:    map[string]string{"tier": "1"},
		},
		{
			Host:      "api.example.com",
			Port:      443,
			SNI:       "api.example.com",
			Namespace: "edge",
			Labels:    map[string]string{"mesh": "istio"},
		},
		{
			Host:      "checkout.example.com",
			Port:      443,
			SNI:       "checkout.example.com",
			Namespace: "payments",
			Labels:    map[string]string{"app": "checkout"},
		},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("Ingress/Gateway/Istio discovery mismatch (-want +got):\n%s", diff)
	}
}

func TestFromKubernetesNamespaceFilteringAndReadOnlyActions(t *testing.T) {
	t.Parallel()

	kubeClient := kubefake.NewClientset(
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "pay-svc", Namespace: "payments"},
			Spec: corev1.ServiceSpec{
				Ports: []corev1.ServicePort{{Name: "https", Port: 443}},
			},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "other-svc", Namespace: "kube-system"},
			Spec: corev1.ServiceSpec{
				Ports: []corev1.ServicePort{{Name: "https", Port: 443}},
			},
		},
	)
	dynClient := newFakeDynamicClientWithMissingCRDs(t)

	got, err := FromKubernetes(context.Background(), kubeClient, dynClient, KubeOptions{
		Namespaces: []string{"payments", "edge"},
	})
	if err != nil {
		t.Fatalf("FromKubernetes unexpected error: %v", err)
	}

	want := []model.Target{
		{Host: "pay-svc.payments.svc", Port: 443, Namespace: "payments", Service: "pay-svc"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("Namespace-filtered discovery mismatch (-want +got):\n%s", diff)
	}

	for _, action := range kubeClient.Actions() {
		if action.GetVerb() != "list" {
			t.Errorf("expected read-only list verb on kubeClient, got %q on %s", action.GetVerb(), action.GetResource().Resource)
		}
	}
	for _, action := range dynClient.Actions() {
		if action.GetVerb() != "list" {
			t.Errorf("expected read-only list verb on dynClient, got %q on %s", action.GetVerb(), action.GetResource().Resource)
		}
	}
}

func TestLoadKubeClientsWithTempKubeconfig(t *testing.T) {
	t.Parallel()

	kubeconfig := `apiVersion: v1
kind: Config
clusters:
- name: prod-cluster
  cluster:
    server: https://127.0.0.1:6443
contexts:
- name: prod
  context:
    cluster: prod-cluster
    user: viewer
current-context: prod
users:
- name: viewer
  user:
    token: test-token-not-real
`
	dir := t.TempDir()
	path := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(path, []byte(kubeconfig), 0o600); err != nil {
		t.Fatalf("write temp kubeconfig: %v", err)
	}

	rules := &clientcmd.ClientConfigLoadingRules{ExplicitPath: path}
	kubeClient, dynClient, err := loadKubeClientsWithRules(rules, "prod")
	if err != nil {
		t.Fatalf("loadKubeClientsWithRules unexpected error: %v", err)
	}
	if kubeClient == nil || dynClient == nil {
		t.Fatal("expected non-nil kubeClient and dynClient")
	}

	if _, _, err := loadKubeClientsWithRules(rules, "missing-context"); err == nil {
		t.Fatal("expected error for unknown kubeconfig context")
	}
}

func allGatewayGVRListKinds() map[schema.GroupVersionResource]string {
	m := make(map[schema.GroupVersionResource]string, len(gatewayAPIGVRs)+len(istioGatewayGVRs))
	for _, gvr := range gatewayAPIGVRs {
		m[gvr] = "GatewayList"
	}
	for _, gvr := range istioGatewayGVRs {
		m[gvr] = "GatewayList"
	}
	return m
}

func newFakeDynamicClientWithMissingCRDs(t *testing.T) *dynfake.FakeDynamicClient {
	t.Helper()
	client := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), allGatewayGVRListKinds())
	client.PrependReactor("list", "gateways", func(action k8stesting.Action) (bool, runtime.Object, error) {
		gvr := action.GetResource()
		if gvr.Group == "gateway.networking.k8s.io" {
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: gvr.Group, Resource: gvr.Resource}, "")
		}
		return true, nil, &meta.NoResourceMatchError{PartialResource: gvr}
	})
	return client
}
