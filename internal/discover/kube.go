// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/omarharoun/cagility/internal/model"
)

const (
	// AnnotationProbe opts a Service in ("true") or out ("false") of TLS target discovery.
	AnnotationProbe = "cagility.example/probe"
	// AnnotationTLSPorts lists comma-separated TLS port numbers or port names on a Service.
	AnnotationTLSPorts = "cagility.example/tls-ports"
)

var (
	gatewayAPIGVRs = []schema.GroupVersionResource{
		{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"},
		{Group: "gateway.networking.k8s.io", Version: "v1beta1", Resource: "gateways"},
	}
	istioGatewayGVRs = []schema.GroupVersionResource{
		{Group: "networking.istio.io", Version: "v1", Resource: "gateways"},
		{Group: "networking.istio.io", Version: "v1beta1", Resource: "gateways"},
		{Group: "networking.istio.io", Version: "v1alpha3", Resource: "gateways"},
	}
)

// KubeOptions configures read-only Kubernetes target discovery.
type KubeOptions struct {
	Namespaces []string
}

// LoadKubeClients loads kubeconfig for the given context (or current-context when empty)
// and returns read-capable typed and dynamic Kubernetes clients.
func LoadKubeClients(kubeContext string) (kubernetes.Interface, dynamic.Interface, error) {
	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	return loadKubeClientsWithRules(loadingRules, kubeContext)
}

func loadKubeClientsWithRules(loadingRules *clientcmd.ClientConfigLoadingRules, kubeContext string) (kubernetes.Interface, dynamic.Interface, error) {
	overrides := &clientcmd.ConfigOverrides{}
	if trimmed := strings.TrimSpace(kubeContext); trimmed != "" {
		overrides.CurrentContext = trimmed
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, overrides).ClientConfig()
	if err != nil {
		return nil, nil, fmt.Errorf("load kubeconfig (context %q): %w", kubeContext, err)
	}
	kubeClient, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("create kubernetes client: %w", err)
	}
	dynClient, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("create dynamic client: %w", err)
	}
	return kubeClient, dynClient, nil
}

// FromKubernetes lists Services, Ingresses, Gateway API Gateways, and Istio Gateways
// in read-only mode (list only) and converts TLS-exposing endpoints into sorted, deduplicated targets.
func FromKubernetes(
	ctx context.Context,
	kubeClient kubernetes.Interface,
	dynClient dynamic.Interface,
	opts KubeOptions,
) ([]model.Target, error) {
	if ctx == nil {
		return nil, errors.New("kubernetes discovery context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("kubernetes discovery cancelled: %w", err)
	}
	if kubeClient == nil {
		return nil, errors.New("kubernetes client must not be nil")
	}

	namespaces := normalizeNamespaces(opts.Namespaces)
	if len(namespaces) == 0 {
		// Empty string queries metav1.NamespaceAll in a single list call.
		namespaces = []string{metav1.NamespaceAll}
	}

	var discovered []model.Target

	for _, ns := range namespaces {
		svcs, err := kubeClient.CoreV1().Services(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("list services (namespace %q): %w", nsLabel(ns), err)
		}
		for i := range svcs.Items {
			discovered = append(discovered, targetsFromService(&svcs.Items[i])...)
		}

		ings, err := kubeClient.NetworkingV1().Ingresses(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("list ingresses (namespace %q): %w", nsLabel(ns), err)
		}
		for i := range ings.Items {
			discovered = append(discovered, targetsFromIngress(&ings.Items[i])...)
		}
	}

	if dynClient != nil {
		gwItems, err := listDynamicWithFallback(ctx, dynClient, namespaces, gatewayAPIGVRs)
		if err != nil {
			return nil, fmt.Errorf("list Gateway API gateways: %w", err)
		}
		for i := range gwItems {
			discovered = append(discovered, targetsFromGatewayAPI(&gwItems[i])...)
		}

		istioItems, err := listDynamicWithFallback(ctx, dynClient, namespaces, istioGatewayGVRs)
		if err != nil {
			return nil, fmt.Errorf("list Istio gateways: %w", err)
		}
		for i := range istioItems {
			discovered = append(discovered, targetsFromIstioGateway(&istioItems[i])...)
		}
	}

	return deduplicateAndSort(discovered), nil
}

func targetsFromService(svc *corev1.Service) []model.Target {
	if svc == nil {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(svc.Annotations[AnnotationProbe]), "false") {
		return nil
	}

	probeOptIn := strings.EqualFold(strings.TrimSpace(svc.Annotations[AnnotationProbe]), "true")
	explicitPorts, hasExplicitPorts := parseTLSPortAnnotation(svc.Annotations[AnnotationTLSPorts])

	var targets []model.Target
	host := fmt.Sprintf("%s.%s.svc", svc.Name, svc.Namespace)

	for _, port := range svc.Spec.Ports {
		if port.Port <= 0 {
			continue
		}
		if port.Protocol != "" && port.Protocol != corev1.ProtocolTCP {
			continue
		}

		matched := false
		if hasExplicitPorts && matchesExplicitPort(port, explicitPorts) {
			matched = true
		} else if isTLSPortName(port.Name) || isTLSAppProtocol(port.AppProtocol) {
			matched = true
		} else if probeOptIn && !hasExplicitPorts {
			matched = true
		}

		if !matched {
			continue
		}

		targets = append(targets, model.Target{
			Host:      host,
			Port:      int(port.Port),
			Namespace: svc.Namespace,
			Service:   svc.Name,
			Labels:    maps.Clone(svc.Labels),
		})
	}
	return targets
}

func targetsFromIngress(ing *networkingv1.Ingress) []model.Target {
	if ing == nil {
		return nil
	}
	var targets []model.Target
	for _, tlsEntry := range ing.Spec.TLS {
		for _, rawHost := range tlsEntry.Hosts {
			host := strings.TrimSpace(rawHost)
			if host == "" || strings.Contains(host, "*") {
				continue
			}
			targets = append(targets, model.Target{
				Host:      host,
				Port:      443,
				SNI:       host,
				Namespace: ing.Namespace,
				Labels:    maps.Clone(ing.Labels),
			})
		}
	}
	return targets
}

func targetsFromGatewayAPI(obj *unstructured.Unstructured) []model.Target {
	if obj == nil {
		return nil
	}
	listeners, found, err := unstructured.NestedSlice(obj.Object, "spec", "listeners")
	if err != nil || !found {
		return nil
	}

	addresses := extractGatewayAddresses(obj)
	var targets []model.Target

	for _, item := range listeners {
		listener, ok := item.(map[string]any)
		if !ok {
			continue
		}
		proto, _, _ := unstructured.NestedString(listener, "protocol")
		upperProto := strings.ToUpper(strings.TrimSpace(proto))
		if upperProto != "HTTPS" && upperProto != "TLS" {
			continue
		}
		portVal, ok := extractPortInt(listener["port"])
		if !ok {
			continue
		}

		hostname, _, _ := unstructured.NestedString(listener, "hostname")
		hostname = strings.TrimSpace(hostname)
		concreteHost := hostname != "" && !strings.Contains(hostname, "*")

		if concreteHost {
			if len(addresses) > 0 {
				for _, addr := range addresses {
					targets = append(targets, model.Target{
						Host:      addr,
						Port:      portVal,
						SNI:       hostname,
						Namespace: obj.GetNamespace(),
						Labels:    maps.Clone(obj.GetLabels()),
					})
				}
			} else {
				targets = append(targets, model.Target{
					Host:      hostname,
					Port:      portVal,
					SNI:       hostname,
					Namespace: obj.GetNamespace(),
					Labels:    maps.Clone(obj.GetLabels()),
				})
			}
			continue
		}

		for _, addr := range addresses {
			targets = append(targets, model.Target{
				Host:      addr,
				Port:      portVal,
				Namespace: obj.GetNamespace(),
				Labels:    maps.Clone(obj.GetLabels()),
			})
		}
	}

	return targets
}

func targetsFromIstioGateway(obj *unstructured.Unstructured) []model.Target {
	if obj == nil {
		return nil
	}
	servers, found, err := unstructured.NestedSlice(obj.Object, "spec", "servers")
	if err != nil || !found {
		return nil
	}

	var targets []model.Target
	for _, item := range servers {
		server, ok := item.(map[string]any)
		if !ok {
			continue
		}

		tlsMap, hasTLS, _ := unstructured.NestedMap(server, "tls")
		if !hasTLS || len(tlsMap) == 0 {
			continue
		}
		tlsMode, _, _ := unstructured.NestedString(tlsMap, "mode")
		if strings.TrimSpace(tlsMode) == "" {
			continue
		}

		portRaw, _, _ := unstructured.NestedFieldNoCopy(server, "port", "number")
		portVal, ok := extractPortInt(portRaw)
		if !ok {
			continue
		}

		hosts, _, _ := unstructured.NestedStringSlice(server, "hosts")
		for _, rawHost := range hosts {
			host := stripIstioHostNamespace(rawHost)
			if host == "" || strings.Contains(host, "*") {
				continue
			}
			targets = append(targets, model.Target{
				Host:      host,
				Port:      portVal,
				SNI:       host,
				Namespace: obj.GetNamespace(),
				Labels:    maps.Clone(obj.GetLabels()),
			})
		}
	}
	return targets
}

func listDynamicWithFallback(
	ctx context.Context,
	dynClient dynamic.Interface,
	namespaces []string,
	gvrs []schema.GroupVersionResource,
) ([]unstructured.Unstructured, error) {
	for _, gvr := range gvrs {
		var items []unstructured.Unstructured
		crdMissing := false

		for _, ns := range namespaces {
			var res dynamic.ResourceInterface
			if ns == metav1.NamespaceAll {
				res = dynClient.Resource(gvr)
			} else {
				res = dynClient.Resource(gvr).Namespace(ns)
			}

			list, err := res.List(ctx, metav1.ListOptions{})
			if err != nil {
				if isCRDNotInstalled(err) {
					crdMissing = true
					break
				}
				return nil, fmt.Errorf("list %s (namespace %q): %w", gvr.String(), nsLabel(ns), err)
			}
			items = append(items, list.Items...)
		}

		if !crdMissing {
			return items, nil
		}
	}
	return nil, nil
}

func isCRDNotInstalled(err error) bool {
	return meta.IsNoMatchError(err) || apierrors.IsNotFound(err)
}

func extractGatewayAddresses(obj *unstructured.Unstructured) []string {
	for _, path := range [][]string{{"status", "addresses"}, {"spec", "addresses"}} {
		raw, found, err := unstructured.NestedSlice(obj.Object, path...)
		if err != nil || !found || len(raw) == 0 {
			continue
		}
		var addrs []string
		for _, item := range raw {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			val, _, _ := unstructured.NestedString(m, "value")
			if trimmed := strings.TrimSpace(val); trimmed != "" {
				addrs = append(addrs, trimmed)
			}
		}
		if len(addrs) > 0 {
			return addrs
		}
	}
	return nil
}

func extractPortInt(v any) (int, bool) {
	var p int
	switch n := v.(type) {
	case int:
		p = n
	case int32:
		p = int(n)
	case int64:
		p = int(n)
	case float64:
		p = int(n)
	default:
		return 0, false
	}
	if p <= 0 || p > 65535 {
		return 0, false
	}
	return p, true
}

func stripIstioHostNamespace(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if _, after, ok := strings.Cut(trimmed, "/"); ok {
		return strings.TrimSpace(after)
	}
	return trimmed
}

func parseTLSPortAnnotation(raw string) (map[string]struct{}, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, false
	}
	entries := make(map[string]struct{})
	for part := range strings.SplitSeq(trimmed, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			entries[strings.ToLower(p)] = struct{}{}
		}
	}
	if len(entries) == 0 {
		return nil, false
	}
	return entries, true
}

func matchesExplicitPort(port corev1.ServicePort, explicit map[string]struct{}) bool {
	if _, ok := explicit[strconv.Itoa(int(port.Port))]; ok {
		return true
	}
	if port.Name != "" {
		if _, ok := explicit[strings.ToLower(strings.TrimSpace(port.Name))]; ok {
			return true
		}
	}
	return false
}

func isTLSPortName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	switch lower {
	case "https", "tls", "grpcs":
		return true
	}
	return strings.HasPrefix(lower, "https-") ||
		strings.HasSuffix(lower, "-https") ||
		strings.HasPrefix(lower, "tls-") ||
		strings.HasSuffix(lower, "-tls") ||
		strings.HasPrefix(lower, "grpcs-") ||
		strings.HasSuffix(lower, "-grpcs")
}

func isTLSAppProtocol(appProto *string) bool {
	if appProto == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(*appProto)) {
	case "https", "tls", "grpcs", "wss":
		return true
	default:
		return false
	}
}

func normalizeNamespaces(namespaces []string) []string {
	seen := make(map[string]struct{}, len(namespaces))
	out := make([]string, 0, len(namespaces))
	for _, ns := range namespaces {
		trimmed := strings.TrimSpace(ns)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func nsLabel(ns string) string {
	if ns == metav1.NamespaceAll {
		return "*"
	}
	return ns
}

func deduplicateAndSort(targets []model.Target) []model.Target {
	byKey := make(map[string]model.Target, len(targets))
	for _, t := range targets {
		key := t.CanonicalKey()
		existing, exists := byKey[key]
		if !exists {
			byKey[key] = cloneTarget(t)
			continue
		}
		if len(existing.Labels) == 0 && len(t.Labels) > 0 {
			existing.Labels = maps.Clone(t.Labels)
			byKey[key] = existing
		}
	}

	out := make([]model.Target, 0, len(byKey))
	for _, t := range byKey {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b model.Target) int {
		return strings.Compare(a.CanonicalKey(), b.CanonicalKey())
	})
	return out
}
