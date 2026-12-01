// SPDX-License-Identifier: Apache-2.0

package istio

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

type manifestKind string

const (
	kindConfigMap     manifestKind = "ConfigMap"
	kindIstioOperator manifestKind = "IstioOperator"
	kindMeshConfig    manifestKind = "MeshConfig"
)

const (
	complianceAnnotationKey = "cagility.example/in-mesh-pqc-policy"
	complianceAnnotationVal = "pqc"
	compliancePolicyEnvKey  = "COMPLIANCE_POLICY"
	compliancePolicyEnvVal  = "pqc"
)

type parsedManifest struct {
	kind             manifestKind
	name             string
	namespace        string
	labels           map[string]string
	annotations      map[string]string
	istioVersion     string
	envoyVersion     string
	currentCurves    []string
	hasCompliancePol bool
}

func parseManifestBytes(data []byte) (parsedManifest, error) {
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return parsedManifest{}, fmt.Errorf("parse istio yaml: %w", err)
	}
	if len(raw) == 0 {
		return parsedManifest{}, fmt.Errorf("empty istio yaml manifest")
	}

	kindStr, _ := raw["kind"].(string)
	metaMap, _ := raw["metadata"].(map[string]any)
	name, _ := metaMap["name"].(string)
	ns, _ := metaMap["namespace"].(string)
	labels := toStringMap(metaMap["labels"])
	annotations := toStringMap(metaMap["annotations"])

	pm := parsedManifest{
		name:         strings.TrimSpace(name),
		namespace:    strings.TrimSpace(ns),
		labels:       labels,
		annotations:  annotations,
		istioVersion: extractIstioVersion(labels, annotations),
		envoyVersion: extractEnvoyVersion(labels, annotations),
	}

	switch kindStr {
	case string(kindConfigMap):
		pm.kind = kindConfigMap
		dataMap, _ := raw["data"].(map[string]any)
		meshStr, ok := dataMap["mesh"].(string)
		if !ok {
			return parsedManifest{}, fmt.Errorf("configmap %q missing data.mesh key", pm.name)
		}
		curves, hasComp, err := parseMeshConfigYAML([]byte(meshStr))
		if err != nil {
			return parsedManifest{}, fmt.Errorf("parse data.mesh in configmap %q: %w", pm.name, err)
		}
		pm.currentCurves = curves
		pm.hasCompliancePol = hasComp || annotations[complianceAnnotationKey] == complianceAnnotationVal
		return pm, nil

	case string(kindIstioOperator):
		pm.kind = kindIstioOperator
		specMap, _ := raw["spec"].(map[string]any)
		meshCfg, _ := specMap["meshConfig"].(map[string]any)
		pm.currentCurves = extractCurvesFromMeshMap(meshCfg)
		pm.hasCompliancePol = hasComplianceInMeshMap(meshCfg) || annotations[complianceAnnotationKey] == complianceAnnotationVal
		return pm, nil

	default:
		pm.kind = kindMeshConfig
		curves, hasComp, err := parseMeshConfigYAML(data)
		if err != nil {
			return parsedManifest{}, err
		}
		pm.currentCurves = curves
		pm.hasCompliancePol = hasComp || annotations[complianceAnnotationKey] == complianceAnnotationVal
		return pm, nil
	}
}

func parseMeshConfigYAML(data []byte) ([]string, bool, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, false, nil
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, false, fmt.Errorf("parse meshConfig yaml: %w", err)
	}
	if nested, ok := raw["meshConfig"].(map[string]any); ok {
		return extractCurvesFromMeshMap(nested), hasComplianceInMeshMap(nested), nil
	}
	return extractCurvesFromMeshMap(raw), hasComplianceInMeshMap(raw), nil
}

func extractCurvesFromMeshMap(m map[string]any) []string {
	if m == nil {
		return nil
	}
	tlsDefaults, ok := m["tlsDefaults"].(map[string]any)
	if !ok {
		return nil
	}
	rawCurves, ok := tlsDefaults["ecdhCurves"].([]any)
	if !ok {
		return nil
	}
	curves := make([]string, 0, len(rawCurves))
	for _, item := range rawCurves {
		if s, ok := item.(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				curves = append(curves, trimmed)
			}
		}
	}
	return curves
}

func hasComplianceInMeshMap(m map[string]any) bool {
	if m == nil {
		return false
	}
	dc, ok := m["defaultConfig"].(map[string]any)
	if !ok {
		return false
	}
	pm, ok := dc["proxyMetadata"].(map[string]any)
	if !ok {
		return false
	}
	v, _ := pm[compliancePolicyEnvKey].(string)
	return strings.EqualFold(strings.TrimSpace(v), compliancePolicyEnvVal)
}

func updateMeshYAMLString(meshYAML string, curves []string, setCompliance bool) (string, error) {
	var doc yaml.Node
	if len(strings.TrimSpace(meshYAML)) > 0 {
		if err := yaml.Unmarshal([]byte(meshYAML), &doc); err != nil {
			return "", fmt.Errorf("parse mesh yaml: %w", err)
		}
	}
	root := ensureMappingDoc(&doc)

	meshRoot := root
	if nested := findMapValue(root, "meshConfig"); nested != nil && nested.Kind == yaml.MappingNode {
		meshRoot = nested
	}

	tlsDefaults := ensureMappingChild(meshRoot, "tlsDefaults")
	setStringSequence(tlsDefaults, "ecdhCurves", curves)

	if setCompliance {
		defaultCfg := ensureMappingChild(meshRoot, "defaultConfig")
		proxyMeta := ensureMappingChild(defaultCfg, "proxyMetadata")
		setScalarValue(proxyMeta, compliancePolicyEnvKey, compliancePolicyEnvVal)
	}

	return encodeYAMLNode(&doc)
}

func updateManifestBytes(raw []byte, curves []string, setCompliance bool) ([]byte, error) {
	parsed, err := parseManifestBytes(raw)
	if err != nil {
		return nil, err
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse istio yaml: %w", err)
	}
	root := ensureMappingDoc(&doc)

	switch parsed.kind {
	case kindConfigMap:
		dataNode := ensureMappingChild(root, "data")
		meshScalar := findMapValue(dataNode, "mesh")
		if meshScalar == nil {
			return nil, fmt.Errorf("configmap missing data.mesh")
		}
		updatedMesh, err := updateMeshYAMLString(meshScalar.Value, curves, setCompliance)
		if err != nil {
			return nil, err
		}
		meshScalar.Kind = yaml.ScalarNode
		meshScalar.Tag = "!!str"
		meshScalar.Value = updatedMesh
		if strings.Contains(updatedMesh, "\n") {
			meshScalar.Style = yaml.LiteralStyle
		}
		if setCompliance {
			metaNode := ensureMappingChild(root, "metadata")
			annNode := ensureMappingChild(metaNode, "annotations")
			setScalarValue(annNode, complianceAnnotationKey, complianceAnnotationVal)
		}
		out, err := encodeYAMLNode(&doc)
		if err != nil {
			return nil, err
		}
		return []byte(out), nil

	case kindIstioOperator:
		specNode := ensureMappingChild(root, "spec")
		meshCfgNode := ensureMappingChild(specNode, "meshConfig")
		tlsDefaults := ensureMappingChild(meshCfgNode, "tlsDefaults")
		setStringSequence(tlsDefaults, "ecdhCurves", curves)
		if setCompliance {
			defaultCfg := ensureMappingChild(meshCfgNode, "defaultConfig")
			proxyMeta := ensureMappingChild(defaultCfg, "proxyMetadata")
			setScalarValue(proxyMeta, compliancePolicyEnvKey, compliancePolicyEnvVal)
			metaNode := ensureMappingChild(root, "metadata")
			annNode := ensureMappingChild(metaNode, "annotations")
			setScalarValue(annNode, complianceAnnotationKey, complianceAnnotationVal)
		}
		out, err := encodeYAMLNode(&doc)
		if err != nil {
			return nil, err
		}
		return []byte(out), nil

	default:
		out, err := updateMeshYAMLString(string(raw), curves, setCompliance)
		if err != nil {
			return nil, err
		}
		return []byte(out), nil
	}
}

func ensureMappingDoc(doc *yaml.Node) *yaml.Node {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		doc.Kind = yaml.DocumentNode
		doc.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		doc.Content[0] = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	}
	return doc.Content[0]
}

func findMapValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func ensureMappingChild(m *yaml.Node, key string) *yaml.Node {
	if existing := findMapValue(m, key); existing != nil && existing.Kind == yaml.MappingNode {
		return existing
	}
	keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	valNode := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = valNode
			return valNode
		}
	}
	m.Content = append(m.Content, keyNode, valNode)
	return valNode
}

func setStringSequence(m *yaml.Node, key string, values []string) {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, v := range values {
		seq.Content = append(seq.Content, &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: v,
		})
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = seq
			return
		}
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		seq,
	)
}

func setScalarValue(m *yaml.Node, key, value string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1].Kind = yaml.ScalarNode
			m.Content[i+1].Tag = "!!str"
			m.Content[i+1].Style = 0
			m.Content[i+1].Value = value
			return
		}
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value},
	)
}

func encodeYAMLNode(doc *yaml.Node) (string, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return "", fmt.Errorf("encode yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return "", fmt.Errorf("close yaml encoder: %w", err)
	}
	return buf.String(), nil
}

func toStringMap(v any) map[string]string {
	rawMap, ok := v.(map[string]any)
	if !ok || len(rawMap) == 0 {
		return nil
	}
	out := make(map[string]string, len(rawMap))
	for k, val := range rawMap {
		if s, ok := val.(string); ok {
			out[k] = s
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractIstioVersion(labels, annotations map[string]string) string {
	candidates := []string{
		labels["operator.istio.io/version"],
		annotations["operator.istio.io/version"],
		annotations["cagility.example/istio-version"],
		labels["app.kubernetes.io/version"],
		annotations["app.kubernetes.io/version"],
		labels["istio.io/version"],
	}
	for _, c := range candidates {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func extractEnvoyVersion(labels, annotations map[string]string) string {
	candidates := []string{
		annotations["cagility.example/envoy-version"],
		annotations["proxy.istio.io/version"],
		labels["envoy.io/version"],
		annotations["envoy.io/version"],
	}
	for _, c := range candidates {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func equalStringSlices(a, b []string) bool {
	return slices.Equal(a, b)
}
