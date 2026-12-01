// SPDX-License-Identifier: Apache-2.0

package consul

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	sigsyaml "sigs.k8s.io/yaml"
)

type parsedAgentConfig struct {
	format        string // "json" or "hcl"
	currentCurves []string
	consulVersion string
	envoyVersion  string
}

func parseAgentJSON(data []byte) (parsedAgentConfig, error) {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return parsedAgentConfig{}, fmt.Errorf("parse consul json config: %w", err)
	}
	if raw == nil {
		return parsedAgentConfig{}, fmt.Errorf("empty consul json config")
	}

	curves := extractJSONCurves(raw)
	return parsedAgentConfig{
		format:        "json",
		currentCurves: curves,
	}, nil
}

func extractJSONCurves(raw map[string]any) []string {
	if tlsMap, ok := raw["tls"].(map[string]any); ok {
		if defMap, ok := tlsMap["defaults"].(map[string]any); ok {
			if c := toStringSlice(defMap["tls_ecdh_curves"]); len(c) > 0 {
				return c
			}
		}
		if c := toStringSlice(tlsMap["tls_ecdh_curves"]); len(c) > 0 {
			return c
		}
	}
	return toStringSlice(raw["tls_ecdh_curves"])
}

func updateAgentJSON(data []byte, curves []string) ([]byte, error) {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse consul json config: %w", err)
	}
	if raw == nil {
		raw = make(map[string]any)
	}

	if slices.Equal(extractJSONCurves(raw), curves) {
		return slices.Clone(data), nil
	}

	curveVals := make([]any, len(curves))
	for i, c := range curves {
		curveVals[i] = c
	}

	if _, hasTop := raw["tls_ecdh_curves"]; hasTop {
		if _, hasTLS := raw["tls"]; !hasTLS {
			raw["tls_ecdh_curves"] = curveVals
			return marshalJSONPretty(raw)
		}
	}

	tlsMap, ok := raw["tls"].(map[string]any)
	if !ok {
		tlsMap = make(map[string]any)
		raw["tls"] = tlsMap
	}

	if _, hasTLSLevel := tlsMap["tls_ecdh_curves"]; hasTLSLevel {
		if _, hasDefaults := tlsMap["defaults"]; !hasDefaults {
			tlsMap["tls_ecdh_curves"] = curveVals
			return marshalJSONPretty(raw)
		}
	}

	defMap, ok := tlsMap["defaults"].(map[string]any)
	if !ok {
		defMap = make(map[string]any)
		tlsMap["defaults"] = defMap
	}
	defMap["tls_ecdh_curves"] = curveVals
	return marshalJSONPretty(raw)
}

func marshalJSONPretty(v any) ([]byte, error) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal consul json config: %w", err)
	}
	return append(out, '\n'), nil
}

func toStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

type hclBracketSpan struct {
	start int // index of '['
	end   int // index after ']'
}

func parseAgentHCL(data []byte) (parsedAgentConfig, error) {
	src := string(data)
	curves, _, err := findHCLCurves(src)
	if err != nil {
		return parsedAgentConfig{}, err
	}

	consulVer := extractCommentMeta(src, "consul-version")
	envoyVer := extractCommentMeta(src, "envoy-version")

	return parsedAgentConfig{
		format:        "hcl",
		currentCurves: curves,
		consulVersion: consulVer,
		envoyVersion:  envoyVer,
	}, nil
}

func updateAgentHCL(data []byte, curves []string) ([]byte, error) {
	src := string(data)
	existing, span, err := findHCLCurves(src)
	if err != nil {
		return nil, err
	}
	if slices.Equal(existing, curves) && span.end > span.start {
		return slices.Clone(data), nil
	}

	formattedList := formatHCLStringList(curves)
	if span.end > span.start {
		updated := src[:span.start] + formattedList + src[span.end:]
		return []byte(updated), nil
	}

	// Insert into existing defaults { ... } inside tls { ... }, or tls { ... }, or append block.
	if idx := findBlockBodyInsertOffset(src, "defaults"); idx >= 0 {
		indent := detectLineIndent(src, idx) + "  "
		line := fmt.Sprintf("%stls_ecdh_curves = %s\n", indent, formattedList)
		return []byte(src[:idx] + line + src[idx:]), nil
	}
	if idx := findBlockBodyInsertOffset(src, "tls"); idx >= 0 {
		indent := detectLineIndent(src, idx) + "  "
		block := fmt.Sprintf("%sdefaults {\n%s  tls_ecdh_curves = %s\n%s}\n", indent, indent, formattedList, indent)
		return []byte(src[:idx] + block + src[idx:]), nil
	}

	var b strings.Builder
	b.WriteString(src)
	if len(src) > 0 && !strings.HasSuffix(src, "\n") {
		b.WriteByte('\n')
	}
	if len(strings.TrimSpace(src)) > 0 {
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "tls {\n  defaults {\n    tls_ecdh_curves = %s\n  }\n}\n", formattedList)
	return []byte(b.String()), nil
}

func formatHCLStringList(items []string) string {
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = fmt.Sprintf("%q", item)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func findHCLCurves(src string) ([]string, hclBracketSpan, error) {
	n := len(src)
	i := 0
	for i < n {
		if src[i] == '#' {
			i = skipToLineEnd(src, i)
			continue
		}
		if i+1 < n && src[i] == '/' && src[i+1] == '/' {
			i = skipToLineEnd(src, i)
			continue
		}
		if i+1 < n && src[i] == '/' && src[i+1] == '*' {
			i = skipBlockComment(src, i+2)
			continue
		}
		if src[i] == '"' {
			i = skipHCLString(src, i+1)
			continue
		}

		if isIdentStart(src[i]) {
			start := i
			for i < n && isIdentChar(src[i]) {
				i++
			}
			ident := src[start:i]
			if ident != "tls_ecdh_curves" {
				continue
			}

			j := skipHorizontalWS(src, i)
			if j >= n || src[j] != '=' {
				continue
			}
			j = skipHCLWhitespaceAndComments(src, j+1)
			if j >= n || src[j] != '[' {
				return nil, hclBracketSpan{}, fmt.Errorf("expected '[' after tls_ecdh_curves =")
			}

			curves, endIdx, err := parseHCLStringList(src, j)
			if err != nil {
				return nil, hclBracketSpan{}, err
			}
			return curves, hclBracketSpan{start: j, end: endIdx}, nil
		}
		i++
	}
	return nil, hclBracketSpan{}, nil
}

func parseHCLStringList(src string, openBracket int) ([]string, int, error) {
	n := len(src)
	i := openBracket + 1
	var items []string

	for i < n {
		i = skipHCLWhitespaceAndComments(src, i)
		if i >= n {
			return nil, 0, fmt.Errorf("unterminated tls_ecdh_curves list in HCL config")
		}
		switch src[i] {
		case ']':
			return items, i + 1, nil
		case ',':
			i++
		case '"':
			val, next, err := readHCLString(src, i+1)
			if err != nil {
				return nil, 0, err
			}
			if trimmed := strings.TrimSpace(val); trimmed != "" {
				items = append(items, trimmed)
			}
			i = next
		default:
			return nil, 0, fmt.Errorf("unexpected token %q inside tls_ecdh_curves HCL list", src[i])
		}
	}
	return nil, 0, fmt.Errorf("unterminated tls_ecdh_curves list in HCL config")
}

func skipToLineEnd(src string, i int) int {
	for i < len(src) && src[i] != '\n' {
		i++
	}
	return i
}

func skipBlockComment(src string, i int) int {
	for i+1 < len(src) {
		if src[i] == '*' && src[i+1] == '/' {
			return i + 2
		}
		i++
	}
	return len(src)
}

func skipHCLString(src string, i int) int {
	for i < len(src) {
		if src[i] == '\\' && i+1 < len(src) {
			i += 2
			continue
		}
		if src[i] == '"' {
			return i + 1
		}
		i++
	}
	return len(src)
}

func readHCLString(src string, i int) (string, int, error) {
	var b strings.Builder
	for i < len(src) {
		if src[i] == '\\' && i+1 < len(src) {
			b.WriteByte(src[i+1])
			i += 2
			continue
		}
		if src[i] == '"' {
			return b.String(), i + 1, nil
		}
		b.WriteByte(src[i])
		i++
	}
	return "", 0, fmt.Errorf("unterminated string in HCL tls_ecdh_curves")
}

func skipHorizontalWS(src string, i int) int {
	for i < len(src) && (src[i] == ' ' || src[i] == '\t') {
		i++
	}
	return i
}

func skipHCLWhitespaceAndComments(src string, i int) int {
	n := len(src)
	for i < n {
		switch {
		case src[i] == ' ' || src[i] == '\t' || src[i] == '\r' || src[i] == '\n':
			i++
		case src[i] == '#':
			i = skipToLineEnd(src, i)
		case i+1 < n && src[i] == '/' && src[i+1] == '/':
			i = skipToLineEnd(src, i)
		case i+1 < n && src[i] == '/' && src[i+1] == '*':
			i = skipBlockComment(src, i+2)
		default:
			return i
		}
	}
	return i
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isIdentChar(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9') || b == '-'
}

func findBlockBodyInsertOffset(src, blockName string) int {
	re := regexp.MustCompile(`(?m)^[ \t]*` + regexp.QuoteMeta(blockName) + `[ \t]*\{[ \t]*(?:#[^\n]*)?\r?\n`)
	loc := re.FindStringIndex(src)
	if loc == nil {
		return -1
	}
	return loc[1]
}

func detectLineIndent(src string, offset int) string {
	lineStart := strings.LastIndexByte(src[:offset-1], '\n')
	if lineStart < 0 {
		lineStart = 0
	} else {
		lineStart++
	}
	var b strings.Builder
	for i := lineStart; i < offset; i++ {
		if src[i] == ' ' || src[i] == '\t' {
			b.WriteByte(src[i])
		} else {
			break
		}
	}
	return b.String()
}

func extractCommentMeta(src, key string) string {
	prefix := "cagility:" + key + "="
	for _, line := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "//") {
			continue
		}
		if idx := strings.Index(trimmed, prefix); idx >= 0 {
			val := strings.TrimSpace(trimmed[idx+len(prefix):])
			if fields := strings.Fields(val); len(fields) > 0 {
				return fields[0]
			}
		}
	}
	return ""
}

func extractMeshCRDState(obj *unstructured.Unstructured) (incoming, outgoing []string) {
	if obj == nil {
		return nil, nil
	}
	in, _, _ := unstructured.NestedStringSlice(obj.Object, "spec", "tls", "incoming", "ecdhCurves")
	out, _, _ := unstructured.NestedStringSlice(obj.Object, "spec", "tls", "outgoing", "ecdhCurves")
	return in, out
}

func updateMeshCRDObject(obj *unstructured.Unstructured, curves []string) (*unstructured.Unstructured, bool, error) {
	if obj == nil {
		return nil, false, fmt.Errorf("mesh CRD object is nil")
	}
	in, out := extractMeshCRDState(obj)
	if slices.Equal(in, curves) && slices.Equal(out, curves) {
		return obj.DeepCopy(), false, nil
	}

	copyObj := obj.DeepCopy()
	if err := unstructured.SetNestedStringSlice(copyObj.Object, curves, "spec", "tls", "incoming", "ecdhCurves"); err != nil {
		return nil, false, fmt.Errorf("set spec.tls.incoming.ecdhCurves: %w", err)
	}
	if err := unstructured.SetNestedStringSlice(copyObj.Object, curves, "spec", "tls", "outgoing", "ecdhCurves"); err != nil {
		return nil, false, fmt.Errorf("set spec.tls.outgoing.ecdhCurves: %w", err)
	}
	return copyObj, true, nil
}

func renderUnstructuredYAML(obj *unstructured.Unstructured) (string, error) {
	raw, err := sigsyaml.Marshal(obj.Object)
	if err != nil {
		return "", fmt.Errorf("marshal unstructured yaml: %w", err)
	}
	return string(raw), nil
}

func parseUnstructuredYAML(data []byte) (*unstructured.Unstructured, bool, error) {
	var objMap map[string]any
	if err := sigsyaml.Unmarshal(data, &objMap); err != nil {
		return nil, false, fmt.Errorf("parse yaml manifest: %w", err)
	}
	if len(objMap) == 0 {
		return nil, false, fmt.Errorf("empty yaml manifest")
	}
	obj := &unstructured.Unstructured{Object: objMap}
	apiVer := obj.GetAPIVersion()
	kind := obj.GetKind()
	if !strings.HasPrefix(apiVer, "consul.hashicorp.com/") || kind != "Mesh" {
		return nil, false, nil
	}
	return obj, true, nil
}
