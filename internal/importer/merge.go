// SPDX-License-Identifier: Apache-2.0

package importer

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/omarharoun/cagility/internal/groups"
)

const defaultToolName = "cagility"

// Option configures CBOM merging behavior.
type Option func(*mergeConfig)

type mergeConfig struct {
	toolVersion  string
	timestamp    time.Time
	serialNumber string
	registry     *groups.Registry
}

// WithToolVersion sets the cagility tool version recorded in the merged BOM metadata.
func WithToolVersion(version string) Option {
	return func(c *mergeConfig) {
		c.toolVersion = version
	}
}

// WithTimestamp overrides the merged BOM metadata timestamp.
func WithTimestamp(ts time.Time) Option {
	return func(c *mergeConfig) {
		c.timestamp = ts
	}
}

// WithSerialNumber overrides the deterministic BOM serialNumber (must be urn:uuid:...).
func WithSerialNumber(serial string) Option {
	return func(c *mergeConfig) {
		c.serialNumber = serial
	}
}

// WithGroupRegistry overrides the TLS key-exchange group registry used for canonical deduplication.
func WithGroupRegistry(reg *groups.Registry) Option {
	return func(c *mergeConfig) {
		c.registry = reg
	}
}

// Merge combines a live cagility CBOM with zero or more imported CBOMkit BOMs into
// a single deterministic CycloneDX 1.7 BOM with deduplicated assets and provenance tags.
func Merge(live *cdx.BOM, imported []*cdx.BOM, opts ...Option) (*cdx.BOM, error) {
	cfg, err := resolveMergeConfig(opts)
	if err != nil {
		return nil, err
	}

	builder := newInventoryBuilder(cfg.registry)
	allBOMs := make([]*cdx.BOM, 0, 1+len(imported))
	allBOMs = append(allBOMs, live)
	allBOMs = append(allBOMs, imported...)

	if live != nil {
		builder.addBOM(0, live, true)
	}
	for i, imp := range imported {
		if imp != nil {
			builder.addBOM(i+1, imp, false)
		}
	}
	builder.reconcileSignatureAlgorithms()

	usedRefs := make(map[string]struct{})
	bomRefMaps := make([]map[string]string, len(allBOMs))
	for i := range bomRefMaps {
		bomRefMaps[i] = make(map[string]string)
	}
	validRefs := make(map[string]struct{})

	assignServiceRefs(builder.services, usedRefs, bomRefMaps, validRefs)
	assignComponentRefs(builder.components, usedRefs, bomRefMaps, validRefs)

	services := finalizeServices(builder.services)
	components := finalizeComponents(builder.components, usedRefs, bomRefMaps, validRefs)
	dependencies := finalizeDependencies(allBOMs, bomRefMaps, validRefs)

	out := cdx.NewBOM()
	out.SpecVersion = cdx.SpecVersion1_7
	out.Version = 1
	out.Metadata = buildMetadata(cfg, allBOMs)

	if len(services) > 0 {
		out.Services = &services
	}
	if len(components) > 0 {
		out.Components = &components
	}
	if len(dependencies) > 0 {
		out.Dependencies = &dependencies
	}

	if cfg.serialNumber != "" {
		out.SerialNumber = cfg.serialNumber
	} else {
		out.SerialNumber = deterministicMergedSerial(services, components, dependencies)
	}

	return out, nil
}

// MergeJSON parses a live cagility CBOM JSON document and zero or more CBOMkit JSON
// documents, merges them deterministically, and encodes the result as CycloneDX 1.7 JSON.
func MergeJSON(liveJSON []byte, importedJSON [][]byte, opts ...Option) ([]byte, error) {
	var live *cdx.BOM
	if len(bytes.TrimSpace(liveJSON)) > 0 {
		parsed, err := LoadCBOM(liveJSON)
		if err != nil {
			return nil, fmt.Errorf("load live CBOM: %w", err)
		}
		live = parsed
	}

	imported := make([]*cdx.BOM, 0, len(importedJSON))
	for i, raw := range importedJSON {
		if len(bytes.TrimSpace(raw)) == 0 {
			return nil, fmt.Errorf("imported CBOM[%d] is empty", i)
		}
		parsed, err := LoadCBOM(raw)
		if err != nil {
			return nil, fmt.Errorf("load imported CBOM[%d]: %w", i, err)
		}
		imported = append(imported, parsed)
	}

	if live == nil && len(imported) == 0 {
		return nil, fmt.Errorf("merge CBOM JSON: no live or imported CBOM provided")
	}

	merged, err := Merge(live, imported, opts...)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	enc := cdx.NewBOMEncoder(&buf, cdx.BOMFileFormatJSON).SetPretty(true).SetEscapeHTML(false)
	if err := enc.Encode(merged); err != nil {
		return nil, fmt.Errorf("encode merged CycloneDX CBOM: %w", err)
	}
	return buf.Bytes(), nil
}

func resolveMergeConfig(opts []Option) (*mergeConfig, error) {
	cfg := &mergeConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	if cfg.registry == nil {
		reg, err := groups.Default()
		if err != nil {
			return nil, fmt.Errorf("load default group registry: %w", err)
		}
		cfg.registry = reg
	}
	return cfg, nil
}

func assignServiceRefs(services []*mergedService, usedRefs map[string]struct{}, bomRefMaps []map[string]string, validRefs map[string]struct{}) {
	sort.Slice(services, func(i, j int) bool {
		if services[i].svc.Name != services[j].svc.Name {
			return services[i].svc.Name < services[j].svc.Name
		}
		return services[i].canonKey < services[j].canonKey
	})

	for _, ms := range services {
		candidate := ms.liveRef
		if candidate == "" {
			candidate = "service:" + shortHash(ms.canonKey, 8)
		}
		ref := claimUniqueRef(candidate, usedRefs)
		ms.bomRef = ref
		validRefs[ref] = struct{}{}
		for _, orig := range ms.origins {
			bomRefMaps[orig.bomIdx][orig.oldRef] = ref
		}
	}
}

func assignComponentRefs(components []*mergedComponent, usedRefs map[string]struct{}, bomRefMaps []map[string]string, validRefs map[string]struct{}) {
	sort.Slice(components, func(i, j int) bool {
		if components[i].kind != components[j].kind {
			return components[i].kind < components[j].kind
		}
		if components[i].comp.Name != components[j].comp.Name {
			return components[i].comp.Name < components[j].comp.Name
		}
		return components[i].canonKey < components[j].canonKey
	})

	for _, mc := range components {
		candidate := canonicalComponentRefCandidate(mc)
		ref := claimUniqueRef(candidate, usedRefs)
		mc.bomRef = ref
		validRefs[ref] = struct{}{}
		for _, orig := range mc.origins {
			bomRefMaps[orig.bomIdx][orig.oldRef] = ref
		}
	}
}

func canonicalComponentRefCandidate(mc *mergedComponent) string {
	switch mc.kind {
	case kindProtocol:
		return "crypto:protocol:" + sanitizeRef(mc.protoType) + ":" + sanitizeRef(mc.protoVersion)
	case kindAlgorithm:
		if mc.liveRef != "" && strings.HasPrefix(mc.liveRef, "crypto:algorithm:") {
			return mc.liveRef
		}
		if mc.algRole == "key-exchange" && mc.algCodepoint != "" {
			name := mc.algCanonGroup
			if name == "" {
				name = mc.comp.Name
			}
			return "crypto:algorithm:group:" + sanitizeRef(name) + "-" + sanitizeRef(mc.algCodepoint)
		}
		role := mc.algRole
		if role == "" {
			role = "unknown"
		}
		return "crypto:algorithm:" + sanitizeRef(role) + ":" + sanitizeRef(mc.comp.Name) + "-" + shortHash(mc.canonKey, 4)
	case kindOtherCrypto:
		assetType := "asset"
		if mc.comp.CryptoProperties != nil && mc.comp.CryptoProperties.AssetType != "" {
			assetType = string(mc.comp.CryptoProperties.AssetType)
		}
		return "crypto:" + sanitizeRef(assetType) + ":" + sanitizeRef(mc.comp.Name) + "-" + shortHash(mc.canonKey, 4)
	default:
		return "component:" + sanitizeRef(string(mc.comp.Type)) + ":" + sanitizeRef(mc.comp.Name) + "-" + shortHash(mc.canonKey, 4)
	}
}

func claimUniqueRef(base string, used map[string]struct{}) string {
	if _, exists := used[base]; !exists {
		used[base] = struct{}{}
		return base
	}
	for n := 2; ; n++ {
		candidate := fmt.Sprintf("%s-%d", base, n)
		if _, exists := used[candidate]; !exists {
			used[candidate] = struct{}{}
			return candidate
		}
	}
}

func finalizeServices(items []*mergedService) []cdx.Service {
	out := make([]cdx.Service, 0, len(items))
	for _, ms := range items {
		svc := ms.svc
		svc.BOMRef = ms.bomRef
		if len(ms.endpoints) > 0 {
			eps := sortedStringKeys(ms.endpoints)
			svc.Endpoints = &eps
		}
		if len(ms.tags) > 0 {
			tags := sortedStringKeys(ms.tags)
			svc.Tags = &tags
		}
		props := buildSortedProperties(ms.props, ms.sources.propertyValue())
		svc.Properties = &props
		out = append(out, svc)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].BOMRef < out[j].BOMRef
	})
	return out
}

func finalizeComponents(items []*mergedComponent, usedRefs map[string]struct{}, bomRefMaps []map[string]string, validRefs map[string]struct{}) []cdx.Component {
	out := make([]cdx.Component, 0, len(items))
	for _, mc := range items {
		comp := mc.comp
		comp.BOMRef = mc.bomRef
		if len(mc.tags) > 0 {
			tags := sortedStringKeys(mc.tags)
			comp.Tags = &tags
		}
		props := buildSortedProperties(mc.props, mc.sources.propertyValue())
		comp.Properties = &props

		if len(mc.occurrences) > 0 {
			occs := finalizeOccurrences(mc.bomRef, mc.occurrences, usedRefs)
			if comp.Evidence == nil {
				comp.Evidence = &cdx.Evidence{}
			}
			comp.Evidence.Occurrences = &occs
		}

		if mc.kind == kindProtocol && comp.CryptoProperties != nil && comp.CryptoProperties.ProtocolProperties != nil {
			pp := comp.CryptoProperties.ProtocolProperties
			pp.CipherSuites = finalizeCipherSuites(mc.cipherSuites, bomRefMaps, validRefs)
			pp.CryptoRefArray = finalizeRefArray(mc.rawProtoRefs, bomRefMaps, validRefs)
			pp.RelatedCryptographicAssets = finalizeRelatedAssets(mc.rawRelated, bomRefMaps, validRefs)
		}

		if mc.kind == kindAlgorithm && comp.CryptoProperties != nil && comp.CryptoProperties.AlgorithmProperties != nil {
			ap := comp.CryptoProperties.AlgorithmProperties
			if len(mc.cryptoFuncs) > 0 {
				fns := make([]cdx.CryptoFunction, 0, len(mc.cryptoFuncs))
				for fn := range mc.cryptoFuncs {
					fns = append(fns, fn)
				}
				sort.Slice(fns, func(i, j int) bool { return fns[i] < fns[j] })
				ap.CryptoFunctions = &fns
			}
			if len(mc.certLevels) > 0 {
				lvls := make([]cdx.CryptoCertificationLevel, 0, len(mc.certLevels))
				for lvl := range mc.certLevels {
					lvls = append(lvls, lvl)
				}
				sort.Slice(lvls, func(i, j int) bool { return lvls[i] < lvls[j] })
				ap.CertificationLevel = &lvls
			}
		}

		out = append(out, comp)
	}

	sort.Slice(out, func(i, j int) bool {
		ki := componentSortRank(out[i])
		kj := componentSortRank(out[j])
		if ki != kj {
			return ki < kj
		}
		if out[i].BOMRef != out[j].BOMRef {
			return out[i].BOMRef < out[j].BOMRef
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

func componentSortRank(c cdx.Component) int {
	if c.Type == cdx.ComponentTypeCryptographicAsset && c.CryptoProperties != nil {
		switch c.CryptoProperties.AssetType {
		case cdx.CryptoAssetTypeProtocol:
			return 0
		case cdx.CryptoAssetTypeAlgorithm:
			return 1
		default:
			return 2
		}
	}
	return 3
}

func finalizeOccurrences(compRef string, occMap map[occKey]cdx.EvidenceOccurrence, usedRefs map[string]struct{}) []cdx.EvidenceOccurrence {
	occs := make([]cdx.EvidenceOccurrence, 0, len(occMap))
	for _, occ := range occMap {
		occs = append(occs, occ)
	}
	sort.Slice(occs, func(i, j int) bool {
		if occs[i].Location != occs[j].Location {
			return occs[i].Location < occs[j].Location
		}
		li, lj := occIntVal(occs[i].Line), occIntVal(occs[j].Line)
		if li != lj {
			return li < lj
		}
		oi, oj := occIntVal(occs[i].Offset), occIntVal(occs[j].Offset)
		if oi != oj {
			return oi < oj
		}
		if occs[i].Symbol != occs[j].Symbol {
			return occs[i].Symbol < occs[j].Symbol
		}
		return occs[i].AdditionalContext < occs[j].AdditionalContext
	})
	for i := range occs {
		if occs[i].BOMRef != "" {
			raw := fmt.Sprintf("%s|%s|%d|%d|%s", compRef, occs[i].Location, occIntVal(occs[i].Line), occIntVal(occs[i].Offset), occs[i].Symbol)
			occs[i].BOMRef = claimUniqueRef("occ:"+shortHash(raw, 6), usedRefs)
		}
	}
	return occs
}

func occIntVal(v *int) int {
	if v == nil {
		return -1
	}
	return *v
}

func finalizeCipherSuites(csMap map[string]*cipherSuiteAccum, bomRefMaps []map[string]string, validRefs map[string]struct{}) *[]cdx.CipherSuite {
	if len(csMap) == 0 {
		return nil
	}
	names := sortedStringKeys(csMap)
	suites := make([]cdx.CipherSuite, 0, len(names))
	for _, name := range names {
		acc := csMap[name]
		cs := cdx.CipherSuite{Name: acc.name}
		if len(acc.tlsGroups) > 0 {
			grps := sortedStringKeys(acc.tlsGroups)
			cs.TLSGroups = &grps
		}
		if len(acc.ident) > 0 {
			ids := sortedStringKeys(acc.ident)
			cs.Identifiers = &ids
		}
		if len(acc.sigSchemes) > 0 {
			sigs := sortedStringKeys(acc.sigSchemes)
			cs.TLSSignatureSchemes = &sigs
		}
		cs.Algorithms = finalizeRefArray(acc.rawAlgs, bomRefMaps, validRefs)
		suites = append(suites, cs)
	}
	return &suites
}

func finalizeRefArray(raw []algRefOrigin, bomRefMaps []map[string]string, validRefs map[string]struct{}) *[]cdx.BOMReference {
	if len(raw) == 0 {
		return nil
	}
	set := make(map[string]struct{})
	for _, item := range raw {
		mapped, ok := bomRefMaps[item.bomIdx][item.oldRef]
		if !ok {
			continue
		}
		if _, valid := validRefs[mapped]; valid {
			set[mapped] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	sorted := sortedStringKeys(set)
	refs := make([]cdx.BOMReference, len(sorted))
	for i, s := range sorted {
		refs[i] = cdx.BOMReference(s)
	}
	return &refs
}

func finalizeRelatedAssets(raw []relatedAssetOrigin, bomRefMaps []map[string]string, validRefs map[string]struct{}) *[]cdx.RelatedCryptographicAsset {
	if len(raw) == 0 {
		return nil
	}
	type relKey struct {
		relType string
		ref     string
	}
	seen := make(map[relKey]struct{})
	for _, item := range raw {
		mapped, ok := bomRefMaps[item.bomIdx][item.oldRef]
		if !ok {
			continue
		}
		if _, valid := validRefs[mapped]; valid {
			seen[relKey{relType: item.relType, ref: mapped}] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]cdx.RelatedCryptographicAsset, 0, len(seen))
	for k := range seen {
		out = append(out, cdx.RelatedCryptographicAsset{
			Type: k.relType,
			Ref:  k.ref,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Ref < out[j].Ref
	})
	return &out
}

func buildSortedProperties(propMap map[propKey]struct{}, sourceVal string) []cdx.Property {
	out := make([]cdx.Property, 0, len(propMap)+1)
	for pk := range propMap {
		out = append(out, cdx.Property{Name: pk.name, Value: pk.value})
	}
	out = append(out, cdx.Property{Name: propSource, Value: sourceVal})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Value < out[j].Value
	})
	return out
}

type depEdges struct {
	dependsOn map[string]struct{}
	provides  map[string]struct{}
}

func finalizeDependencies(boms []*cdx.BOM, bomRefMaps []map[string]string, validRefs map[string]struct{}) []cdx.Dependency {
	graph := make(map[string]*depEdges)
	ensureNode := func(ref string) *depEdges {
		e, ok := graph[ref]
		if !ok {
			e = &depEdges{
				dependsOn: make(map[string]struct{}),
				provides:  make(map[string]struct{}),
			}
			graph[ref] = e
		}
		return e
	}

	for bomIdx, bom := range boms {
		if bom == nil || bom.Dependencies == nil {
			continue
		}
		refMap := bomRefMaps[bomIdx]
		for _, dep := range *bom.Dependencies {
			src, ok := refMap[dep.Ref]
			if !ok {
				continue
			}
			if _, valid := validRefs[src]; !valid {
				continue
			}
			node := ensureNode(src)
			if dep.Dependencies != nil {
				for _, oldTarget := range *dep.Dependencies {
					dst, ok := refMap[oldTarget]
					if !ok || dst == src {
						continue
					}
					if _, valid := validRefs[dst]; !valid {
						continue
					}
					node.dependsOn[dst] = struct{}{}
					ensureNode(dst)
				}
			}
			if dep.Provides != nil {
				for _, oldProv := range *dep.Provides {
					dst, ok := refMap[oldProv]
					if !ok || dst == src {
						continue
					}
					if _, valid := validRefs[dst]; !valid {
						continue
					}
					node.provides[dst] = struct{}{}
					ensureNode(dst)
				}
			}
		}
	}

	if len(graph) == 0 {
		return nil
	}

	refs := sortedStringKeys(graph)
	out := make([]cdx.Dependency, 0, len(refs))
	for _, ref := range refs {
		node := graph[ref]
		d := cdx.Dependency{Ref: ref}
		if len(node.dependsOn) > 0 {
			deps := sortedStringKeys(node.dependsOn)
			d.Dependencies = &deps
		}
		if len(node.provides) > 0 {
			provs := sortedStringKeys(node.provides)
			d.Provides = &provs
		}
		out = append(out, d)
	}
	return out
}

func buildMetadata(cfg *mergeConfig, boms []*cdx.BOM) *cdx.Metadata {
	type toolKey struct {
		compType cdx.ComponentType
		group    string
		name     string
		version  string
	}
	toolMap := make(map[toolKey]cdx.Component)

	cagilityVersion := cfg.toolVersion
	if cagilityVersion == "" && len(boms) > 0 && boms[0] != nil && boms[0].Metadata != nil && boms[0].Metadata.Tools != nil && boms[0].Metadata.Tools.Components != nil {
		for _, tc := range *boms[0].Metadata.Tools.Components {
			if tc.Name == defaultToolName && tc.Version != "" {
				cagilityVersion = tc.Version
				break
			}
		}
	}
	toolMap[toolKey{
		compType: cdx.ComponentTypeApplication,
		name:     defaultToolName,
		version:  cagilityVersion,
	}] = cdx.Component{
		Type:    cdx.ComponentTypeApplication,
		Name:    defaultToolName,
		Version: cagilityVersion,
	}

	var latestTS time.Time
	for _, bom := range boms {
		if bom == nil || bom.Metadata == nil {
			continue
		}
		if bom.Metadata.Timestamp != "" {
			if ts, err := time.Parse(time.RFC3339, bom.Metadata.Timestamp); err == nil {
				if ts.After(latestTS) {
					latestTS = ts
				}
			}
		}
		if bom.Metadata.Tools != nil {
			if bom.Metadata.Tools.Components != nil {
				for _, tc := range *bom.Metadata.Tools.Components {
					if tc.Name == "" {
						continue
					}
					if tc.Name == defaultToolName && cfg.toolVersion != "" && tc.Version != cfg.toolVersion {
						continue
					}
					ct := tc.Type
					if ct == "" {
						ct = cdx.ComponentTypeApplication
					}
					k := toolKey{compType: ct, group: tc.Group, name: tc.Name, version: tc.Version}
					toolMap[k] = cdx.Component{
						Type:    ct,
						Group:   tc.Group,
						Name:    tc.Name,
						Version: tc.Version,
					}
				}
			}
			// Convert legacy CycloneDX <=1.4 tools array into 1.5+ tool components.
			if bom.Metadata.Tools.Tools != nil {
				for _, lt := range *bom.Metadata.Tools.Tools {
					if lt.Name == "" {
						continue
					}
					k := toolKey{
						compType: cdx.ComponentTypeApplication,
						group:    lt.Vendor,
						name:     lt.Name,
						version:  lt.Version,
					}
					toolMap[k] = cdx.Component{
						Type:    cdx.ComponentTypeApplication,
						Group:   lt.Vendor,
						Name:    lt.Name,
						Version: lt.Version,
					}
				}
			}
		}
	}

	tools := make([]cdx.Component, 0, len(toolMap))
	for _, tc := range toolMap {
		tools = append(tools, tc)
	}
	sort.Slice(tools, func(i, j int) bool {
		if tools[i].Name != tools[j].Name {
			return tools[i].Name < tools[j].Name
		}
		if tools[i].Group != tools[j].Group {
			return tools[i].Group < tools[j].Group
		}
		if tools[i].Version != tools[j].Version {
			return tools[i].Version < tools[j].Version
		}
		return tools[i].Type < tools[j].Type
	})

	meta := &cdx.Metadata{
		Tools: &cdx.ToolsChoice{
			Components: &tools,
		},
	}

	ts := latestTS
	if !cfg.timestamp.IsZero() {
		ts = cfg.timestamp
	}
	if !ts.IsZero() {
		meta.Timestamp = ts.UTC().Format(time.RFC3339)
	}
	return meta
}

func deterministicMergedSerial(services []cdx.Service, components []cdx.Component, deps []cdx.Dependency) string {
	h := sha256.New()
	_, _ = h.Write([]byte("cagility-merged-cbom-v1\n"))
	for _, s := range services {
		_, _ = fmt.Fprintf(h, "svc|%s|%s\n", s.BOMRef, s.Name)
		if s.Endpoints != nil {
			for _, ep := range *s.Endpoints {
				_, _ = fmt.Fprintf(h, "ep|%s\n", ep)
			}
		}
		if s.Properties != nil {
			for _, p := range *s.Properties {
				_, _ = fmt.Fprintf(h, "sp|%s=%s\n", p.Name, p.Value)
			}
		}
	}
	for _, c := range components {
		_, _ = fmt.Fprintf(h, "cmp|%s|%s|%s|%s\n", c.BOMRef, c.Type, c.Name, c.Version)
		if c.Properties != nil {
			for _, p := range *c.Properties {
				_, _ = fmt.Fprintf(h, "cp|%s=%s\n", p.Name, p.Value)
			}
		}
		if c.Evidence != nil && c.Evidence.Occurrences != nil {
			for _, occ := range *c.Evidence.Occurrences {
				_, _ = fmt.Fprintf(h, "occ|%s|%d|%s\n", occ.Location, occIntVal(occ.Line), occ.Symbol)
			}
		}
	}
	for _, d := range deps {
		_, _ = fmt.Fprintf(h, "dep|%s\n", d.Ref)
		if d.Dependencies != nil {
			for _, target := range *d.Dependencies {
				_, _ = fmt.Fprintf(h, "do|%s\n", target)
			}
		}
		if d.Provides != nil {
			for _, prov := range *d.Provides {
				_, _ = fmt.Fprintf(h, "pr|%s\n", prov)
			}
		}
	}

	sum := h.Sum(nil)
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func sortedStringKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
