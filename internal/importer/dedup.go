// SPDX-License-Identifier: Apache-2.0

package importer

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/omarharoun/cagility/internal/groups"
)

const (
	propAssetRole      = "cagility:assetRole" //nolint:gosec // CycloneDX property name, not a credential
	propGroupCodepoint = "cagility:groupCodepoint"
	propSource         = "cagility:source"
)

type sourceFlags struct {
	live     bool
	imported bool
}

func (s sourceFlags) propertyValue() string {
	switch {
	case s.live && s.imported:
		return "live+cbomkit"
	case s.live:
		return "live"
	default:
		return "cbomkit"
	}
}

type refOrigin struct {
	bomIdx int
	oldRef string
}

type mergedService struct {
	canonKey  string
	bomRef    string
	liveRef   string
	svc       cdx.Service
	sources   sourceFlags
	endpoints map[string]struct{}
	props     map[propKey]struct{}
	tags      map[string]struct{}
	origins   []refOrigin
}

type cipherSuiteAccum struct {
	name       string
	tlsGroups  map[string]struct{}
	ident      map[string]struct{}
	sigSchemes map[string]struct{}
	rawAlgs    []algRefOrigin
}

type algRefOrigin struct {
	bomIdx int
	oldRef string
}

type relatedAssetOrigin struct {
	bomIdx  int
	relType string
	oldRef  string
}

type mergedComponent struct {
	kind          componentKind
	canonKey      string
	sigBaseKey    string // non-empty for signature algorithms to collapse unqualified names
	sigQualified  bool
	bomRef        string
	liveRef       string
	comp          cdx.Component
	sources       sourceFlags
	props         map[propKey]struct{}
	tags          map[string]struct{}
	occurrences   map[occKey]cdx.EvidenceOccurrence
	cipherSuites  map[string]*cipherSuiteAccum
	rawProtoRefs  []algRefOrigin
	rawRelated    []relatedAssetOrigin
	origins       []refOrigin
	childrenRefs  []refOrigin
	cryptoFuncs   map[cdx.CryptoFunction]struct{}
	certLevels    map[cdx.CryptoCertificationLevel]struct{}
	protoType     string
	protoVersion  string
	algRole       string
	algCodepoint  string
	algCanonGroup string
}

type componentKind int

const (
	kindProtocol componentKind = iota
	kindAlgorithm
	kindOtherCrypto
	kindNonCrypto
)

type propKey struct {
	name  string
	value string
}

type occKey struct {
	location          string
	hasLine           bool
	line              int
	hasOffset         bool
	offset            int
	symbol            string
	additionalContext string
}

func makeOccKey(occ cdx.EvidenceOccurrence) occKey {
	k := occKey{
		location:          strings.TrimSpace(occ.Location),
		symbol:            strings.TrimSpace(occ.Symbol),
		additionalContext: strings.TrimSpace(occ.AdditionalContext),
	}
	if occ.Line != nil {
		k.hasLine = true
		k.line = *occ.Line
	}
	if occ.Offset != nil {
		k.hasOffset = true
		k.offset = *occ.Offset
	}
	return k
}

type inventoryBuilder struct {
	registry *groups.Registry

	services        []*mergedService
	svcByEndpoint   map[string]*mergedService
	svcByName       map[string]*mergedService
	svcByFallback   map[string]*mergedService
	components      []*mergedComponent
	compByKey       map[string]*mergedComponent
	sigByBaseKey    map[string][]*mergedComponent
	unqualifiedSigs []*mergedComponent
}

func newInventoryBuilder(reg *groups.Registry) *inventoryBuilder {
	return &inventoryBuilder{
		registry:      reg,
		svcByEndpoint: make(map[string]*mergedService),
		svcByName:     make(map[string]*mergedService),
		svcByFallback: make(map[string]*mergedService),
		compByKey:     make(map[string]*mergedComponent),
		sigByBaseKey:  make(map[string][]*mergedComponent),
	}
}

func (b *inventoryBuilder) addBOM(bomIdx int, bom *cdx.BOM, isLive bool) {
	if bom == nil {
		return
	}
	if bom.Services != nil {
		for _, svc := range *bom.Services {
			b.addService(bomIdx, svc, isLive)
		}
	}
	if bom.Metadata != nil && bom.Metadata.Component != nil {
		b.addComponent(bomIdx, *bom.Metadata.Component, isLive)
	}
	if bom.Components != nil {
		for _, comp := range *bom.Components {
			b.addComponent(bomIdx, comp, isLive)
		}
	}
}

func (b *inventoryBuilder) addService(bomIdx int, svc cdx.Service, isLive bool) {
	var normEndpoints []string
	if svc.Endpoints != nil {
		for _, ep := range *svc.Endpoints {
			ne := normalizeEndpoint(ep)
			if ne != "" {
				normEndpoints = append(normEndpoints, ne)
			}
		}
	}
	normName := strings.ToLower(strings.TrimSpace(svc.Name))

	var target *mergedService
	for _, ep := range normEndpoints {
		if existing, ok := b.svcByEndpoint[ep]; ok {
			target = existing
			break
		}
	}
	if target == nil && normName != "" {
		if existing, ok := b.svcByName[normName]; ok {
			target = existing
		}
	}
	fallbackKey := fmt.Sprintf("bom:%d:ref:%s", bomIdx, strings.TrimSpace(svc.BOMRef))
	if target == nil && len(normEndpoints) == 0 && normName == "" {
		if existing, ok := b.svcByFallback[fallbackKey]; ok {
			target = existing
		}
	}

	if target == nil {
		canonKey := normName
		if len(normEndpoints) > 0 {
			sortedEPs := slices.Clone(normEndpoints)
			sort.Strings(sortedEPs)
			canonKey = sortedEPs[0]
		}
		if canonKey == "" {
			canonKey = fallbackKey
		}
		target = &mergedService{
			canonKey:  canonKey,
			svc:       cloneServiceScalars(svc),
			endpoints: make(map[string]struct{}),
			props:     make(map[propKey]struct{}),
			tags:      make(map[string]struct{}),
		}
		b.services = append(b.services, target)
	} else {
		mergeServiceScalars(&target.svc, svc, isLive && !target.sources.live, target.sources.live)
	}

	if isLive {
		target.sources.live = true
		if target.liveRef == "" && svc.BOMRef != "" {
			target.liveRef = svc.BOMRef
		}
	} else {
		target.sources.imported = true
	}

	if svc.BOMRef != "" {
		target.origins = append(target.origins, refOrigin{bomIdx: bomIdx, oldRef: svc.BOMRef})
	}

	if svc.Endpoints != nil {
		for _, ep := range *svc.Endpoints {
			trimmed := strings.TrimSpace(ep)
			if trimmed == "" {
				continue
			}
			target.endpoints[trimmed] = struct{}{}
			b.svcByEndpoint[normalizeEndpoint(trimmed)] = target
		}
	}
	if normName != "" {
		b.svcByName[normName] = target
	}
	if len(normEndpoints) == 0 && normName == "" {
		b.svcByFallback[fallbackKey] = target
	}

	collectProperties(target.props, svc.Properties)
	collectStrings(target.tags, svc.Tags)
}

func (b *inventoryBuilder) addComponent(bomIdx int, comp cdx.Component, isLive bool) {
	if comp.Type == cdx.ComponentTypeCryptographicAsset && comp.CryptoProperties != nil {
		switch comp.CryptoProperties.AssetType {
		case cdx.CryptoAssetTypeProtocol:
			b.addProtocolComponent(bomIdx, comp, isLive)
			return
		case cdx.CryptoAssetTypeAlgorithm:
			b.addAlgorithmComponent(bomIdx, comp, isLive)
			return
		default:
			b.addOtherCryptoComponent(bomIdx, comp, isLive)
			return
		}
	}
	b.addNonCryptoComponent(bomIdx, comp, isLive)
}

func (b *inventoryBuilder) addProtocolComponent(bomIdx int, comp cdx.Component, isLive bool) {
	protoType, version := canonicalProtocolIdentity(comp)
	canonKey := fmt.Sprintf("protocol|%s|%s", protoType, strings.ToLower(version))

	mc, exists := b.compByKey[canonKey]
	if !exists {
		mc = newMergedComponent(kindProtocol, canonKey, comp)
		mc.protoType = protoType
		mc.protoVersion = version
		if protoType == "tls" && version != "" && (mc.comp.Name == "" || strings.HasPrefix(strings.ToLower(mc.comp.Name), "tlsv")) {
			mc.comp.Name = "TLS " + version
		}
		if mc.comp.Version == "" && version != "" {
			mc.comp.Version = version
		}
		b.compByKey[canonKey] = mc
		b.components = append(b.components, mc)
	} else {
		mergeComponentScalars(&mc.comp, comp, isLive && !mc.sources.live, mc.sources.live)
	}

	recordComponentCommon(mc, bomIdx, comp, isLive)

	if comp.CryptoProperties != nil && comp.CryptoProperties.ProtocolProperties != nil {
		pp := comp.CryptoProperties.ProtocolProperties
		if pp.CipherSuites != nil {
			for _, cs := range *pp.CipherSuites {
				name := strings.TrimSpace(cs.Name)
				if name == "" {
					continue
				}
				acc, ok := mc.cipherSuites[name]
				if !ok {
					acc = &cipherSuiteAccum{
						name:       name,
						tlsGroups:  make(map[string]struct{}),
						ident:      make(map[string]struct{}),
						sigSchemes: make(map[string]struct{}),
					}
					mc.cipherSuites[name] = acc
				}
				if cs.TLSGroups != nil {
					for _, g := range *cs.TLSGroups {
						ng := normalizeGroupName(b.registry, g)
						if ng != "" {
							acc.tlsGroups[ng] = struct{}{}
						}
					}
				}
				collectStrings(acc.ident, cs.Identifiers)
				collectStrings(acc.sigSchemes, cs.TLSSignatureSchemes)
				if cs.Algorithms != nil {
					for _, aRef := range *cs.Algorithms {
						if r := strings.TrimSpace(string(aRef)); r != "" {
							acc.rawAlgs = append(acc.rawAlgs, algRefOrigin{bomIdx: bomIdx, oldRef: r})
						}
					}
				}
			}
		}
		if pp.CryptoRefArray != nil {
			for _, ref := range *pp.CryptoRefArray {
				if r := strings.TrimSpace(string(ref)); r != "" {
					mc.rawProtoRefs = append(mc.rawProtoRefs, algRefOrigin{bomIdx: bomIdx, oldRef: r})
				}
			}
		}
		if pp.RelatedCryptographicAssets != nil {
			for _, rel := range *pp.RelatedCryptographicAssets {
				if r := strings.TrimSpace(rel.Ref); r != "" {
					mc.rawRelated = append(mc.rawRelated, relatedAssetOrigin{
						bomIdx:  bomIdx,
						relType: strings.TrimSpace(rel.Type),
						oldRef:  r,
					})
				}
			}
		}
	}
}

func (b *inventoryBuilder) addAlgorithmComponent(bomIdx int, comp cdx.Component, isLive bool) {
	id := canonicalAlgorithmIdentity(b.registry, comp)
	canonKey := fmt.Sprintf("algorithm|%s|%s|%s", id.role, id.name, id.codepoint)

	mc, exists := b.compByKey[canonKey]
	if !exists {
		mc = newMergedComponent(kindAlgorithm, canonKey, comp)
		mc.algRole = id.role
		mc.algCodepoint = id.codepoint
		mc.algCanonGroup = id.groupDisplayName
		mc.sigBaseKey = id.sigBaseKey
		mc.sigQualified = id.sigQualified

		b.compByKey[canonKey] = mc
		b.components = append(b.components, mc)

		if id.role == "signature" && id.sigBaseKey != "" {
			if id.sigQualified {
				b.sigByBaseKey[id.sigBaseKey] = append(b.sigByBaseKey[id.sigBaseKey], mc)
			} else {
				b.unqualifiedSigs = append(b.unqualifiedSigs, mc)
			}
		}
	} else {
		mergeComponentScalars(&mc.comp, comp, isLive && !mc.sources.live, mc.sources.live)
		mergeAlgorithmProperties(&mc.comp, comp, isLive && !mc.sources.live)
	}

	recordComponentCommon(mc, bomIdx, comp, isLive)
	collectAlgorithmCollections(mc, comp)
}

func (b *inventoryBuilder) addOtherCryptoComponent(bomIdx int, comp cdx.Component, isLive bool) {
	assetType := ""
	oid := ""
	if comp.CryptoProperties != nil {
		assetType = strings.ToLower(strings.TrimSpace(string(comp.CryptoProperties.AssetType)))
		oid = strings.TrimSpace(comp.CryptoProperties.OID)
	}
	name := strings.ToLower(strings.TrimSpace(comp.Name))
	group := strings.ToLower(strings.TrimSpace(comp.Group))
	version := strings.TrimSpace(comp.Version)
	canonKey := fmt.Sprintf("othercrypto|%s|%s|%s|%s|%s", assetType, group, name, version, oid)
	if name == "" {
		canonKey += fmt.Sprintf("|bom:%d:%s", bomIdx, comp.BOMRef)
	}

	mc, exists := b.compByKey[canonKey]
	if !exists {
		mc = newMergedComponent(kindOtherCrypto, canonKey, comp)
		b.compByKey[canonKey] = mc
		b.components = append(b.components, mc)
	} else {
		mergeComponentScalars(&mc.comp, comp, isLive && !mc.sources.live, mc.sources.live)
	}
	recordComponentCommon(mc, bomIdx, comp, isLive)
}

func (b *inventoryBuilder) addNonCryptoComponent(bomIdx int, comp cdx.Component, isLive bool) {
	typeKey := strings.ToLower(strings.TrimSpace(string(comp.Type)))
	groupKey := strings.ToLower(strings.TrimSpace(comp.Group))
	nameKey := strings.ToLower(strings.TrimSpace(comp.Name))
	verKey := strings.TrimSpace(comp.Version)
	canonKey := fmt.Sprintf("noncrypto|%s|%s|%s|%s", typeKey, groupKey, nameKey, verKey)
	if nameKey == "" {
		canonKey += fmt.Sprintf("|bom:%d:%s", bomIdx, comp.BOMRef)
	}

	mc, exists := b.compByKey[canonKey]
	if !exists {
		mc = newMergedComponent(kindNonCrypto, canonKey, comp)
		b.compByKey[canonKey] = mc
		b.components = append(b.components, mc)
	} else {
		mergeComponentScalars(&mc.comp, comp, isLive && !mc.sources.live, mc.sources.live)
	}
	recordComponentCommon(mc, bomIdx, comp, isLive)

	if comp.Components != nil {
		for _, sub := range *comp.Components {
			b.addComponent(bomIdx, sub, isLive)
		}
	}
}

// reconcileSignatureAlgorithms collapses an unqualified signature component (e.g. "ECDSA-P256")
// into a matching qualified certificate-signature component (e.g. "ECDSA-P256 / ECDSA-SHA256")
// when both share the same key-algorithm base.
func (b *inventoryBuilder) reconcileSignatureAlgorithms() {
	if len(b.unqualifiedSigs) == 0 || len(b.sigByBaseKey) == 0 {
		return
	}

	collapsed := make(map[*mergedComponent]struct{})
	for _, unq := range b.unqualifiedSigs {
		candidates := b.sigByBaseKey[unq.sigBaseKey]
		if len(candidates) == 0 {
			continue
		}
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].sources.live != candidates[j].sources.live {
				return candidates[i].sources.live
			}
			return candidates[i].comp.Name < candidates[j].comp.Name
		})
		target := candidates[0]
		mergeMergedComponents(target, unq)
		collapsed[unq] = struct{}{}
	}

	if len(collapsed) == 0 {
		return
	}
	filtered := make([]*mergedComponent, 0, len(b.components)-len(collapsed))
	for _, mc := range b.components {
		if _, drop := collapsed[mc]; !drop {
			filtered = append(filtered, mc)
		}
	}
	b.components = filtered
}

func mergeMergedComponents(dst, src *mergedComponent) {
	preferSrc := src.sources.live && !dst.sources.live
	mergeComponentScalars(&dst.comp, src.comp, preferSrc, dst.sources.live)
	mergeAlgorithmProperties(&dst.comp, src.comp, preferSrc)

	if src.sources.live {
		dst.sources.live = true
		if dst.liveRef == "" && src.liveRef != "" {
			dst.liveRef = src.liveRef
		}
	}
	if src.sources.imported {
		dst.sources.imported = true
	}
	for pk := range src.props {
		dst.props[pk] = struct{}{}
	}
	for tag := range src.tags {
		dst.tags[tag] = struct{}{}
	}
	for ok, ov := range src.occurrences {
		dst.occurrences[ok] = ov
	}
	for cf := range src.cryptoFuncs {
		dst.cryptoFuncs[cf] = struct{}{}
	}
	for cl := range src.certLevels {
		dst.certLevels[cl] = struct{}{}
	}
	dst.origins = append(dst.origins, src.origins...)
}

func newMergedComponent(kind componentKind, canonKey string, comp cdx.Component) *mergedComponent {
	cloned := cloneComponentScalars(comp)
	return &mergedComponent{
		kind:         kind,
		canonKey:     canonKey,
		comp:         cloned,
		props:        make(map[propKey]struct{}),
		tags:         make(map[string]struct{}),
		occurrences:  make(map[occKey]cdx.EvidenceOccurrence),
		cipherSuites: make(map[string]*cipherSuiteAccum),
		cryptoFuncs:  make(map[cdx.CryptoFunction]struct{}),
		certLevels:   make(map[cdx.CryptoCertificationLevel]struct{}),
	}
}

func recordComponentCommon(mc *mergedComponent, bomIdx int, comp cdx.Component, isLive bool) {
	if isLive {
		mc.sources.live = true
		if mc.liveRef == "" && comp.BOMRef != "" {
			mc.liveRef = comp.BOMRef
		}
	} else {
		mc.sources.imported = true
	}
	if comp.BOMRef != "" {
		mc.origins = append(mc.origins, refOrigin{bomIdx: bomIdx, oldRef: comp.BOMRef})
	}
	collectProperties(mc.props, comp.Properties)
	collectStrings(mc.tags, comp.Tags)
	if comp.Evidence != nil && comp.Evidence.Occurrences != nil {
		for _, occ := range *comp.Evidence.Occurrences {
			if strings.TrimSpace(occ.Location) == "" {
				continue
			}
			k := makeOccKey(occ)
			if existing, ok := mc.occurrences[k]; !ok || (existing.BOMRef == "" && occ.BOMRef != "") {
				mc.occurrences[k] = cloneOccurrence(occ)
			}
		}
	}
}

func collectAlgorithmCollections(mc *mergedComponent, comp cdx.Component) {
	if comp.CryptoProperties == nil || comp.CryptoProperties.AlgorithmProperties == nil {
		return
	}
	ap := comp.CryptoProperties.AlgorithmProperties
	if ap.CryptoFunctions != nil {
		for _, fn := range *ap.CryptoFunctions {
			if fn != "" {
				mc.cryptoFuncs[fn] = struct{}{}
			}
		}
	}
	if ap.CertificationLevel != nil {
		for _, lvl := range *ap.CertificationLevel {
			if lvl != "" {
				mc.certLevels[lvl] = struct{}{}
			}
		}
	}
}

type algorithmIdentity struct {
	role             string
	name             string
	codepoint        string
	groupDisplayName string
	sigBaseKey       string
	sigQualified     bool
}

func canonicalAlgorithmIdentity(reg *groups.Registry, comp cdx.Component) algorithmIdentity {
	assetRole := strings.ToLower(strings.TrimSpace(findPropertyValue(comp.Properties, propAssetRole)))
	rawCodepoint := strings.TrimSpace(findPropertyValue(comp.Properties, propGroupCodepoint))
	normCodepoint := normalizeCodepointHex(rawCodepoint)

	var primitive string
	var family string
	var curve string
	if comp.CryptoProperties != nil && comp.CryptoProperties.AlgorithmProperties != nil {
		ap := comp.CryptoProperties.AlgorithmProperties
		primitive = strings.ToLower(strings.TrimSpace(string(ap.Primitive)))
		family = strings.ToLower(strings.TrimSpace(ap.AlgorithmFamily))
		if ap.EllipticCurve != "" {
			curve = ap.EllipticCurve
		} else {
			curve = ap.Curve
		}
	}

	// Signature algorithms (e.g. "ECDSA-P256 / ECDSA-SHA256" or "ECDSA-P256").
	if assetRole == "certificate-signature" || primitive == "signature" {
		trimmedName := strings.TrimSpace(comp.Name)
		lowerName := strings.ToLower(trimmedName)
		sigBase, qualified := signatureBaseKey(trimmedName, family, curve)
		return algorithmIdentity{
			role:         "signature",
			name:         lowerName,
			codepoint:    normCodepoint,
			sigBaseKey:   sigBase,
			sigQualified: qualified,
		}
	}

	// Key-exchange groups: resolve via groups.Registry when role/primitive indicates key exchange
	// or the name/codepoint matches a known TLS NamedGroup.
	isKEXCandidate := assetRole == "key-exchange" || normCodepoint != "" ||
		primitive == "key-agree" || primitive == "combiner" || primitive == "kem"

	if isKEXCandidate && reg != nil {
		if grp, ok := lookupGroupInRegistry(reg, comp.Name, normCodepoint); ok {
			return algorithmIdentity{
				role:             "key-exchange",
				name:             strings.ToLower(grp.Name),
				codepoint:        grp.Hex,
				groupDisplayName: grp.Name,
			}
		}
	}

	role := assetRole
	if role == "" {
		role = primitive
	}
	if role == "" {
		role = "unknown"
	}
	if role == "key-exchange" || normCodepoint != "" {
		role = "key-exchange"
	}

	return algorithmIdentity{
		role:      role,
		name:      strings.ToLower(strings.TrimSpace(comp.Name)),
		codepoint: normCodepoint,
	}
}

func signatureBaseKey(name, family, curve string) (base string, qualified bool) {
	if before, _, hasSlash := strings.Cut(name, "/"); hasSlash {
		return strings.ToLower(strings.TrimSpace(before)), true
	}
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "ecdsa" && curve != "" {
		switch strings.ToLower(strings.TrimSpace(curve)) {
		case "nist/p-256", "p-256", "secp256r1", "prime256v1":
			return "ecdsa-p256", false
		case "nist/p-384", "p-384", "secp384r1":
			return "ecdsa-p384", false
		case "nist/p-521", "p-521", "secp521r1":
			return "ecdsa-p521", false
		}
	}
	if family == "ecdsa" && strings.Contains(lower, "p256") {
		return "ecdsa-p256", false
	}
	if family == "ecdsa" && strings.Contains(lower, "p384") {
		return "ecdsa-p384", false
	}
	if family == "ecdsa" && strings.Contains(lower, "p521") {
		return "ecdsa-p521", false
	}
	return lower, false
}

func lookupGroupInRegistry(reg *groups.Registry, name, normCodepoint string) (groups.Group, bool) {
	if reg == nil {
		return groups.Group{}, false
	}
	if normCodepoint != "" {
		if g, ok := reg.LookupByName(normCodepoint); ok {
			return g, true
		}
	}
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return groups.Group{}, false
	}
	if g, ok := reg.LookupByName(trimmed); ok {
		return g, true
	}
	switch strings.ToLower(trimmed) {
	case "curvep256", "secp256r1", "prime256v1", "nist/p-256":
		return reg.LookupByName("P-256")
	case "x25519_mlkem768", "x25519-mlkem768":
		return reg.LookupByName("X25519MLKEM768")
	case "secp256r1_mlkem768", "secp256r1-mlkem768", "p256mlkem768":
		return reg.LookupByName("SecP256r1MLKEM768")
	case "secp384r1_mlkem1024", "secp384r1-mlkem1024", "p384mlkem1024":
		return reg.LookupByName("SecP384r1MLKEM1024")
	default:
		return groups.Group{}, false
	}
}

func normalizeGroupName(reg *groups.Registry, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if g, ok := lookupGroupInRegistry(reg, trimmed, ""); ok {
		return g.Name
	}
	return trimmed
}

func canonicalProtocolIdentity(comp cdx.Component) (protocolType, version string) {
	if comp.CryptoProperties != nil && comp.CryptoProperties.ProtocolProperties != nil {
		pp := comp.CryptoProperties.ProtocolProperties
		protocolType = strings.ToLower(strings.TrimSpace(string(pp.Type)))
		version = strings.TrimSpace(pp.Version)
	}
	if version == "" {
		version = strings.TrimSpace(comp.Version)
	}
	lowerName := strings.ToLower(strings.TrimSpace(comp.Name))
	if protocolType == "" {
		if strings.HasPrefix(lowerName, "tls") {
			protocolType = "tls"
		} else if strings.HasPrefix(lowerName, "dtls") {
			protocolType = "dtls"
		} else if strings.HasPrefix(lowerName, "ssh") {
			protocolType = "ssh"
		} else if strings.HasPrefix(lowerName, "quic") {
			protocolType = "quic"
		} else {
			protocolType = "unknown"
		}
	}
	if version == "" && protocolType == "tls" {
		version = extractTLSVersionFromName(comp.Name)
	}
	if protocolType == "tls" {
		version = normalizeTLSVersion(version)
	}
	return protocolType, version
}

func extractTLSVersionFromName(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range []string{"tlsv", "tls ", "tls-", "tls"} {
		if strings.HasPrefix(lower, prefix) {
			return strings.TrimSpace(name[len(prefix):])
		}
	}
	return ""
}

func normalizeTLSVersion(v string) string {
	trimmed := strings.TrimSpace(v)
	lower := strings.ToLower(trimmed)
	for _, prefix := range []string{"tlsv", "tls ", "tls-", "v"} {
		if strings.HasPrefix(lower, prefix) {
			return strings.TrimSpace(trimmed[len(prefix):])
		}
	}
	return trimmed
}

func normalizeCodepointHex(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "0x") || strings.HasPrefix(trimmed, "0X") {
		val, err := strconv.ParseUint(trimmed[2:], 16, 16)
		if err == nil {
			return groups.FormatHex(uint16(val))
		}
		return strings.ToUpper(trimmed)
	}
	if val, err := strconv.ParseUint(trimmed, 10, 16); err == nil {
		return groups.FormatHex(uint16(val))
	}
	return trimmed
}

func normalizeEndpoint(ep string) string {
	return strings.ToLower(strings.TrimSpace(ep))
}

func findPropertyValue(props *[]cdx.Property, name string) string {
	if props == nil {
		return ""
	}
	for _, p := range *props {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

func collectProperties(dst map[propKey]struct{}, props *[]cdx.Property) {
	if props == nil {
		return
	}
	for _, p := range *props {
		name := strings.TrimSpace(p.Name)
		if name == "" || name == propSource {
			continue
		}
		dst[propKey{name: name, value: p.Value}] = struct{}{}
	}
}

func collectStrings(dst map[string]struct{}, src *[]string) {
	if src == nil {
		return
	}
	for _, s := range *src {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" {
			dst[trimmed] = struct{}{}
		}
	}
}

func cloneServiceScalars(s cdx.Service) cdx.Service {
	out := s
	out.BOMRef = ""
	out.Endpoints = nil
	out.Properties = nil
	out.Tags = nil
	return out
}

func pickDeterministicString(dst, src string, preferSrc, dstFromLive bool) string {
	if preferSrc && src != "" {
		return src
	}
	if dst == "" {
		return src
	}
	if src == "" || dstFromLive {
		return dst
	}
	if src < dst {
		return src
	}
	return dst
}

func mergeServiceScalars(dst *cdx.Service, src cdx.Service, preferSrc, dstFromLive bool) {
	dst.Name = pickDeterministicString(dst.Name, src.Name, preferSrc, dstFromLive)
	dst.Group = pickDeterministicString(dst.Group, src.Group, preferSrc, dstFromLive)
	dst.Version = pickDeterministicString(dst.Version, src.Version, preferSrc, dstFromLive)
	dst.Description = pickDeterministicString(dst.Description, src.Description, preferSrc, dstFromLive)
	dst.TrustZone = pickDeterministicString(dst.TrustZone, src.TrustZone, preferSrc, dstFromLive)
	if dst.Provider == nil {
		dst.Provider = src.Provider
	}
	if dst.Authenticated == nil {
		dst.Authenticated = src.Authenticated
	}
	if dst.CrossesTrustBoundary == nil {
		dst.CrossesTrustBoundary = src.CrossesTrustBoundary
	}
}

func cloneComponentScalars(c cdx.Component) cdx.Component {
	out := c
	out.BOMRef = ""
	out.Properties = nil
	out.Tags = nil
	out.Components = nil
	if c.Evidence != nil {
		ev := *c.Evidence
		ev.Occurrences = nil
		out.Evidence = &ev
	}
	if c.CryptoProperties != nil {
		cp := *c.CryptoProperties
		if c.CryptoProperties.ProtocolProperties != nil {
			pp := *c.CryptoProperties.ProtocolProperties
			pp.CipherSuites = nil
			pp.CryptoRefArray = nil
			pp.RelatedCryptographicAssets = nil
			cp.ProtocolProperties = &pp
		}
		if c.CryptoProperties.AlgorithmProperties != nil {
			ap := *c.CryptoProperties.AlgorithmProperties
			ap.CryptoFunctions = nil
			ap.CertificationLevel = nil
			normalizeAlgorithmCurve(&ap)
			cp.AlgorithmProperties = &ap
		}
		out.CryptoProperties = &cp
	}
	return out
}

func mergeComponentScalars(dst *cdx.Component, src cdx.Component, preferSrc, dstFromLive bool) {
	dst.Name = pickDeterministicString(dst.Name, src.Name, preferSrc, dstFromLive)
	dst.Group = pickDeterministicString(dst.Group, src.Group, preferSrc, dstFromLive)
	dst.Version = pickDeterministicString(dst.Version, src.Version, preferSrc, dstFromLive)
	dst.Description = pickDeterministicString(dst.Description, src.Description, preferSrc, dstFromLive)
	dst.PackageURL = pickDeterministicString(dst.PackageURL, src.PackageURL, preferSrc, dstFromLive)
	dst.CPE = pickDeterministicString(dst.CPE, src.CPE, preferSrc, dstFromLive)
	if dst.Scope == "" {
		dst.Scope = src.Scope
	}
	dst.MIMEType = pickDeterministicString(dst.MIMEType, src.MIMEType, preferSrc, dstFromLive)
	dst.Publisher = pickDeterministicString(dst.Publisher, src.Publisher, preferSrc, dstFromLive)
	dst.Copyright = pickDeterministicString(dst.Copyright, src.Copyright, preferSrc, dstFromLive)
	if dst.Supplier == nil {
		dst.Supplier = src.Supplier
	}
	if dst.Manufacturer == nil {
		dst.Manufacturer = src.Manufacturer
	}
	if dst.Licenses == nil {
		dst.Licenses = src.Licenses
	}
	if dst.Hashes == nil && src.Hashes != nil {
		h := slices.Clone(*src.Hashes)
		dst.Hashes = &h
	}
	if dst.ExternalReferences == nil && src.ExternalReferences != nil {
		er := slices.Clone(*src.ExternalReferences)
		dst.ExternalReferences = &er
	}
	if dst.Evidence == nil && src.Evidence != nil {
		ev := *src.Evidence
		ev.Occurrences = nil
		dst.Evidence = &ev
	} else if dst.Evidence != nil && src.Evidence != nil {
		if dst.Evidence.Identity == nil {
			dst.Evidence.Identity = src.Evidence.Identity
		}
		if dst.Evidence.Callstack == nil {
			dst.Evidence.Callstack = src.Evidence.Callstack
		}
		if dst.Evidence.Licenses == nil {
			dst.Evidence.Licenses = src.Evidence.Licenses
		}
		if dst.Evidence.Copyright == nil {
			dst.Evidence.Copyright = src.Evidence.Copyright
		}
	}
}

func mergeAlgorithmProperties(dst *cdx.Component, src cdx.Component, preferSrc bool) {
	if src.CryptoProperties == nil || src.CryptoProperties.AlgorithmProperties == nil {
		return
	}
	srcAP := *src.CryptoProperties.AlgorithmProperties
	normalizeAlgorithmCurve(&srcAP)

	if dst.CryptoProperties == nil {
		dst.CryptoProperties = &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm}
	}
	if dst.CryptoProperties.AlgorithmProperties == nil {
		ap := srcAP
		ap.CryptoFunctions = nil
		ap.CertificationLevel = nil
		dst.CryptoProperties.AlgorithmProperties = &ap
		return
	}

	ap := dst.CryptoProperties.AlgorithmProperties
	if (preferSrc && srcAP.Primitive != "") || ap.Primitive == "" || ap.Primitive == cdx.CryptoPrimitiveUnknown {
		if srcAP.Primitive != "" {
			ap.Primitive = srcAP.Primitive
		}
	}
	if (preferSrc && srcAP.ParameterSetIdentifier != "") || ap.ParameterSetIdentifier == "" {
		ap.ParameterSetIdentifier = srcAP.ParameterSetIdentifier
	}
	if (preferSrc && srcAP.AlgorithmFamily != "") || ap.AlgorithmFamily == "" {
		ap.AlgorithmFamily = srcAP.AlgorithmFamily
	}
	if (preferSrc && srcAP.EllipticCurve != "") || ap.EllipticCurve == "" {
		ap.EllipticCurve = srcAP.EllipticCurve
	}
	if ap.EllipticCurve == "" && ap.Curve == "" && srcAP.Curve != "" {
		ap.Curve = srcAP.Curve
	}
	if (preferSrc && srcAP.ExecutionEnvironment != "") || ap.ExecutionEnvironment == "" {
		ap.ExecutionEnvironment = srcAP.ExecutionEnvironment
	}
	if (preferSrc && srcAP.ImplementationPlatform != "") || ap.ImplementationPlatform == "" {
		ap.ImplementationPlatform = srcAP.ImplementationPlatform
	}
	if (preferSrc && srcAP.Mode != "") || ap.Mode == "" {
		ap.Mode = srcAP.Mode
	}
	if (preferSrc && srcAP.Padding != "") || ap.Padding == "" {
		ap.Padding = srcAP.Padding
	}
	if (preferSrc && srcAP.ClassicalSecurityLevel != nil) || ap.ClassicalSecurityLevel == nil {
		if srcAP.ClassicalSecurityLevel != nil {
			v := *srcAP.ClassicalSecurityLevel
			ap.ClassicalSecurityLevel = &v
		}
	}
	if (preferSrc && srcAP.NistQuantumSecurityLevel != nil) || ap.NistQuantumSecurityLevel == nil {
		if srcAP.NistQuantumSecurityLevel != nil {
			v := *srcAP.NistQuantumSecurityLevel
			ap.NistQuantumSecurityLevel = &v
		}
	}
}

func normalizeAlgorithmCurve(ap *cdx.CryptoAlgorithmProperties) {
	if ap == nil || ap.EllipticCurve != "" || ap.Curve == "" {
		return
	}
	switch strings.ToLower(strings.TrimSpace(ap.Curve)) {
	case "p-256", "secp256r1", "prime256v1", "nist/p-256":
		ap.EllipticCurve = "nist/P-256"
		ap.Curve = ""
	case "p-384", "secp384r1", "nist/p-384":
		ap.EllipticCurve = "nist/P-384"
		ap.Curve = ""
	case "p-521", "secp521r1", "nist/p-521":
		ap.EllipticCurve = "nist/P-521"
		ap.Curve = ""
	case "curve25519", "x25519", "other/curve25519":
		ap.EllipticCurve = "other/Curve25519"
		ap.Curve = ""
	case "ed25519", "other/ed25519":
		ap.EllipticCurve = "other/Ed25519"
		ap.Curve = ""
	case "ed448", "other/ed448":
		ap.EllipticCurve = "other/Ed448"
		ap.Curve = ""
	}
}

func cloneOccurrence(occ cdx.EvidenceOccurrence) cdx.EvidenceOccurrence {
	out := occ
	if occ.Line != nil {
		v := *occ.Line
		out.Line = &v
	}
	if occ.Offset != nil {
		v := *occ.Offset
		out.Offset = &v
	}
	return out
}

func sanitizeRef(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.TrimSpace(s) {
		isSafe := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-'
		if isSafe {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "item"
	}
	return out
}

func shortHash(raw string, numBytes int) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:numBytes])
}
