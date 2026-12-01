// SPDX-License-Identifier: Apache-2.0

// Package cbom emits and validates CycloneDX 1.7 Cryptography Bills of Materials (CBOM)
// from cagility TLS probe observations.
package cbom

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/omarharoun/cagility/internal/groups"
	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/report"
)

const (
	defaultToolName = "cagility"
)

// Option configures CBOM emission.
type Option func(*emitConfig)

type emitConfig struct {
	toolVersion  string
	serialNumber string
	timestamp    time.Time
	redactor     *report.Redactor
	redactSalt   []byte
	redactEnable bool
	registry     *groups.Registry
}

// WithToolVersion sets the cagility tool version recorded in BOM metadata.
func WithToolVersion(version string) Option {
	return func(c *emitConfig) {
		c.toolVersion = version
	}
}

// WithSerialNumber overrides the deterministic BOM serialNumber (must be urn:uuid:...).
func WithSerialNumber(serial string) Option {
	return func(c *emitConfig) {
		c.serialNumber = serial
	}
}

// WithTimestamp overrides the BOM metadata timestamp.
func WithTimestamp(ts time.Time) Option {
	return func(c *emitConfig) {
		c.timestamp = ts
	}
}

// WithRedactor redacts hostnames, SNIs, service names, and error messages using r before emitting the CBOM.
func WithRedactor(r *report.Redactor) Option {
	return func(c *emitConfig) {
		c.redactor = r
	}
}

// WithRedactHostnames enables hostname redaction using salt (or a random salt when salt is empty).
func WithRedactHostnames(salt []byte) Option {
	return func(c *emitConfig) {
		c.redactEnable = true
		c.redactSalt = slices.Clone(salt)
	}
}

// WithGroupRegistry overrides the TLS key-exchange group registry used for algorithm metadata.
func WithGroupRegistry(reg *groups.Registry) Option {
	return func(c *emitConfig) {
		c.registry = reg
	}
}

// Emit builds a CycloneDX 1.7 CBOM from obs and encodes it as deterministic pretty-printed JSON.
func Emit(obs []model.Observation, opts ...Option) ([]byte, error) {
	bom, err := Build(obs, opts...)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := cdx.NewBOMEncoder(&buf, cdx.BOMFileFormatJSON).SetPretty(true).SetEscapeHTML(false)
	if err := enc.Encode(bom); err != nil {
		return nil, fmt.Errorf("encode CycloneDX CBOM: %w", err)
	}
	return buf.Bytes(), nil
}

// Write builds a CycloneDX 1.7 CBOM from obs and writes pretty-printed JSON to w.
func Write(w io.Writer, obs []model.Observation, opts ...Option) error {
	data, err := Emit(obs, opts...)
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write CycloneDX CBOM: %w", err)
	}
	return nil
}

// Build constructs a deterministic CycloneDX 1.7 BOM struct from obs.
func Build(obs []model.Observation, opts ...Option) (*cdx.BOM, error) {
	cfg, err := resolveConfig(opts)
	if err != nil {
		return nil, err
	}

	workObs := slices.Clone(obs)
	if cfg.redactor != nil {
		workObs = cfg.redactor.RedactObservations(workObs)
	}
	report.SortObservations(workObs)

	builder := newBOMBuilder(cfg.registry)
	for _, o := range workObs {
		builder.addObservation(o)
	}

	services, components, dependencies := builder.finalize()

	bom := cdx.NewBOM()
	bom.SpecVersion = cdx.SpecVersion1_7
	bom.Version = 1

	ts := resolveTimestamp(cfg.timestamp, workObs)
	toolComp := cdx.Component{
		Type:    cdx.ComponentTypeApplication,
		Name:    defaultToolName,
		Version: cfg.toolVersion,
	}
	meta := &cdx.Metadata{
		Tools: &cdx.ToolsChoice{
			Components: &[]cdx.Component{toolComp},
		},
	}
	if !ts.IsZero() {
		meta.Timestamp = ts.UTC().Format(time.RFC3339)
	}
	bom.Metadata = meta

	if len(services) > 0 {
		bom.Services = &services
	}
	if len(components) > 0 {
		bom.Components = &components
	}
	if len(dependencies) > 0 {
		bom.Dependencies = &dependencies
	}

	if cfg.serialNumber != "" {
		bom.SerialNumber = cfg.serialNumber
	} else {
		bom.SerialNumber = deterministicSerialNumber(workObs)
	}

	return bom, nil
}

func resolveConfig(opts []Option) (*emitConfig, error) {
	cfg := &emitConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	if cfg.redactor == nil && cfg.redactEnable {
		r, err := report.NewRedactor(cfg.redactSalt)
		if err != nil {
			return nil, fmt.Errorf("init CBOM redactor: %w", err)
		}
		cfg.redactor = r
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

func resolveTimestamp(override time.Time, obs []model.Observation) time.Time {
	if !override.IsZero() {
		return override
	}
	var latest time.Time
	for _, o := range obs {
		if o.ObservedAt.After(latest) {
			latest = o.ObservedAt
		}
	}
	return latest
}

type endpointGroup struct {
	target model.Target
	ref    string
	obs    []model.Observation
}

type protocolAccum struct {
	version      string
	ref          string
	cipherSuites map[string]map[string]struct{} // cipherSuite -> set of group names
	algRefs      map[string]struct{}
}

type bomBuilder struct {
	registry *groups.Registry

	endpointOrder []string
	endpoints     map[string]*endpointGroup

	protocols    map[string]*protocolAccum
	groupAlgs    map[string]model.NegotiatedGroup
	certAlgs     map[string]string // ref -> certAlgorithm string
	serviceDeps  map[string]map[string]struct{}
	algorithmRef map[string]struct{}
}

func newBOMBuilder(reg *groups.Registry) *bomBuilder {
	return &bomBuilder{
		registry:     reg,
		endpoints:    make(map[string]*endpointGroup),
		protocols:    make(map[string]*protocolAccum),
		groupAlgs:    make(map[string]model.NegotiatedGroup),
		certAlgs:     make(map[string]string),
		serviceDeps:  make(map[string]map[string]struct{}),
		algorithmRef: make(map[string]struct{}),
	}
}

func (b *bomBuilder) addObservation(o model.Observation) {
	key := o.Target.CanonicalKey()
	ep, exists := b.endpoints[key]
	if !exists {
		ep = &endpointGroup{
			target: o.Target,
			ref:    "service:" + shortHash(key, 8),
		}
		b.endpoints[key] = ep
		b.endpointOrder = append(b.endpointOrder, key)
		b.serviceDeps[ep.ref] = make(map[string]struct{})
	}
	ep.obs = append(ep.obs, o)

	var algRefs []string
	var groupName string
	if o.NegotiatedGroup != nil && o.NegotiatedGroup.Name != "" {
		gRef := groupAlgorithmRef(*o.NegotiatedGroup)
		b.groupAlgs[gRef] = *o.NegotiatedGroup
		b.algorithmRef[gRef] = struct{}{}
		algRefs = append(algRefs, gRef)
		groupName = o.NegotiatedGroup.Name
	}
	if o.CertAlgorithm != "" {
		cRef := certAlgorithmRef(o.CertAlgorithm)
		b.certAlgs[cRef] = o.CertAlgorithm
		b.algorithmRef[cRef] = struct{}{}
		algRefs = append(algRefs, cRef)
	}

	if o.TLSVersion != "" {
		protoRef := protocolAssetRef(o.TLSVersion)
		pa, ok := b.protocols[protoRef]
		if !ok {
			pa = &protocolAccum{
				version:      o.TLSVersion,
				ref:          protoRef,
				cipherSuites: make(map[string]map[string]struct{}),
				algRefs:      make(map[string]struct{}),
			}
			b.protocols[protoRef] = pa
		}
		if o.CipherSuite != "" {
			if _, ok := pa.cipherSuites[o.CipherSuite]; !ok {
				pa.cipherSuites[o.CipherSuite] = make(map[string]struct{})
			}
			if groupName != "" {
				pa.cipherSuites[o.CipherSuite][groupName] = struct{}{}
			}
		}
		for _, aRef := range algRefs {
			pa.algRefs[aRef] = struct{}{}
		}
		b.serviceDeps[ep.ref][protoRef] = struct{}{}
		return
	}

	for _, aRef := range algRefs {
		b.serviceDeps[ep.ref][aRef] = struct{}{}
	}
}

func (b *bomBuilder) finalize() ([]cdx.Service, []cdx.Component, []cdx.Dependency) {
	services := make([]cdx.Service, 0, len(b.endpointOrder))
	dependencies := make([]cdx.Dependency, 0, len(b.endpointOrder)+len(b.protocols)+len(b.algorithmRef))

	for _, key := range b.endpointOrder {
		ep := b.endpoints[key]
		svc := buildService(ep)
		services = append(services, svc)
		dependencies = append(dependencies, buildDependency(ep.ref, b.serviceDeps[ep.ref]))
	}

	components := make([]cdx.Component, 0, len(b.protocols)+len(b.groupAlgs)+len(b.certAlgs))

	protoRefs := sortedKeys(b.protocols)
	for _, pRef := range protoRefs {
		pa := b.protocols[pRef]
		components = append(components, buildProtocolComponent(pa))
		dependencies = append(dependencies, buildDependency(pRef, pa.algRefs))
	}

	groupRefs := sortedKeys(b.groupAlgs)
	for _, gRef := range groupRefs {
		components = append(components, buildGroupAlgorithmComponent(b.registry, gRef, b.groupAlgs[gRef]))
	}

	certRefs := sortedKeys(b.certAlgs)
	for _, cRef := range certRefs {
		components = append(components, buildCertAlgorithmComponent(cRef, b.certAlgs[cRef]))
	}

	algRefs := sortedKeys(b.algorithmRef)
	for _, aRef := range algRefs {
		dependencies = append(dependencies, cdx.Dependency{Ref: aRef})
	}

	return services, components, dependencies
}

func buildService(ep *endpointGroup) cdx.Service {
	t := ep.target
	primary := ep.obs[0]
	for _, o := range ep.obs {
		if o.ProbeMode == model.ProbeModePQOffered {
			primary = o
			break
		}
	}

	var endpoints *[]string
	if t.Host != "" && t.Port > 0 {
		epURI := "tls://" + t.Address()
		endpoints = &[]string{epURI}
	}

	props := make([]cdx.Property, 0, 6+len(ep.obs))
	if t.Namespace != "" {
		props = append(props, cdx.Property{Name: "cagility:namespace", Value: t.Namespace})
	}
	if t.Service != "" {
		props = append(props, cdx.Property{Name: "cagility:service", Value: t.Service})
	}
	if t.SNI != "" {
		props = append(props, cdx.Property{Name: "cagility:sni", Value: t.SNI})
	}
	props = append(props,
		cdx.Property{Name: "cagility:outcome", Value: string(primary.Outcome)},
		cdx.Property{Name: "cagility:probeMode", Value: string(primary.ProbeMode)},
	)
	if primary.Outcome == model.OutcomeNegotiatedHybrid {
		props = append(props, cdx.Property{Name: "cagility:note", Value: report.FixedHybridWording})
	}

	if len(ep.obs) > 1 {
		for _, o := range ep.obs {
			props = append(props, cdx.Property{
				Name:  "cagility:probeOutcome:" + string(o.ProbeMode),
				Value: string(o.Outcome),
			})
		}
	}

	flagSet := make(map[string]struct{})
	for _, o := range ep.obs {
		for _, fl := range o.Flags {
			if fl != "" {
				flagSet[fl] = struct{}{}
			}
		}
	}
	for _, fl := range sortedKeys(flagSet) {
		props = append(props, cdx.Property{Name: "cagility:flag", Value: fl})
	}

	if primary.Error != "" {
		cleanErr := strings.Join(strings.Fields(primary.Error), " ")
		props = append(props, cdx.Property{Name: "cagility:error", Value: cleanErr})
	}

	return cdx.Service{
		BOMRef:     ep.ref,
		Name:       t.DisplayName(),
		Endpoints:  endpoints,
		Properties: &props,
	}
}

func buildProtocolComponent(pa *protocolAccum) cdx.Component {
	suiteNames := sortedKeys(pa.cipherSuites)
	var suitesPtr *[]cdx.CipherSuite
	if len(suiteNames) > 0 {
		suites := make([]cdx.CipherSuite, 0, len(suiteNames))
		for _, name := range suiteNames {
			cs := cdx.CipherSuite{Name: name}
			groupNames := sortedKeys(pa.cipherSuites[name])
			if len(groupNames) > 0 {
				cs.TLSGroups = &groupNames
			}
			suites = append(suites, cs)
		}
		suitesPtr = &suites
	}

	return cdx.Component{
		BOMRef:  pa.ref,
		Type:    cdx.ComponentTypeCryptographicAsset,
		Name:    "TLS " + pa.version,
		Version: pa.version,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{
				Type:         cdx.CryptoProtocolTypeTLS,
				Version:      pa.version,
				CipherSuites: suitesPtr,
			},
		},
	}
}

func buildGroupAlgorithmComponent(reg *groups.Registry, ref string, ng model.NegotiatedGroup) cdx.Component {
	regGroup, found := lookupGroup(reg, ng)
	algProps := &cdx.CryptoAlgorithmProperties{}
	var props []cdx.Property

	props = append(props, cdx.Property{Name: "cagility:assetRole", Value: "key-exchange"})
	if ng.Codepoint != "" {
		props = append(props, cdx.Property{Name: "cagility:groupCodepoint", Value: ng.Codepoint})
	}

	if found {
		if regGroup.Hybrid {
			algProps.Primitive = cdx.CryptoPrimitiveCombiner
			funcs := []cdx.CryptoFunction{
				cdx.CryptoFunctionKeygen,
				cdx.CryptoFunctionEncapsulate,
				cdx.CryptoFunctionDecapsulate,
			}
			algProps.CryptoFunctions = &funcs
			props = append(props, cdx.Property{Name: "cagility:hybrid", Value: "true"})
		} else {
			algProps.Primitive = cdx.CryptoPrimitiveKeyAgree
			funcs := []cdx.CryptoFunction{cdx.CryptoFunctionKeygen}
			algProps.CryptoFunctions = &funcs
			if family, curve, ok := classicalGroupMetadata(regGroup.Name); ok {
				algProps.AlgorithmFamily = family
				algProps.EllipticCurve = curve
			}
			props = append(props, cdx.Property{Name: "cagility:hybrid", Value: "false"})
		}
		if len(regGroup.Components) > 0 {
			props = append(props, cdx.Property{
				Name:  "cagility:components",
				Value: strings.Join(regGroup.Components, ","),
			})
		}
		if regGroup.NISTQuantumSecurityLevel > 0 {
			lvl := regGroup.NISTQuantumSecurityLevel
			algProps.NistQuantumSecurityLevel = &lvl
		}
	} else {
		algProps.Primitive = cdx.CryptoPrimitiveUnknown
		props = append(props, cdx.Property{Name: "cagility:hybrid", Value: "false"})
	}

	return cdx.Component{
		BOMRef:     ref,
		Type:       cdx.ComponentTypeCryptographicAsset,
		Name:       ng.Name,
		Properties: &props,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:           cdx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: algProps,
		},
	}
}

func buildCertAlgorithmComponent(ref, certAlg string) cdx.Component {
	algProps := classifyCertAlgorithm(certAlg)
	props := []cdx.Property{
		{Name: "cagility:assetRole", Value: "certificate-signature"},
	}
	return cdx.Component{
		BOMRef:     ref,
		Type:       cdx.ComponentTypeCryptographicAsset,
		Name:       certAlg,
		Properties: &props,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:           cdx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: algProps,
		},
	}
}

func lookupGroup(reg *groups.Registry, ng model.NegotiatedGroup) (groups.Group, bool) {
	if reg == nil {
		return groups.Group{}, false
	}
	if ng.Codepoint != "" {
		if g, ok := reg.LookupByName(ng.Codepoint); ok {
			return g, true
		}
	}
	if ng.Name != "" {
		if g, ok := reg.LookupByName(ng.Name); ok {
			return g, true
		}
	}
	return groups.Group{}, false
}

func classicalGroupMetadata(name string) (family, curve string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "x25519":
		return "ECDH", "other/Curve25519", true
	case "p-256", "curvep256", "secp256r1":
		return "ECDH", "nist/P-256", true
	case "p-384", "curvep384", "secp384r1":
		return "ECDH", "nist/P-384", true
	case "p-521", "curvep521", "secp521r1":
		return "ECDH", "nist/P-521", true
	default:
		return "", "", false
	}
}

func classifyCertAlgorithm(certAlg string) *cdx.CryptoAlgorithmProperties {
	upper := strings.ToUpper(certAlg)
	sigFuncs := []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify}

	switch {
	case strings.Contains(upper, "ML-DSA"):
		return &cdx.CryptoAlgorithmProperties{
			Primitive:       cdx.CryptoPrimitiveSignature,
			AlgorithmFamily: "ML-DSA",
			CryptoFunctions: &sigFuncs,
		}
	case strings.Contains(upper, "SLH-DSA"):
		return &cdx.CryptoAlgorithmProperties{
			Primitive:       cdx.CryptoPrimitiveSignature,
			AlgorithmFamily: "SLH-DSA",
			CryptoFunctions: &sigFuncs,
		}
	case strings.Contains(upper, "ECDSA"):
		props := &cdx.CryptoAlgorithmProperties{
			Primitive:       cdx.CryptoPrimitiveSignature,
			AlgorithmFamily: "ECDSA",
			CryptoFunctions: &sigFuncs,
		}
		switch {
		case strings.Contains(upper, "P256") || strings.Contains(upper, "P-256"):
			props.EllipticCurve = "nist/P-256"
		case strings.Contains(upper, "P384") || strings.Contains(upper, "P-384"):
			props.EllipticCurve = "nist/P-384"
		case strings.Contains(upper, "P521") || strings.Contains(upper, "P-521"):
			props.EllipticCurve = "nist/P-521"
		}
		return props
	case strings.Contains(upper, "ED25519"):
		return &cdx.CryptoAlgorithmProperties{
			Primitive:       cdx.CryptoPrimitiveSignature,
			AlgorithmFamily: "EdDSA",
			EllipticCurve:   "other/Ed25519",
			CryptoFunctions: &sigFuncs,
		}
	case strings.Contains(upper, "ED448"):
		return &cdx.CryptoAlgorithmProperties{
			Primitive:       cdx.CryptoPrimitiveSignature,
			AlgorithmFamily: "EdDSA",
			EllipticCurve:   "other/Ed448",
			CryptoFunctions: &sigFuncs,
		}
	case strings.Contains(upper, "RSA"):
		family := "RSASSA-PKCS1"
		if strings.Contains(upper, "PSS") {
			family = "RSASSA-PSS"
		}
		props := &cdx.CryptoAlgorithmProperties{
			Primitive:       cdx.CryptoPrimitiveSignature,
			AlgorithmFamily: family,
			CryptoFunctions: &sigFuncs,
		}
		for _, bits := range []string{"2048", "3072", "4096"} {
			if strings.Contains(upper, bits) {
				props.ParameterSetIdentifier = bits
				break
			}
		}
		return props
	default:
		return &cdx.CryptoAlgorithmProperties{
			Primitive: cdx.CryptoPrimitiveUnknown,
		}
	}
}

func buildDependency(ref string, deps map[string]struct{}) cdx.Dependency {
	if len(deps) == 0 {
		return cdx.Dependency{Ref: ref}
	}
	sorted := sortedKeys(deps)
	return cdx.Dependency{
		Ref:          ref,
		Dependencies: &sorted,
	}
}

func protocolAssetRef(tlsVersion string) string {
	return "crypto:protocol:tls:" + sanitizeRef(tlsVersion)
}

func groupAlgorithmRef(ng model.NegotiatedGroup) string {
	label := sanitizeRef(ng.Name)
	if ng.Codepoint != "" {
		return "crypto:algorithm:group:" + label + "-" + sanitizeRef(ng.Codepoint)
	}
	return "crypto:algorithm:group:" + label + "-" + shortHash(ng.Name, 4)
}

func certAlgorithmRef(certAlg string) string {
	return "crypto:algorithm:cert:" + sanitizeRef(certAlg) + "-" + shortHash(certAlg, 4)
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

func deterministicSerialNumber(obs []model.Observation) string {
	h := sha256.New()
	_, _ = h.Write([]byte("cagility-cbom-v1\n"))
	for _, o := range obs {
		_, _ = fmt.Fprintf(h, "%s|%s|%s|%s|%s\n",
			o.Target.CanonicalKey(),
			o.ProbeMode,
			o.Outcome,
			o.TLSVersion,
			o.CertAlgorithm,
		)
		if o.NegotiatedGroup != nil {
			_, _ = fmt.Fprintf(h, "%s|%s\n", o.NegotiatedGroup.Name, o.NegotiatedGroup.Codepoint)
		}
	}
	sum := h.Sum(nil)
	// Format 16 bytes as a valid RFC 4122 UUID (version 4 bits + variant bits) for CycloneDX serialNumber regex.
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
