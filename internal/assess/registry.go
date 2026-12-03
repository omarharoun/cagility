// SPDX-License-Identifier: Apache-2.0

// Package assess inspects CycloneDX 1.6/1.7 CBOM documents and classifies listed
// cryptographic algorithms and protocols against embedded standards guidance.
package assess

import (
	_ "embed"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"sigs.k8s.io/yaml"
)

//go:embed algorithms.yaml
var embeddedAlgorithmsYAML []byte

// Status represents the standards-based classification of a CBOM cryptographic asset.
type Status string

// Asset classification statuses ordered from most urgent to post-quantum standardized.
const (
	StatusDeprecatedClassical    Status = "deprecated-classical"
	StatusQuantumVulnerable      Status = "quantum-vulnerable"
	StatusUnknown                Status = "unknown"
	StatusClassicalAdequate      Status = "classical-adequate"
	StatusPQHybridOrStandardized Status = "pq-hybrid-or-standardized"
)

// SeverityRank returns an ordering integer where lower values represent higher urgency.
func SeverityRank(s Status) int {
	switch s {
	case StatusDeprecatedClassical:
		return 0
	case StatusQuantumVulnerable:
		return 1
	case StatusUnknown:
		return 2
	case StatusClassicalAdequate:
		return 3
	case StatusPQHybridOrStandardized:
		return 4
	default:
		return 2
	}
}

func isValidStatus(s Status) bool {
	switch s {
	case StatusDeprecatedClassical,
		StatusQuantumVulnerable,
		StatusUnknown,
		StatusClassicalAdequate,
		StatusPQHybridOrStandardized:
		return true
	default:
		return false
	}
}

// Rule describes a single classification rule loaded from algorithms.yaml.
type Rule struct {
	ID              string `json:"id"`
	Family          string `json:"family"`
	Status          Status `json:"status"`
	Citation        string `json:"citation"`
	CNSA2Note       string `json:"cnsa2Note,omitempty"`
	MigrationTarget string `json:"migrationTarget,omitempty"`
	Rationale       string `json:"rationale"`
}

// Classification holds the resolved classification metadata for a CBOM component.
type Classification struct {
	RuleID          string
	Family          string
	Status          Status
	Citation        string
	MigrationTarget string
	Rationale       string
}

type registryFile struct {
	Rules []Rule `json:"rules"`
}

// Registry holds validated algorithm classification rules.
type Registry struct {
	byID map[string]Rule
}

var (
	defaultOnce     sync.Once
	defaultRegistry *Registry
	defaultErr      error
)

var (
	rsaBitsRe = regexp.MustCompile(`(?i)\brsa[^0-9a-z]*(\d{3,5})\b`)
	aesBitsRe = regexp.MustCompile(`(?i)\baes[^0-9a-z]*(128|192|256)\b`)
	shaBitsRe = regexp.MustCompile(`(?i)\bsha(?:2[-_]?)?(224|256|384|512)\b`)
)

// LoadRegistry parses an algorithms YAML document and validates rule IDs and statuses.
func LoadRegistry(data []byte) (*Registry, error) {
	var file registryFile
	if err := yaml.UnmarshalStrict(data, &file); err != nil {
		return nil, fmt.Errorf("parse algorithm registry: %w", err)
	}
	if len(file.Rules) == 0 {
		return nil, fmt.Errorf("algorithm registry contains no rules")
	}

	reg := &Registry{
		byID: make(map[string]Rule, len(file.Rules)),
	}
	for _, r := range file.Rules {
		if strings.TrimSpace(r.ID) == "" {
			return nil, fmt.Errorf("algorithm rule has empty id")
		}
		if !isValidStatus(r.Status) {
			return nil, fmt.Errorf("algorithm rule %q has invalid status %q", r.ID, r.Status)
		}
		if _, dup := reg.byID[r.ID]; dup {
			return nil, fmt.Errorf("duplicate algorithm rule id %q", r.ID)
		}
		reg.byID[r.ID] = r
	}
	if _, ok := reg.byID["unknown"]; !ok {
		return nil, fmt.Errorf("algorithm registry must define an \"unknown\" fallback rule")
	}
	return reg, nil
}

// LoadDefaultRegistry returns the embedded immutable algorithm classification registry.
func LoadDefaultRegistry() (*Registry, error) {
	defaultOnce.Do(func() {
		defaultRegistry, defaultErr = LoadRegistry(embeddedAlgorithmsYAML)
	})
	return defaultRegistry, defaultErr
}

// Rules returns a copy of all loaded rules keyed by ID.
func (r *Registry) Rules() map[string]Rule {
	out := make(map[string]Rule, len(r.byID))
	for k, v := range r.byID {
		out[k] = v
	}
	return out
}

func (r *Registry) lookup(id string) Classification {
	rule, ok := r.byID[id]
	if !ok {
		rule = r.byID["unknown"]
	}
	rationale := rule.Rationale
	if rule.CNSA2Note != "" && !strings.Contains(rationale, rule.CNSA2Note) {
		rationale = strings.TrimSpace(rationale) + " " + rule.CNSA2Note
	}
	return Classification{
		RuleID:          rule.ID,
		Family:          rule.Family,
		Status:          rule.Status,
		Citation:        rule.Citation,
		MigrationTarget: rule.MigrationTarget,
		Rationale:       rationale,
	}
}

// ClassifyComponent evaluates a CycloneDX component and returns its standards classification.
func (r *Registry) ClassifyComponent(comp cdx.Component) Classification {
	nameLower := strings.ToLower(strings.TrimSpace(comp.Name))
	if strings.HasPrefix(nameLower, "unknown-0x") || nameLower == "unknown" {
		return r.lookup("unknown")
	}

	if comp.CryptoProperties != nil {
		if comp.CryptoProperties.AssetType == cdx.CryptoAssetTypeProtocol || comp.CryptoProperties.ProtocolProperties != nil {
			return r.classifyProtocol(comp)
		}
	}

	if strings.Contains(comp.Name, "/") {
		if c, ok := r.classifyCompositeName(comp); ok {
			return c
		}
	}

	return r.classifySingle(comp, comp.Name)
}

func (r *Registry) classifyProtocol(comp cdx.Component) Classification {
	var protoType, protoVersion string
	if comp.CryptoProperties != nil && comp.CryptoProperties.ProtocolProperties != nil {
		pp := comp.CryptoProperties.ProtocolProperties
		protoType = strings.ToLower(strings.TrimSpace(string(pp.Type)))
		protoVersion = strings.ToLower(strings.TrimSpace(pp.Version))
	}
	if protoVersion == "" {
		protoVersion = strings.ToLower(strings.TrimSpace(comp.Version))
	}
	nameLower := strings.ToLower(strings.TrimSpace(comp.Name))

	isTLS := protoType == "" || protoType == "tls" || strings.Contains(nameLower, "tls") || strings.Contains(nameLower, "ssl")
	if !isTLS {
		return r.lookup("unknown")
	}

	combined := nameLower + " " + protoVersion
	switch {
	case strings.Contains(combined, "ssl"):
		return r.lookup("tls-legacy")
	case strings.Contains(combined, "1.0") || strings.Contains(combined, "1.1"):
		return r.lookup("tls-legacy")
	case strings.Contains(combined, "1.2"):
		return r.lookup("tls-1-2")
	case strings.Contains(combined, "1.3"):
		return r.lookup("tls-1-3")
	default:
		return r.lookup("unknown")
	}
}

func (r *Registry) classifyCompositeName(comp cdx.Component) (Classification, bool) {
	parts := strings.Split(comp.Name, "/")
	if len(parts) < 2 {
		return Classification{}, false
	}

	var worst Classification
	foundKnown := false

	for _, rawPart := range parts {
		part := strings.TrimSpace(rawPart)
		if part == "" {
			continue
		}
		c := r.classifyText(part, comp)
		if c.Status == StatusUnknown {
			continue
		}
		if !foundKnown || SeverityRank(c.Status) < SeverityRank(worst.Status) {
			worst = c
			foundKnown = true
		}
	}

	if !foundKnown {
		return r.lookup("unknown"), true
	}
	return worst, true
}

func (r *Registry) classifySingle(comp cdx.Component, name string) Classification {
	if c := r.classifyText(name, comp); c.Status != StatusUnknown {
		return c
	}

	// Fall back to structured CycloneDX algorithmProperties when the component name is generic.
	if comp.CryptoProperties != nil && comp.CryptoProperties.AlgorithmProperties != nil {
		ap := comp.CryptoProperties.AlgorithmProperties
		candidates := []string{
			ap.AlgorithmFamily,
			ap.EllipticCurve,
			ap.Curve,
			ap.ParameterSetIdentifier,
			string(ap.Mode),
		}
		for _, cand := range candidates {
			if strings.TrimSpace(cand) == "" {
				continue
			}
			if c := r.classifyText(cand, comp); c.Status != StatusUnknown {
				return c
			}
		}
	}

	// Check cagility:components metadata when present on custom hybrid assets.
	for _, propVal := range propertyValues(comp.Properties, "cagility:components") {
		if c := r.classifyText(propVal, comp); c.Status != StatusUnknown {
			return c
		}
	}

	return r.lookup("unknown")
}

func (r *Registry) classifyText(text string, comp cdx.Component) Classification {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" || strings.HasPrefix(lower, "unknown-0x") || lower == "unknown" {
		return r.lookup("unknown")
	}

	// 1. Named post-quantum hybrid key-exchange groups and standardized PQC primitives.
	switch {
	case strings.Contains(lower, "x25519mlkem768") || strings.Contains(lower, "x25519_mlkem768") || strings.Contains(lower, "x25519-mlkem768"):
		return r.lookup("x25519-mlkem768")
	case strings.Contains(lower, "secp256r1mlkem768") || strings.Contains(lower, "p256mlkem768") || strings.Contains(lower, "p-256mlkem768"):
		return r.lookup("secp256r1-mlkem768")
	case strings.Contains(lower, "secp384r1mlkem1024") || strings.Contains(lower, "p384mlkem1024") || strings.Contains(lower, "p-384mlkem1024"):
		return r.lookup("secp384r1-mlkem1024")
	case strings.Contains(lower, "ml-kem") || strings.Contains(lower, "mlkem"):
		return r.lookup("ml-kem")
	case strings.Contains(lower, "ml-dsa") || strings.Contains(lower, "mldsa"):
		return r.lookup("ml-dsa")
	case strings.Contains(lower, "slh-dsa") || strings.Contains(lower, "slhdsa") || strings.Contains(lower, "sphincs"):
		return r.lookup("slh-dsa")
	case hasWordToken(lower, "lms") || hasWordToken(lower, "hss") || hasWordToken(lower, "xmss"):
		return r.lookup("stateful-hash-sig")
	case strings.Contains(lower, "fn-dsa") || strings.Contains(lower, "fndsa") || hasWordToken(lower, "falcon"):
		return r.lookup("fn-dsa")
	}

	// 2. Deprecated classical primitives (check before general asymmetric/hash families).
	if c, ok := r.classifyDeprecated(lower, comp); ok {
		return c
	}

	// 3. TLS cipher-suite strings when listed as algorithm components.
	if strings.HasPrefix(lower, "tls_") {
		switch {
		case strings.Contains(lower, "chacha20"):
			return r.lookup("chacha20-poly1305")
		case strings.Contains(lower, "aes_256"):
			return r.lookup("aes-256")
		case strings.Contains(lower, "aes_128"):
			return r.lookup("aes-128")
		}
	}

	// 4. Quantum-vulnerable classical asymmetric primitives.
	if c, ok := r.classifyQuantumVulnerable(lower, comp); ok {
		return c
	}

	// 5. Symmetric ciphers, hashes, MACs, and KDFs.
	if c, ok := r.classifyClassicalAdequate(lower, comp); ok {
		return c
	}

	return r.lookup("unknown")
}

func (r *Registry) classifyDeprecated(lower string, comp cdx.Component) (Classification, bool) {
	switch {
	case strings.Contains(lower, "md5"):
		return r.lookup("md5"), true
	case strings.Contains(lower, "sha-1") || strings.Contains(lower, "sha1"):
		return r.lookup("sha1"), true
	case hasWordToken(lower, "rc4") || strings.Contains(lower, "arcfour"):
		return r.lookup("rc4"), true
	case strings.Contains(lower, "3des") || strings.Contains(lower, "tripledes") || strings.Contains(lower, "triple-des") || strings.Contains(lower, "des-ede") || hasWordToken(lower, "des") || hasWordToken(lower, "tdea"):
		return r.lookup("3des-des"), true
	case isWeakCurve(lower, comp):
		return r.lookup("ec-weak"), true
	case isWeakRSA(lower, comp):
		return r.lookup("rsa-weak"), true
	case isPlainDSA(lower):
		return r.lookup("dsa-deprecated"), true
	case strings.Contains(lower, "sslv2") || strings.Contains(lower, "sslv3") || strings.Contains(lower, "tlsv1.0") || strings.Contains(lower, "tlsv1.1"):
		return r.lookup("tls-legacy"), true
	default:
		return Classification{}, false
	}
}

func (r *Registry) classifyQuantumVulnerable(lower string, comp cdx.Component) (Classification, bool) {
	switch {
	case strings.Contains(lower, "ed25519") || strings.Contains(lower, "ed448") || strings.Contains(lower, "eddsa"):
		return r.lookup("eddsa-classical"), true
	case strings.Contains(lower, "ecdsa"):
		return r.lookup("ecdsa-classical"), true
	case strings.Contains(lower, "x25519") || strings.Contains(lower, "x448") || strings.Contains(lower, "ecdh") ||
		strings.Contains(lower, "curvep256") || strings.Contains(lower, "curvep384") || strings.Contains(lower, "curvep521") ||
		strings.Contains(lower, "p-256") || strings.Contains(lower, "p-384") || strings.Contains(lower, "p-521") ||
		strings.Contains(lower, "secp256r1") || strings.Contains(lower, "secp384r1") || strings.Contains(lower, "secp521r1") ||
		strings.Contains(lower, "prime256v1") || strings.Contains(lower, "curve25519"):
		if isSignatureComponent(comp) {
			return r.lookup("ecdsa-classical"), true
		}
		return r.lookup("ecdh-classical"), true
	case strings.Contains(lower, "rsa"):
		return r.lookup("rsa-classical"), true
	case strings.Contains(lower, "ffdhe") || hasWordToken(lower, "dh") || strings.Contains(lower, "diffie-hellman"):
		return r.lookup("dh-classical"), true
	case strings.Contains(lower, "tlsv1.2") || strings.Contains(lower, "tls 1.2"):
		return r.lookup("tls-1-2"), true
	default:
		return Classification{}, false
	}
}

func (r *Registry) classifyClassicalAdequate(lower string, comp cdx.Component) (Classification, bool) {
	switch {
	case strings.Contains(lower, "chacha20"):
		return r.lookup("chacha20-poly1305"), true
	case strings.Contains(lower, "aes"):
		switch aesKeyBits(lower, comp) {
		case 128:
			return r.lookup("aes-128"), true
		case 192:
			return r.lookup("aes-192"), true
		default:
			return r.lookup("aes-256"), true
		}
	case strings.Contains(lower, "hkdf"):
		return r.lookup("hkdf"), true
	case strings.Contains(lower, "hmac"):
		return r.lookup("hmac-sha2"), true
	case strings.Contains(lower, "sha3") || strings.Contains(lower, "sha-3") || strings.Contains(lower, "shake"):
		return r.lookup("sha3"), true
	case hasSHA2Bits(lower) == 384 || hasSHA2Bits(lower) == 512:
		return r.lookup("sha2-384-512"), true
	case hasSHA2Bits(lower) == 224 || hasSHA2Bits(lower) == 256 || strings.Contains(lower, "sha-2") || strings.Contains(lower, "sha2"):
		return r.lookup("sha2-256"), true
	default:
		return Classification{}, false
	}
}

func isWeakRSA(lower string, comp cdx.Component) bool {
	if !strings.Contains(lower, "rsa") {
		return false
	}
	if bits, ok := extractRSABits(lower, comp); ok {
		return bits > 0 && bits < 2048
	}
	return false
}

func extractRSABits(lower string, comp cdx.Component) (int, bool) {
	if m := rsaBitsRe.FindStringSubmatch(lower); len(m) == 2 {
		if bits, err := strconv.Atoi(m[1]); err == nil {
			return bits, true
		}
	}
	if comp.CryptoProperties != nil && comp.CryptoProperties.AlgorithmProperties != nil {
		ap := comp.CryptoProperties.AlgorithmProperties
		if bits, err := strconv.Atoi(strings.TrimSpace(ap.ParameterSetIdentifier)); err == nil && bits > 0 {
			return bits, true
		}
	}
	return 0, false
}

func isWeakCurve(lower string, comp cdx.Component) bool {
	weakCurves := []string{"p-192", "p192", "secp192", "prime192", "secp160", "sect163", "sect193"}
	for _, wc := range weakCurves {
		if strings.Contains(lower, wc) {
			return true
		}
	}
	if comp.CryptoProperties != nil && comp.CryptoProperties.AlgorithmProperties != nil {
		ap := comp.CryptoProperties.AlgorithmProperties
		curve := strings.ToLower(ap.EllipticCurve + " " + ap.Curve)
		for _, wc := range weakCurves {
			if strings.Contains(curve, wc) {
				return true
			}
		}
	}
	return false
}

func isPlainDSA(lower string) bool {
	if strings.Contains(lower, "ecdsa") || strings.Contains(lower, "eddsa") ||
		strings.Contains(lower, "ml-dsa") || strings.Contains(lower, "mldsa") ||
		strings.Contains(lower, "slh-dsa") || strings.Contains(lower, "slhdsa") ||
		strings.Contains(lower, "fn-dsa") || strings.Contains(lower, "fndsa") {
		return false
	}
	return hasWordToken(lower, "dsa")
}

func isSignatureComponent(comp cdx.Component) bool {
	if comp.CryptoProperties != nil && comp.CryptoProperties.AlgorithmProperties != nil {
		ap := comp.CryptoProperties.AlgorithmProperties
		if ap.Primitive == cdx.CryptoPrimitiveSignature {
			return true
		}
	}
	for _, role := range propertyValues(comp.Properties, "cagility:assetRole") {
		if strings.EqualFold(role, "certificate-signature") {
			return true
		}
	}
	return false
}

func aesKeyBits(lower string, comp cdx.Component) int {
	if m := aesBitsRe.FindStringSubmatch(lower); len(m) == 2 {
		if bits, err := strconv.Atoi(m[1]); err == nil {
			return bits
		}
	}
	if comp.CryptoProperties != nil && comp.CryptoProperties.AlgorithmProperties != nil {
		ap := comp.CryptoProperties.AlgorithmProperties
		if bits, err := strconv.Atoi(strings.TrimSpace(ap.ParameterSetIdentifier)); err == nil {
			return bits
		}
	}
	return 256
}

func hasSHA2Bits(lower string) int {
	if m := shaBitsRe.FindStringSubmatch(lower); len(m) == 2 {
		if bits, err := strconv.Atoi(m[1]); err == nil {
			return bits
		}
	}
	return 0
}

func hasWordToken(s, token string) bool {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	for _, f := range fields {
		if f == token {
			return true
		}
	}
	return false
}

func propertyValues(props *[]cdx.Property, name string) []string {
	if props == nil {
		return nil
	}
	var out []string
	for _, p := range *props {
		if p.Name == name && strings.TrimSpace(p.Value) != "" {
			out = append(out, strings.TrimSpace(p.Value))
		}
	}
	return out
}
