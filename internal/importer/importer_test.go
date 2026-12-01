// SPDX-License-Identifier: Apache-2.0

package importer_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/cbom"
	"github.com/omarharoun/cagility/internal/importer"
	"github.com/omarharoun/cagility/internal/model"
)

func TestLoadCBOMAndFile(t *testing.T) {
	t.Parallel()

	t.Run("load_cbomkit_1_6_fixture", func(t *testing.T) {
		t.Parallel()
		bom, err := importer.LoadCBOMFile(filepath.Join("..", "..", "testdata", "cbomkit", "cbomkit-go-1.6.json"))
		if err != nil {
			t.Fatalf("LoadCBOMFile(1.6): %v", err)
		}
		if bom.SpecVersion != cdx.SpecVersion1_6 {
			t.Errorf("SpecVersion = %v, want 1.6", bom.SpecVersion)
		}
		if bom.Components == nil || len(*bom.Components) == 0 {
			t.Fatalf("expected components in 1.6 fixture")
		}
	})

	t.Run("load_cbomkit_1_7_fixture", func(t *testing.T) {
		t.Parallel()
		bom, err := importer.LoadCBOMFile(filepath.Join("..", "..", "testdata", "cbomkit", "cbomkit-gateway-1.7.json"))
		if err != nil {
			t.Fatalf("LoadCBOMFile(1.7): %v", err)
		}
		if bom.SpecVersion != cdx.SpecVersion1_7 {
			t.Errorf("SpecVersion = %v, want 1.7", bom.SpecVersion)
		}
	})

	t.Run("reject_invalid_inputs", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			data []byte
		}{
			{name: "empty", data: []byte("   ")},
			{name: "bad_json", data: []byte("{not-json")},
			{name: "wrong_format", data: []byte(`{"bomFormat":"SPDX","specVersion":"1.6"}`)},
			{name: "unsupported_spec_1_5", data: []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5"}`)},
		}
		for _, tc := range cases {
			if _, err := importer.LoadCBOM(tc.data); err == nil {
				t.Errorf("%s: expected error, got nil", tc.name)
			}
		}
		if _, err := importer.LoadCBOMFile(filepath.Join("..", "..", "testdata", "cbomkit", "does-not-exist.json")); err == nil {
			t.Errorf("missing file: expected error, got nil")
		}
	})
}

func TestServiceDeduplication(t *testing.T) {
	t.Parallel()

	live := &cdx.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: cdx.SpecVersion1_7,
		Services: &[]cdx.Service{
			{
				BOMRef:    "service:live-pay",
				Name:      "payments-api.payments.svc:8443",
				Endpoints: &[]string{"tls://payments.internal.example:8443"},
				Properties: &[]cdx.Property{
					{Name: "cagility:outcome", Value: "negotiated-hybrid"},
				},
			},
			{
				BOMRef:    "service:live-only",
				Name:      "vault-hsm.vault.svc:8200",
				Endpoints: &[]string{"tls://vault.internal.example:8200"},
			},
		},
	}

	imp := &cdx.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: cdx.SpecVersion1_6,
		Services: &[]cdx.Service{
			{
				BOMRef:    "cbomkit-svc-1",
				Name:      "payments-api",
				Endpoints: &[]string{"tls://payments.internal.example:8443", "https://payments.internal.example:8443"},
				Properties: &[]cdx.Property{
					{Name: "cagility:outcome", Value: "negotiated-hybrid"},
					{Name: "cbomkit:repo", Value: "github.com/example/payments"},
				},
			},
			{
				BOMRef:    "cbomkit-svc-2",
				Name:      "cbomkit-only-svc",
				Endpoints: &[]string{"tls://only.cbomkit.example:443"},
			},
		},
	}

	merged, err := importer.Merge(live, []*cdx.BOM{imp})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if merged.Services == nil || len(*merged.Services) != 3 {
		t.Fatalf("expected 3 deduplicated services, got %d", len(*merged.Services))
	}

	byName := make(map[string]cdx.Service)
	for _, s := range *merged.Services {
		byName[s.Name] = s
	}

	pay, ok := byName["payments-api.payments.svc:8443"]
	if !ok {
		t.Fatalf("missing merged payments-api service; got %+v", byName)
	}
	if pay.BOMRef != "service:live-pay" {
		t.Errorf("payments BOMRef = %q, want service:live-pay", pay.BOMRef)
	}
	wantEPs := []string{"https://payments.internal.example:8443", "tls://payments.internal.example:8443"}
	if pay.Endpoints == nil || !slices.Equal(*pay.Endpoints, wantEPs) {
		t.Errorf("Endpoints = %v, want %v", pay.Endpoints, wantEPs)
	}
	if got := propValue(pay.Properties, "cagility:source"); got != "live+cbomkit" {
		t.Errorf("payments source = %q, want live+cbomkit", got)
	}
	if countProp(pay.Properties, "cagility:outcome", "negotiated-hybrid") != 1 {
		t.Errorf("duplicate cagility:outcome property in %+v", pay.Properties)
	}

	if got := propValue(byName["vault-hsm.vault.svc:8200"].Properties, "cagility:source"); got != "live" {
		t.Errorf("vault source = %q, want live", got)
	}
	if got := propValue(byName["cbomkit-only-svc"].Properties, "cagility:source"); got != "cbomkit" {
		t.Errorf("cbomkit-only source = %q, want cbomkit", got)
	}
}

func TestProtocolAlgorithmAndNonCryptoDeduplication(t *testing.T) {
	t.Parallel()

	line10 := 10
	line20 := 20
	live := &cdx.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: cdx.SpecVersion1_7,
		Components: &[]cdx.Component{
			{
				BOMRef:  "crypto:protocol:tls:1.3",
				Type:    cdx.ComponentTypeCryptographicAsset,
				Name:    "TLS 1.3",
				Version: "1.3",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.3",
						CipherSuites: &[]cdx.CipherSuite{
							{
								Name:      "TLS_AES_256_GCM_SHA384",
								TLSGroups: &[]string{"X25519"},
							},
						},
					},
				},
			},
			{
				BOMRef: "crypto:algorithm:group:P-256-0x0017",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "P-256",
				Properties: &[]cdx.Property{
					{Name: "cagility:assetRole", Value: "key-exchange"},
					{Name: "cagility:groupCodepoint", Value: "0x0017"},
				},
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:       cdx.CryptoPrimitiveKeyAgree,
						AlgorithmFamily: "ECDH",
						EllipticCurve:   "nist/P-256",
					},
				},
			},
			{
				BOMRef: "crypto:algorithm:cert:ECDSA-P256-ECDSA-SHA256-1111",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "ECDSA-P256 / ECDSA-SHA256",
				Properties: &[]cdx.Property{
					{Name: "cagility:assetRole", Value: "certificate-signature"},
				},
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:       cdx.CryptoPrimitiveSignature,
						AlgorithmFamily: "ECDSA",
						EllipticCurve:   "nist/P-256",
					},
				},
			},
			{
				BOMRef: "crypto:algorithm:cert:ECDSA-P256-ECDSA-SHA384-2222",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "ECDSA-P256 / ECDSA-SHA384",
				Properties: &[]cdx.Property{
					{Name: "cagility:assetRole", Value: "certificate-signature"},
				},
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:       cdx.CryptoPrimitiveSignature,
						AlgorithmFamily: "ECDSA",
						EllipticCurve:   "nist/P-256",
					},
				},
			},
		},
	}

	imp1 := &cdx.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: cdx.SpecVersion1_6,
		Components: &[]cdx.Component{
			{
				BOMRef:  "imp-tls",
				Type:    cdx.ComponentTypeCryptographicAsset,
				Name:    "TLSv1.3",
				Version: "1.3",
				Evidence: &cdx.Evidence{
					Occurrences: &[]cdx.EvidenceOccurrence{
						{Location: "pkg/server/tls.go", Line: &line10, Symbol: "NewServer"},
					},
				},
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.3",
						CipherSuites: &[]cdx.CipherSuite{
							{
								Name:      "TLS_AES_256_GCM_SHA384",
								TLSGroups: &[]string{"CurveP256", "X25519MLKEM768"},
							},
						},
					},
				},
			},
			{
				BOMRef: "imp-p256",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "CurveP256",
				Evidence: &cdx.Evidence{
					Occurrences: &[]cdx.EvidenceOccurrence{
						{Location: "pkg/server/tls.go", Line: &line20, AdditionalContext: "CurvePreferences: []tls.CurveID{tls.CurveP256}"},
					},
				},
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:       cdx.CryptoPrimitiveKeyAgree,
						AlgorithmFamily: "ECDH",
						Curve:           "secp256r1",
					},
				},
			},
			{
				BOMRef:  "imp-lib-1",
				Type:    cdx.ComponentTypeLibrary,
				Group:   "golang",
				Name:    "golang.org/x/crypto",
				Version: "v0.30.0",
				Properties: &[]cdx.Property{
					{Name: "cbomkit:lang", Value: "go"},
				},
				Evidence: &cdx.Evidence{
					Occurrences: &[]cdx.EvidenceOccurrence{
						{Location: "go.mod", Line: &line10},
					},
				},
			},
		},
	}

	imp2 := &cdx.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: cdx.SpecVersion1_7,
		Components: &[]cdx.Component{
			{
				BOMRef:  "imp2-lib-1",
				Type:    cdx.ComponentTypeLibrary,
				Group:   "golang",
				Name:    "golang.org/x/crypto",
				Version: "v0.30.0",
				Properties: &[]cdx.Property{
					{Name: "cbomkit:lang", Value: "go"},
					{Name: "cbomkit:extra", Value: "yes"},
				},
				Evidence: &cdx.Evidence{
					Occurrences: &[]cdx.EvidenceOccurrence{
						{Location: "go.mod", Line: &line10},
						{Location: "pkg/server/tls.go", Line: &line20},
					},
				},
			},
		},
	}

	merged, err := importer.Merge(live, []*cdx.BOM{imp1, imp2})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}

	// Expected components: TLS 1.3 (1), P-256 (1), ECDSA-SHA256 (1), ECDSA-SHA384 (1), golang.org/x/crypto (1) => 5 total.
	if merged.Components == nil || len(*merged.Components) != 5 {
		t.Fatalf("expected 5 components, got %d", len(*merged.Components))
	}

	byRef := make(map[string]cdx.Component)
	for _, c := range *merged.Components {
		byRef[c.BOMRef] = c
	}

	tlsComp := byRef["crypto:protocol:tls:1.3"]
	if propValue(tlsComp.Properties, "cagility:source") != "live+cbomkit" {
		t.Errorf("TLS 1.3 source = %q, want live+cbomkit", propValue(tlsComp.Properties, "cagility:source"))
	}
	if tlsComp.Evidence == nil || tlsComp.Evidence.Occurrences == nil || len(*tlsComp.Evidence.Occurrences) != 1 {
		t.Fatalf("expected 1 occurrence on TLS 1.3, got %+v", tlsComp.Evidence)
	}
	suites := *tlsComp.CryptoProperties.ProtocolProperties.CipherSuites
	if len(suites) != 1 || suites[0].TLSGroups == nil {
		t.Fatalf("unexpected cipherSuites: %+v", suites)
	}
	wantGroups := []string{"P-256", "X25519", "X25519MLKEM768"}
	if !slices.Equal(*suites[0].TLSGroups, wantGroups) {
		t.Errorf("merged TLSGroups = %v, want %v", *suites[0].TLSGroups, wantGroups)
	}

	p256 := byRef["crypto:algorithm:group:P-256-0x0017"]
	if propValue(p256.Properties, "cagility:source") != "live+cbomkit" {
		t.Errorf("P-256 source = %q, want live+cbomkit", propValue(p256.Properties, "cagility:source"))
	}
	if p256.Evidence == nil || p256.Evidence.Occurrences == nil || len(*p256.Evidence.Occurrences) != 1 {
		t.Fatalf("expected 1 occurrence on P-256, got %+v", p256.Evidence)
	}

	var xCrypto *cdx.Component
	for i := range *merged.Components {
		c := &(*merged.Components)[i]
		if c.Name == "golang.org/x/crypto" {
			xCrypto = c
			break
		}
	}
	if xCrypto == nil {
		t.Fatalf("missing merged golang.org/x/crypto library")
	}
	if xCrypto.Evidence == nil || xCrypto.Evidence.Occurrences == nil || len(*xCrypto.Evidence.Occurrences) != 2 {
		t.Fatalf("expected 2 deduplicated occurrences on golang.org/x/crypto, got %+v", xCrypto.Evidence)
	}
	if propValue(xCrypto.Properties, "cagility:source") != "cbomkit" {
		t.Errorf("library source = %q, want cbomkit", propValue(xCrypto.Properties, "cagility:source"))
	}
}

func TestDependencyRewritingAndZeroDanglingRefs(t *testing.T) {
	t.Parallel()

	// Both imported BOMs reuse "shared-ref" for two completely different components,
	// plus include a dangling ref ("does-not-exist") and a self-loop.
	imp1 := &cdx.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: cdx.SpecVersion1_6,
		Components: &[]cdx.Component{
			{
				BOMRef: "shared-ref",
				Type:   cdx.ComponentTypeApplication,
				Name:   "svc-alpha",
			},
			{
				BOMRef: "alg-ref",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "SHA-256",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType:           cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveHash},
				},
			},
		},
		Dependencies: &[]cdx.Dependency{
			{
				Ref:          "shared-ref",
				Dependencies: &[]string{"alg-ref", "shared-ref", "does-not-exist"},
			},
			{
				Ref:          "dangling-source",
				Dependencies: &[]string{"alg-ref"},
			},
		},
	}

	imp2 := &cdx.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: cdx.SpecVersion1_7,
		Components: &[]cdx.Component{
			{
				BOMRef: "shared-ref",
				Type:   cdx.ComponentTypeApplication,
				Name:   "svc-beta",
			},
			{
				BOMRef: "alg-ref-2",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "SHA-256",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType:           cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveHash},
				},
			},
		},
		Dependencies: &[]cdx.Dependency{
			{
				Ref:          "shared-ref",
				Dependencies: &[]string{"alg-ref-2"},
			},
		},
	}

	merged, err := importer.Merge(nil, []*cdx.BOM{imp1, imp2})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}

	assertBOMIntegrity(t, merged)

	// Both svc-alpha and svc-beta must point to the single deduplicated SHA-256 canonical ref.
	var shaRef string
	for _, c := range *merged.Components {
		if c.Name == "SHA-256" {
			shaRef = c.BOMRef
		}
	}
	if shaRef == "" {
		t.Fatalf("missing SHA-256 component")
	}

	depMap := make(map[string][]string)
	for _, d := range *merged.Dependencies {
		if d.Dependencies != nil {
			depMap[d.Ref] = *d.Dependencies
		}
	}
	for _, c := range *merged.Components {
		if c.Name == "svc-alpha" || c.Name == "svc-beta" {
			if !slices.Equal(depMap[c.BOMRef], []string{shaRef}) {
				t.Errorf("%s dependsOn = %v, want [%s]", c.Name, depMap[c.BOMRef], shaRef)
			}
		}
	}
}

func TestV02Gate_MergeLiveWithCBOMkit(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 12, 1, 10, 30, 0, 0, time.UTC)
	obs := gateSampleObservations(ts)

	liveBOM, err := cbom.Build(obs, cbom.WithToolVersion("v0.2.0-dev"), cbom.WithTimestamp(ts))
	if err != nil {
		t.Fatalf("cbom.Build: %v", err)
	}
	liveJSON, err := cbom.Emit(obs, cbom.WithToolVersion("v0.2.0-dev"), cbom.WithTimestamp(ts))
	if err != nil {
		t.Fatalf("cbom.Emit: %v", err)
	}

	fix1Path := filepath.Join("..", "..", "testdata", "cbomkit", "cbomkit-go-1.6.json")
	fix2Path := filepath.Join("..", "..", "testdata", "cbomkit", "cbomkit-gateway-1.7.json")

	imp1, err := importer.LoadCBOMFile(fix1Path)
	if err != nil {
		t.Fatalf("LoadCBOMFile(1.6): %v", err)
	}
	imp2, err := importer.LoadCBOMFile(fix2Path)
	if err != nil {
		t.Fatalf("LoadCBOMFile(1.7): %v", err)
	}

	// Merge via struct API and JSON API, plus reversed order to assert determinism.
	mergedStruct, err := importer.Merge(
		liveBOM,
		[]*cdx.BOM{imp1, imp2},
		importer.WithToolVersion("v0.2.0-dev"),
		importer.WithTimestamp(ts),
	)
	if err != nil {
		t.Fatalf("importer.Merge: %v", err)
	}

	var buf1 bytes.Buffer
	if err := cdx.NewBOMEncoder(&buf1, cdx.BOMFileFormatJSON).SetPretty(true).SetEscapeHTML(false).Encode(mergedStruct); err != nil {
		t.Fatalf("encode mergedStruct: %v", err)
	}

	fix1JSON, err := json.Marshal(imp1)
	if err != nil {
		t.Fatalf("marshal imp1: %v", err)
	}
	fix2JSON, err := json.Marshal(imp2)
	if err != nil {
		t.Fatalf("marshal imp2: %v", err)
	}

	mergedJSON1, err := importer.MergeJSON(
		liveJSON,
		[][]byte{fix1JSON, fix2JSON},
		importer.WithToolVersion("v0.2.0-dev"),
		importer.WithTimestamp(ts),
	)
	if err != nil {
		t.Fatalf("importer.MergeJSON(1,2): %v", err)
	}
	mergedJSON2, err := importer.MergeJSON(
		liveJSON,
		[][]byte{fix2JSON, fix1JSON},
		importer.WithToolVersion("v0.2.0-dev"),
		importer.WithTimestamp(ts),
	)
	if err != nil {
		t.Fatalf("importer.MergeJSON(2,1): %v", err)
	}

	if diff := cmp.Diff(string(mergedJSON1), string(mergedJSON2)); diff != "" {
		t.Fatalf("merged JSON not deterministic across imported BOM orderings (-want +got):\n%s", diff)
	}

	// Validate emitted merged JSON against official CycloneDX 1.7 schema.
	schemaDir := filepath.Join("..", "cbom", "testdata", "schemas")
	if err := cbom.ValidateJSONDir(mergedJSON1, schemaDir); err != nil {
		t.Fatalf("CycloneDX 1.7 schema validation failed: %v", err)
	}

	assertNoForbiddenWording(t, string(mergedJSON1))

	var decoded cdx.BOM
	if err := cdx.NewBOMDecoder(bytes.NewReader(mergedJSON1), cdx.BOMFileFormatJSON).Decode(&decoded); err != nil {
		t.Fatalf("decode merged JSON: %v", err)
	}

	if decoded.SpecVersion != cdx.SpecVersion1_7 {
		t.Errorf("SpecVersion = %v, want 1.7", decoded.SpecVersion)
	}
	if !strings.HasPrefix(decoded.SerialNumber, "urn:uuid:") {
		t.Errorf("SerialNumber = %q, want urn:uuid:...", decoded.SerialNumber)
	}
	if decoded.Metadata == nil || decoded.Metadata.Timestamp != ts.UTC().Format(time.RFC3339) {
		t.Errorf("Metadata.Timestamp = %v, want %s", decoded.Metadata, ts.UTC().Format(time.RFC3339))
	}

	// Assert zero duplicate bom-refs and intact dependency graph.
	assertBOMIntegrity(t, &decoded)

	// Assert zero duplicate canonical assets across overlapping TLS 1.3, X25519, X25519MLKEM768, ECDSA-P256, and crypto/tls.
	if decoded.Components == nil {
		t.Fatalf("expected components in merged BOM")
	}
	var tls13Count, tls12Count, x25519Count, hybridCount, p256Count, ecdsaCount, stdlibTLSCount int
	var x25519Comp, hybridComp, ecdsaComp, tls13Comp cdx.Component

	for _, c := range *decoded.Components {
		if c.Type == cdx.ComponentTypeCryptographicAsset && c.CryptoProperties != nil {
			switch c.CryptoProperties.AssetType {
			case cdx.CryptoAssetTypeProtocol:
				ver := ""
				if c.CryptoProperties.ProtocolProperties != nil {
					ver = c.CryptoProperties.ProtocolProperties.Version
				}
				switch ver {
				case "1.3":
					tls13Count++
					tls13Comp = c
				case "1.2":
					tls12Count++
				}
			case cdx.CryptoAssetTypeAlgorithm:
				switch {
				case strings.EqualFold(c.Name, "X25519"):
					x25519Count++
					x25519Comp = c
				case strings.EqualFold(c.Name, "X25519MLKEM768"):
					hybridCount++
					hybridComp = c
				case strings.EqualFold(c.Name, "P-256") || strings.EqualFold(c.Name, "CurveP256"):
					p256Count++
				case strings.Contains(strings.ToUpper(c.Name), "ECDSA-P256"):
					ecdsaCount++
					ecdsaComp = c
				}
			}
		} else if c.Name == "crypto/tls" {
			stdlibTLSCount++
		}
	}

	if tls13Count != 1 {
		t.Errorf("TLS 1.3 component count = %d, want 1", tls13Count)
	}
	if tls12Count != 1 {
		t.Errorf("TLS 1.2 component count = %d, want 1", tls12Count)
	}
	if x25519Count != 1 {
		t.Errorf("X25519 component count = %d, want 1", x25519Count)
	}
	if hybridCount != 1 {
		t.Errorf("X25519MLKEM768 component count = %d, want 1", hybridCount)
	}
	if p256Count != 1 {
		t.Errorf("P-256 component count = %d, want 1", p256Count)
	}
	if ecdsaCount != 1 {
		t.Errorf("ECDSA-P256 component count = %d, want 1", ecdsaCount)
	}
	if stdlibTLSCount != 1 {
		t.Errorf("crypto/tls component count = %d, want 1", stdlibTLSCount)
	}

	// Assert provenance tags on overlapping vs live-only vs cbomkit-only assets.
	for _, tc := range []struct {
		name string
		comp cdx.Component
		want string
	}{
		{"TLS 1.3", tls13Comp, "live+cbomkit"},
		{"X25519", x25519Comp, "live+cbomkit"},
		{"X25519MLKEM768", hybridComp, "live+cbomkit"},
		{"ECDSA-P256", ecdsaComp, "live+cbomkit"},
	} {
		if got := propValue(tc.comp.Properties, "cagility:source"); got != tc.want {
			t.Errorf("%s cagility:source = %q, want %q", tc.name, got, tc.want)
		}
	}

	// Assert preserved code evidence.occurrences pointing to CurvePreferences.
	assertHasCurvePreferencesOccurrence(t, "X25519", x25519Comp, "internal/tlsconfig/server.go", 42)
	assertHasCurvePreferencesOccurrence(t, "X25519", x25519Comp, "cmd/gateway/tls.go", 31)
	assertHasCurvePreferencesOccurrence(t, "X25519MLKEM768", hybridComp, "internal/tlsconfig/server.go", 42)
	if ecdsaComp.Evidence == nil || ecdsaComp.Evidence.Occurrences == nil || len(*ecdsaComp.Evidence.Occurrences) < 2 {
		t.Errorf("expected >= 2 occurrences on merged ECDSA-P256 component, got %+v", ecdsaComp.Evidence)
	}

	// Verify dependency graph links TLS 1.3 -> X25519, X25519MLKEM768, and ECDSA-P256.
	if decoded.Dependencies == nil {
		t.Fatalf("expected non-nil dependencies")
	}
	depMap := make(map[string][]string)
	for _, d := range *decoded.Dependencies {
		if d.Dependencies != nil {
			depMap[d.Ref] = *d.Dependencies
		}
	}
	tlsDeps := depMap[tls13Comp.BOMRef]
	for _, wantRef := range []string{x25519Comp.BOMRef, hybridComp.BOMRef, ecdsaComp.BOMRef} {
		if !slices.Contains(tlsDeps, wantRef) {
			t.Errorf("TLS 1.3 dependencies %v missing %q", tlsDeps, wantRef)
		}
	}

	// Verify MergeOptions override serial number works cleanly.
	customSerial := "urn:uuid:99999999-8888-4777-8666-555555555555"
	withCustomSerial, err := importer.MergeJSON(
		liveJSON,
		[][]byte{fix1JSON},
		importer.WithSerialNumber(customSerial),
	)
	if err != nil {
		t.Fatalf("MergeJSON with custom serial: %v", err)
	}
	if !bytes.Contains(withCustomSerial, []byte(customSerial)) {
		t.Errorf("merged JSON missing custom serial %q", customSerial)
	}
}

func gateSampleObservations(ts time.Time) []model.Observation {
	return []model.Observation{
		{
			ID: "obs-payments-pq",
			Target: model.Target{
				Host:      "payments.internal.example",
				Port:      8443,
				SNI:       "payments.internal.example",
				Namespace: "payments",
				Service:   "payments-api",
			},
			ProbeMode:  model.ProbeModePQOffered,
			TLSVersion: "1.3",
			NegotiatedGroup: &model.NegotiatedGroup{
				Name:      "X25519MLKEM768",
				Codepoint: "0x11EC",
			},
			CipherSuite:   "TLS_AES_256_GCM_SHA384",
			CertAlgorithm: "ECDSA-P256 / ECDSA-SHA256",
			Outcome:       model.OutcomeNegotiatedHybrid,
			ObservedAt:    ts,
			ProbeVersion:  "cagility/v0.2.0-dev (go1.27.4)",
		},
		{
			ID: "obs-legacy-pq",
			Target: model.Target{
				Host:      "legacy.payments.example",
				Port:      8443,
				SNI:       "legacy.payments.example",
				Namespace: "payments",
				Service:   "legacy-billing",
			},
			ProbeMode:  model.ProbeModePQOffered,
			TLSVersion: "1.3",
			NegotiatedGroup: &model.NegotiatedGroup{
				Name:      "X25519",
				Codepoint: "0x001D",
			},
			CipherSuite:   "TLS_AES_128_GCM_SHA256",
			CertAlgorithm: "RSA-2048 / SHA256-RSA",
			Outcome:       model.OutcomeNegotiatedClassical,
			ObservedAt:    ts,
			ProbeVersion:  "cagility/v0.2.0-dev (go1.27.4)",
		},
		{
			ID: "obs-down-pq",
			Target: model.Target{
				Host:      "down.internal.example",
				Port:      9443,
				SNI:       "down.internal.example",
				Namespace: "ops",
				Service:   "down-svc",
			},
			ProbeMode:    model.ProbeModePQOffered,
			Outcome:      model.OutcomeUnreachable,
			ObservedAt:   ts,
			ProbeVersion: "cagility/v0.2.0-dev (go1.27.4)",
			Error:        "dial tcp down.internal.example:9443: connect: connection refused",
		},
	}
}

func assertBOMIntegrity(t *testing.T, bom *cdx.BOM) {
	t.Helper()
	allRefs := make(map[string]int)
	entityRefs := make(map[string]struct{})

	if bom.Services != nil {
		for _, s := range *bom.Services {
			if s.BOMRef != "" {
				allRefs[s.BOMRef]++
				entityRefs[s.BOMRef] = struct{}{}
			}
		}
	}
	if bom.Components != nil {
		for _, c := range *bom.Components {
			if c.BOMRef != "" {
				allRefs[c.BOMRef]++
				entityRefs[c.BOMRef] = struct{}{}
			}
			if c.Evidence != nil && c.Evidence.Occurrences != nil {
				for _, occ := range *c.Evidence.Occurrences {
					if occ.BOMRef != "" {
						allRefs[occ.BOMRef]++
					}
				}
			}
		}
	}
	for ref, count := range allRefs {
		if count > 1 {
			t.Errorf("duplicate bom-ref %q (%d occurrences)", ref, count)
		}
	}
	if bom.Dependencies != nil {
		seenDep := make(map[string]int)
		for _, d := range *bom.Dependencies {
			seenDep[d.Ref]++
			if _, ok := entityRefs[d.Ref]; !ok {
				t.Errorf("dangling dependency ref %q", d.Ref)
			}
			if d.Dependencies != nil {
				for _, target := range *d.Dependencies {
					if _, ok := entityRefs[target]; !ok {
						t.Errorf("dangling dependsOn target %q from %q", target, d.Ref)
					}
				}
			}
			if d.Provides != nil {
				for _, prov := range *d.Provides {
					if _, ok := entityRefs[prov]; !ok {
						t.Errorf("dangling provides target %q from %q", prov, d.Ref)
					}
				}
			}
		}
		for ref, count := range seenDep {
			if count > 1 {
				t.Errorf("duplicate dependency entry for %q (%d times)", ref, count)
			}
		}
	}
}

func assertHasCurvePreferencesOccurrence(t *testing.T, label string, comp cdx.Component, wantFile string, wantLine int) {
	t.Helper()
	if comp.Evidence == nil || comp.Evidence.Occurrences == nil {
		t.Fatalf("%s missing evidence.occurrences", label)
	}
	for _, occ := range *comp.Evidence.Occurrences {
		if occ.Location == wantFile && occ.Line != nil && *occ.Line == wantLine && strings.Contains(occ.AdditionalContext, "CurvePreferences") {
			return
		}
	}
	t.Errorf("%s missing occurrence (%s:%d with CurvePreferences) in %+v", label, wantFile, wantLine, *comp.Evidence.Occurrences)
}

func propValue(props *[]cdx.Property, name string) string {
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

func countProp(props *[]cdx.Property, name, val string) int {
	if props == nil {
		return 0
	}
	count := 0
	for _, p := range *props {
		if p.Name == name && p.Value == val {
			count++
		}
	}
	return count
}

func assertNoForbiddenWording(t *testing.T, s string) {
	t.Helper()
	lower := strings.ToLower(s)
	for _, forbidden := range []string{"quantum-safe", "secure", "protected"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("output contains forbidden wording %q", forbidden)
		}
	}
}
