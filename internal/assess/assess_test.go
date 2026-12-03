// SPDX-License-Identifier: Apache-2.0

package assess_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/omarharoun/cagility/internal/assess"
)

var forbiddenWordsRe = regexp.MustCompile(`(?i)\b(quantum-safe|safe|secure|protected)\b`)

func assertNoForbiddenWording(t *testing.T, label, text string) {
	t.Helper()
	if m := forbiddenWordsRe.FindString(text); m != "" {
		t.Fatalf("%s contains forbidden wording %q in:\n%s", label, m, text)
	}
}

func TestLoadDefaultRegistryAndWording(t *testing.T) {
	t.Parallel()

	reg, err := assess.LoadDefaultRegistry()
	if err != nil {
		t.Fatalf("LoadDefaultRegistry: %v", err)
	}
	rules := reg.Rules()
	if len(rules) < 20 {
		t.Fatalf("expected at least 20 algorithm rules, got %d", len(rules))
	}

	for id, rule := range rules {
		assertNoForbiddenWording(t, "rule "+id+" rationale", rule.Rationale)
		assertNoForbiddenWording(t, "rule "+id+" migrationTarget", rule.MigrationTarget)
		assertNoForbiddenWording(t, "rule "+id+" cnsa2Note", rule.CNSA2Note)
		assertNoForbiddenWording(t, "rule "+id+" citation", rule.Citation)
	}
}

func TestClassifyComponentMatrix(t *testing.T) {
	t.Parallel()

	reg, err := assess.LoadDefaultRegistry()
	if err != nil {
		t.Fatalf("LoadDefaultRegistry: %v", err)
	}

	tests := []struct {
		name       string
		comp       cdx.Component
		wantStatus assess.Status
		wantSubstr string
	}{
		// Deprecated classical
		{
			name:       "MD5",
			comp:       cdx.Component{Name: "MD5", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusDeprecatedClassical,
		},
		{
			name:       "SHA-1",
			comp:       cdx.Component{Name: "SHA-1", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusDeprecatedClassical,
		},
		{
			name:       "RC4",
			comp:       cdx.Component{Name: "RC4-128", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusDeprecatedClassical,
		},
		{
			name:       "3DES",
			comp:       cdx.Component{Name: "3DES-EDE-CBC", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusDeprecatedClassical,
		},
		{
			name:       "RSA-1024",
			comp:       cdx.Component{Name: "RSA-1024", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusDeprecatedClassical,
		},
		{
			name: "RSA via parameterSetIdentifier 1024",
			comp: cdx.Component{
				Name: "RSA",
				Type: cdx.ComponentTypeCryptographicAsset,
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:              cdx.CryptoPrimitiveSignature,
						ParameterSetIdentifier: "1024",
					},
				},
			},
			wantStatus: assess.StatusDeprecatedClassical,
		},
		{
			name:       "DSA",
			comp:       cdx.Component{Name: "DSA-2048", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusDeprecatedClassical,
		},
		{
			name: "Weak curve P-192",
			comp: cdx.Component{
				Name: "ECDSA",
				Type: cdx.ComponentTypeCryptographicAsset,
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:     cdx.CryptoPrimitiveSignature,
						EllipticCurve: "nist/P-192",
					},
				},
			},
			wantStatus: assess.StatusDeprecatedClassical,
		},
		{
			name: "TLS 1.0 protocol",
			comp: cdx.Component{
				Name:    "TLS 1.0",
				Version: "1.0",
				Type:    cdx.ComponentTypeCryptographicAsset,
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.0",
					},
				},
			},
			wantStatus: assess.StatusDeprecatedClassical,
		},
		{
			name: "TLS 1.1 protocol",
			comp: cdx.Component{
				Name: "TLSv1.1",
				Type: cdx.ComponentTypeCryptographicAsset,
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.1",
					},
				},
			},
			wantStatus: assess.StatusDeprecatedClassical,
		},

		// Quantum-vulnerable classical asymmetric
		{
			name:       "RSA-2048",
			comp:       cdx.Component{Name: "RSA-2048", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusQuantumVulnerable,
		},
		{
			name:       "RSA-4096",
			comp:       cdx.Component{Name: "RSA-4096", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusQuantumVulnerable,
		},
		{
			name:       "ECDSA-P256",
			comp:       cdx.Component{Name: "ECDSA-P256", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusQuantumVulnerable,
		},
		{
			name:       "Ed25519",
			comp:       cdx.Component{Name: "Ed25519", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusQuantumVulnerable,
		},
		{
			name:       "X25519",
			comp:       cdx.Component{Name: "X25519", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusQuantumVulnerable,
		},
		{
			name:       "CurveP256",
			comp:       cdx.Component{Name: "CurveP256", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusQuantumVulnerable,
		},
		{
			name:       "FFDHE2048",
			comp:       cdx.Component{Name: "FFDHE2048", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusQuantumVulnerable,
		},
		{
			name: "TLS 1.2 protocol",
			comp: cdx.Component{
				Name:    "TLS 1.2",
				Version: "1.2",
				Type:    cdx.ComponentTypeCryptographicAsset,
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.2",
					},
				},
			},
			wantStatus: assess.StatusQuantumVulnerable,
		},

		// Composite certificate signature names (worst severity wins)
		{
			name:       "Composite RSA-1024 / SHA256-RSA",
			comp:       cdx.Component{Name: "RSA-1024 / SHA256-RSA", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusDeprecatedClassical,
		},
		{
			name:       "Composite RSA-2048 / SHA1-RSA",
			comp:       cdx.Component{Name: "RSA-2048 / SHA1-RSA", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusDeprecatedClassical,
		},
		{
			name:       "Composite ECDSA-P256 / ECDSA-SHA256",
			comp:       cdx.Component{Name: "ECDSA-P256 / ECDSA-SHA256", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusQuantumVulnerable,
		},

		// Classical adequate symmetric / hash / TLS 1.3
		{
			name:       "AES-256-GCM",
			comp:       cdx.Component{Name: "AES-256-GCM", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusClassicalAdequate,
		},
		{
			name:       "AES-128-GCM with CNSA 2.0 note",
			comp:       cdx.Component{Name: "AES-128-GCM", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusClassicalAdequate,
			wantSubstr: "CNSA 2.0",
		},
		{
			name:       "ChaCha20-Poly1305",
			comp:       cdx.Component{Name: "ChaCha20-Poly1305", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusClassicalAdequate,
		},
		{
			name:       "SHA-256",
			comp:       cdx.Component{Name: "SHA-256", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusClassicalAdequate,
			wantSubstr: "CNSA 2.0",
		},
		{
			name:       "SHA-384",
			comp:       cdx.Component{Name: "SHA-384", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusClassicalAdequate,
		},
		{
			name:       "SHA3-256",
			comp:       cdx.Component{Name: "SHA3-256", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusClassicalAdequate,
		},
		{
			name: "TLS 1.3 protocol never rounds up to hybrid",
			comp: cdx.Component{
				Name:    "TLS 1.3",
				Version: "1.3",
				Type:    cdx.ComponentTypeCryptographicAsset,
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.3",
					},
				},
			},
			wantStatus: assess.StatusClassicalAdequate,
			wantSubstr: "key-exchange",
		},

		// Post-quantum hybrid / standardized
		{
			name:       "X25519MLKEM768",
			comp:       cdx.Component{Name: "X25519MLKEM768", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusPQHybridOrStandardized,
		},
		{
			name:       "SecP256r1MLKEM768",
			comp:       cdx.Component{Name: "SecP256r1MLKEM768", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusPQHybridOrStandardized,
		},
		{
			name:       "SecP384r1MLKEM1024",
			comp:       cdx.Component{Name: "SecP384r1MLKEM1024", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusPQHybridOrStandardized,
		},
		{
			name:       "ML-KEM-768",
			comp:       cdx.Component{Name: "ML-KEM-768", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusPQHybridOrStandardized,
		},
		{
			name:       "ML-DSA-65",
			comp:       cdx.Component{Name: "ML-DSA-65", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusPQHybridOrStandardized,
		},
		{
			name:       "SLH-DSA-SHA2-128s",
			comp:       cdx.Component{Name: "SLH-DSA-SHA2-128s", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusPQHybridOrStandardized,
		},

		// Fail-closed unknown
		{
			name:       "unknown-0x9999",
			comp:       cdx.Component{Name: "unknown-0x9999", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusUnknown,
		},
		{
			name:       "unrecognized proprietary cipher",
			comp:       cdx.Component{Name: "MyCustomProprietaryCipher", Type: cdx.ComponentTypeCryptographicAsset},
			wantStatus: assess.StatusUnknown,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := reg.ClassifyComponent(tc.comp)
			if got.Status != tc.wantStatus {
				t.Fatalf("ClassifyComponent(%q) status = %q, want %q (rule=%s, rationale=%q)",
					tc.comp.Name, got.Status, tc.wantStatus, got.RuleID, got.Rationale)
			}
			if tc.wantSubstr != "" && !strings.Contains(got.Rationale, tc.wantSubstr) {
				t.Fatalf("ClassifyComponent(%q) rationale = %q, want substring %q", tc.comp.Name, got.Rationale, tc.wantSubstr)
			}
			assertNoForbiddenWording(t, tc.name, got.Rationale+" "+got.MigrationTarget)
		})
	}
}

func TestAssessRealFixturesAndRenderers(t *testing.T) {
	t.Parallel()

	fixtures := []struct {
		name               string
		relPath            string
		wantSpec           string
		wantMinTotal       int
		wantUnknownMin     int
		wantPQMin          int
		wantServicePresent bool
		wantLocationFile   string
	}{
		{
			name:               "golden live cbom 1.7",
			relPath:            filepath.Join("..", "..", "testdata", "golden", "cbom", "cbom.json"),
			wantSpec:           "1.7",
			wantMinTotal:       6,
			wantUnknownMin:     1, // unknown-0x9999
			wantPQMin:          2, // X25519MLKEM768 + SecP384r1MLKEM1024
			wantServicePresent: true,
		},
		{
			name:               "cbomkit go 1.6",
			relPath:            filepath.Join("..", "..", "testdata", "cbomkit", "cbomkit-go-1.6.json"),
			wantSpec:           "1.6",
			wantMinTotal:       5,
			wantPQMin:          1,
			wantServicePresent: true,
			wantLocationFile:   "internal/tlsconfig/server.go",
		},
		{
			name:             "cbomkit gateway 1.7",
			relPath:          filepath.Join("..", "..", "testdata", "cbomkit", "cbomkit-gateway-1.7.json"),
			wantSpec:         "1.7",
			wantMinTotal:     4,
			wantLocationFile: "cmd/gateway/tls.go",
		},
	}

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			data, err := os.ReadFile(fx.relPath)
			if err != nil {
				t.Fatalf("ReadFile(%s): %v", fx.relPath, err)
			}

			rep, err := assess.EvaluateJSON(data,
				assess.WithToolVersion("v0.5.0-test"),
				assess.WithInputSource(fx.relPath),
			)
			if err != nil {
				t.Fatalf("EvaluateJSON: %v", err)
			}
			if rep.CBOMSpecVersion != fx.wantSpec {
				t.Fatalf("CBOMSpecVersion = %q, want %q", rep.CBOMSpecVersion, fx.wantSpec)
			}
			if rep.Summary.Total < fx.wantMinTotal {
				t.Fatalf("Summary.Total = %d, want >= %d", rep.Summary.Total, fx.wantMinTotal)
			}
			if rep.Summary.Unknown < fx.wantUnknownMin {
				t.Fatalf("Summary.Unknown = %d, want >= %d", rep.Summary.Unknown, fx.wantUnknownMin)
			}
			if rep.Summary.PQHybridOrStandardized < fx.wantPQMin {
				t.Fatalf("Summary.PQHybridOrStandardized = %d, want >= %d", rep.Summary.PQHybridOrStandardized, fx.wantPQMin)
			}
			if !strings.Contains(rep.Note, "server selects hybrid for PQ-capable clients") {
				t.Fatalf("Report.Note missing mandatory wording: %q", rep.Note)
			}

			if fx.wantServicePresent {
				foundSvc := false
				for _, a := range rep.Assessments {
					if len(a.Services) > 0 {
						foundSvc = true
						break
					}
				}
				if !foundSvc {
					t.Fatalf("expected at least one assessment linked to a service")
				}
			}

			if fx.wantLocationFile != "" {
				foundLoc := false
				for _, a := range rep.Assessments {
					for _, loc := range a.Locations {
						if loc.File == fx.wantLocationFile {
							foundLoc = true
							break
						}
					}
				}
				if !foundLoc {
					t.Fatalf("expected occurrence location %q in assessments", fx.wantLocationFile)
				}
			}

			// Verify all 4 renderers succeed and preserve wording rules.
			var tableBuf, jsonBuf, mdBuf, sarifBuf bytes.Buffer
			if err := assess.WriteTable(&tableBuf, rep); err != nil {
				t.Fatalf("WriteTable: %v", err)
			}
			if err := assess.WriteJSON(&jsonBuf, rep); err != nil {
				t.Fatalf("WriteJSON: %v", err)
			}
			if err := assess.WriteMarkdown(&mdBuf, rep); err != nil {
				t.Fatalf("WriteMarkdown: %v", err)
			}
			if err := assess.WriteSARIF(&sarifBuf, rep); err != nil {
				t.Fatalf("WriteSARIF: %v", err)
			}

			for kind, content := range map[string]string{
				"table":    tableBuf.String(),
				"json":     jsonBuf.String(),
				"markdown": mdBuf.String(),
				"sarif":    sarifBuf.String(),
			} {
				assertNoForbiddenWording(t, fx.name+" "+kind, content)
				if !strings.Contains(content, "server selects hybrid for PQ-capable clients") {
					t.Fatalf("%s %s output missing fixed hybrid wording", fx.name, kind)
				}
			}

			// Verify SARIF JSON structure.
			var parsedSARIF struct {
				Version string `json:"version"`
				Runs    []struct {
					Tool struct {
						Driver struct {
							Name    string `json:"name"`
							Version string `json:"version"`
						} `json:"driver"`
					} `json:"tool"`
					Results []struct {
						RuleID string `json:"ruleId"`
						Level  string `json:"level"`
					} `json:"results"`
				} `json:"runs"`
			}
			if err := json.Unmarshal(sarifBuf.Bytes(), &parsedSARIF); err != nil {
				t.Fatalf("unmarshal SARIF: %v", err)
			}
			if parsedSARIF.Version != "2.1.0" || len(parsedSARIF.Runs) != 1 || parsedSARIF.Runs[0].Tool.Driver.Name != "cagility" {
				t.Fatalf("unexpected SARIF metadata: %+v", parsedSARIF)
			}
			if len(parsedSARIF.Runs[0].Results) == 0 {
				t.Fatalf("expected non-empty SARIF results for %s", fx.name)
			}
		})
	}
}

func TestExitCodeMatrix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		sum    assess.Summary
		failOn assess.FailThreshold
		strict bool
		want   int
	}{
		{
			name:   "deprecated fails under default deprecated threshold",
			sum:    assess.Summary{Total: 2, DeprecatedClassical: 1, PQHybridOrStandardized: 1},
			failOn: assess.FailDeprecated,
			want:   1,
		},
		{
			name:   "quantum-vulnerable passes under deprecated threshold",
			sum:    assess.Summary{Total: 2, QuantumVulnerable: 1, PQHybridOrStandardized: 1},
			failOn: assess.FailDeprecated,
			want:   0,
		},
		{
			name:   "quantum-vulnerable fails under quantum-vulnerable threshold",
			sum:    assess.Summary{Total: 2, QuantumVulnerable: 1, PQHybridOrStandardized: 1},
			failOn: assess.FailQuantumVulnerable,
			want:   1,
		},
		{
			name:   "unknown triggers exit 2 under strict when no exit 1 failure",
			sum:    assess.Summary{Total: 2, QuantumVulnerable: 1, Unknown: 1},
			failOn: assess.FailDeprecated,
			strict: true,
			want:   2,
		},
		{
			name:   "exit 1 takes precedence over strict exit 2",
			sum:    assess.Summary{Total: 2, DeprecatedClassical: 1, Unknown: 1},
			failOn: assess.FailDeprecated,
			strict: true,
			want:   1,
		},
		{
			name:   "fail-on none suppresses exit 1 while strict still returns 2",
			sum:    assess.Summary{Total: 2, DeprecatedClassical: 1, Unknown: 1},
			failOn: assess.FailNone,
			strict: true,
			want:   2,
		},
		{
			name:   "fail-on none non-strict returns 0",
			sum:    assess.Summary{Total: 2, DeprecatedClassical: 1, QuantumVulnerable: 1},
			failOn: assess.FailNone,
			strict: false,
			want:   0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rep := &assess.Report{Summary: tc.sum}
			if got := assess.ExitCode(rep, tc.failOn, tc.strict); got != tc.want {
				t.Fatalf("ExitCode = %d, want %d", got, tc.want)
			}
		})
	}
}
