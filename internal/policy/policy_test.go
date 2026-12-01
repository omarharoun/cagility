// SPDX-License-Identifier: Apache-2.0

package policy_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/policy"
)

func TestLoadFileSamplePolicies(t *testing.T) {
	t.Parallel()

	t.Run("single-doc tier1 policy", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join("..", "..", "testdata", "policies", "tier1-hybrid.yaml")
		policies, err := policy.LoadFile(path)
		if err != nil {
			t.Fatalf("LoadFile(%s) error = %v", path, err)
		}
		if len(policies) != 1 {
			t.Fatalf("len(policies) = %d, want 1", len(policies))
		}
		p := policies[0]
		if p.Metadata.Name != "tier1-hybrid-kex" {
			t.Errorf("Metadata.Name = %q, want %q", p.Metadata.Name, "tier1-hybrid-kex")
		}
		if len(p.Spec.Waivers) != 1 || p.Spec.Waivers[0].Expires != "2027-03-31" {
			t.Errorf("Waivers = %+v, want expires 2027-03-31", p.Spec.Waivers)
		}
	})

	t.Run("multi-doc baseline policy", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join("..", "..", "testdata", "policies", "baseline-multi.yaml")
		policies, err := policy.LoadFile(path)
		if err != nil {
			t.Fatalf("LoadFile(%s) error = %v", path, err)
		}
		if len(policies) != 2 {
			t.Fatalf("len(policies) = %d, want 2", len(policies))
		}
		if policies[0].Metadata.Name != "org-baseline" || policies[1].Metadata.Name != "payments-strict-groups" {
			t.Errorf("loaded policy names = [%q, %q]", policies[0].Metadata.Name, policies[1].Metadata.Name)
		}
	})
}

func TestLoadValidationErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "empty input",
			yaml:    "",
			wantErr: "no policy documents found",
		},
		{
			name:    "only empty document separators",
			yaml:    "---\n---\n",
			wantErr: "no policy documents found",
		},
		{
			name: "missing apiVersion",
			yaml: `
kind: Policy
metadata:
  name: missing-api
spec:
  rules:
    - id: r1
      require: { keyExchange: hybrid }
`,
			wantErr: "apiVersion is required",
		},
		{
			name: "unsupported apiVersion",
			yaml: `
apiVersion: cagility.example/v2
kind: Policy
metadata:
  name: bad-api
spec:
  rules:
    - id: r1
      require: { keyExchange: hybrid }
`,
			wantErr: "unsupported apiVersion",
		},
		{
			name: "missing kind",
			yaml: `
apiVersion: cagility.example/v1alpha1
metadata:
  name: missing-kind
spec:
  rules:
    - id: r1
      require: { keyExchange: hybrid }
`,
			wantErr: "kind is required",
		},
		{
			name: "unsupported kind",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: ConfigMap
metadata:
  name: bad-kind
spec:
  rules:
    - id: r1
      require: { keyExchange: hybrid }
`,
			wantErr: "unsupported kind",
		},
		{
			name: "missing metadata name",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata: {}
spec:
  rules:
    - id: r1
      require: { keyExchange: hybrid }
`,
			wantErr: "metadata.name is required",
		},
		{
			name: "no rules",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: empty-rules
spec:
  rules: []
`,
			wantErr: "spec.rules must contain at least one rule",
		},
		{
			name: "missing rule id",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: no-rule-id
spec:
  rules:
    - require: { keyExchange: hybrid }
`,
			wantErr: "id is required",
		},
		{
			name: "duplicate rule id",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: dup-rule-id
spec:
  rules:
    - id: r1
      require: { keyExchange: hybrid }
    - id: r1
      require: { tlsMinVersion: "1.3" }
`,
			wantErr: "duplicate rule id",
		},
		{
			name: "empty require block",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: empty-require
spec:
  rules:
    - id: r1
      require: {}
`,
			wantErr: "at least one rule condition",
		},
		{
			name: "invalid keyExchange mode",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: bad-kex
spec:
  rules:
    - id: r1
      require: { keyExchange: pq-only }
`,
			wantErr: "invalid keyExchange",
		},
		{
			name: "invalid tlsMinVersion",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: bad-tls
spec:
  rules:
    - id: r1
      require: { tlsMinVersion: "1.4" }
`,
			wantErr: "invalid tlsMinVersion",
		},
		{
			name: "unknown group in allowedGroups",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: bad-group
spec:
  rules:
    - id: r1
      require: { allowedGroups: ["UNKNOWN_GROUP"] }
`,
			wantErr: "invalid allowedGroups entry",
		},
		{
			name: "invalid hex in deniedGroups",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: bad-hex
spec:
  rules:
    - id: r1
      require: { deniedGroups: ["0xZZZZ"] }
`,
			wantErr: "invalid deniedGroups entry",
		},
		{
			name: "waiver missing reason",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: waiver-no-reason
spec:
  rules:
    - id: r1
      require: { keyExchange: hybrid }
  waivers:
    - rule: r1
      target: api.payments.svc:443
      expires: 2027-03-31
`,
			wantErr: "reason is required",
		},
		{
			name: "waiver missing expires",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: waiver-no-expires
spec:
  rules:
    - id: r1
      require: { keyExchange: hybrid }
  waivers:
    - rule: r1
      target: api.payments.svc:443
      reason: "Legacy vendor"
`,
			wantErr: "expires is required",
		},
		{
			name: "waiver invalid expires format",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: waiver-bad-expires
spec:
  rules:
    - id: r1
      require: { keyExchange: hybrid }
  waivers:
    - rule: r1
      target: api.payments.svc:443
      reason: "Legacy vendor"
      expires: "03/31/2027"
`,
			wantErr: "expected YYYY-MM-DD format",
		},
		{
			name: "unknown field rejected by strict unmarshal",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: strict-check
spec:
  rules:
    - id: r1
      require: { keyExchange: hybrid }
      extraField: unexpected
`,
			wantErr: "parse policy document",
		},
		{
			name: "duplicate policy name across multi-doc",
			yaml: `
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: same-name
spec:
  rules:
    - id: r1
      require: { keyExchange: hybrid }
---
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: same-name
spec:
  rules:
    - id: r2
      require: { tlsMinVersion: "1.3" }
`,
			wantErr: "duplicate policy metadata.name",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := policy.Load([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("Load() succeeded, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Load() error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestSelectorPrecedence(t *testing.T) {
	t.Parallel()

	pGlobal := makePolicy("global", policy.Selector{}, "r1", policy.RuleRequirement{KeyExchange: policy.KeyExchangeClassicalAllowed})
	pNS := makePolicy("ns-payments", policy.Selector{Namespaces: []string{"payments"}}, "r1", policy.RuleRequirement{KeyExchange: policy.KeyExchangeHybrid})
	pLabel := makePolicy("label-tier1", policy.Selector{Labels: map[string]string{"tier": "1"}}, "r1", policy.RuleRequirement{KeyExchange: policy.KeyExchangeHybrid})
	pNSAndOneLabel := makePolicy("ns-and-tier1", policy.Selector{
		Namespaces: []string{"payments", "edge"},
		Labels:     map[string]string{"tier": "1"},
	}, "r1", policy.RuleRequirement{KeyExchange: policy.KeyExchangeHybrid})
	pNSAndTwoLabels := makePolicy("ns-and-two-labels", policy.Selector{
		Namespaces: []string{"payments"},
		Labels:     map[string]string{"tier": "1", "app": "checkout"},
	}, "r1", policy.RuleRequirement{KeyExchange: policy.KeyExchangeHybrid})

	// Equal specificity score (1): ns-alpha vs ns-zeta -> ns-alpha wins deterministically.
	pNSAlpha := makePolicy("alpha-ns", policy.Selector{Namespaces: []string{"billing"}}, "r1", policy.RuleRequirement{KeyExchange: policy.KeyExchangeHybrid})
	pNSZeta := makePolicy("zeta-ns", policy.Selector{Namespaces: []string{"billing"}}, "r1", policy.RuleRequirement{KeyExchange: policy.KeyExchangeClassicalAllowed})

	policies := []policy.Policy{pGlobal, pNS, pLabel, pNSAndOneLabel, pNSAndTwoLabels, pNSZeta, pNSAlpha}

	tests := []struct {
		name     string
		target   model.Target
		wantName string
		wantOK   bool
	}{
		{
			name:     "global fallback when no namespace or labels match",
			target:   model.Target{Host: "misc.default.svc", Port: 443, Namespace: "default"},
			wantName: "global",
			wantOK:   true,
		},
		{
			name:     "namespace selector beats global",
			target:   model.Target{Host: "svc.payments.svc", Port: 443, Namespace: "payments"},
			wantName: "ns-payments",
			wantOK:   true,
		},
		{
			name:     "namespace plus one label beats namespace only and label only",
			target:   model.Target{Host: "svc.payments.svc", Port: 443, Namespace: "payments", Labels: map[string]string{"tier": "1"}},
			wantName: "ns-and-tier1",
			wantOK:   true,
		},
		{
			name:     "namespace plus two labels beats namespace plus one label",
			target:   model.Target{Host: "checkout.payments.svc", Port: 443, Namespace: "payments", Labels: map[string]string{"tier": "1", "app": "checkout"}},
			wantName: "ns-and-two-labels",
			wantOK:   true,
		},
		{
			name:     "label selector matches across namespaces",
			target:   model.Target{Host: "edge.other.svc", Port: 443, Namespace: "other", Labels: map[string]string{"tier": "1"}},
			wantName: "label-tier1",
			wantOK:   true,
		},
		{
			name:     "tie broken deterministically by metadata.name",
			target:   model.Target{Host: "inv.billing.svc", Port: 443, Namespace: "billing"},
			wantName: "alpha-ns",
			wantOK:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := policy.SelectPolicy(policies, tc.target)
			if ok != tc.wantOK {
				t.Fatalf("SelectPolicy() ok = %v, want %v", ok, tc.wantOK)
			}
			if got.Metadata.Name != tc.wantName {
				t.Errorf("SelectPolicy() = %q, want %q", got.Metadata.Name, tc.wantName)
			}
		})
	}

	t.Run("no matching policy returns false", func(t *testing.T) {
		t.Parallel()
		_, ok := policy.SelectPolicy([]policy.Policy{pNS}, model.Target{Host: "a", Port: 443, Namespace: "other"})
		if ok {
			t.Fatalf("SelectPolicy() ok = true, want false")
		}
	})
}

func TestEvaluateRuleTypesAndOutcomes(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	target := model.Target{
		Host:      "payments-api.payments.svc",
		Port:      8443,
		Namespace: "payments",
		Service:   "payments-api",
		Labels:    map[string]string{"tier": "1"},
	}

	tests := []struct {
		name         string
		rule         policy.Rule
		obs          model.Observation
		wantCount    int
		wantStatus   model.FindingStatus
		wantInReason string
	}{
		{
			name: "keyExchange hybrid passes with fixed wording",
			rule: policy.Rule{
				ID:       "kex-hybrid",
				Require:  policy.RuleRequirement{KeyExchange: policy.KeyExchangeHybrid},
				Severity: "high",
			},
			obs:          makeObs("obs-1", target, model.ProbeModePQOffered, "1.3", "X25519MLKEM768", "0x11EC", model.OutcomeNegotiatedHybrid),
			wantCount:    1,
			wantStatus:   model.StatusPass,
			wantInReason: "server selects hybrid for PQ-capable clients",
		},
		{
			name: "keyExchange hybrid fails on classical",
			rule: policy.Rule{
				ID:       "kex-hybrid",
				Require:  policy.RuleRequirement{KeyExchange: policy.KeyExchangeHybrid},
				Severity: "high",
			},
			obs:          makeObs("obs-2", target, model.ProbeModePQOffered, "1.3", "X25519", "0x001D", model.OutcomeNegotiatedClassical),
			wantCount:    1,
			wantStatus:   model.StatusFail,
			wantInReason: "classical",
		},
		{
			name: "keyExchange classical-allowed passes on classical",
			rule: policy.Rule{
				ID:       "kex-classical-ok",
				Require:  policy.RuleRequirement{KeyExchange: policy.KeyExchangeClassicalAllowed},
				Severity: "low",
			},
			obs:          makeObs("obs-3", target, model.ProbeModePQOffered, "1.3", "X25519", "0x001D", model.OutcomeNegotiatedClassical),
			wantCount:    1,
			wantStatus:   model.StatusPass,
			wantInReason: "permitted by policy",
		},
		{
			name: "tlsMinVersion 1.3 passes on 1.3",
			rule: policy.Rule{
				ID:       "tls-13",
				Require:  policy.RuleRequirement{TLSMinVersion: "1.3"},
				Severity: "medium",
			},
			obs:        makeObs("obs-4", target, model.ProbeModePQOffered, "1.3", "X25519MLKEM768", "0x11EC", model.OutcomeNegotiatedHybrid),
			wantCount:  1,
			wantStatus: model.StatusPass,
		},
		{
			name: "tlsMinVersion 1.2 passes on 1.3",
			rule: policy.Rule{
				ID:       "tls-12",
				Require:  policy.RuleRequirement{TLSMinVersion: "1.2"},
				Severity: "medium",
			},
			obs:        makeObs("obs-4b", target, model.ProbeModePQOffered, "1.3", "X25519MLKEM768", "0x11EC", model.OutcomeNegotiatedHybrid),
			wantCount:  1,
			wantStatus: model.StatusPass,
		},
		{
			name: "tlsMinVersion 1.2 passes on 1.2",
			rule: policy.Rule{
				ID:       "tls-12",
				Require:  policy.RuleRequirement{TLSMinVersion: "1.2"},
				Severity: "medium",
			},
			obs:        makeObs("obs-4c", target, model.ProbeModePQOffered, "1.2", "X25519", "0x001D", model.OutcomeNegotiatedClassical),
			wantCount:  1,
			wantStatus: model.StatusPass,
		},
		{
			name: "tlsMinVersion 1.3 fails on 1.2",
			rule: policy.Rule{
				ID:       "tls-13",
				Require:  policy.RuleRequirement{TLSMinVersion: "1.3"},
				Severity: "medium",
			},
			obs:        makeObs("obs-5", target, model.ProbeModePQOffered, "1.2", "X25519", "0x001D", model.OutcomeNegotiatedClassical),
			wantCount:  1,
			wantStatus: model.StatusFail,
		},
		{
			name: "tlsMinVersion missing tlsVersion fails closed as unknown",
			rule: policy.Rule{
				ID:       "tls-13",
				Require:  policy.RuleRequirement{TLSMinVersion: "1.3"},
				Severity: "medium",
			},
			obs:        makeObs("obs-6", target, model.ProbeModePQOffered, "", "X25519MLKEM768", "0x11EC", model.OutcomeNegotiatedHybrid),
			wantCount:  1,
			wantStatus: model.StatusUnknown,
		},
		{
			name: "allowedGroups matches by name, hex, and decimal codepoint",
			rule: policy.Rule{
				ID:       "allowed-groups",
				Require:  policy.RuleRequirement{AllowedGroups: []string{"0x11EB", "4588"}},
				Severity: "high",
			},
			obs:          makeObs("obs-7", target, model.ProbeModePQOffered, "1.3", "X25519MLKEM768", "0x11EC", model.OutcomeNegotiatedHybrid),
			wantCount:    1,
			wantStatus:   model.StatusPass,
			wantInReason: "server selects hybrid for PQ-capable clients",
		},
		{
			name: "allowedGroups fails when negotiated group is excluded",
			rule: policy.Rule{
				ID:       "allowed-groups",
				Require:  policy.RuleRequirement{AllowedGroups: []string{"X25519MLKEM768", "SecP256r1MLKEM768"}},
				Severity: "high",
			},
			obs:        makeObs("obs-8", target, model.ProbeModePQOffered, "1.3", "X25519", "0x001D", model.OutcomeNegotiatedClassical),
			wantCount:  1,
			wantStatus: model.StatusFail,
		},
		{
			name: "allowedGroups missing negotiatedGroup fails closed as unknown",
			rule: policy.Rule{
				ID:       "allowed-groups",
				Require:  policy.RuleRequirement{AllowedGroups: []string{"X25519MLKEM768"}},
				Severity: "high",
			},
			obs:        makeObs("obs-8b", target, model.ProbeModePQOffered, "1.3", "", "", model.OutcomeNegotiatedHybrid),
			wantCount:  1,
			wantStatus: model.StatusUnknown,
		},
		{
			name: "inconsistent hybrid outcome with classical group fails closed as unknown",
			rule: policy.Rule{
				ID:       "kex-hybrid",
				Require:  policy.RuleRequirement{KeyExchange: policy.KeyExchangeHybrid},
				Severity: "high",
			},
			obs:        makeObs("obs-8c", target, model.ProbeModePQOffered, "1.3", "X25519", "0x001D", model.OutcomeNegotiatedHybrid),
			wantCount:  1,
			wantStatus: model.StatusUnknown,
		},
		{
			name: "deniedGroups fails when negotiated group is denied (decimal)",
			rule: policy.Rule{
				ID:       "denied-groups",
				Require:  policy.RuleRequirement{DeniedGroups: []string{"23", "X25519"}},
				Severity: "medium",
			},
			obs:        makeObs("obs-9", target, model.ProbeModePQOffered, "1.3", "P-256", "0x0017", model.OutcomeNegotiatedClassical),
			wantCount:  1,
			wantStatus: model.StatusFail,
		},
		{
			name: "deniedGroups passes when negotiated group is not denied",
			rule: policy.Rule{
				ID:       "denied-groups",
				Require:  policy.RuleRequirement{DeniedGroups: []string{"P-256", "0x001D"}},
				Severity: "medium",
			},
			obs:        makeObs("obs-10", target, model.ProbeModePQOffered, "1.3", "X25519MLKEM768", "0x11EC", model.OutcomeNegotiatedHybrid),
			wantCount:  1,
			wantStatus: model.StatusPass,
		},
		{
			name: "unknown outcome yields unknown",
			rule: policy.Rule{
				ID:       "kex-hybrid",
				Require:  policy.RuleRequirement{KeyExchange: policy.KeyExchangeClassicalAllowed},
				Severity: "high",
			},
			obs:        makeObs("obs-11", target, model.ProbeModePQOffered, "", "", "", model.OutcomeUnknown),
			wantCount:  1,
			wantStatus: model.StatusUnknown,
		},
		{
			name: "handshake-failed outcome yields unknown",
			rule: policy.Rule{
				ID:       "kex-hybrid",
				Require:  policy.RuleRequirement{KeyExchange: policy.KeyExchangeClassicalAllowed},
				Severity: "high",
			},
			obs:        makeObs("obs-12", target, model.ProbeModePQOffered, "", "", "", model.OutcomeHandshakeFailed),
			wantCount:  1,
			wantStatus: model.StatusUnknown,
		},
		{
			name: "unreachable outcome yields unknown",
			rule: policy.Rule{
				ID:       "kex-hybrid",
				Require:  policy.RuleRequirement{KeyExchange: policy.KeyExchangeClassicalAllowed},
				Severity: "high",
			},
			obs:        makeObs("obs-13", target, model.ProbeModePQOffered, "", "", "", model.OutcomeUnreachable),
			wantCount:  1,
			wantStatus: model.StatusUnknown,
		},
		{
			name: "classical-only diagnostic probe mode is ignored",
			rule: policy.Rule{
				ID:       "kex-hybrid",
				Require:  policy.RuleRequirement{KeyExchange: policy.KeyExchangeHybrid},
				Severity: "high",
			},
			obs:       makeObs("obs-14", target, model.ProbeModeClassicalOnly, "1.3", "X25519", "0x001D", model.OutcomeNegotiatedClassical),
			wantCount: 0,
		},
		{
			name: "pq-only diagnostic probe mode is ignored",
			rule: policy.Rule{
				ID:       "kex-hybrid",
				Require:  policy.RuleRequirement{KeyExchange: policy.KeyExchangeHybrid},
				Severity: "high",
			},
			obs:       makeObs("obs-15", target, model.ProbeModePQOnly, "", "", "", model.OutcomeHandshakeFailed),
			wantCount: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pol := policy.Policy{
				APIVersion: policy.APIVersionV1Alpha1,
				Kind:       policy.KindPolicy,
				Metadata:   policy.Metadata{Name: "test-policy"},
				Spec: policy.Spec{
					Selector: policy.Selector{Namespaces: []string{"payments"}},
					Rules:    []policy.Rule{tc.rule},
				},
			}
			findings, err := policy.Evaluate([]policy.Policy{pol}, []model.Observation{tc.obs}, now)
			if err != nil {
				t.Fatalf("Evaluate() error = %v", err)
			}
			if len(findings) != tc.wantCount {
				t.Fatalf("len(findings) = %d, want %d (findings=%+v)", len(findings), tc.wantCount, findings)
			}
			if tc.wantCount == 0 {
				return
			}
			f := findings[0]
			if f.Status != tc.wantStatus {
				t.Errorf("Status = %q, want %q (reason=%q)", f.Status, tc.wantStatus, f.Reason)
			}
			if tc.wantInReason != "" && !strings.Contains(f.Reason, tc.wantInReason) {
				t.Errorf("Reason = %q, want substring %q", f.Reason, tc.wantInReason)
			}
			wantID := model.ComputeFindingID(tc.obs.ID, pol.Metadata.Name, tc.rule.ID)
			if f.ID != wantID {
				t.Errorf("ID = %q, want %q", f.ID, wantID)
			}
		})
	}
}

func TestWaiversAndExpiryClock(t *testing.T) {
	t.Parallel()

	polPath := filepath.Join("..", "..", "testdata", "policies", "tier1-hybrid.yaml")
	policies, err := policy.LoadFile(polPath)
	if err != nil {
		t.Fatalf("LoadFile() error = %v", err)
	}

	legacyTarget := model.Target{
		Host:      "10.20.0.12",
		Port:      8443,
		Namespace: "payments",
		Service:   "legacy-billing",
		Labels:    map[string]string{"tier": "1"},
	}
	unwaivedTarget := model.Target{
		Host:      "checkout.payments.svc",
		Port:      8443,
		Namespace: "payments",
		Service:   "checkout",
		Labels:    map[string]string{"tier": "1"},
	}

	obsClassicalWaived := makeObs("obs-legacy", legacyTarget, model.ProbeModePQOffered, "1.3", "X25519", "0x001D", model.OutcomeNegotiatedClassical)
	obsClassicalUnwaived := makeObs("obs-checkout", unwaivedTarget, model.ProbeModePQOffered, "1.3", "X25519", "0x001D", model.OutcomeNegotiatedClassical)
	obsFailedWaivedTarget := makeObs("obs-failed", legacyTarget, model.ProbeModePQOffered, "", "", "", model.OutcomeHandshakeFailed)
	obsUnknownWaivedTarget := makeObs("obs-unknown", legacyTarget, model.ProbeModePQOffered, "", "", "", model.OutcomeUnknown)
	obsUnreachableWaivedTarget := makeObs("obs-unreach", legacyTarget, model.ProbeModePQOffered, "", "", "", model.OutcomeUnreachable)

	tests := []struct {
		name           string
		now            time.Time
		obs            model.Observation
		wantKexStatus  model.FindingStatus
		wantReasonText string
	}{
		{
			name:           "active waiver before expiry date",
			now:            time.Date(2027, 3, 30, 10, 0, 0, 0, time.UTC),
			obs:            obsClassicalWaived,
			wantKexStatus:  model.StatusWaived,
			wantReasonText: "Vendor appliance, ticket SEC-1234",
		},
		{
			name:           "active waiver at end of expiry day UTC",
			now:            time.Date(2027, 3, 31, 23, 59, 59, 0, time.UTC),
			obs:            obsClassicalWaived,
			wantKexStatus:  model.StatusWaived,
			wantReasonText: "Vendor appliance, ticket SEC-1234",
		},
		{
			name:           "expired waiver right after expiry day UTC returns to fail",
			now:            time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC),
			obs:            obsClassicalWaived,
			wantKexStatus:  model.StatusFail,
			wantReasonText: "waiver expired on 2027-03-31",
		},
		{
			name:           "expired waiver evaluated with non-UTC timezone converts to UTC",
			now:            time.Date(2027, 3, 31, 20, 0, 0, 0, time.FixedZone("EST", -5*3600)),
			obs:            obsClassicalWaived,
			wantKexStatus:  model.StatusFail,
			wantReasonText: "waiver expired on 2027-03-31",
		},
		{
			name: "different port on waived service does not match waiver",
			now:  time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
			obs: makeObs("obs-legacy-443", model.Target{
				Host:      "10.20.0.12",
				Port:      443,
				Namespace: "payments",
				Service:   "legacy-billing",
				Labels:    map[string]string{"tier": "1"},
			}, model.ProbeModePQOffered, "1.3", "X25519", "0x001D", model.OutcomeNegotiatedClassical),
			wantKexStatus: model.StatusFail,
		},
		{
			name:          "non-waived target fails even before expiry",
			now:           time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
			obs:           obsClassicalUnwaived,
			wantKexStatus: model.StatusFail,
		},
		{
			name:          "handshake-failed stays unknown even with active waiver",
			now:           time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
			obs:           obsFailedWaivedTarget,
			wantKexStatus: model.StatusUnknown,
		},
		{
			name:          "unknown outcome stays unknown even with active waiver",
			now:           time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
			obs:           obsUnknownWaivedTarget,
			wantKexStatus: model.StatusUnknown,
		},
		{
			name:          "unreachable outcome stays unknown even with active waiver",
			now:           time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
			obs:           obsUnreachableWaivedTarget,
			wantKexStatus: model.StatusUnknown,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			findings, err := policy.Evaluate(policies, []model.Observation{tc.obs}, tc.now)
			if err != nil {
				t.Fatalf("Evaluate() error = %v", err)
			}
			var kexFinding *model.Finding
			for i := range findings {
				if findings[i].RuleID == "kex-hybrid-required" {
					kexFinding = &findings[i]
					break
				}
			}
			if kexFinding == nil {
				t.Fatalf("missing finding for rule kex-hybrid-required in %+v", findings)
			}
			if kexFinding.Status != tc.wantKexStatus {
				t.Errorf("Status = %q, want %q (reason=%q)", kexFinding.Status, tc.wantKexStatus, kexFinding.Reason)
			}
			if tc.wantReasonText != "" && !strings.Contains(kexFinding.Reason, tc.wantReasonText) {
				t.Errorf("Reason = %q, want substring %q", kexFinding.Reason, tc.wantReasonText)
			}
		})
	}
}

func TestEvaluateDeterminism(t *testing.T) {
	t.Parallel()

	path := filepath.Join("..", "..", "testdata", "policies", "baseline-multi.yaml")
	policies, err := policy.LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile() error = %v", err)
	}

	t1 := model.Target{Host: "b.payments.svc", Port: 8443, Namespace: "payments", Service: "b"}
	t2 := model.Target{Host: "a.default.svc", Port: 443, Namespace: "default", Service: "a"}
	t3 := model.Target{Host: "c.payments.svc", Port: 443, Namespace: "payments", Service: "c"}

	observations := []model.Observation{
		makeObs("obs-b", t1, model.ProbeModePQOffered, "1.3", "X25519MLKEM768", "0x11EC", model.OutcomeNegotiatedHybrid),
		makeObs("obs-b-cl", t1, model.ProbeModeClassicalOnly, "1.3", "X25519", "0x001D", model.OutcomeNegotiatedClassical),
		makeObs("obs-a", t2, model.ProbeModePQOffered, "1.3", "P-256", "0x0017", model.OutcomeNegotiatedClassical),
		makeObs("obs-c", t3, model.ProbeModePQOffered, "1.3", "X25519", "0x001D", model.OutcomeNegotiatedClassical),
	}

	reversedObs := slices.Clone(observations)
	slices.Reverse(reversedObs)
	reversedPolicies := slices.Clone(policies)
	slices.Reverse(reversedPolicies)

	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)

	first, err := policy.Evaluate(policies, observations, now)
	if err != nil {
		t.Fatalf("Evaluate(first) error = %v", err)
	}
	second, err := policy.Evaluate(reversedPolicies, reversedObs, now)
	if err != nil {
		t.Fatalf("Evaluate(second) error = %v", err)
	}

	if len(first) == 0 {
		t.Fatalf("expected non-empty findings")
	}
	if diff := cmp.Diff(first, second); diff != "" {
		t.Errorf("Evaluate() is not deterministic across input order (-first +second):\n%s", diff)
	}
}

func makePolicy(name string, sel policy.Selector, ruleID string, req policy.RuleRequirement) policy.Policy {
	return policy.Policy{
		APIVersion: policy.APIVersionV1Alpha1,
		Kind:       policy.KindPolicy,
		Metadata:   policy.Metadata{Name: name},
		Spec: policy.Spec{
			Selector: sel,
			Rules: []policy.Rule{
				{
					ID:       ruleID,
					Require:  req,
					Severity: "high",
				},
			},
		},
	}
}

func makeObs(
	id string,
	target model.Target,
	mode model.ProbeMode,
	tlsVersion string,
	groupName string,
	groupCodepoint string,
	outcome model.Outcome,
) model.Observation {
	var ng *model.NegotiatedGroup
	if groupName != "" || groupCodepoint != "" {
		ng = &model.NegotiatedGroup{
			Name:      groupName,
			Codepoint: groupCodepoint,
		}
	}
	return model.Observation{
		ID:              id,
		Target:          target,
		ProbeMode:       mode,
		TLSVersion:      tlsVersion,
		NegotiatedGroup: ng,
		Outcome:         outcome,
		ObservedAt:      time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		ProbeVersion:    "cagility/v0.1.0-dev",
	}
}
