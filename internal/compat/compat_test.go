// SPDX-License-Identifier: Apache-2.0

package compat_test

import (
	"testing"

	"github.com/omarharoun/cagility/internal/compat"
)

func TestDefaultCompatMatrix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		component  string
		version    string
		group      string
		wantStatus compat.Status
	}{
		// Go
		{name: "go hybrid supported", component: "go", version: "go1.27.4", group: "X25519MLKEM768", wantStatus: compat.StatusSupported},
		{name: "go SecP256r1MLKEM768 supported", component: "go", version: "go1.27.4", group: "SecP256r1MLKEM768", wantStatus: compat.StatusSupported},
		{name: "go SecP384r1MLKEM1024 supported", component: "go", version: "go1.27.4", group: "SecP384r1MLKEM1024", wantStatus: compat.StatusSupported},
		{name: "go classical supported", component: "go", version: "go1.20.0", group: "X25519", wantStatus: compat.StatusSupported},
		{name: "go P-256 supported", component: "go", version: "go1.20.0", group: "P-256", wantStatus: compat.StatusSupported},
		{name: "go too old for X25519MLKEM768", component: "go", version: "go1.23.5", group: "X25519MLKEM768", wantStatus: compat.StatusUnsupported},
		{name: "go prerelease below 1.24.0", component: "go", version: "go1.24rc1", group: "X25519MLKEM768", wantStatus: compat.StatusUnsupported},
		{name: "go too old for SecP256r1MLKEM768", component: "go", version: "go1.25.0", group: "SecP256r1MLKEM768", wantStatus: compat.StatusUnsupported},

		// Envoy
		{name: "envoy hybrid supported", component: "envoy", version: "v1.34.0", group: "X25519MLKEM768", wantStatus: compat.StatusSupported},
		{name: "envoy SecP384r1MLKEM1024 supported", component: "envoy", version: "1.34.1", group: "SecP384r1MLKEM1024", wantStatus: compat.StatusSupported},
		{name: "envoy too old for hybrid", component: "envoy", version: "v1.31.2", group: "X25519MLKEM768", wantStatus: compat.StatusUnsupported},
		{name: "envoy classical supported", component: "envoy", version: "v1.24.0", group: "X25519", wantStatus: compat.StatusSupported},

		// Istio
		{name: "istio hybrid supported", component: "istio", version: "v1.26.0", group: "X25519MLKEM768", wantStatus: compat.StatusSupported},
		{name: "istio SecP256r1MLKEM768 supported", component: "istio", version: "1.26.2", group: "SecP256r1MLKEM768", wantStatus: compat.StatusSupported},
		{name: "istio too old for hybrid", component: "istio", version: "v1.24.0", group: "X25519MLKEM768", wantStatus: compat.StatusUnsupported},
		{name: "istio P-256 supported", component: "istio", version: "1.24.0", group: "P-256", wantStatus: compat.StatusSupported},

		// Consul
		{name: "consul hybrid supported", component: "consul", version: "1.22.0", group: "X25519MLKEM768", wantStatus: compat.StatusSupported},
		{name: "consul SecP384r1MLKEM1024 supported", component: "consul", version: "v1.22.1", group: "SecP384r1MLKEM1024", wantStatus: compat.StatusSupported},
		{name: "consul too old for hybrid", component: "consul", version: "1.20.4", group: "X25519MLKEM768", wantStatus: compat.StatusUnsupported},
		{name: "consul classical supported", component: "consul", version: "1.18.0", group: "X25519", wantStatus: compat.StatusSupported},

		// OpenSSL
		{name: "openssl hybrid supported", component: "openssl", version: "3.5.0", group: "X25519MLKEM768", wantStatus: compat.StatusSupported},
		{name: "openssl SecP256r1MLKEM768 supported", component: "openssl", version: "3.5.1", group: "SecP256r1MLKEM768", wantStatus: compat.StatusSupported},
		{name: "openssl SecP384r1MLKEM1024 supported", component: "openssl", version: "3.5.0", group: "SecP384r1MLKEM1024", wantStatus: compat.StatusSupported},
		{name: "openssl too old for hybrid", component: "openssl", version: "3.0.13", group: "X25519MLKEM768", wantStatus: compat.StatusUnsupported},
		{name: "openssl classical X25519 supported", component: "openssl", version: "3.0.13", group: "X25519", wantStatus: compat.StatusSupported},
		{name: "openssl classical P-256 supported", component: "openssl", version: "1.0.2", group: "P-256", wantStatus: compat.StatusSupported},

		// Unknown / fail-closed cases
		{name: "unknown component", component: "nginx", version: "1.27.0", group: "X25519MLKEM768", wantStatus: compat.StatusUnknown},
		{name: "unknown group", component: "go", version: "go1.27.4", group: "Kyber768Draft00", wantStatus: compat.StatusUnknown},
		{name: "empty version", component: "envoy", version: "", group: "X25519MLKEM768", wantStatus: compat.StatusUnknown},
		{name: "latest version string", component: "istio", version: "latest", group: "X25519MLKEM768", wantStatus: compat.StatusUnknown},
		{name: "unparseable version string", component: "consul", version: "unknown", group: "X25519MLKEM768", wantStatus: compat.StatusUnknown},
		{name: "devel go version string", component: "go", version: "devel go1.27-abc", group: "X25519MLKEM768", wantStatus: compat.StatusUnknown},

		// Case-insensitivity
		{name: "case insensitive component and group", component: "Go", version: "go1.27.4", group: "x25519mlkem768", wantStatus: compat.StatusSupported},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, err := compat.Check(tc.component, tc.version, tc.group)
			if err != nil {
				t.Fatalf("Check(%q, %q, %q) unexpected error: %v", tc.component, tc.version, tc.group, err)
			}
			if res.Status != tc.wantStatus {
				t.Errorf("Status = %q, want %q (reason: %s)", res.Status, tc.wantStatus, res.Reason)
			}
			if res.Reason == "" {
				t.Error("expected non-empty Reason")
			}
		})
	}
}

func TestLoadInvalidYAMLAndConstraints(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		yaml string
	}{
		{
			name: "malformed yaml",
			yaml: "components: [invalid",
		},
		{
			name: "unknown top-level field",
			yaml: "unknownField: true\ncomponents:\n  go:\n    groups:\n      X25519: \">=1.13.0\"\n",
		},
		{
			name: "empty components",
			yaml: "components: {}\n",
		},
		{
			name: "component with no groups",
			yaml: "components:\n  go:\n    groups: {}\n",
		},
		{
			name: "invalid version constraint",
			yaml: "components:\n  go:\n    groups:\n      X25519: \">=not-a-version\"\n",
		},
		{
			name: "empty constraint",
			yaml: "components:\n  go:\n    groups:\n      X25519: \"\"\n",
		},
		{
			name: "duplicate group case-insensitive",
			yaml: "components:\n  go:\n    groups:\n      X25519: \">=1.13.0\"\n      x25519: \">=1.14.0\"\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := compat.Load([]byte(tc.yaml)); err == nil {
				t.Fatalf("Load() succeeded for %s, want error", tc.name)
			}
		})
	}
}

func TestCustomConstraintRanges(t *testing.T) {
	t.Parallel()

	reg, err := compat.Load([]byte(`
components:
  envoy:
    groups:
      X25519MLKEM768: ">=1.33.0, <1.36.0"
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	tests := []struct {
		version string
		want    compat.Status
	}{
		{version: "1.32.9", want: compat.StatusUnsupported},
		{version: "1.33.0", want: compat.StatusSupported},
		{version: "v1.35.2", want: compat.StatusSupported},
		{version: "1.36.0", want: compat.StatusUnsupported},
	}

	for _, tc := range tests {
		res, err := reg.Check("envoy", tc.version, "X25519MLKEM768")
		if err != nil {
			t.Fatalf("Check(%q): %v", tc.version, err)
		}
		if res.Status != tc.want {
			t.Errorf("version %q status = %q, want %q", tc.version, res.Status, tc.want)
		}
	}
}

func TestParseVersionEdgeCases(t *testing.T) {
	t.Parallel()

	valid := []struct {
		input string
		want  string
	}{
		{input: "go1.27.4", want: "1.27.4"},
		{input: "go1.24", want: "1.24.0"},
		{input: "go1.24rc1", want: "1.24.0-rc1"},
		{input: "v1.24.0", want: "1.24.0"},
		{input: "V1.24.0-rc.2+fips", want: "1.24.0-rc.2"},
		{input: "3.5.0", want: "3.5.0"},
	}
	for _, tc := range valid {
		v, err := compat.ParseVersion(tc.input)
		if err != nil {
			t.Errorf("ParseVersion(%q) unexpected error: %v", tc.input, err)
			continue
		}
		if v.String() != tc.want {
			t.Errorf("ParseVersion(%q).String() = %q, want %q", tc.input, v.String(), tc.want)
		}
	}

	invalid := []string{"", "1", "1.2.3.4", "latest", "go", "v", "1.2.3-", "good1.2.3", "1.2.x"}
	for _, raw := range invalid {
		if _, err := compat.ParseVersion(raw); err == nil {
			t.Errorf("ParseVersion(%q) succeeded, want error", raw)
		}
	}
}
