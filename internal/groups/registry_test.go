// SPDX-License-Identifier: Apache-2.0

package groups_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/groups"
)

func TestDefaultRegistryContainsSpecGroups(t *testing.T) {
	t.Parallel()

	reg, err := groups.Default()
	if err != nil {
		t.Fatalf("Default() error: %v", err)
	}

	tests := []struct {
		codepoint uint16
		want      groups.Group
	}{
		{
			codepoint: 29,
			want: groups.Group{
				Name:       "X25519",
				Codepoint:  29,
				Hex:        "0x001D",
				Hybrid:     false,
				Components: []string{"X25519"},
			},
		},
		{
			codepoint: 23,
			want: groups.Group{
				Name:       "P-256",
				Codepoint:  23,
				Hex:        "0x0017",
				Hybrid:     false,
				Components: []string{"P-256"},
			},
		},
		{
			codepoint: 4588,
			want: groups.Group{
				Name:                     "X25519MLKEM768",
				Codepoint:                4588,
				Hex:                      "0x11EC",
				Hybrid:                   true,
				Components:               []string{"X25519", "ML-KEM-768"},
				NISTQuantumSecurityLevel: 3,
			},
		},
		{
			codepoint: 4587,
			want: groups.Group{
				Name:                     "SecP256r1MLKEM768",
				Codepoint:                4587,
				Hex:                      "0x11EB",
				Hybrid:                   true,
				Components:               []string{"P-256", "ML-KEM-768"},
				NISTQuantumSecurityLevel: 3,
			},
		},
		{
			codepoint: 4589,
			want: groups.Group{
				Name:                     "SecP384r1MLKEM1024",
				Codepoint:                4589,
				Hex:                      "0x11ED",
				Hybrid:                   true,
				Components:               []string{"P-384", "ML-KEM-1024"},
				NISTQuantumSecurityLevel: 5,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.want.Name, func(t *testing.T) {
			t.Parallel()
			got, ok := reg.Lookup(tc.codepoint)
			if !ok {
				t.Fatalf("Lookup(%d) returned ok=false, want true", tc.codepoint)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("Lookup(%d) mismatch (-want +got):\n%s", tc.codepoint, diff)
			}

			byName, ok := reg.LookupByName(tc.want.Name)
			if !ok {
				t.Fatalf("LookupByName(%q) returned ok=false, want true", tc.want.Name)
			}
			if diff := cmp.Diff(tc.want, byName); diff != "" {
				t.Errorf("LookupByName(%q) mismatch (-want +got):\n%s", tc.want.Name, diff)
			}

			byHex, ok := reg.LookupByName(tc.want.Hex)
			if !ok {
				t.Fatalf("LookupByName(%q) returned ok=false, want true", tc.want.Hex)
			}
			if diff := cmp.Diff(tc.want, byHex); diff != "" {
				t.Errorf("LookupByName(%q) mismatch (-want +got):\n%s", tc.want.Hex, diff)
			}
		})
	}
}

func TestUnknownCodepoint(t *testing.T) {
	t.Parallel()

	got, ok := groups.Lookup(0x9999)
	if ok {
		t.Fatalf("expected ok=false for unknown codepoint 0x9999, got ok=true (%+v)", got)
	}
	want := groups.Group{
		Name:      "unknown-0x9999",
		Codepoint: 0x9999,
		Hex:       "0x9999",
		Hybrid:    false,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("unknown group mismatch (-want +got):\n%s", diff)
	}
}

func TestLoadRejectsInvalidRegistries(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		yaml string
	}{
		{
			name: "duplicate codepoint",
			yaml: `
groups:
  - name: X25519
    codepoint: 29
    hex: "0x001D"
    hybrid: false
    components: [X25519]
  - name: X25519-dup
    codepoint: 29
    hex: "0x001D"
    hybrid: false
    components: [X25519]
`,
		},
		{
			name: "duplicate name case-insensitive",
			yaml: `
groups:
  - name: X25519
    codepoint: 29
    hex: "0x001D"
    hybrid: false
    components: [X25519]
  - name: x25519
    codepoint: 30
    hex: "0x001E"
    hybrid: false
    components: [X25519]
`,
		},
		{
			name: "hex codepoint mismatch",
			yaml: `
groups:
  - name: X25519
    codepoint: 29
    hex: "0x001E"
    hybrid: false
    components: [X25519]
`,
		},
		{
			name: "empty registry",
			yaml: `groups: []`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := groups.Load([]byte(tc.yaml)); err == nil {
				t.Fatalf("Load() succeeded for %s, want error", tc.name)
			}
		})
	}
}

func TestEmbeddedRegistryHasNoDuplicateCodepoints(t *testing.T) {
	t.Parallel()

	all := groups.All()
	if len(all) < 5 {
		t.Fatalf("expected at least 5 embedded groups, got %d", len(all))
	}
	seen := make(map[uint16]string, len(all))
	for _, g := range all {
		if prev, exists := seen[g.Codepoint]; exists {
			t.Errorf("duplicate codepoint %d (%s): %q and %q", g.Codepoint, g.Hex, prev, g.Name)
		}
		seen[g.Codepoint] = g.Name
	}
}
