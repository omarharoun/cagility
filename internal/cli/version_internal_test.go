// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		configured string
		bi         *debug.BuildInfo
		ok         bool
		want       string
	}{
		{
			name:       "ldflags version takes precedence over build info",
			configured: "v0.5.1",
			bi:         &debug.BuildInfo{Main: debug.Module{Version: "v0.5.0"}},
			ok:         true,
			want:       "v0.5.1",
		},
		{
			name:       "default dev version falls back to module version from ReadBuildInfo",
			configured: defaultDevVersion,
			bi:         &debug.BuildInfo{Main: debug.Module{Version: "v0.5.0"}},
			ok:         true,
			want:       "v0.5.0",
		},
		{
			name:       "default dev version ignores (devel) build info",
			configured: defaultDevVersion,
			bi:         &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}},
			ok:         true,
			want:       defaultDevVersion,
		},
		{
			name:       "default dev version ignores empty build info version",
			configured: defaultDevVersion,
			bi:         &debug.BuildInfo{Main: debug.Module{Version: ""}},
			ok:         true,
			want:       defaultDevVersion,
		},
		{
			name:       "default dev version kept when ReadBuildInfo unavailable",
			configured: defaultDevVersion,
			bi:         nil,
			ok:         false,
			want:       defaultDevVersion,
		},
		{
			name:       "empty configured version falls back to default dev when build info unavailable",
			configured: "",
			bi:         nil,
			ok:         false,
			want:       defaultDevVersion,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := resolveVersion(tc.configured, func() (*debug.BuildInfo, bool) {
				return tc.bi, tc.ok
			})
			if got != tc.want {
				t.Errorf("resolveVersion(%q) = %q, want %q", tc.configured, got, tc.want)
			}
		})
	}
}
