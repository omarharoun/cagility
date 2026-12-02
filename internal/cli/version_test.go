// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"runtime"
	"strings"
	"testing"

	"github.com/omarharoun/cagility/internal/cli"
)

func TestVersionCommand(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	code := cli.Execute([]string{"version"}, &stdout, &stderr)
	if code != cli.ExitPass {
		t.Fatalf("expected exit code %d, got %d (stderr: %s)", cli.ExitPass, code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr, got %q", stderr.String())
	}
	got := strings.TrimSpace(stdout.String())
	if cli.Version != "v0.5.0-dev" {
		t.Errorf("default Version = %q, want %q", cli.Version, "v0.5.0-dev")
	}
	if !strings.Contains(got, cli.EffectiveVersion()) {
		t.Errorf("version output %q missing version %q", got, cli.EffectiveVersion())
	}
	if !strings.Contains(got, runtime.Version()) {
		t.Errorf("version output %q missing Go version %q", got, runtime.Version())
	}
}
