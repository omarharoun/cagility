// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/omarharoun/cagility/internal/assess"
	"github.com/omarharoun/cagility/internal/cli"
)

func TestAssessCLIFixturesAndOutputs(t *testing.T) {
	t.Parallel()

	goldenCBOM := filepath.Join("..", "..", "testdata", "golden", "cbom", "cbom.json")

	t.Run("positional path table default passes when only quantum-vulnerable and unknown", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := cli.Execute([]string{"assess", goldenCBOM}, &stdout, &stderr)
		if code != cli.ExitPass {
			t.Fatalf("exit code = %d, want %d; stderr:\n%s", code, cli.ExitPass, stderr.String())
		}
		out := stdout.String()
		for _, want := range []string{"X25519MLKEM768", "X25519", "unknown-0x9999", "server selects hybrid for PQ-capable clients"} {
			if !strings.Contains(out, want) {
				t.Fatalf("table output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("strict exits 2 on unknown-0x9999 when deprecated is 0", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := cli.Execute([]string{"assess", goldenCBOM, "--strict", "--format", "json"}, &stdout, &stderr)
		if code != cli.ExitUnknown {
			t.Fatalf("exit code = %d, want %d; stderr:\n%s", code, cli.ExitUnknown, stderr.String())
		}
		var rep assess.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal assessment JSON: %v", err)
		}
		if rep.Summary.Unknown < 1 {
			t.Fatalf("expected Summary.Unknown >= 1, got %+v", rep.Summary)
		}
	})

	t.Run("fail-on quantum-vulnerable exits 1 and writes out dir", func(t *testing.T) {
		t.Parallel()
		outDir := t.TempDir()
		var stdout, stderr bytes.Buffer
		code := cli.Execute([]string{
			"assess",
			"--cbom", goldenCBOM,
			"--fail-on", "quantum-vulnerable",
			"--format", "sarif",
			"--out", outDir,
		}, &stdout, &stderr)
		if code != cli.ExitFail {
			t.Fatalf("exit code = %d, want %d; stderr:\n%s", code, cli.ExitFail, stderr.String())
		}

		for _, name := range []string{"assessment.json", "assessment.md", "assessment.sarif"} {
			// #nosec G304 -- reading test output file under t.TempDir().
			data, err := os.ReadFile(filepath.Join(outDir, name))
			if err != nil {
				t.Fatalf("ReadFile(%s): %v", name, err)
			}
			if len(data) == 0 {
				t.Fatalf("expected non-empty %s", name)
			}
		}
	})

	t.Run("stdin pipe via --cbom - and markdown format", func(t *testing.T) {
		t.Parallel()
		cbomBytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "cbomkit", "cbomkit-go-1.6.json"))
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		var stdout, stderr bytes.Buffer
		code := cli.ExecuteContext(
			t.Context(),
			[]string{"assess", "--cbom", "-", "--format", "markdown"},
			&stdout,
			&stderr,
			cli.WithStdin(bytes.NewReader(cbomBytes)),
		)
		if code != cli.ExitPass {
			t.Fatalf("exit code = %d, want %d; stderr:\n%s", code, cli.ExitPass, stderr.String())
		}
		out := stdout.String()
		if !strings.Contains(out, "# cagility CBOM Algorithm Assessment") || !strings.Contains(out, "internal/tlsconfig/server.go:42") {
			t.Fatalf("unexpected markdown output:\n%s", out)
		}
	})

	t.Run("invalid flag usage exits 3", func(t *testing.T) {
		t.Parallel()
		cases := [][]string{
			{"assess"},
			{"assess", goldenCBOM, "--cbom", goldenCBOM},
			{"assess", goldenCBOM, "--format", "xml"},
			{"assess", goldenCBOM, "--fail-on", "bogus"},
		}
		for _, args := range cases {
			var stdout, stderr bytes.Buffer
			if code := cli.Execute(args, &stdout, &stderr); code != cli.ExitError {
				t.Fatalf("args %v exit code = %d, want %d", args, code, cli.ExitError)
			}
		}
	})
}
