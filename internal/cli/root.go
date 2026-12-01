// SPDX-License-Identifier: Apache-2.0

// Package cli implements the cagility command-line interface.
package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

// Exit codes defined by the cagility v0.1 specification.
const (
	ExitPass    = 0
	ExitFail    = 1
	ExitUnknown = 2
	ExitError   = 3
)

// NewRootCmd constructs the root cobra command for cagility.
func NewRootCmd(stdout, stderr io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:           "cagility",
		Short:         "Read-only TLS 1.3 post-quantum key-exchange verifier",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)

	cmd.AddCommand(newVersionCmd())
	return cmd
}

// Execute runs the cagility CLI with the provided arguments and returns an exit code.
func Execute(args []string, stdout, stderr io.Writer) int {
	cmd := NewRootCmd(stdout, stderr)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	}
	return ExitPass
}
