// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"
)

// Version is the cagility release version; it can be overridden via -ldflags.
var Version = "v0.1.0-dev"

// ProbeVersionString returns the formatted verifier and Go runtime version string.
func ProbeVersionString() string {
	return fmt.Sprintf("cagility/%s (%s)", Version, runtime.Version())
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print cagility and Go runtime versions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), ProbeVersionString())
			return err
		},
	}
}
