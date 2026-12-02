// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"
)

const defaultDevVersion = "v0.5.0-dev"

// Version is the cagility release version; it can be overridden via -ldflags.
var Version = defaultDevVersion

// EffectiveVersion returns the resolved cagility version, falling back to Go module
// build info when Version has not been overridden via -ldflags.
func EffectiveVersion() string {
	return resolveVersion(Version, debug.ReadBuildInfo)
}

func resolveVersion(configured string, readBuildInfo func() (*debug.BuildInfo, bool)) string {
	v := strings.TrimSpace(configured)
	if v == "" || v == defaultDevVersion {
		if readBuildInfo != nil {
			if bi, ok := readBuildInfo(); ok && bi != nil {
				mv := strings.TrimSpace(bi.Main.Version)
				if mv != "" && mv != "(devel)" {
					return mv
				}
			}
		}
		if v == "" {
			return defaultDevVersion
		}
	}
	return v
}

// ProbeVersionString returns the formatted verifier and Go runtime version string.
func ProbeVersionString() string {
	return fmt.Sprintf("cagility/%s (%s)", EffectiveVersion(), runtime.Version())
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print cagility and Go runtime versions",
		Example: `  # Print cagility and Go runtime versions
  cagility version`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), ProbeVersionString())
			return err
		},
	}
}
