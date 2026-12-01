// SPDX-License-Identifier: Apache-2.0

// Command cagility is the CLI entrypoint for the TLS post-quantum key-exchange verifier.
package main

import (
	"os"

	"github.com/omarharoun/cagility/internal/cli"
)

func main() {
	os.Exit(cli.Execute(os.Args[1:], os.Stdout, os.Stderr))
}
