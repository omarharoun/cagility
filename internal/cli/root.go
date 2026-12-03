// SPDX-License-Identifier: Apache-2.0

// Package cli implements the cagility command-line interface.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/spf13/cobra"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/omarharoun/cagility/internal/planner"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/selftest"
)

// Exit codes defined by the cagility v0.1 specification.
const (
	ExitPass    = 0
	ExitFail    = 1
	ExitUnknown = 2
	ExitError   = 3
)

// KubeClientLoader loads typed and dynamic Kubernetes clients for a context.
type KubeClientLoader func(kubeContext string) (kubernetes.Interface, dynamic.Interface, error)

// Option configures CLI execution dependencies for deterministic testing.
type Option func(*cliConfig)

type cliConfig struct {
	selfTestOpts []selftest.Option
	probeOpts    []probe.Option
	plannerOpts  []planner.ExecuteOption
	now          func() time.Time
	redactSalt   []byte
	kubeLoader   KubeClientLoader
	goVersion    string
	stdin        io.Reader
}

// WithSelfTestOptions appends options passed to selftest.Run during verify.
func WithSelfTestOptions(opts ...selftest.Option) Option {
	return func(c *cliConfig) {
		c.selfTestOpts = append(c.selfTestOpts, opts...)
	}
}

// WithProbeOptions appends options passed to probe.Run during verify, apply, and swap-simulate.
func WithProbeOptions(opts ...probe.Option) Option {
	return func(c *cliConfig) {
		c.probeOpts = append(c.probeOpts, opts...)
	}
}

// WithPlannerExecuteOptions appends options passed to planner.Execute during apply.
func WithPlannerExecuteOptions(opts ...planner.ExecuteOption) Option {
	return func(c *cliConfig) {
		c.plannerOpts = append(c.plannerOpts, opts...)
	}
}

// WithClock overrides the clock used for probe timestamps, rate-limit cache, and policy evaluation.
func WithClock(now func() time.Time) Option {
	return func(c *cliConfig) {
		if now != nil {
			c.now = now
		}
	}
}

// WithRedactSalt overrides the salt used when --redact-hostnames is enabled.
func WithRedactSalt(salt []byte) Option {
	return func(c *cliConfig) {
		c.redactSalt = slices.Clone(salt)
	}
}

// WithKubeClientLoader overrides Kubernetes client construction for --kube-context.
func WithKubeClientLoader(fn KubeClientLoader) Option {
	return func(c *cliConfig) {
		if fn != nil {
			c.kubeLoader = fn
		}
	}
}

// WithGoVersion overrides the Go runtime version checked against compat.Default().
func WithGoVersion(version string) Option {
	return func(c *cliConfig) {
		c.goVersion = version
	}
}

// WithStdin overrides the stdin reader used by commands that accept '-' input.
func WithStdin(r io.Reader) Option {
	return func(c *cliConfig) {
		if r != nil {
			c.stdin = r
		}
	}
}

type exitCodeError struct {
	code int
}

func (e exitCodeError) Error() string {
	return fmt.Sprintf("exit status %d", e.code)
}

// NewRootCmd constructs the root cobra command for cagility.
func NewRootCmd(stdout, stderr io.Writer, opts ...Option) *cobra.Command {
	var cfg cliConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	cmd := &cobra.Command{
		Use:   "cagility",
		Short: "TLS 1.3 post-quantum key-exchange verifier, CBOM toolkit, and policy planner",
		Example: `  # Probe one or more TLS 1.3 endpoints directly
  cagility verify example.com api.example.com:8443

  # Probe targets from a YAML file with a policy and write reports
  cagility verify --targets targets.yaml --policy policy.yaml --out ./out

  # Discover TLS endpoints from the current Kubernetes cluster (read-only)
  cagility verify --kube --namespaces payments,edge --format markdown`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	if cfg.stdin != nil {
		cmd.SetIn(cfg.stdin)
	}

	cmd.AddCommand(newVersionCmd())
	cmd.AddCommand(newVerifyCmd(&cfg))
	cmd.AddCommand(newImportCmd(&cfg))
	cmd.AddCommand(newAssessCmd(&cfg))
	cmd.AddCommand(newPlanCmd(&cfg))
	cmd.AddCommand(newApplyCmd(&cfg))
	cmd.AddCommand(newRollbackCmd(&cfg))
	cmd.AddCommand(newSwapSimulateCmd(&cfg))
	return cmd
}

// Execute runs the cagility CLI with the provided arguments and returns an exit code.
func Execute(args []string, stdout, stderr io.Writer) int {
	return ExecuteContext(context.Background(), args, stdout, stderr)
}

// ExecuteContext runs the cagility CLI with a context, arguments, and optional dependencies.
func ExecuteContext(ctx context.Context, args []string, stdout, stderr io.Writer, opts ...Option) int {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := NewRootCmd(stdout, stderr, opts...)
	cmd.SetArgs(args)

	if err := cmd.ExecuteContext(ctx); err != nil {
		var exitErr exitCodeError
		if errors.As(err, &exitErr) {
			return exitErr.code
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	}
	return ExitPass
}
