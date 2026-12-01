// SPDX-License-Identifier: Apache-2.0

// Package selftest implements the startup self-test verifying that the Go TLS stack
// negotiates and reports the X25519MLKEM768 hybrid group before probing targets.
package selftest

import (
	"context"
	"crypto/tls"
	"fmt"

	"github.com/omarharoun/cagility/internal/groups"
	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/testutil"
)

// ProbeFunc executes a single probe against a target.
type ProbeFunc func(ctx context.Context, target model.Target, mode model.ProbeMode, opts ...probe.Option) (model.Observation, error)

// Option configures the startup self-test.
type Option func(*options)

type options struct {
	probeFn   ProbeFunc
	probeOpts []probe.Option
}

// WithProbeFunc overrides the probe function invoked by Run.
func WithProbeFunc(fn ProbeFunc) Option {
	return func(o *options) {
		if fn != nil {
			o.probeFn = fn
		}
	}
}

// WithProbeOptions appends probe options passed to the probe call during the self-test.
func WithProbeOptions(opts ...probe.Option) Option {
	return func(o *options) {
		o.probeOpts = append(o.probeOpts, opts...)
	}
}

// WithCurveIDHook installs a CurveID hook on the self-test probe for fail-closed testing.
func WithCurveIDHook(hook func(tls.CurveID) tls.CurveID) Option {
	return func(o *options) {
		if hook != nil {
			o.probeOpts = append(o.probeOpts, probe.WithCurveIDHook(hook))
		}
	}
}

// Run starts an in-process hybrid TLS 1.3 server, probes it in pq-offered mode,
// and requires negotiated-hybrid with X25519MLKEM768 (0x11EC).
// If the TLS stack reports CurveID 0 or any other group/outcome, Run fails closed with an error.
func Run(ctx context.Context, opts ...Option) error {
	cfg := options{
		probeFn: probe.Run,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, probe.DefaultTimeout)
		defer cancel()
	}

	cert, err := testutil.GenerateSelfSignedCert(testutil.CertConfig{
		KeyType: testutil.CertKeyECDSAP256,
	})
	if err != nil {
		return fmt.Errorf("self-test certificate setup: %w", err)
	}

	srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert.Certificate},
	})
	if err != nil {
		return fmt.Errorf("self-test server startup: %w", err)
	}
	defer func() {
		_ = srv.Close()
	}()

	target := model.Target{
		Host: srv.Host(),
		Port: srv.Port(),
		SNI:  "localhost",
	}

	obs, err := cfg.probeFn(ctx, target, model.ProbeModePQOffered, cfg.probeOpts...)
	if err != nil {
		return fmt.Errorf("self-test probe failed: %w", err)
	}

	if obs.Outcome != model.OutcomeNegotiatedHybrid {
		return fmt.Errorf("self-test failed: expected outcome %s, got %s (%s)",
			model.OutcomeNegotiatedHybrid, obs.Outcome, obs.Error)
	}
	if obs.NegotiatedGroup == nil {
		return fmt.Errorf("self-test failed: negotiated group is nil")
	}

	wantCodepoint := groups.FormatHex(uint16(tls.X25519MLKEM768))
	if obs.NegotiatedGroup.Codepoint != wantCodepoint {
		return fmt.Errorf("self-test failed: expected group X25519MLKEM768 (%s), got %s (%s)",
			wantCodepoint, obs.NegotiatedGroup.Name, obs.NegotiatedGroup.Codepoint)
	}

	return nil
}
