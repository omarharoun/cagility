// SPDX-License-Identifier: Apache-2.0

package probe_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/testutil"
)

func TestProbeAcceptanceTests1To4(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	fixedOpts := []probe.Option{
		probe.WithClock(func() time.Time { return fixedNow }),
		probe.WithProbeVersion("cagility/test (go1.27.4)"),
	}

	t.Run("AT1_local_hybrid_server", func(t *testing.T) {
		t.Parallel()
		srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			MinVersion:       tls.VersionTLS13,
		})
		if err != nil {
			t.Fatalf("StartTLSServer: %v", err)
		}
		t.Cleanup(func() { _ = srv.Close() })

		target := model.Target{Host: srv.Host(), Port: srv.Port(), SNI: "localhost"}
		obs, err := probe.Run(context.Background(), target, model.ProbeModePQOffered, fixedOpts...)
		if err != nil {
			t.Fatalf("probe.Run: %v", err)
		}

		if obs.Outcome != model.OutcomeNegotiatedHybrid {
			t.Fatalf("Outcome = %q, want %q (err=%q)", obs.Outcome, model.OutcomeNegotiatedHybrid, obs.Error)
		}
		wantGroup := &model.NegotiatedGroup{Name: "X25519MLKEM768", Codepoint: "0x11EC"}
		if diff := cmp.Diff(wantGroup, obs.NegotiatedGroup); diff != "" {
			t.Errorf("NegotiatedGroup mismatch (-want +got):\n%s", diff)
		}
		if obs.TLSVersion != "1.3" {
			t.Errorf("TLSVersion = %q, want %q", obs.TLSVersion, "1.3")
		}
		if obs.CipherSuite == "" {
			t.Error("expected non-empty CipherSuite")
		}
		if obs.CertAlgorithm != "ECDSA-P256 / ECDSA-SHA256" {
			t.Errorf("CertAlgorithm = %q, want %q", obs.CertAlgorithm, "ECDSA-P256 / ECDSA-SHA256")
		}
		if obs.Error != "" {
			t.Errorf("expected empty Error on success, got %q", obs.Error)
		}
		if !obs.ObservedAt.Equal(fixedNow) {
			t.Errorf("ObservedAt = %v, want %v", obs.ObservedAt, fixedNow)
		}
		if obs.ProbeVersion != "cagility/test (go1.27.4)" {
			t.Errorf("ProbeVersion = %q, want %q", obs.ProbeVersion, "cagility/test (go1.27.4)")
		}
	})

	t.Run("AT2_server_restricted_to_X25519", func(t *testing.T) {
		t.Parallel()
		srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
			CurvePreferences: []tls.CurveID{tls.X25519},
			MinVersion:       tls.VersionTLS13,
		})
		if err != nil {
			t.Fatalf("StartTLSServer: %v", err)
		}
		t.Cleanup(func() { _ = srv.Close() })

		target := model.Target{Host: srv.Host(), Port: srv.Port(), SNI: "localhost"}

		obsOffered, err := probe.Run(context.Background(), target, model.ProbeModePQOffered, fixedOpts...)
		if err != nil {
			t.Fatalf("pq-offered probe.Run: %v", err)
		}
		if obsOffered.Outcome != model.OutcomeNegotiatedClassical {
			t.Fatalf("pq-offered Outcome = %q, want %q", obsOffered.Outcome, model.OutcomeNegotiatedClassical)
		}
		wantGroup := &model.NegotiatedGroup{Name: "X25519", Codepoint: "0x001D"}
		if diff := cmp.Diff(wantGroup, obsOffered.NegotiatedGroup); diff != "" {
			t.Errorf("NegotiatedGroup mismatch (-want +got):\n%s", diff)
		}

		obsPQOnly, err := probe.Run(context.Background(), target, model.ProbeModePQOnly, fixedOpts...)
		if err != nil {
			t.Fatalf("pq-only probe.Run: %v", err)
		}
		if obsPQOnly.Outcome != model.OutcomeHandshakeFailed {
			t.Errorf("pq-only Outcome = %q, want %q", obsPQOnly.Outcome, model.OutcomeHandshakeFailed)
		}
	})

	t.Run("AT3_oversized_clienthello_size_dropping_proxy", func(t *testing.T) {
		t.Parallel()
		srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			MinVersion:       tls.VersionTLS13,
		})
		if err != nil {
			t.Fatalf("StartTLSServer: %v", err)
		}
		t.Cleanup(func() { _ = srv.Close() })

		proxy, err := testutil.StartSizeDroppingProxy(testutil.SizeDroppingProxyConfig{
			UpstreamAddr:        srv.Addr(),
			MaxFirstRecordBytes: 1000,
		})
		if err != nil {
			t.Fatalf("StartSizeDroppingProxy: %v", err)
		}
		t.Cleanup(func() { _ = proxy.Close() })

		target := model.Target{Host: proxy.Host(), Port: proxy.Port(), SNI: "localhost"}

		obsPQ, err := probe.Run(context.Background(), target, model.ProbeModePQOffered, fixedOpts...)
		if err != nil {
			t.Fatalf("pq-offered probe.Run: %v", err)
		}
		if obsPQ.Outcome != model.OutcomeHandshakeFailed {
			t.Fatalf("pq-offered Outcome = %q, want %q", obsPQ.Outcome, model.OutcomeHandshakeFailed)
		}

		obsClassical, err := probe.Run(context.Background(), target, model.ProbeModeClassicalOnly, fixedOpts...)
		if err != nil {
			t.Fatalf("classical-only probe.Run: %v", err)
		}
		if obsClassical.Outcome != model.OutcomeNegotiatedClassical {
			t.Fatalf("classical-only Outcome = %q, want %q", obsClassical.Outcome, model.OutcomeNegotiatedClassical)
		}

		enriched := probe.ApplyCrossModeFlags([]model.Observation{obsPQ, obsClassical})
		if !slices.Contains(enriched[0].Flags, model.FlagPossibleClientHelloSizeIssue) {
			t.Errorf("expected flag %q on pq-offered observation, got %v",
				model.FlagPossibleClientHelloSizeIssue, enriched[0].Flags)
		}
		if len(obsPQ.Flags) != 0 {
			t.Errorf("ApplyCrossModeFlags mutated input observation flags: %v", obsPQ.Flags)
		}

		// Calling ApplyCrossModeFlags again must not duplicate the flag.
		enrichedTwice := probe.ApplyCrossModeFlags(enriched)
		if len(enrichedTwice[0].Flags) != 1 {
			t.Errorf("expected exactly 1 flag after idempotent re-application, got %v", enrichedTwice[0].Flags)
		}
	})

	t.Run("AT4_closed_port_unreachable_and_non_tls_unknown", func(t *testing.T) {
		t.Parallel()

		// Reserve an ephemeral port and close it immediately so dialing it is guaranteed closed.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		closedAddr := ln.Addr().(*net.TCPAddr)
		_ = ln.Close()

		closedTarget := model.Target{Host: closedAddr.IP.String(), Port: closedAddr.Port}
		obsClosed, err := probe.Run(context.Background(), closedTarget, model.ProbeModePQOffered, fixedOpts...)
		if err != nil {
			t.Fatalf("closed port probe.Run: %v", err)
		}
		if obsClosed.Outcome != model.OutcomeUnreachable {
			t.Errorf("closed port Outcome = %q, want %q", obsClosed.Outcome, model.OutcomeUnreachable)
		}
		if obsClosed.Error == "" {
			t.Error("expected non-empty Error for unreachable port")
		}

		nonTLS, err := testutil.StartNonTLSServer("220 mock SMTP\r\n")
		if err != nil {
			t.Fatalf("StartNonTLSServer: %v", err)
		}
		t.Cleanup(func() { _ = nonTLS.Close() })

		nonTLSTarget := model.Target{Host: nonTLS.Host(), Port: nonTLS.Port()}
		obsNonTLS, err := probe.Run(context.Background(), nonTLSTarget, model.ProbeModePQOffered, fixedOpts...)
		if err != nil {
			t.Fatalf("non-TLS port probe.Run: %v", err)
		}
		if obsNonTLS.Outcome != model.OutcomeUnknown {
			t.Errorf("non-TLS Outcome = %q, want %q (err=%q)", obsNonTLS.Outcome, model.OutcomeUnknown, obsNonTLS.Error)
		}
		if obsNonTLS.Error == "" {
			t.Error("expected non-empty Error for non-TLS port")
		}
	})
}

func TestProbeTLS12OnlySetsFlag(t *testing.T) {
	t.Parallel()

	srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("StartTLSServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	target := model.Target{Host: srv.Host(), Port: srv.Port(), SNI: "localhost"}
	obs, err := probe.Run(context.Background(), target, model.ProbeModePQOffered)
	if err != nil {
		t.Fatalf("probe.Run: %v", err)
	}
	if obs.Outcome != model.OutcomeHandshakeFailed {
		t.Fatalf("Outcome = %q, want %q (err=%q)", obs.Outcome, model.OutcomeHandshakeFailed, obs.Error)
	}
	if !slices.Contains(obs.Flags, model.FlagTLS13NotSupported) {
		t.Errorf("Flags = %v, want %q (err=%q)", obs.Flags, model.FlagTLS13NotSupported, obs.Error)
	}
}

func TestProbeCurveIDHookFailClosedAndUnknownGroup(t *testing.T) {
	t.Parallel()

	srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		MinVersion:       tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("StartTLSServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	target := model.Target{Host: srv.Host(), Port: srv.Port(), SNI: "localhost"}

	tests := []struct {
		name          string
		hook          func(tls.CurveID) tls.CurveID
		wantOutcome   model.Outcome
		wantGroup     *model.NegotiatedGroup
		wantErrorPart string
	}{
		{
			name:          "zero CurveID fails closed to unknown",
			hook:          func(tls.CurveID) tls.CurveID { return 0 },
			wantOutcome:   model.OutcomeUnknown,
			wantGroup:     nil,
			wantErrorPart: "CurveID=0",
		},
		{
			name:        "unknown CurveID maps to unknown outcome",
			hook:        func(tls.CurveID) tls.CurveID { return 0x9999 },
			wantOutcome: model.OutcomeUnknown,
			wantGroup:   &model.NegotiatedGroup{Name: "unknown-0x9999", Codepoint: "0x9999"},
		},
		{
			name:        "SecP256r1MLKEM768 classifies as hybrid",
			hook:        func(tls.CurveID) tls.CurveID { return tls.SecP256r1MLKEM768 },
			wantOutcome: model.OutcomeNegotiatedHybrid,
			wantGroup:   &model.NegotiatedGroup{Name: "SecP256r1MLKEM768", Codepoint: "0x11EB"},
		},
		{
			name:        "SecP384r1MLKEM1024 classifies as hybrid",
			hook:        func(tls.CurveID) tls.CurveID { return tls.SecP384r1MLKEM1024 },
			wantOutcome: model.OutcomeNegotiatedHybrid,
			wantGroup:   &model.NegotiatedGroup{Name: "SecP384r1MLKEM1024", Codepoint: "0x11ED"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			obs, err := probe.Run(context.Background(), target, model.ProbeModePQOffered, probe.WithCurveIDHook(tc.hook))
			if err != nil {
				t.Fatalf("probe.Run: %v", err)
			}
			if obs.Outcome != tc.wantOutcome {
				t.Errorf("Outcome = %q, want %q", obs.Outcome, tc.wantOutcome)
			}
			if diff := cmp.Diff(tc.wantGroup, obs.NegotiatedGroup); diff != "" {
				t.Errorf("NegotiatedGroup mismatch (-want +got):\n%s", diff)
			}
			if tc.wantOutcome == model.OutcomeUnknown && obs.Error == "" {
				t.Error("expected non-empty Error for unknown CurveID")
			}
		})
	}
}

func TestProbeTimeouts(t *testing.T) {
	t.Parallel()

	t.Run("dial timeout classifies as unreachable", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		obs, err := probe.Run(ctx, model.Target{Host: "127.0.0.1", Port: 443}, model.ProbeModePQOffered,
			probe.WithDialer(func(ctx context.Context, _, _ string) (net.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}),
		)
		if err != nil {
			t.Fatalf("probe.Run: %v", err)
		}
		if obs.Outcome != model.OutcomeUnreachable {
			t.Errorf("Outcome = %q, want %q", obs.Outcome, model.OutcomeUnreachable)
		}
	})

	t.Run("handshake timeout classifies as handshake-failed", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		accepted := make(chan net.Conn, 1)
		go func() {
			c, acceptErr := ln.Accept()
			if acceptErr == nil {
				accepted <- c
			}
		}()

		addr := ln.Addr().(*net.TCPAddr)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()

		obs, err := probe.Run(ctx, model.Target{Host: addr.IP.String(), Port: addr.Port}, model.ProbeModePQOffered)
		if err != nil {
			t.Fatalf("probe.Run: %v", err)
		}
		select {
		case c := <-accepted:
			_ = c.Close()
		default:
		}
		if obs.Outcome != model.OutcomeHandshakeFailed {
			t.Errorf("Outcome = %q, want %q", obs.Outcome, model.OutcomeHandshakeFailed)
		}
	})
}

func TestProbeRSACertificateMetadata(t *testing.T) {
	t.Parallel()

	cert, err := testutil.GenerateSelfSignedCert(testutil.CertConfig{KeyType: testutil.CertKeyRSA2048})
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.CurveP256},
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert.Certificate},
	})
	if err != nil {
		t.Fatalf("StartTLSServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	target := model.Target{Host: srv.Host(), Port: srv.Port(), SNI: "localhost"}
	obs, err := probe.Run(context.Background(), target, model.ProbeModeClassicalOnly)
	if err != nil {
		t.Fatalf("probe.Run: %v", err)
	}
	if obs.Outcome != model.OutcomeNegotiatedClassical {
		t.Fatalf("Outcome = %q, want %q", obs.Outcome, model.OutcomeNegotiatedClassical)
	}
	if obs.CertAlgorithm != "RSA-2048 / SHA256-RSA" {
		t.Errorf("CertAlgorithm = %q, want %q", obs.CertAlgorithm, "RSA-2048 / SHA256-RSA")
	}
	wantGroup := &model.NegotiatedGroup{Name: "P-256", Codepoint: "0x0017"}
	if diff := cmp.Diff(wantGroup, obs.NegotiatedGroup); diff != "" {
		t.Errorf("NegotiatedGroup mismatch (-want +got):\n%s", diff)
	}
}

func TestProbeValidationAndCancellation(t *testing.T) {
	t.Parallel()

	if _, err := probe.Run(context.Background(), model.Target{Port: 443}, model.ProbeModePQOffered); err == nil {
		t.Error("expected error for empty host")
	}
	if _, err := probe.Run(context.Background(), model.Target{Host: "127.0.0.1", Port: 0}, model.ProbeModePQOffered); err == nil {
		t.Error("expected error for port 0")
	}
	if _, err := probe.Run(context.Background(), model.Target{Host: "127.0.0.1", Port: 70000}, model.ProbeModePQOffered); err == nil {
		t.Error("expected error for port > 65535")
	}
	if _, err := probe.Run(context.Background(), model.Target{Host: "127.0.0.1", Port: 443}, model.ProbeMode("bad")); err == nil {
		t.Error("expected error for invalid probe mode")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := probe.Run(ctx, model.Target{Host: "127.0.0.1", Port: 443}, model.ProbeModePQOffered)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled error, got %v", err)
	}
}

func TestProbeWithCurvePreferences(t *testing.T) {
	t.Parallel()

	t.Run("custom curve list excludes retired hybrid group", func(t *testing.T) {
		t.Parallel()
		srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			MinVersion:       tls.VersionTLS13,
		})
		if err != nil {
			t.Fatalf("StartTLSServer: %v", err)
		}
		t.Cleanup(func() { _ = srv.Close() })

		target := model.Target{Host: srv.Host(), Port: srv.Port(), SNI: "localhost"}

		// Default pq-offered negotiates X25519MLKEM768.
		obsDefault, err := probe.Run(context.Background(), target, model.ProbeModePQOffered)
		if err != nil {
			t.Fatalf("default probe.Run: %v", err)
		}
		if obsDefault.Outcome != model.OutcomeNegotiatedHybrid {
			t.Fatalf("default Outcome = %q, want %q", obsDefault.Outcome, model.OutcomeNegotiatedHybrid)
		}

		// Offering only X25519 forces classical fallback even in pq-offered mode.
		custom := []tls.CurveID{tls.X25519}
		opt := probe.WithCurvePreferences(custom)
		custom[0] = tls.X25519MLKEM768 // verify defensive clone

		obsCustom, err := probe.Run(context.Background(), target, model.ProbeModePQOffered, opt)
		if err != nil {
			t.Fatalf("custom probe.Run: %v", err)
		}
		if obsCustom.Outcome != model.OutcomeNegotiatedClassical {
			t.Fatalf("custom Outcome = %q, want %q", obsCustom.Outcome, model.OutcomeNegotiatedClassical)
		}
		wantGroup := &model.NegotiatedGroup{Name: "X25519", Codepoint: "0x001D"}
		if diff := cmp.Diff(wantGroup, obsCustom.NegotiatedGroup); diff != "" {
			t.Errorf("NegotiatedGroup mismatch (-want +got):\n%s", diff)
		}

		// Empty curve slice leaves mode default behavior unchanged.
		obsEmpty, err := probe.Run(context.Background(), target, model.ProbeModePQOffered, probe.WithCurvePreferences(nil))
		if err != nil {
			t.Fatalf("nil curves probe.Run: %v", err)
		}
		if obsEmpty.Outcome != model.OutcomeNegotiatedHybrid {
			t.Fatalf("nil curves Outcome = %q, want %q", obsEmpty.Outcome, model.OutcomeNegotiatedHybrid)
		}
	})

	t.Run("custom curve list fails when server only supports excluded group", func(t *testing.T) {
		t.Parallel()
		srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			MinVersion:       tls.VersionTLS13,
		})
		if err != nil {
			t.Fatalf("StartTLSServer: %v", err)
		}
		t.Cleanup(func() { _ = srv.Close() })

		target := model.Target{Host: srv.Host(), Port: srv.Port(), SNI: "localhost"}
		obs, err := probe.Run(context.Background(), target, model.ProbeModePQOffered,
			probe.WithCurvePreferences([]tls.CurveID{tls.X25519, tls.CurveP256}),
		)
		if err != nil {
			t.Fatalf("probe.Run: %v", err)
		}
		if obs.Outcome != model.OutcomeHandshakeFailed {
			t.Fatalf("Outcome = %q, want %q", obs.Outcome, model.OutcomeHandshakeFailed)
		}
	})
}
