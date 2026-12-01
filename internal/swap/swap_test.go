// SPDX-License-Identifier: Apache-2.0

package swap_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/swap"
	"github.com/omarharoun/cagility/internal/testutil"
)

func closedLocalhostPort(t *testing.T) (string, int) {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port: %v", err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		t.Fatalf("unexpected addr type %T", ln.Addr())
	}
	port := tcpAddr.Port
	if err := ln.Close(); err != nil {
		t.Fatalf("close ephemeral port: %v", err)
	}
	return "127.0.0.1", port
}

func targetForServer(svc, ns string, s *testutil.Server) model.Target {
	return model.Target{
		Host:      s.Host(),
		Port:      s.Port(),
		Namespace: ns,
		Service:   svc,
	}
}

func TestV04Gate_SimulatePredictsRealSwapAccuracy(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	// Mixed cluster of local testutil servers before retiring X25519:
	// 1. hybrid + X25519 -> will-succeed (X25519MLKEM768)
	// 2. X25519-only     -> will-fail (handshake-failed)
	// 3. X25519 + P-256  -> will-succeed (P-256)
	// 4. non-TLS         -> unknown
	// 5. unreachable     -> unknown
	hybridSrv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	if err != nil {
		t.Fatalf("start hybrid server: %v", err)
	}
	defer func() { _ = hybridSrv.Close() }()

	x25519OnlySrv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	if err != nil {
		t.Fatalf("start x25519-only server: %v", err)
	}
	defer func() { _ = x25519OnlySrv.Close() }()

	classicalDualSrv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	})
	if err != nil {
		t.Fatalf("start x25519+p256 server: %v", err)
	}
	defer func() { _ = classicalDualSrv.Close() }()

	nonTLSSrv, err := testutil.StartNonTLSServer("220 mock SMTP\r\n")
	if err != nil {
		t.Fatalf("start non-TLS server: %v", err)
	}
	defer func() { _ = nonTLSSrv.Close() }()

	unreachHost, unreachPort := closedLocalhostPort(t)

	fixedNow := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	targets := []model.Target{
		targetForServer("hybrid-gw", "edge", hybridSrv),
		targetForServer("legacy-x25519", "payments", x25519OnlySrv),
		targetForServer("dual-classical", "payments", classicalDualSrv),
		targetForServer("smtp-plain", "messaging", nonTLSSrv),
		{
			Host:      unreachHost,
			Port:      unreachPort,
			Namespace: "payments",
			Service:   "closed-svc",
		},
	}

	report, err := swap.Simulate(
		ctx,
		targets,
		"X25519",
		swap.WithClock(func() time.Time { return fixedNow }),
		swap.WithConcurrency(4),
	)
	if err != nil {
		t.Fatalf("Simulate(X25519): %v", err)
	}

	if report.RetiredGroup.Name != "X25519" || report.RetiredGroup.Hex != "0x001D" {
		t.Fatalf("unexpected RetiredGroup: %+v", report.RetiredGroup)
	}
	if diff := cmp.Diff([]string{"X25519MLKEM768", "P-256"}, report.OfferedCurves); diff != "" {
		t.Fatalf("OfferedCurves mismatch (-want +got):\n%s", diff)
	}
	wantSummary := swap.Summary{
		Total:       5,
		WillSucceed: 2,
		WillFail:    1,
		Unknown:     2,
	}
	if diff := cmp.Diff(wantSummary, report.Summary); diff != "" {
		t.Fatalf("Summary mismatch (-want +got):\n%s", diff)
	}

	predBySvc := make(map[string]swap.Result, len(report.Results))
	for _, r := range report.Results {
		predBySvc[r.Target.Service] = r
	}

	if r := predBySvc["hybrid-gw"]; r.Outcome != swap.OutcomeWillSucceed || r.NegotiatedGroup == nil || r.NegotiatedGroup.Name != "X25519MLKEM768" {
		t.Errorf("hybrid-gw prediction = %+v, want will-succeed with X25519MLKEM768", r)
	}
	if r := predBySvc["dual-classical"]; r.Outcome != swap.OutcomeWillSucceed || r.NegotiatedGroup == nil || r.NegotiatedGroup.Name != "P-256" {
		t.Errorf("dual-classical prediction = %+v, want will-succeed with P-256", r)
	}
	if r := predBySvc["legacy-x25519"]; r.Outcome != swap.OutcomeWillFail || r.ProbeOutcome != model.OutcomeHandshakeFailed {
		t.Errorf("legacy-x25519 prediction = %+v, want will-fail (handshake-failed)", r)
	}
	if r := predBySvc["smtp-plain"]; r.Outcome != swap.OutcomeUnknown || r.ProbeOutcome != model.OutcomeUnknown {
		t.Errorf("smtp-plain prediction = %+v, want unknown", r)
	}
	if r := predBySvc["closed-svc"]; r.Outcome != swap.OutcomeUnknown || r.ProbeOutcome != model.OutcomeUnreachable {
		t.Errorf("closed-svc prediction = %+v, want unknown (unreachable)", r)
	}

	// Now perform a real simulated swap: remove X25519 from the reconfigurable
	// servers (hybrid-gw -> X25519MLKEM768 only, dual-classical -> P-256 only;
	// legacy-x25519 stays X25519-only because it lacks any alternative group)
	// and re-probe with clients offering only post-swap curves {X25519MLKEM768, P-256}.
	postSwapHybridSrv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	if err != nil {
		t.Fatalf("start post-swap hybrid server: %v", err)
	}
	defer func() { _ = postSwapHybridSrv.Close() }()

	postSwapDualSrv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	})
	if err != nil {
		t.Fatalf("start post-swap p256 server: %v", err)
	}
	defer func() { _ = postSwapDualSrv.Close() }()

	postSwapTargets := []model.Target{
		targetForServer("hybrid-gw", "edge", postSwapHybridSrv),
		targetForServer("legacy-x25519", "payments", x25519OnlySrv),
		targetForServer("dual-classical", "payments", postSwapDualSrv),
		targetForServer("smtp-plain", "messaging", nonTLSSrv),
		{
			Host:      unreachHost,
			Port:      unreachPort,
			Namespace: "payments",
			Service:   "closed-svc",
		},
	}

	postSwapCurves := []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}
	for _, tgt := range postSwapTargets {
		obs, err := probe.Run(ctx, tgt, model.ProbeModePQOffered, probe.WithCurvePreferences(postSwapCurves))
		if err != nil {
			t.Fatalf("post-swap probe %s: %v", tgt.Service, err)
		}
		pred := predBySvc[tgt.Service]
		switch pred.Outcome {
		case swap.OutcomeWillSucceed:
			if obs.Outcome != model.OutcomeNegotiatedHybrid && obs.Outcome != model.OutcomeNegotiatedClassical {
				t.Errorf("%s: predicted %s, real post-swap probe got %s (%s)", tgt.Service, pred.Outcome, obs.Outcome, obs.Error)
			}
			if obs.NegotiatedGroup == nil || pred.NegotiatedGroup == nil || obs.NegotiatedGroup.Name != pred.NegotiatedGroup.Name {
				t.Errorf("%s: predicted fallback %+v, real post-swap got %+v", tgt.Service, pred.NegotiatedGroup, obs.NegotiatedGroup)
			}
		case swap.OutcomeWillFail:
			if obs.Outcome != model.OutcomeHandshakeFailed {
				t.Errorf("%s: predicted %s, real post-swap probe got %s", tgt.Service, pred.Outcome, obs.Outcome)
			}
		case swap.OutcomeUnknown:
			if obs.Outcome != model.OutcomeUnknown && obs.Outcome != model.OutcomeUnreachable {
				t.Errorf("%s: predicted %s, real post-swap probe got %s", tgt.Service, pred.Outcome, obs.Outcome)
			}
		default:
			t.Fatalf("unexpected predicted outcome %q", pred.Outcome)
		}
	}
}

func TestSimulateGroupResolutionAndErrors(t *testing.T) {
	t.Parallel()

	srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	if err != nil {
		t.Fatalf("start TLS server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	targets := []model.Target{targetForServer("svc", "default", srv)}

	t.Run("retire by hex and decimal codepoints", func(t *testing.T) {
		t.Parallel()
		for _, retire := range []string{"X25519", "x25519", "0x001D", "29"} {
			r, err := swap.Simulate(t.Context(), targets, retire)
			if err != nil {
				t.Fatalf("Simulate(%q): %v", retire, err)
			}
			if r.RetiredGroup.Codepoint != 29 {
				t.Errorf("Simulate(%q) codepoint = %d, want 29", retire, r.RetiredGroup.Codepoint)
			}
			if r.Summary.WillSucceed != 1 {
				t.Errorf("Simulate(%q) willSucceed = %d, want 1", retire, r.Summary.WillSucceed)
			}
		}
	})

	t.Run("retire P-256 via CurveP256 alias", func(t *testing.T) {
		t.Parallel()
		r, err := swap.Simulate(t.Context(), targets, "CurveP256")
		if err != nil {
			t.Fatalf("Simulate(CurveP256): %v", err)
		}
		if r.RetiredGroup.Name != "P-256" || r.RetiredGroup.Codepoint != 23 {
			t.Errorf("unexpected RetiredGroup: %+v", r.RetiredGroup)
		}
	})

	t.Run("zero remaining curves fails cleanly", func(t *testing.T) {
		t.Parallel()
		_, err := swap.Simulate(
			t.Context(),
			targets,
			"X25519",
			swap.WithBaselineCurves([]tls.CurveID{tls.X25519}),
		)
		if err == nil {
			t.Fatal("expected error when zero curves remain after filtering")
		}
	})

	t.Run("empty baseline fails cleanly", func(t *testing.T) {
		t.Parallel()
		_, err := swap.Simulate(
			t.Context(),
			targets,
			"X25519",
			swap.WithBaselineCurves(nil),
		)
		if err == nil {
			t.Fatal("expected error for empty baseline curves")
		}
	})

	t.Run("unknown retired group fails cleanly", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{"", "   ", "DOES_NOT_EXIST", "0x9999", "9999"} {
			if _, err := swap.Simulate(t.Context(), targets, bad); err == nil {
				t.Errorf("expected error for retired group %q", bad)
			}
		}
	})

	t.Run("cancelled context fails", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := swap.Simulate(ctx, targets, "X25519"); err == nil {
			t.Fatal("expected error on cancelled context")
		}
	})

	t.Run("namespace filter applied", func(t *testing.T) {
		t.Parallel()
		multiTargets := []model.Target{
			targetForServer("a", "ns-a", srv),
			targetForServer("b", "ns-b", srv),
		}
		r, err := swap.Simulate(t.Context(), multiTargets, "X25519", swap.WithNamespaces([]string{"ns-b"}))
		if err != nil {
			t.Fatalf("Simulate with namespace filter: %v", err)
		}
		if len(r.Results) != 1 || r.Results[0].Target.Service != "b" {
			t.Fatalf("unexpected filtered results: %+v", r.Results)
		}
	})
}

func TestWriteJSONAndSummaryTableDeterministic(t *testing.T) {
	t.Parallel()

	report := swap.Report{
		RetiredGroup:   swap.Report{}.RetiredGroup,
		BaselineCurves: []string{"X25519MLKEM768", "X25519", "P-256"},
		OfferedCurves:  []string{"X25519MLKEM768", "P-256"},
		GeneratedAt:    time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC),
		Summary: swap.Summary{
			Total:       2,
			WillSucceed: 1,
			WillFail:    1,
		},
		// Intentionally out of CanonicalKey order to verify deterministic sorting.
		Results: []swap.Result{
			{
				Target:       model.Target{Host: "127.0.0.1", Port: 8443, Namespace: "z-ns", Service: "legacy"},
				Outcome:      swap.OutcomeWillFail,
				ProbeOutcome: model.OutcomeHandshakeFailed,
				Error:        "tls: handshake failure",
			},
			{
				Target:          model.Target{Host: "127.0.0.1", Port: 443, Namespace: "a-ns", Service: "api"},
				Outcome:         swap.OutcomeWillSucceed,
				ProbeOutcome:    model.OutcomeNegotiatedHybrid,
				NegotiatedGroup: &model.NegotiatedGroup{Name: "X25519MLKEM768", Codepoint: "0x11EC"},
			},
		},
	}
	report.RetiredGroup.Name = "X25519"
	report.RetiredGroup.Codepoint = 29
	report.RetiredGroup.Hex = "0x001D"

	var jsonBuf1, jsonBuf2 bytes.Buffer
	if err := swap.WriteJSON(&jsonBuf1, report); err != nil {
		t.Fatalf("WriteJSON 1: %v", err)
	}
	if err := swap.WriteJSON(&jsonBuf2, report); err != nil {
		t.Fatalf("WriteJSON 2: %v", err)
	}
	if jsonBuf1.String() != jsonBuf2.String() {
		t.Fatal("WriteJSON output was not deterministic")
	}

	var decoded swap.Report
	if err := json.Unmarshal(jsonBuf1.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	if len(decoded.Results) != 2 || decoded.Results[0].Target.Service != "api" || decoded.Results[1].Target.Service != "legacy" {
		t.Fatalf("JSON results not sorted deterministically: %+v", decoded.Results)
	}

	var tableBuf1, tableBuf2 bytes.Buffer
	if err := swap.WriteSummaryTable(&tableBuf1, report); err != nil {
		t.Fatalf("WriteSummaryTable 1: %v", err)
	}
	if err := swap.WriteSummaryTable(&tableBuf2, report); err != nil {
		t.Fatalf("WriteSummaryTable 2: %v", err)
	}
	if tableBuf1.String() != tableBuf2.String() {
		t.Fatal("WriteSummaryTable output was not deterministic")
	}

	table := tableBuf1.String()
	if !strings.Contains(table, swap.FixedHybridWording) {
		t.Errorf("summary table missing fixed hybrid wording %q:\n%s", swap.FixedHybridWording, table)
	}
	lower := strings.ToLower(table + jsonBuf1.String())
	for _, forbidden := range []string{"quantum-safe", "secure", "protected"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("output must not contain forbidden wording %q", forbidden)
		}
	}
}
