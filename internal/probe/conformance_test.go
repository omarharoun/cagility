// SPDX-License-Identifier: Apache-2.0

//go:build conformance

package probe_test

import (
	"context"
	"crypto/tls"
	"slices"
	"testing"

	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/testutil"
)

func TestConformanceModesMatrix(t *testing.T) {
	t.Parallel()

	hybridSrv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		MinVersion:       tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("StartTLSServer hybrid: %v", err)
	}
	t.Cleanup(func() { _ = hybridSrv.Close() })

	classicalSrv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		MinVersion:       tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("StartTLSServer classical: %v", err)
	}
	t.Cleanup(func() { _ = classicalSrv.Close() })

	tls12Srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("StartTLSServer tls12: %v", err)
	}
	t.Cleanup(func() { _ = tls12Srv.Close() })

	tests := []struct {
		name          string
		srv           *testutil.Server
		mode          model.ProbeMode
		wantOutcome   model.Outcome
		wantCodepoint string
		wantFlag      string
	}{
		{
			name:          "hybrid_server_pq_offered",
			srv:           hybridSrv,
			mode:          model.ProbeModePQOffered,
			wantOutcome:   model.OutcomeNegotiatedHybrid,
			wantCodepoint: "0x11EC",
		},
		{
			name:          "hybrid_server_pq_only",
			srv:           hybridSrv,
			mode:          model.ProbeModePQOnly,
			wantOutcome:   model.OutcomeNegotiatedHybrid,
			wantCodepoint: "0x11EC",
		},
		{
			name:          "hybrid_server_classical_only",
			srv:           hybridSrv,
			mode:          model.ProbeModeClassicalOnly,
			wantOutcome:   model.OutcomeNegotiatedClassical,
			wantCodepoint: "0x001D",
		},
		{
			name:          "classical_server_pq_offered",
			srv:           classicalSrv,
			mode:          model.ProbeModePQOffered,
			wantOutcome:   model.OutcomeNegotiatedClassical,
			wantCodepoint: "0x001D",
		},
		{
			name:        "classical_server_pq_only",
			srv:         classicalSrv,
			mode:        model.ProbeModePQOnly,
			wantOutcome: model.OutcomeHandshakeFailed,
		},
		{
			name:          "classical_server_classical_only",
			srv:           classicalSrv,
			mode:          model.ProbeModeClassicalOnly,
			wantOutcome:   model.OutcomeNegotiatedClassical,
			wantCodepoint: "0x001D",
		},
		{
			name:        "tls12_server_pq_offered",
			srv:         tls12Srv,
			mode:        model.ProbeModePQOffered,
			wantOutcome: model.OutcomeHandshakeFailed,
			wantFlag:    model.FlagTLS13NotSupported,
		},
		{
			name:        "tls12_server_pq_only",
			srv:         tls12Srv,
			mode:        model.ProbeModePQOnly,
			wantOutcome: model.OutcomeHandshakeFailed,
			wantFlag:    model.FlagTLS13NotSupported,
		},
		{
			name:        "tls12_server_classical_only",
			srv:         tls12Srv,
			mode:        model.ProbeModeClassicalOnly,
			wantOutcome: model.OutcomeHandshakeFailed,
			wantFlag:    model.FlagTLS13NotSupported,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			target := model.Target{Host: tc.srv.Host(), Port: tc.srv.Port(), SNI: "localhost"}
			obs, err := probe.Run(context.Background(), target, tc.mode)
			if err != nil {
				t.Fatalf("probe.Run: %v", err)
			}
			if obs.Outcome != tc.wantOutcome {
				t.Fatalf("Outcome = %q, want %q (err=%q)", obs.Outcome, tc.wantOutcome, obs.Error)
			}
			if tc.wantCodepoint != "" {
				if obs.NegotiatedGroup == nil {
					t.Fatalf("NegotiatedGroup is nil, want codepoint %q", tc.wantCodepoint)
				}
				if obs.NegotiatedGroup.Codepoint != tc.wantCodepoint {
					t.Errorf("Codepoint = %q, want %q", obs.NegotiatedGroup.Codepoint, tc.wantCodepoint)
				}
			}
			if tc.wantFlag != "" && !slices.Contains(obs.Flags, tc.wantFlag) {
				t.Errorf("Flags = %v, want %q", obs.Flags, tc.wantFlag)
			}
		})
	}
}
