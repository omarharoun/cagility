// SPDX-License-Identifier: Apache-2.0

package selftest_test

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"

	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/probe"
	"github.com/omarharoun/cagility/internal/selftest"
)

func TestSelfTestPassesNormally(t *testing.T) {
	t.Parallel()

	if err := selftest.Run(context.Background()); err != nil {
		t.Fatalf("selftest.Run() unexpected error: %v", err)
	}
}

func TestSelfTestFailsClosedOnStubbedCurveID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		hook        func(tls.CurveID) tls.CurveID
		wantErrPart string
	}{
		{
			name:        "AT5_stubbed_zero_CurveID",
			hook:        func(tls.CurveID) tls.CurveID { return 0 },
			wantErrPart: "unknown",
		},
		{
			name:        "classical_CurveID_rejected",
			hook:        func(tls.CurveID) tls.CurveID { return tls.X25519 },
			wantErrPart: "negotiated-classical",
		},
		{
			name:        "different_hybrid_CurveID_rejected",
			hook:        func(tls.CurveID) tls.CurveID { return tls.SecP256r1MLKEM768 },
			wantErrPart: "0x11EC",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := selftest.Run(context.Background(), selftest.WithCurveIDHook(tc.hook))
			if err == nil {
				t.Fatalf("selftest.Run() succeeded for %s, expected fail-closed error", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErrPart) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantErrPart)
			}
		})
	}
}

func TestSelfTestFailsOnProbeError(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("injected probe failure")
	err := selftest.Run(context.Background(), selftest.WithProbeFunc(
		func(context.Context, model.Target, model.ProbeMode, ...probe.Option) (model.Observation, error) {
			return model.Observation{}, sentinel
		},
	))
	if !errors.Is(err, sentinel) {
		t.Errorf("expected wrapped sentinel error, got %v", err)
	}
}
