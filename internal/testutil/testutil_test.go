// SPDX-License-Identifier: Apache-2.0

package testutil_test

import (
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/omarharoun/cagility/internal/testutil"
)

func TestGenerateSelfSignedCert(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		keyType testutil.CertKeyType
		wantAlg string
	}{
		{
			name:    "ecdsa-p256",
			keyType: testutil.CertKeyECDSAP256,
			wantAlg: "ECDSA-P256 / ECDSA-SHA256",
		},
		{
			name:    "ecdsa-p384",
			keyType: testutil.CertKeyECDSAP384,
			wantAlg: "ECDSA-P384 / ECDSA-SHA384",
		},
		{
			name:    "rsa-2048",
			keyType: testutil.CertKeyRSA2048,
			wantAlg: "RSA-2048 / SHA256-RSA",
		},
		{
			name:    "ed25519",
			keyType: testutil.CertKeyEd25519,
			wantAlg: "Ed25519 / Ed25519",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cert, err := testutil.GenerateSelfSignedCert(testutil.CertConfig{KeyType: tc.keyType})
			if err != nil {
				t.Fatalf("GenerateSelfSignedCert(%s) error: %v", tc.keyType, err)
			}
			if cert.Leaf == nil {
				t.Fatal("expected non-nil Leaf certificate")
			}
			if cert.CertAlgorithm != tc.wantAlg {
				t.Errorf("CertAlgorithm = %q, want %q", cert.CertAlgorithm, tc.wantAlg)
			}
		})
	}
}

func TestStartTLSServerAndSizeDroppingProxy(t *testing.T) {
	t.Parallel()

	srv, err := testutil.StartTLSServer(testutil.TLSServerConfig{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		MinVersion:       tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("StartTLSServer error: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Close()
	})

	proxy, err := testutil.StartSizeDroppingProxy(testutil.SizeDroppingProxyConfig{
		UpstreamAddr:        srv.Addr(),
		MaxFirstRecordBytes: 1000,
	})
	if err != nil {
		t.Fatalf("StartSizeDroppingProxy error: %v", err)
	}
	t.Cleanup(func() {
		_ = proxy.Close()
	})

	// Classical-only ClientHello is well under 1000 bytes and should succeed through the proxy.
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", proxy.Addr(), &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519},
		InsecureSkipVerify: true, //nolint:gosec // local test fixture uses self-signed cert
	})
	if err != nil {
		t.Fatalf("classical dial through proxy failed: %v", err)
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	if state.CurveID != tls.X25519 {
		t.Errorf("CurveID = %v, want X25519", state.CurveID)
	}

	// PQ-offered ClientHello exceeds 1000 bytes and should be dropped by the proxy.
	connPQ, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", proxy.Addr(), &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		InsecureSkipVerify: true, //nolint:gosec // local test fixture uses self-signed cert
	})
	if err == nil {
		_ = connPQ.Close()
		t.Fatal("expected oversized PQ ClientHello to be dropped by proxy, but handshake succeeded")
	}
}

func TestStartNonTLSServer(t *testing.T) {
	t.Parallel()

	srv, err := testutil.StartNonTLSServer("220 mock SMTP\r\n")
	if err != nil {
		t.Fatalf("StartNonTLSServer error: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Close()
	})

	c, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial non-TLS server: %v", err)
	}
	defer func() { _ = c.Close() }()

	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read banner: %v", err)
	}
	if !strings.Contains(string(got), "220 mock SMTP") {
		t.Errorf("banner = %q, want 220 mock SMTP", string(got))
	}
}
