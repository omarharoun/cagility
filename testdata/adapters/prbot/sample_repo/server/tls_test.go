// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestNewTLSConfigHandshake(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	srvCfg := NewTLSConfig(tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	})
	if len(srvCfg.CurvePreferences) == 0 {
		t.Fatal("expected non-empty CurvePreferences")
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	errCh := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			errCh <- acceptErr
			return
		}
		defer func() { _ = conn.Close() }()
		tlsConn := conn.(*tls.Conn)
		errCh <- tlsConn.Handshake()
	}()

	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	clientConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: "localhost",
		RootCAs:    pool,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	state := clientConn.ConnectionState()
	_ = clientConn.Close()
	if srvErr := <-errCh; srvErr != nil {
		t.Fatalf("server handshake: %v", srvErr)
	}
	if state.CurveID == 0 {
		t.Fatal("expected non-zero CurveID")
	}
}
