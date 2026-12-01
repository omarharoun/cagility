// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// TLSServerConfig configures an in-process TLS test server.
type TLSServerConfig struct {
	CurvePreferences []tls.CurveID
	MinVersion       uint16
	MaxVersion       uint16
	Certificates     []tls.Certificate
	CipherSuites     []uint16
}

// Server is a running local TCP/TLS listener with clean lifecycle shutdown.
type Server struct {
	listener net.Listener
	host     string
	port     int
	cancel   context.CancelFunc

	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	closed    bool
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// StartTLSServer starts an in-process TLS server bound to 127.0.0.1:0.
// If Certificates is empty, a self-signed ECDSA P-256 certificate is generated automatically.
func StartTLSServer(cfg TLSServerConfig) (*Server, error) {
	certs := cfg.Certificates
	if len(certs) == 0 {
		gen, err := GenerateSelfSignedCert(CertConfig{KeyType: CertKeyECDSAP256})
		if err != nil {
			return nil, fmt.Errorf("generate default server cert: %w", err)
		}
		certs = []tls.Certificate{gen.Certificate}
	}

	minVer := cfg.MinVersion
	if minVer == 0 {
		minVer = tls.VersionTLS13
	}

	tlsCfg := &tls.Config{
		MinVersion:       minVer, //nolint:gosec // test server may intentionally test TLS 1.2 rejection
		MaxVersion:       cfg.MaxVersion,
		CurvePreferences: cfg.CurvePreferences,
		Certificates:     certs,
		CipherSuites:     cfg.CipherSuites,
	}

	return startServer(func(ctx context.Context, rawConn net.Conn) {
		tlsConn := tls.Server(rawConn, tlsCfg)
		defer func() {
			_ = tlsConn.Close()
		}()

		hsCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		if err := tlsConn.HandshakeContext(hsCtx); err != nil {
			return
		}

		// Wait for client close_notify (EOF) or server shutdown so the client
		// completes its handshake cleanly without seeing a premature RST.
		_ = tlsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		var buf [1]byte
		_, _ = tlsConn.Read(buf[:])
	})
}

// StartNonTLSServer starts a plain TCP server that optionally writes a non-TLS banner
// (e.g. "220 mock SMTP\r\n") and closes the connection cleanly.
func StartNonTLSServer(banner string) (*Server, error) {
	return startServer(func(_ context.Context, rawConn net.Conn) {
		defer func() {
			_ = rawConn.Close()
		}()
		_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
		if banner != "" {
			_, _ = rawConn.Write([]byte(banner))
		}
	})
}

func startServer(handle func(ctx context.Context, conn net.Conn)) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen on localhost: %w", err)
	}

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("parse listener address: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("parse listener port: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		listener: ln,
		host:     host,
		port:     port,
		cancel:   cancel,
		conns:    make(map[net.Conn]struct{}),
	}

	s.wg.Add(1)
	go s.serve(ctx, handle)

	return s, nil
}

func (s *Server) serve(ctx context.Context, handle func(ctx context.Context, conn net.Conn)) {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}

		if !s.trackConn(conn) {
			_ = conn.Close()
			return
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.untrackConn(c)
			handle(ctx, c)
		}(conn)
	}
}

func (s *Server) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

// Addr returns the host:port address of the listener.
func (s *Server) Addr() string {
	return s.listener.Addr().String()
}

// Host returns the bound IP/host of the listener.
func (s *Server) Host() string {
	return s.host
}

// Port returns the bound TCP port of the listener.
func (s *Server) Port() int {
	return s.port
}

// Close stops accepting new connections, closes active connections, and waits for handlers to exit.
func (s *Server) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.cancel()
		closeErr = s.listener.Close()

		s.mu.Lock()
		s.closed = true
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()

		s.wg.Wait()
	})
	return closeErr
}
