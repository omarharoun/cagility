// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// SizeDroppingProxyConfig configures a TCP proxy that inspects the first 5-byte TLS record header
// and closes the connection if the record exceeds MaxFirstRecordBytes.
type SizeDroppingProxyConfig struct {
	UpstreamAddr        string
	MaxFirstRecordBytes int
	DialTimeout         time.Duration
}

// StartSizeDroppingProxy starts a local TCP proxy on 127.0.0.1:0 that enforces MaxFirstRecordBytes
// on the first TLS record sent by the client.
func StartSizeDroppingProxy(cfg SizeDroppingProxyConfig) (*Server, error) {
	if cfg.UpstreamAddr == "" {
		return nil, fmt.Errorf("upstream address is required")
	}
	if cfg.MaxFirstRecordBytes <= 0 {
		return nil, fmt.Errorf("MaxFirstRecordBytes must be positive, got %d", cfg.MaxFirstRecordBytes)
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}

	return startServer(func(ctx context.Context, clientConn net.Conn) {
		defer func() {
			_ = clientConn.Close()
		}()

		_ = clientConn.SetReadDeadline(time.Now().Add(dialTimeout))
		var hdr [5]byte
		if _, err := io.ReadFull(clientConn, hdr[:]); err != nil {
			return
		}
		_ = clientConn.SetReadDeadline(time.Time{})

		payloadLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		totalLen := 5 + payloadLen
		if totalLen > cfg.MaxFirstRecordBytes {
			// Simulate a middlebox that drops oversized ClientHello records immediately.
			return
		}

		dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		var d net.Dialer
		upstreamConn, err := d.DialContext(dialCtx, "tcp", cfg.UpstreamAddr)
		if err != nil {
			return
		}
		defer func() {
			_ = upstreamConn.Close()
		}()

		if _, err := upstreamConn.Write(hdr[:]); err != nil {
			return
		}

		proxyBidirectional(ctx, clientConn, upstreamConn)
	})
}

func proxyBidirectional(ctx context.Context, a, b net.Conn) {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = a.Close()
			_ = b.Close()
		case <-done:
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}

	go copyHalf(b, a)
	go copyHalf(a, b)
	wg.Wait()
	close(done)
}
