// SPDX-License-Identifier: Apache-2.0

// Package server builds the TLS configuration for the sample payments service.
package server

import "crypto/tls"

// NewTLSConfig returns the server TLS configuration.
func NewTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}
