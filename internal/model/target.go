// SPDX-License-Identifier: Apache-2.0

// Package model defines the core data types for cagility observations, targets, and findings.
package model

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Target identifies a TLS endpoint to probe.
type Target struct {
	Host      string            `json:"host"`
	Port      int               `json:"port"`
	SNI       string            `json:"sni,omitempty"`
	Namespace string            `json:"namespace,omitempty"`
	Service   string            `json:"service,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
}

// Address returns the host:port network address for dialing the target.
func (t Target) Address() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

// EffectiveSNI returns the SNI value to send during the TLS handshake.
// If SNI is explicitly configured, it is returned; otherwise Host is used unless it is an IP literal.
func (t Target) EffectiveSNI() string {
	if t.SNI != "" {
		return t.SNI
	}
	if net.ParseIP(t.Host) != nil {
		return ""
	}
	return t.Host
}

// DisplayName returns a human-readable identifier for the target.
func (t Target) DisplayName() string {
	if t.Service != "" && t.Namespace != "" {
		return fmt.Sprintf("%s.%s.svc:%d", t.Service, t.Namespace, t.Port)
	}
	return t.Address()
}

// CanonicalKey returns a deterministic key identifying the target for sorting, caching, and IDs.
func (t Target) CanonicalKey() string {
	parts := []string{
		strings.ToLower(t.Namespace),
		strings.ToLower(t.Service),
		strings.ToLower(t.Host),
		strconv.Itoa(t.Port),
		strings.ToLower(t.SNI),
	}
	return strings.Join(parts, "|")
}
