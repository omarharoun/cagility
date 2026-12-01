// SPDX-License-Identifier: Apache-2.0

// Package probe performs read-only TLS 1.3 handshakes and classifies negotiated key-exchange groups.
package probe

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/omarharoun/cagility/internal/groups"
	"github.com/omarharoun/cagility/internal/model"
)

// DefaultTimeout is applied to a probe when the caller context has no deadline.
const DefaultTimeout = 5 * time.Second

// DialFunc establishes a network connection to the target address.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Option configures a single probe invocation.
type Option func(*options)

type options struct {
	dial             DialFunc
	now              func() time.Time
	probeVersion     string
	registry         *groups.Registry
	curveIDHook      func(tls.CurveID) tls.CurveID
	curvePreferences []tls.CurveID
	idBucket         time.Duration
}

func defaultOptions() options {
	d := &net.Dialer{}
	return options{
		dial:         d.DialContext,
		now:          func() time.Time { return time.Now().UTC() },
		probeVersion: fmt.Sprintf("cagility/dev (%s)", runtime.Version()),
		idBucket:     model.DefaultIDBucket,
	}
}

// WithDialer overrides the network dialer used for TCP connections.
func WithDialer(fn DialFunc) Option {
	return func(o *options) {
		if fn != nil {
			o.dial = fn
		}
	}
}

// WithClock overrides the clock used to timestamp observations.
func WithClock(now func() time.Time) Option {
	return func(o *options) {
		if now != nil {
			o.now = now
		}
	}
}

// WithProbeVersion sets the verifier version string recorded on emitted observations.
func WithProbeVersion(version string) Option {
	return func(o *options) {
		if version != "" {
			o.probeVersion = version
		}
	}
}

// WithRegistry overrides the group registry used to classify negotiated CurveIDs.
func WithRegistry(reg *groups.Registry) Option {
	return func(o *options) {
		if reg != nil {
			o.registry = reg
		}
	}
}

// WithCurveIDHook installs a hook that transforms the CurveID reported by crypto/tls.
// It is intended for testing fail-closed behavior when a stack reports CurveID 0.
func WithCurveIDHook(hook func(tls.CurveID) tls.CurveID) Option {
	return func(o *options) {
		o.curveIDHook = hook
	}
}

// WithIDBucket overrides the time bucket duration used when computing observation IDs.
func WithIDBucket(d time.Duration) Option {
	return func(o *options) {
		if d > 0 {
			o.idBucket = d
		}
	}
}

// WithCurvePreferences overrides the TLS key-exchange groups offered in ClientHello.
// When empty or unset, CurvePreferencesForMode(mode) is used unchanged.
func WithCurvePreferences(curves []tls.CurveID) Option {
	cloned := slices.Clone(curves)
	return func(o *options) {
		if len(cloned) > 0 {
			o.curvePreferences = cloned
		}
	}
}

// CurvePreferencesForMode returns the ordered TLS key-exchange groups offered for a probe mode.
func CurvePreferencesForMode(mode model.ProbeMode) ([]tls.CurveID, error) {
	switch mode {
	case model.ProbeModePQOffered:
		return []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}, nil
	case model.ProbeModePQOnly:
		return []tls.CurveID{tls.X25519MLKEM768}, nil
	case model.ProbeModeClassicalOnly:
		return []tls.CurveID{tls.X25519, tls.CurveP256}, nil
	default:
		return nil, fmt.Errorf("unsupported probe mode %q", mode)
	}
}

// Run performs a single read-only TLS 1.3 handshake against target using the specified probe mode.
// No application data is sent and the connection is closed cleanly after inspecting ConnectionState.
func Run(ctx context.Context, target model.Target, mode model.ProbeMode, opts ...Option) (model.Observation, error) {
	if strings.TrimSpace(target.Host) == "" {
		return model.Observation{}, fmt.Errorf("target host is required")
	}
	if target.Port <= 0 || target.Port > 65535 {
		return model.Observation{}, fmt.Errorf("target port %d out of valid range 1-65535", target.Port)
	}

	curves, err := CurvePreferencesForMode(mode)
	if err != nil {
		return model.Observation{}, err
	}

	cfg := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if len(cfg.curvePreferences) > 0 {
		curves = cfg.curvePreferences
	}

	if cfg.registry == nil {
		reg, err := groups.Default()
		if err != nil {
			return model.Observation{}, fmt.Errorf("load default group registry: %w", err)
		}
		cfg.registry = reg
	}

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultTimeout)
		defer cancel()
	}

	observedAt := cfg.now().UTC()
	obs := model.Observation{
		ID:           model.ComputeObservationID(target, mode, observedAt, cfg.idBucket),
		Target:       target,
		ProbeMode:    mode,
		ObservedAt:   observedAt,
		ProbeVersion: cfg.probeVersion,
	}

	rawConn, err := cfg.dial(ctx, "tcp", target.Address())
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return model.Observation{}, fmt.Errorf("dial %s: %w", target.Address(), err)
		}
		obs.Outcome = model.OutcomeUnreachable
		obs.Error = sanitizeError(err)
		return obs, nil
	}

	tlsCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ServerName:       target.EffectiveSNI(),
		CurvePreferences: curves,
		// Probes inspect key-exchange posture rather than certificate identity;
		// certificate trust validation is out of scope for cagility v0.1.
		InsecureSkipVerify: true, //nolint:gosec // posture probe only; identity verification out of scope in v0.1
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	closed := false
	defer func() {
		if !closed {
			_ = tlsConn.Close()
		}
	}()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return model.Observation{}, fmt.Errorf("tls handshake %s: %w", target.Address(), err)
		}
		classifyHandshakeError(&obs, err)
		return obs, nil
	}

	state := tlsConn.ConnectionState()
	// Close sends a clean TLS close_notify alert without writing any application data.
	_ = tlsConn.Close()
	closed = true

	obs.TLSVersion = formatTLSVersion(state.Version)
	obs.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	if len(state.PeerCertificates) > 0 {
		obs.CertAlgorithm = formatCertAlgorithm(state.PeerCertificates[0])
	}

	curveID := state.CurveID
	if cfg.curveIDHook != nil {
		curveID = cfg.curveIDHook(curveID)
	}

	if curveID == 0 {
		// Fail closed: never guess or round up when the TLS stack reports no group.
		obs.Outcome = model.OutcomeUnknown
		obs.Error = "TLS stack did not report a key-exchange group (CurveID=0)"
		return obs, nil
	}

	grp, known := cfg.registry.Lookup(uint16(curveID))
	obs.NegotiatedGroup = &model.NegotiatedGroup{
		Name:      grp.Name,
		Codepoint: grp.Hex,
	}

	if !known {
		obs.Outcome = model.OutcomeUnknown
		obs.Error = fmt.Sprintf("unrecognized key-exchange group codepoint %s", grp.Hex)
		return obs, nil
	}

	if grp.Hybrid {
		obs.Outcome = model.OutcomeNegotiatedHybrid
	} else {
		obs.Outcome = model.OutcomeNegotiatedClassical
	}
	return obs, nil
}

func classifyHandshakeError(obs *model.Observation, err error) {
	obs.Error = sanitizeError(err)

	var recordErr tls.RecordHeaderError
	if errors.As(err, &recordErr) {
		obs.Outcome = model.OutcomeUnknown
		return
	}

	obs.Outcome = model.OutcomeHandshakeFailed
	if isTLS13NotSupported(err) {
		obs.Flags = append(obs.Flags, model.FlagTLS13NotSupported)
	}
}

func isTLS13NotSupported(err error) bool {
	if err == nil {
		return false
	}
	// TLS protocol_version alert is code 70 (RFC 8446 Section 6.2).
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) && alertErr == 70 {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unsupported protocol version") ||
		strings.Contains(msg, "protocol version not supported") ||
		strings.Contains(msg, "protocol_version")
}

func formatTLSVersion(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "1.3"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS10:
		return "1.0"
	case 0:
		return ""
	default:
		return fmt.Sprintf("0x%04X", version)
	}
}

func formatCertAlgorithm(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	keyType := formatPublicKeyType(cert.PublicKey)
	sigAlg := formatSignatureAlgorithm(cert.SignatureAlgorithm)
	return fmt.Sprintf("%s / %s", keyType, sigAlg)
}

func formatPublicKeyType(pub any) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != nil {
			return fmt.Sprintf("ECDSA-P%d", k.Curve.Params().BitSize)
		}
		return "ECDSA"
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	case *ecdh.PublicKey:
		return fmt.Sprintf("ECDH-%s", k.Curve())
	default:
		return "unknown"
	}
}

func formatSignatureAlgorithm(alg x509.SignatureAlgorithm) string {
	switch alg {
	case x509.ECDSAWithSHA256:
		return "ECDSA-SHA256"
	case x509.ECDSAWithSHA384:
		return "ECDSA-SHA384"
	case x509.ECDSAWithSHA512:
		return "ECDSA-SHA512"
	case x509.SHA256WithRSA:
		return "SHA256-RSA"
	case x509.SHA384WithRSA:
		return "SHA384-RSA"
	case x509.SHA512WithRSA:
		return "SHA512-RSA"
	case x509.SHA256WithRSAPSS:
		return "SHA256-RSAPSS"
	case x509.SHA384WithRSAPSS:
		return "SHA384-RSAPSS"
	case x509.SHA512WithRSAPSS:
		return "SHA512-RSAPSS"
	case x509.PureEd25519:
		return "Ed25519"
	default:
		return alg.String()
	}
}

func sanitizeError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.NewReplacer("\r", " ", "\n", " ").Replace(err.Error())
	msg = strings.TrimSpace(msg)
	const maxLen = 512
	if len(msg) > maxLen {
		return msg[:maxLen-3] + "..."
	}
	return msg
}
