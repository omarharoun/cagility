// SPDX-License-Identifier: Apache-2.0

// Package testutil provides offline TLS servers, certificate generators, and network proxies for testing cagility.
package testutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"time"
)

// CertKeyType identifies the key type generated for a test certificate.
type CertKeyType string

// Supported test certificate key types.
const (
	CertKeyECDSAP256 CertKeyType = "ecdsa-p256"
	CertKeyECDSAP384 CertKeyType = "ecdsa-p384"
	CertKeyRSA2048   CertKeyType = "rsa-2048"
	CertKeyEd25519   CertKeyType = "ed25519"
)

// CertConfig configures an in-process self-signed X.509 certificate.
type CertConfig struct {
	KeyType    CertKeyType
	CommonName string
	DNSNames   []string
	IPAddrs    []net.IP
	NotBefore  time.Time
	NotAfter   time.Time
}

// GeneratedCert holds a self-signed TLS certificate and its algorithm metadata.
type GeneratedCert struct {
	Certificate   tls.Certificate
	Leaf          *x509.Certificate
	KeyType       string
	SigAlg        string
	CertAlgorithm string
}

// GenerateSelfSignedCert creates an in-process self-signed certificate for local tests.
func GenerateSelfSignedCert(cfg CertConfig) (GeneratedCert, error) {
	if cfg.KeyType == "" {
		cfg.KeyType = CertKeyECDSAP256
	}
	if cfg.CommonName == "" {
		cfg.CommonName = "localhost"
	}
	if len(cfg.DNSNames) == 0 && len(cfg.IPAddrs) == 0 {
		cfg.DNSNames = []string{"localhost"}
		cfg.IPAddrs = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}
	now := time.Now().UTC()
	if cfg.NotBefore.IsZero() {
		cfg.NotBefore = now.Add(-1 * time.Hour)
	}
	if cfg.NotAfter.IsZero() {
		cfg.NotAfter = now.Add(24 * time.Hour)
	}

	signer, keyTypeLabel, sigAlgOverride, err := generateKey(cfg.KeyType)
	if err != nil {
		return GeneratedCert{}, err
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return GeneratedCert{}, fmt.Errorf("generate serial number: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: cfg.CommonName,
		},
		NotBefore:             cfg.NotBefore,
		NotAfter:              cfg.NotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              cfg.DNSNames,
		IPAddresses:           cfg.IPAddrs,
		SignatureAlgorithm:    sigAlgOverride,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		return GeneratedCert{}, fmt.Errorf("create self-signed certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return GeneratedCert{}, fmt.Errorf("parse generated certificate: %w", err)
	}

	sigAlgLabel := formatSigAlg(leaf.SignatureAlgorithm)
	return GeneratedCert{
		Certificate: tls.Certificate{
			Certificate: [][]byte{derBytes},
			PrivateKey:  signer,
			Leaf:        leaf,
		},
		Leaf:          leaf,
		KeyType:       keyTypeLabel,
		SigAlg:        sigAlgLabel,
		CertAlgorithm: fmt.Sprintf("%s / %s", keyTypeLabel, sigAlgLabel),
	}, nil
}

func generateKey(keyType CertKeyType) (crypto.Signer, string, x509.SignatureAlgorithm, error) {
	switch keyType {
	case CertKeyECDSAP256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, "", 0, fmt.Errorf("generate ECDSA P-256 key: %w", err)
		}
		return key, "ECDSA-P256", x509.ECDSAWithSHA256, nil
	case CertKeyECDSAP384:
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, "", 0, fmt.Errorf("generate ECDSA P-384 key: %w", err)
		}
		return key, "ECDSA-P384", x509.ECDSAWithSHA384, nil
	case CertKeyRSA2048:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, "", 0, fmt.Errorf("generate RSA-2048 key: %w", err)
		}
		return key, "RSA-2048", x509.SHA256WithRSA, nil
	case CertKeyEd25519:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, "", 0, fmt.Errorf("generate Ed25519 key: %w", err)
		}
		return key, "Ed25519", x509.PureEd25519, nil
	default:
		return nil, "", 0, fmt.Errorf("unsupported test key type %q", keyType)
	}
}

func formatSigAlg(alg x509.SignatureAlgorithm) string {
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
