package hynext

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"time"
)

// GenerateSelfSignedCert creates an in-memory ECDSA P-256 certificate suitable
// for TLS 1.3 testing when no domain/CA certificate is supplied.
func GenerateSelfSignedCert(commonName string) (tls.Certificate, error) {
	if commonName == "" {
		commonName = "localhost"
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("hynext: generate ECDSA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("hynext: generate cert serial: %w", err)
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{commonName},
	}
	if ip := net.ParseIP(commonName); ip != nil {
		tmpl.DNSNames = nil
		tmpl.IPAddresses = []net.IP{ip}
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("hynext: create certificate: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// ServerTLSConfig returns a TLS 1.3-only server config.
// If certFile and keyFile are empty, it generates a self-signed certificate.
func ServerTLSConfig(certFile, keyFile, selfSignedCN string) (*tls.Config, error) {
	var cert tls.Certificate
	var err error
	if certFile != "" || keyFile != "" {
		cert, err = tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("hynext: load TLS keypair: %w", err)
		}
	} else {
		cert, err = GenerateSelfSignedCert(selfSignedCN)
		if err != nil {
			return nil, err
		}
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		NextProtos:       []string{"http/1.1"},
	}, nil
}

// ServerTLSConfigWithH2 returns a TLS 1.3-only server config advertising
// both "h2" and "http/1.1" ALPN protocols for parity with Caddy/nginx JA4S.
func ServerTLSConfigWithH2(certFile, keyFile, selfSignedCN string) (*tls.Config, error) {
	cfg, err := ServerTLSConfig(certFile, keyFile, selfSignedCN)
	if err != nil {
		return nil, err
	}
	cfg.NextProtos = []string{"h2", "http/1.1"}
	return cfg, nil
}

var defaultTLSClientSessionCache = tls.NewLRUClientSessionCache(64)

// ClientTLSConfig returns a TLS 1.3-only client config with configurable SNI
// and LRU session resumption cache.
func ClientTLSConfig(serverName string, insecure bool) *tls.Config {
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: insecure,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2", "http/1.1"},
		ClientSessionCache: defaultTLSClientSessionCache,
	}
}

// DialTLS13 establishes a TCP connection and completes a TLS 1.3 handshake within timeout.
func DialTLS13(addr string, tlsCfg *tls.Config, timeout time.Duration) (net.Conn, error) {
	return DialTLS13WithDialerContext(context.Background(), nil, addr, tlsCfg, timeout)
}

// DialTLS13WithDialerContext establishes a TLS 1.3 connection using an optional
// custom TCP dialer (e.g. sing-box's protected N.Dialer on Android).
func DialTLS13WithDialerContext(ctx context.Context, dialTCP func(context.Context, string) (net.Conn, error), addr string, tlsCfg *tls.Config, timeout time.Duration) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		rawConn net.Conn
		err     error
	)
	if dialTCP != nil {
		rawConn, err = dialTCP(dialCtx, addr)
	} else {
		dialer := &net.Dialer{Timeout: timeout}
		rawConn, err = dialer.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	stopCancel := context.AfterFunc(dialCtx, func() { _ = rawConn.Close() })
	defer stopCancel()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	tlsConn := tls.Client(rawConn, tlsCfg.Clone())
	if err := tlsConn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	_ = tlsConn.SetDeadline(time.Time{})
	return tlsConn, nil
}
