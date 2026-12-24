package hynext

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// DialUTLS13 establishes a TCP connection and performs a TLS 1.3 handshake
// using a browser uTLS ClientHello fingerprint ("chrome", "firefox", "go").
func DialUTLS13(addr, serverName string, insecure bool, fingerprint string, timeout time.Duration) (net.Conn, error) {
	return DialUTLS13WithDesync(addr, serverName, insecure, fingerprint, nil, timeout)
}

// DialUTLS13WithDesync is DialUTLS13 with an optional first-packet PacketDesync
// wrapper (e.g. NewClientHelloSplitter) applied only to the initial ClientHello.
func DialUTLS13WithDesync(addr, serverName string, insecure bool, fingerprint string, desync PacketDesync, timeout time.Duration) (net.Conn, error) {
	return DialUTLS13WithDesyncContext(context.Background(), addr, serverName, insecure, fingerprint, desync, timeout)
}

// DialUTLS13WithDesyncContext is DialUTLS13WithDesync honoring parent context cancellation.
func DialUTLS13WithDesyncContext(ctx context.Context, addr, serverName string, insecure bool, fingerprint string, desync PacketDesync, timeout time.Duration) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	fp := strings.ToLower(strings.TrimSpace(fingerprint))
	if fp == "" || fp == "go" {
		if desync != nil {
			return nil, fmt.Errorf("hynext: PacketDesync is unsupported with the Go TLS profile")
		}
		return DialTLS13(addr, ClientTLSConfig(serverName, insecure), timeout)
	}

	var helloID utls.ClientHelloID
	switch fp {
	case "chrome":
		helloID = utls.HelloChrome_Auto
	case "firefox":
		helloID = utls.HelloFirefox_Auto
	default:
		return nil, fmt.Errorf("hynext: unsupported tls fingerprint %q (use chrome, firefox, or go)", fingerprint)
	}

	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	stopCancel := context.AfterFunc(dialCtx, func() { _ = rawConn.Close() })
	defer stopCancel()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))

	tlsTarget := rawConn
	if desync != nil {
		delay := defaultDesyncDelay
		if splitter, ok := desync.(*ClientHelloSplitter); ok && splitter.ChunkDelay >= 0 {
			delay = splitter.ChunkDelay
		}
		tlsTarget = WrapDesyncConn(rawConn, desync, delay)
	}

	uCfg := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: insecure,
		MinVersion:         utls.VersionTLS13,
	}
	uConn := utls.UClient(tlsTarget, uCfg, helloID)
	// Presets can override MinVersion while building the ClientHello.
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("hynext: build uTLS state: %w", err)
	}
	uCfg.MinVersion = utls.VersionTLS13
	for _, ext := range uConn.Extensions {
		switch e := ext.(type) {
		case *utls.ALPNExtension:
			e.AlpnProtocols = []string{"http/1.1"}
		case *utls.SupportedVersionsExtension:
			e.Versions = []uint16{utls.VersionTLS13}
		}
	}
	if err := uConn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	if uConn.ConnectionState().Version != utls.VersionTLS13 {
		_ = uConn.Close()
		return nil, fmt.Errorf("hynext: server negotiated TLS 0x%04x, require TLS 1.3", uConn.ConnectionState().Version)
	}
	_ = uConn.SetDeadline(time.Time{})
	return uConn, nil
}
