package hynext

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

var defaultUTLSClientSessionCache = utls.NewLRUClientSessionCache(64)

// ResolveAutoFingerprint picks a browser ClientHello profile that aligns with
// the host OS TCP stack (JA4 <-> JA4T coherence) rather than blindly sending a
// mismatched fingerprint across platforms.
func ResolveAutoFingerprint(goos string) string {
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "linux":
		return "firefox"
	default:
		// Windows, macOS, and Android predominantly present Chromium JA4 signatures.
		return "chrome"
	}
}

// SelectClientHelloID maps a fingerprint name ("auto", "chrome", "firefox")
// to a uTLS ClientHelloID and its resolved canonical name.
func SelectClientHelloID(fingerprint string) (utls.ClientHelloID, string, error) {
	fp := strings.ToLower(strings.TrimSpace(fingerprint))
	if fp == "auto" {
		fp = ResolveAutoFingerprint(runtime.GOOS)
	}
	switch fp {
	case "chrome":
		return utls.HelloChrome_Auto, "chrome", nil
	case "firefox":
		return utls.HelloFirefox_Auto, "firefox", nil
	default:
		return utls.ClientHelloID{}, "", fmt.Errorf("hynext: unsupported tls fingerprint %q (use auto, chrome, or firefox)", fingerprint)
	}
}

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
	return DialUTLS13WithDialerContext(ctx, nil, addr, serverName, insecure, fingerprint, desync, timeout)
}

// DialUTLS13WithDialerContext is DialUTLS13WithDesyncContext using an optional
// custom TCP dialer (e.g. sing-box's protected N.Dialer on Android).
func DialUTLS13WithDialerContext(ctx context.Context, dialTCP func(context.Context, string) (net.Conn, error), addr, serverName string, insecure bool, fingerprint string, desync PacketDesync, timeout time.Duration) (net.Conn, error) {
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
		return DialTLS13WithDialerContext(ctx, dialTCP, addr, ClientTLSConfig(serverName, insecure), timeout)
	}

	helloID, _, err := SelectClientHelloID(fp)
	if err != nil {
		return nil, err
	}

	conn, err := dialUTLSOnce(dialCtx, dialTCP, addr, serverName, insecure, helloID, desync, timeout, true)
	if err != nil && dialCtx.Err() == nil && strings.Contains(err.Error(), "HelloRetryRequest") && strings.Contains(err.Error(), "PSK") {
		// Upstream uTLS cannot reprocess a cached PSK ticket after HelloRetryRequest;
		// retry once without the session cache inside the original dial budget.
		return dialUTLSOnce(dialCtx, dialTCP, addr, serverName, insecure, helloID, desync, timeout, false)
	}
	return conn, err
}

func dialUTLSOnce(dialCtx context.Context, dialTCP func(context.Context, string) (net.Conn, error), addr, serverName string, insecure bool, helloID utls.ClientHelloID, desync PacketDesync, timeout time.Duration, useCache bool) (net.Conn, error) {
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
	if dl, ok := dialCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(timeout))
	}

	tlsTarget := rawConn
	if desync != nil {
		delay := defaultDesyncDelay
		if splitter, ok := desync.(*ClientHelloSplitter); ok && splitter.ChunkDelay >= 0 {
			delay = splitter.ChunkDelay
		}
		tlsTarget = WrapDesyncConn(rawConn, desync, delay)
	}

	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("hynext: load uTLS spec: %w", err)
	}
	hasPSKExt := false
	for _, ext := range spec.Extensions {
		if _, ok := ext.(utls.PreSharedKeyExtension); ok {
			hasPSKExt = true
			break
		}
	}
	if !hasPSKExt {
		// RFC 8446 §4.2.11: pre_shared_key must be the final ClientHello extension.
		// OmitEmptyPsk keeps the first handshake byte-identical when no ticket is cached.
		spec.Extensions = append(spec.Extensions, &utls.UtlsPreSharedKeyExtension{OmitEmptyPsk: true})
	}

	var cache utls.ClientSessionCache
	if useCache {
		cache = defaultUTLSClientSessionCache
	}
	uCfg := &utls.Config{
		ServerName:                         serverName,
		InsecureSkipVerify:                 insecure,
		MinVersion:                         utls.VersionTLS13,
		ClientSessionCache:                 cache,
		SessionTicketsDisabled:             !useCache,
		OmitEmptyPsk:                       true,
		PreferSkipResumptionOnNilExtension: true,
	}
	uConn := utls.UClient(tlsTarget, uCfg, utls.HelloCustom)
	if err := uConn.ApplyPreset(&spec); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("hynext: apply uTLS spec: %w", err)
	}
	// Presets can override MinVersion while building the ClientHello.
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("hynext: build uTLS state: %w", err)
	}
	uCfg.MinVersion = utls.VersionTLS13
	// Preserve the browser's genuine SupportedVersionsExtension (including GREASE
	// and TLS 1.2 offer) and ALPNExtension (["h2", "http/1.1"]) so JA4 matches
	// real Chrome/Firefox; TLS 1.3 is strictly enforced after the handshake
	// completes below, and ALPN negotiates "http/1.1" against ServerTLSConfig.
	if err := uConn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	if uConn.ConnectionState().Version != utls.VersionTLS13 {
		_ = uConn.Close()
		return nil, fmt.Errorf("hynext: server negotiated TLS 0x%04x, require TLS 1.3", uConn.ConnectionState().Version)
	}
	// Reset Renegotiation after TLS 1.3 handshake (RFC 8446 has no renegotiation)
	// so ExportKeyingMaterial remains available across uTLS forks (e.g. metacubex/utls).
	uCfg.Renegotiation = utls.RenegotiateNever
	_ = uConn.SetDeadline(time.Time{})
	return uConn, nil
}
