package hynext

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestTLS13SOCKS5EndToEndAndDecoy(t *testing.T) {
	psk := []byte("tls13-e2e-psk-000111222333")
	profile := DefaultMimicProfile()

	targetAddr, stopTarget := startTCPEchoTarget(t)
	defer stopTarget()

	serverTLSCfg, err := ServerTLSConfig("", "", "example.com")
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}

	var decoyHits atomic.Int64
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:     psk,
		Profile: profile,
		DecoyHandler: func(conn net.Conn) {
			decoyHits.Add(1)
			_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
			var sink [1024]byte
			_, _ = conn.Read(sink[:])
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 28\r\nConnection: close\r\n\r\n<!doctype html><html></html>"))
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, serverTLSCfg)
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(tlsLn)
	}()
	defer func() {
		_ = tlsLn.Close()
		<-srvDone
	}()

	clientTLSCfg := ClientTLSConfig("example.com", true)
	var negotiatedVersion uint16
	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr: rawLn.Addr().String(),
		PSK:        psk,
		Profile:    profile,
		DialRemote: func(addr string, timeout time.Duration) (net.Conn, error) {
			c, err := DialTLS13(addr, clientTLSCfg, timeout)
			if err != nil {
				return nil, err
			}
			negotiatedVersion = c.(*tls.Conn).ConnectionState().Version
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cliDone := make(chan struct{})
	go func() {
		defer close(cliDone)
		_ = cli.Serve(socksLn)
	}()
	defer func() {
		_ = socksLn.Close()
		<-cliDone
	}()

	// 1. Real 64 KB SOCKS5 stream over TLS 1.3 + Zero-Signature Handshake + AES-256-GCM.
	host, portStr, _ := net.SplitHostPort(targetAddr)
	port, _ := strconv.Atoi(portStr)
	payload := make([]byte, 64*1024)
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(payload)

	conn := socks5Dial(t, socksLn.Addr().String(), host, uint16(port), false)
	errCh := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- err
	}()
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("write: %v", werr)
	}
	if sha256.Sum256(got) != wantSum {
		t.Fatalf("sha256 mismatch (got %d bytes)", len(got))
	}
	if negotiatedVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 (0x%04x), got 0x%04x", tls.VersionTLS13, negotiatedVersion)
	}

	// 2. Plain HTTPS GET without PSK must transparently hit decoy over TLS 1.3.
	probeConn, err := DialTLS13(rawLn.Addr().String(), clientTLSCfg, time.Second)
	if err != nil {
		t.Fatalf("probe DialTLS13: %v", err)
	}
	_, _ = probeConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	resp, _ := io.ReadAll(probeConn)
	_ = probeConn.Close()
	assertDecoyClean(t, "tls13-decoy", resp)
	if decoyHits.Load() != 1 {
		t.Fatalf("expected 1 decoy hit over TLS 1.3, got %d", decoyHits.Load())
	}

	// 3. uTLS Chrome fingerprint must also negotiate TLS 1.3 and hit decoy cleanly.
	chromeConn, err := DialUTLS13(rawLn.Addr().String(), "example.com", true, "chrome", 2*time.Second)
	if err != nil {
		t.Fatalf("DialUTLS13 chrome: %v", err)
	}
	_, _ = chromeConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	chromeResp, _ := io.ReadAll(chromeConn)
	_ = chromeConn.Close()
	assertDecoyClean(t, "utls-chrome-decoy", chromeResp)
	if decoyHits.Load() != 2 {
		t.Fatalf("expected 2 decoy hits after uTLS chrome probe, got %d", decoyHits.Load())
	}
}
