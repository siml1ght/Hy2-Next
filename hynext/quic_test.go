package hynext

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestQUICSOCKS5EndToEndAndDecoy(t *testing.T) {
	psk := []byte("quic-e2e-psk-000111222333444")
	profile := DefaultMimicProfile()

	targetAddr, stopTarget := startTCPEchoTarget(t)
	defer stopTarget()

	qTLSCfg, err := ServerQUICTLSConfig("", "", "example.com")
	if err != nil {
		t.Fatalf("ServerQUICTLSConfig: %v", err)
	}
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:       psk,
		Profile:   profile,
		IOTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	qLn, err := ListenQUIC("127.0.0.1:0", qTLSCfg)
	if err != nil {
		t.Fatalf("ListenQUIC: %v", err)
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.ServeQUIC(qLn)
	}()
	defer func() {
		_ = qLn.Close()
		<-srvDone
	}()

	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr: qLn.Addr().String(),
		PSK:        psk,
		Profile:    profile,
		IOTimeout:  5 * time.Second,
		Mux:        true,
		DialRemote: func(addr string, timeout time.Duration) (net.Conn, error) {
			return DialQUIC(addr, "example.com", true, timeout)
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

	// 1. 10 concurrent SOCKS5 streams over UDP/QUIC mux.
	host, portStr, _ := net.SplitHostPort(targetAddr)
	port, _ := strconv.Atoi(portStr)
	const numStreams = 10
	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)
	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := make([]byte, 32*1024)
			if _, err := io.ReadFull(rand.Reader, payload); err != nil {
				errCh <- err
				return
			}
			want := sha256.Sum256(payload)
			conn := socks5Dial(t, socksLn.Addr().String(), host, uint16(port), false)
			defer conn.Close()
			wErrCh := make(chan error, 1)
			go func() {
				_, werr := conn.Write(payload)
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				wErrCh <- werr
			}()
			got, rerr := io.ReadAll(conn)
			if rerr != nil {
				errCh <- rerr
				return
			}
			if werr := <-wErrCh; werr != nil {
				errCh <- werr
				return
			}
			if sha256.Sum256(got) != want {
				t.Errorf("quic stream %d: sha256 mismatch (got %d)", idx, len(got))
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("quic mux stream error: %v", err)
	}

	// 2. Unauthenticated QUIC stream falls back cleanly to HTTP/3 decoy (no HTTP/1.1 text).
	probe, err := DialQUIC(qLn.Addr().String(), "example.com", true, 2*time.Second)
	if err != nil {
		t.Fatalf("probe DialQUIC: %v", err)
	}
	_, _ = probe.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	resp, _ := io.ReadAll(probe)
	_ = probe.Close()
	if len(resp) < 7 || resp[0] != 0x01 || resp[1] != 0x03 {
		t.Fatalf("quic-decoy: expected HTTP/3 HEADERS frame [0x01, 0x03], got %x", resp)
	}
}

func TestQUICToTCPFailover(t *testing.T) {
	psk := []byte("failover-psk-000111222333")
	profile := DefaultMimicProfile()

	targetAddr, stopTarget := startTCPEchoTarget(t)
	defer stopTarget()

	// Start ONLY TCP/TLS 1.3 server (no QUIC listener on this port).
	sTLSCfg, err := ServerTLSConfig("", "", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:       psk,
		Profile:   profile,
		IOTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, sTLSCfg)
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(tlsLn)
	}()
	defer func() {
		_ = tlsLn.Close()
		<-srvDone
	}()

	var selected string
	var sawFallbackErr bool
	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr:       rawLn.Addr().String(),
		PSK:              psk,
		Profile:          profile,
		HandshakeTimeout: 400 * time.Millisecond,
		IOTimeout:        5 * time.Second,
		Mux:              true,
		DialRemote: func(addr string, timeout time.Duration) (net.Conn, error) {
			return DialWithFailover(
				addr,
				timeout,
				"quic",
				func(a string, to time.Duration) (net.Conn, error) {
					return DialQUIC(a, "example.com", true, to)
				},
				"tcp",
				func(a string, to time.Duration) (net.Conn, error) {
					return DialUTLS13(a, "example.com", true, "chrome", to)
				},
				func(sel string, fbErr error) {
					selected = sel
					sawFallbackErr = fbErr != nil
				},
			)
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

	host, portStr, _ := net.SplitHostPort(targetAddr)
	port, _ := strconv.Atoi(portStr)
	conn := socks5Dial(t, socksLn.Addr().String(), host, uint16(port), false)
	defer conn.Close()
	msg := []byte("failover-to-tcp-works")
	_, _ = conn.Write(msg)
	_ = conn.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read after failover: %v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}
	if selected != "tcp" || !sawFallbackErr {
		t.Fatalf("expected failover to tcp (selected=%q, sawFallbackErr=%v)", selected, sawFallbackErr)
	}
}

func TestQUICObfsAndH3DecoyAndCooldown(t *testing.T) {
	psk := []byte("quic-obfs-psk-000111222333444")
	profile := DefaultMimicProfile()
	qTLSCfg, err := ServerQUICTLSConfig("", "", "example.com")
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:       psk,
		Profile:   profile,
		IOTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	qLn, err := ListenQUICWithObfs("127.0.0.1:0", qTLSCfg, psk)
	if err != nil {
		t.Fatalf("ListenQUICWithObfs: %v", err)
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.ServeQUIC(qLn)
	}()
	defer func() {
		_ = qLn.Close()
		<-srvDone
	}()

	// 1. Unauthenticated obfuscated QUIC stream must get HTTP/3 frames, NEVER HTTP/1.1 text.
	probe, err := DialQUICWithObfs(qLn.Addr().String(), "example.com", true, psk, 2*time.Second)
	if err != nil {
		t.Fatalf("DialQUICWithObfs probe: %v", err)
	}
	_, _ = probe.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	resp, _ := io.ReadAll(probe)
	_ = probe.Close()
	if len(resp) < 7 || resp[0] != 0x01 || resp[1] != 0x03 {
		t.Fatalf("expected HTTP/3 HEADERS frame prefix [0x01, 0x03], got %x", resp)
	}
	for _, bad := range []string{"HTTP/1.1", "401", "407", "502", "hynext"} {
		if len(resp) > 0 && containsASCII(resp, bad) {
			t.Fatalf("H3 decoy leaked %q", bad)
		}
	}

	// 2. FailoverDialer cooldown must skip dead primary on subsequent dials.
	var primaryCalls, fallbackCalls atomic.Int64
	now := time.Unix(1798000000, 0)
	fd := &FailoverDialer{
		PrimaryName:    "quic",
		PrimaryTimeout: 100 * time.Millisecond,
		PrimaryDial: func(addr string, timeout time.Duration) (net.Conn, error) {
			primaryCalls.Add(1)
			return nil, io.EOF
		},
		FallbackName: "tcp",
		FallbackDial: func(addr string, timeout time.Duration) (net.Conn, error) {
			fallbackCalls.Add(1)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
		Cooldown: 60 * time.Second,
		Now:      func() time.Time { return now },
	}
	c1, err := fd.Dial("127.0.0.1:1", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()
	c2, err := fd.Dial("127.0.0.1:1", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.Close()
	if primaryCalls.Load() != 1 || fallbackCalls.Load() != 2 {
		t.Fatalf("expected primary=1 fallback=2 due to cooldown, got primary=%d fallback=%d",
			primaryCalls.Load(), fallbackCalls.Load())
	}

	// 3. Adaptive framing must NOT bloat small interactive writes after 32 KB.
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys(psk, cn, sn)
	p1, p2 := net.Pipe()
	sender, err := NewAEADFrameConn(p1, profile, keys, false, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sender.SetAdaptive(true)
	receiver, err := NewAEADFrameConn(p2, profile, keys, true, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		defer p1.Close()
		_, _ = sender.WriteData(make([]byte, 48*1024))  // triggers bulk > 32 KB
		_, _ = sender.WriteData([]byte("tiny-ssh-key")) // must drop back to mimic bucket!
		_ = sender.WriteClose()
	}()
	lastDataLen := 0
	for {
		ft, payload, bodyLen, err := receiver.ReadFrame()
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		if ft == FrameTypeClose {
			break
		}
		if string(payload) == "tiny-ssh-key" {
			lastDataLen = bodyLen
		}
	}
	_ = receiver.Close()
	if lastDataLen == 0 || lastDataLen > profile.Padding.MaxFrame {
		t.Fatalf("small write after 32 KB was bloated to %d bytes (want <= %d)", lastDataLen, profile.Padding.MaxFrame)
	}
}

func containsASCII(b []byte, sub string) bool {
	return len(sub) > 0 && len(b) >= len(sub) && stringIndex(string(b), sub) >= 0
}

func stringIndex(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
