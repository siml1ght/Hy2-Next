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

func TestMuxConcurrentStreamsSingleHandshake(t *testing.T) {
	psk := []byte("mux-test-psk-000111222333444")
	profile := DefaultMimicProfile()

	targetAddr, stopTarget := startTCPEchoTarget(t)
	defer stopTarget()

	serverTLSCfg, err := ServerTLSConfig("", "", "example.com")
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

	var dialCount atomic.Int64
	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr: rawLn.Addr().String(),
		PSK:        psk,
		Profile:    profile,
		IOTimeout:  5 * time.Second,
		Mux:        true,
		DialRemote: func(addr string, timeout time.Duration) (net.Conn, error) {
			dialCount.Add(1)
			return DialUTLS13(addr, "example.com", true, "chrome", timeout)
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

	const numStreams = 10
	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)
	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sz := 16*1024 + idx*4096
			payload := make([]byte, sz)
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
				t.Errorf("stream %d: sha256 mismatch (got %d, want %d)", idx, len(got), sz)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("mux stream error: %v", err)
	}
	if dialCount.Load() != 1 {
		t.Fatalf("expected exactly 1 TLS handshake for %d mux streams, got %d", numStreams, dialCount.Load())
	}
}

func TestMuxStreamIsolationOnDialFailure(t *testing.T) {
	psk := []byte("mux-iso-psk-000111222333")
	profile := DefaultMimicProfile()

	targetAddr, stopTarget := startTCPEchoTarget(t)
	defer stopTarget()

	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:         psk,
		Profile:     profile,
		IOTimeout:   3 * time.Second,
		DialTimeout: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(proxyLn)
	}()
	defer func() {
		_ = proxyLn.Close()
		<-srvDone
	}()

	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr: proxyLn.Addr().String(),
		PSK:        psk,
		Profile:    profile,
		IOTimeout:  3 * time.Second,
		Mux:        true,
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

	// Open stream 1 to a valid target.
	c1 := socks5Dial(t, socksLn.Addr().String(), host, uint16(port), false)
	defer c1.Close()

	// Attempt stream 2 to a closed port (must fail cleanly without hurting stream 1).
	bad, err := net.DialTimeout("tcp", socksLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = bad.Write([]byte{0x05, 0x01, 0x00})
	var mr [2]byte
	_, _ = io.ReadFull(bad, mr[:])
	_, _ = bad.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x01})
	var rep [10]byte
	_, _ = io.ReadFull(bad, rep[:])
	_ = bad.Close()
	if rep[1] == 0x00 {
		t.Fatalf("closed port unexpectedly connected")
	}

	// Stream 1 must still work cleanly.
	msg := []byte("sibling-stream-alive-check")
	if _, err := c1.Write(msg); err != nil {
		t.Fatalf("stream 1 write: %v", err)
	}
	_ = c1.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(c1)
	if err != nil {
		t.Fatalf("stream 1 read: %v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("stream 1 got %q, want %q", got, msg)
	}
}

func TestAdaptiveFramingSwitchesToBulk(t *testing.T) {
	psk := []byte("adaptive-psk-123456789")
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys(psk, cn, sn)
	profile := DefaultMimicProfile() // max_frame = 1280

	c1, c2 := net.Pipe()
	sender, err := NewAEADFrameConn(c1, profile, keys, false, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sender.SetAdaptive(true)
	receiver, err := NewAEADFrameConn(c2, profile, keys, true, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	data := make([]byte, 96*1024)
	go func() {
		defer c1.Close()
		_, _ = sender.WriteData(data)
		_ = sender.WriteClose()
	}()

	var sawSmall, sawBulk bool
	for {
		ft, _, bodyLen, err := receiver.ReadFrame()
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		if ft == FrameTypeClose {
			break
		}
		if bodyLen <= profile.Padding.MaxFrame {
			sawSmall = true
		}
		if bodyLen == AdaptiveBulkFrameSize {
			sawBulk = true
		}
	}
	_ = receiver.Close()

	if !sawSmall {
		t.Fatalf("expected initial frames <= %d bytes", profile.Padding.MaxFrame)
	}
	if !sawBulk {
		t.Fatalf("expected adaptive bulk frames of %d bytes after 32 KB", AdaptiveBulkFrameSize)
	}
}
