package hynext

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAEADRoundTripAndTamperRejection(t *testing.T) {
	psk := []byte("aes256gcm-roundtrip-psk-12345678")
	var cn, sn [NonceSize]byte
	_, _ = io.ReadFull(rand.Reader, cn[:])
	_, _ = io.ReadFull(rand.Reader, sn[:])
	keys := DeriveSessionKeys(psk, cn, sn)
	profile := DefaultMimicProfile()

	for _, sz := range []int{1 * 1024, 6 * 1024, 16 * 1024, 32 * 1024, 64 * 1024} {
		payload := make([]byte, sz)
		if _, err := io.ReadFull(rand.Reader, payload); err != nil {
			t.Fatal(err)
		}
		wantSum := sha256.Sum256(payload)

		c1, c2 := net.Pipe()
		clientConn, err := NewAEADFrameConn(c1, profile, keys, false, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		serverConn, err := NewAEADFrameConn(c2, profile, keys, true, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}

		errCh := make(chan error, 1)
		go func() {
			defer func() { _ = clientConn.Close() }()
			if _, err := clientConn.WriteData(payload); err != nil {
				errCh <- err
				return
			}
			errCh <- clientConn.WriteClose()
		}()

		var got []byte
		for {
			ft, data, _, err := serverConn.ReadFrame()
			if err != nil {
				t.Fatalf("sz=%d ReadFrame: %v", sz, err)
			}
			if ft == FrameTypeClose {
				break
			}
			got = append(got, data...)
		}
		_ = serverConn.Close()
		if err := <-errCh; err != nil {
			t.Fatalf("sz=%d write: %v", sz, err)
		}
		if sha256.Sum256(got) != wantSum {
			t.Fatalf("sz=%d sha256 mismatch (got %d bytes)", sz, len(got))
		}
	}

	// Tampering with ciphertext must fail authentication.
	c1, c2 := net.Pipe()
	clientConn, _ := NewAEADFrameConn(c1, profile, keys, false, time.Second)
	serverConn, _ := NewAEADFrameConn(c2, profile, keys, true, time.Second)
	go func() {
		defer c1.Close()
		// Intercept raw bytes by writing via a separate pipe.
		_ = clientConn.WriteControlFrame(FrameTypeData, []byte("secret-payload"))
	}()
	// Read raw wire bytes and flip one byte inside ciphertext.
	var lenBuf [2]byte
	if _, err := io.ReadFull(c2, lenBuf[:]); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, 2+int(binary.BigEndian.Uint16(lenBuf[:])))
	copy(wire[0:2], lenBuf[:])
	if _, err := io.ReadFull(c2, wire[2:]); err != nil {
		t.Fatal(err)
	}
	wire[len(wire)-1] ^= 0x01
	_ = serverConn.Close()

	t1, t2 := net.Pipe()
	tamperedRecv, _ := NewAEADFrameConn(t2, profile, keys, true, time.Second)
	go func() {
		_, _ = t1.Write(wire)
		_ = t1.Close()
	}()
	_, _, _, err := tamperedRecv.ReadFrame()
	_ = t2.Close()
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on tampered ciphertext, got %v", err)
	}

	// Replaying frame seq=0 as seq=1 must fail authentication.
	p1, p2 := net.Pipe()
	sendC, _ := NewAEADFrameConn(p1, profile, keys, false, time.Second)
	go func() {
		defer p1.Close()
		_ = sendC.WriteControlFrame(FrameTypeData, []byte("frame-zero"))
	}()
	var raw0Len [2]byte
	_, _ = io.ReadFull(p2, raw0Len[:])
	frame0 := make([]byte, 2+int(binary.BigEndian.Uint16(raw0Len[:])))
	copy(frame0[0:2], raw0Len[:])
	_, _ = io.ReadFull(p2, frame0[2:])
	_ = p2.Close()

	r1, r2 := net.Pipe()
	recvC, _ := NewAEADFrameConn(r2, profile, keys, true, time.Second)
	go func() {
		_, _ = r1.Write(frame0)
		_, _ = r1.Write(frame0) // replay same ciphertext at seq=1
		_ = r1.Close()
	}()
	if _, _, _, err := recvC.ReadFrame(); err != nil {
		t.Fatalf("first valid frame failed: %v", err)
	}
	if _, _, _, err := recvC.ReadFrame(); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("replayed frame expected ErrAuthFailed, got %v", err)
	}
	_ = r2.Close()
}

func startTCPEchoTarget(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				wg.Wait()
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func startProxyStack(t *testing.T, psk []byte, ioTimeout time.Duration, decoy func(net.Conn)) (socksAddr, proxyAddr string, stop func()) {
	t.Helper()
	profile := DefaultMimicProfile()
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:          psk,
		Profile:      profile,
		IOTimeout:    ioTimeout,
		DecoyHandler: decoy,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyDone := make(chan struct{})
	go func() {
		defer close(proxyDone)
		_ = srv.Serve(proxyLn)
	}()

	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr: proxyLn.Addr().String(),
		PSK:        psk,
		Profile:    profile,
		IOTimeout:  ioTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksDone := make(chan struct{})
	go func() {
		defer close(socksDone)
		_ = cli.Serve(socksLn)
	}()

	return socksLn.Addr().String(), proxyLn.Addr().String(), func() {
		_ = socksLn.Close()
		<-socksDone
		_ = proxyLn.Close()
		<-proxyDone
	}
}

func socks5Dial(t *testing.T, socksAddr, targetHost string, targetPort uint16, useDomain bool) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", socksAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Greeting: SOCKS5, 1 method, NO AUTH.
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(c, methodReply[:]); err != nil {
		t.Fatal(err)
	}
	if methodReply[0] != 0x05 || methodReply[1] != 0x00 {
		t.Fatalf("unexpected SOCKS5 method reply: %v", methodReply)
	}

	req := []byte{0x05, 0x01, 0x00}
	if useDomain {
		req = append(req, 0x03, byte(len(targetHost)))
		req = append(req, targetHost...)
	} else {
		ip4 := net.ParseIP(targetHost).To4()
		req = append(req, 0x01)
		req = append(req, ip4...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], targetPort)
	req = append(req, portBuf[:]...)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}

	var reply [10]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		_ = c.Close()
		t.Fatalf("SOCKS5 CONNECT failed: reply=%v", reply)
	}
	return c
}

func TestSOCKS5EndToEndStreamThroughHyNext(t *testing.T) {
	psk := []byte("socks5-e2e-aes256gcm-psk-1234567")
	targetAddr, stopTarget := startTCPEchoTarget(t)
	defer stopTarget()

	var decoyHits atomic.Int64
	socksAddr, proxyAddr, stopStack := startProxyStack(t, psk, 5*time.Second, func(conn net.Conn) {
		decoyHits.Add(1)
		_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = io.ReadAll(conn)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	})
	defer stopStack()

	host, portStr, _ := net.SplitHostPort(targetAddr)
	port, _ := strconv.Atoi(portStr)

	// Test both IPv4 address and domain name ("localhost") through real SOCKS5 + AES-256-GCM.
	for _, tc := range []struct {
		label     string
		host      string
		useDomain bool
		size      int
	}{
		{"ipv4-6KB", host, false, 6 * 1024},
		{"ipv4-64KB", host, false, 64 * 1024},
		{"domain-16KB", "localhost", true, 16 * 1024},
	} {
		payload := make([]byte, tc.size)
		if _, err := io.ReadFull(rand.Reader, payload); err != nil {
			t.Fatal(err)
		}
		wantSum := sha256.Sum256(payload)

		conn := socks5Dial(t, socksAddr, tc.host, uint16(port), tc.useDomain)
		errCh := make(chan error, 1)
		go func() {
			_, err := conn.Write(payload)
			if tcConn, ok := conn.(*net.TCPConn); ok {
				_ = tcConn.CloseWrite()
			}
			errCh <- err
		}()
		got, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("%s read: %v", tc.label, err)
		}
		if werr := <-errCh; werr != nil {
			t.Fatalf("%s write: %v", tc.label, werr)
		}
		if sha256.Sum256(got) != wantSum {
			t.Fatalf("%s sha256 mismatch (got %d bytes, want %d)", tc.label, len(got), tc.size)
		}
	}

	// Verify unauthenticated HTTP probe to ProxyServer still falls back cleanly to decoy.
	probeResp := sendRawAndCloseWrite(t, proxyAddr, []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	assertDecoyClean(t, "proxy-decoy", probeResp)
	time.Sleep(50 * time.Millisecond)
	if decoyHits.Load() != 1 {
		t.Fatalf("expected 1 decoy hit on ProxyServer, got %d", decoyHits.Load())
	}
}

func TestSOCKS5Adversarial(t *testing.T) {
	psk := []byte("socks5-adv-psk-1234567890")
	socksAddr, _, stopStack := startProxyStack(t, psk, time.Second, nil)
	defer stopStack()

	// 1. Unsupported SOCKS version (SOCKS4).
	c, err := net.DialTimeout("tcp", socksAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{0x04, 0x01, 0x00})
	_ = c.Close()

	// 2. Unsupported command (BIND = 0x02).
	c, err = net.DialTimeout("tcp", socksAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	var mr [2]byte
	if _, err := io.ReadFull(c, mr[:]); err != nil {
		t.Fatalf("method reply read failed: %v", err)
	}
	_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50})
	_ = c.(*net.TCPConn).CloseWrite()
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		t.Fatalf("bind error reply read failed: %v", err)
	}
	_ = c.Close()
	if rep[1] != 0x07 {
		t.Fatalf("expected cmd not supported (0x07), got 0x%02x", rep[1])
	}

	// 3. Invalid port 0.
	c, err = net.DialTimeout("tcp", socksAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(c, mr[:]); err != nil {
		t.Fatalf("method reply read failed: %v", err)
	}
	_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00})
	_ = c.(*net.TCPConn).CloseWrite()
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		t.Fatalf("port 0 error reply read failed: %v", err)
	}
	_ = c.Close()
	if rep[1] == 0x00 {
		t.Fatalf("port 0 should be rejected")
	}

	// 4. Truncated greeting must not hang.
	c, err = net.DialTimeout("tcp", socksAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{0x05})
	_ = c.(*net.TCPConn).CloseWrite()
	buf, _ := io.ReadAll(c)
	_ = c.Close()
	if strings.Contains(string(buf), "hynext") {
		t.Fatalf("leaked protocol name in SOCKS5 error")
	}
}
