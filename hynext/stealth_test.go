package hynext

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBurstSmearingSplitsInitialBytesOnly(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var cn, sn [NonceSize]byte
	cn[0], sn[0] = 1, 2
	keys := DeriveSessionKeys([]byte("smear-psk"), cn, sn)
	prof := DefaultMimicProfile()

	writer, err := NewAEADFrameConn(c1, prof, keys, false, 5*time.Second)
	if err != nil {
		t.Fatalf("writer: %v", err)
	}
	reader, err := NewAEADFrameConn(c2, prof, keys, true, 5*time.Second)
	if err != nil {
		t.Fatalf("reader: %v", err)
	}

	payload := bytes.Repeat([]byte("A"), 4096)
	go func() {
		var sent, sentPad uint64
		_ = writeStreamDataSmear(writer, 7, payload, true, &sent, &sentPad, nil)
		_ = writer.WriteClose()
	}()

	var got []byte
	frames := 0
	for {
		ft, p, _, err := reader.ReadFrame()
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		if ft == FrameTypeClose {
			break
		}
		_, data, err := decodeStreamFrame(p)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if frames < 5 && len(data) > burstSmearMaxSize {
			t.Fatalf("expected smeared initial chunk <= %d, got %d", burstSmearMaxSize, len(data))
		}
		got = append(got, data...)
		frames++
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round-trip mismatch: got %d want %d", len(got), len(payload))
	}
	if frames < 6 {
		t.Fatalf("expected burst smearing to split 4KB into >= 6 frames, got %d", frames)
	}
}

func TestJitteredKeepaliveAndChurnAndAutoEvade(t *testing.T) {
	seen := make(map[time.Duration]bool)
	for range 12 {
		d := nextKeepaliveInterval(23 * time.Second)
		if d < keepaliveMinInterval || d > keepaliveMaxInterval {
			t.Fatalf("keepalive %v out of [%v, %v]", d, keepaliveMinInterval, keepaliveMaxInterval)
		}
		seen[d] = true
	}
	if len(seen) < 2 {
		t.Fatalf("expected randomized keepalive intervals, got %v", seen)
	}

	// Session churn marks session unhealthy once churnAt passes.
	ms := &MuxClientSession{
		churnAt: time.Now().Add(-1 * time.Second),
	}
	if ms.isHealthy() {
		t.Fatal("expected expired session to be marked unhealthy for churn")
	}

	// Auto-Evade must NOT kill a healthy 5 MB/s QUIC tunnel on a normal 1.2 MB/s site.
	healthy := &MuxClientSession{}
	healthy.ewmaBps.Store(5_000_000)
	healthy.recordThroughput(600_000, 500*time.Millisecond)
	if healthy.unhealthy.Load() {
		t.Fatal("Auto-Evade falsely marked healthy 5 MB/s tunnel unhealthy on 1.2 MB/s transfer")
	}

	// Auto-Evade MUST mark session unhealthy on true TSPU collapse (4 MB/s -> 100 KB/s over 1 MB).
	evade := &MuxClientSession{}
	evade.ewmaBps.Store(4_000_000)
	evade.recordThroughput(1_000_000, 10*time.Second)
	if !evade.unhealthy.Load() {
		t.Fatal("expected Auto-Evade to mark tunnel unhealthy on severe collapse (< 150 KB/s)")
	}
}

func TestSessionChurnRotatesWithoutLivelock(t *testing.T) {
	psk := []byte("churn-livelock-test-psk")
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer srvLn.Close()
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:              psk,
		HandshakeTimeout: 2 * time.Second,
		IOTimeout:        2 * time.Second,
	})
	if err != nil {
		t.Fatalf("new srv: %v", err)
	}
	go func() { _ = srv.Serve(srvLn) }()

	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr:       srvLn.Addr().String(),
		PSK:              psk,
		HandshakeTimeout: 2 * time.Second,
		IOTimeout:        2 * time.Second,
		Mux:              true,
		PoolSize:         1,
	})
	if err != nil {
		t.Fatalf("new cli: %v", err)
	}
	defer cli.Close()

	s1, err := cli.getOrCreateMux()
	if err != nil {
		t.Fatalf("first getOrCreateMux: %v", err)
	}
	// Force churnAt into the past on the live slot.
	cli.muxMu.Lock()
	s1.churnAt = time.Now().Add(-1 * time.Second)
	cli.muxMu.Unlock()

	done := make(chan *MuxClientSession, 1)
	go func() {
		s2, err := cli.getOrCreateMux()
		if err == nil {
			done <- s2
		}
	}()

	select {
	case s2 := <-done:
		if s2 == s1 {
			t.Fatal("expected getOrCreateMux to replace expired churn session")
		}
		if !s2.isHealthy() {
			t.Fatal("expected rotated session to be healthy")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("getOrCreateMux livelocked on expired churnAt session")
	}
}

func TestPortRangeAndReverseDecoy(t *testing.T) {
	pr, err := ParsePortRange("19400-19499")
	if err != nil {
		t.Fatalf("ParsePortRange: %v", err)
	}
	for range 20 {
		picked := pr.PickAddr("198.51.100.10:19443")
		host, portStr, err := net.SplitHostPort(picked)
		if err != nil || host != "198.51.100.10" {
			t.Fatalf("unexpected picked addr: %q (%v)", picked, err)
		}
		port, _ := strconv.Atoi(portStr)
		if port < 19400 || port > 19499 {
			t.Fatalf("picked port %d outside 19400-19499", port)
		}
	}
	if _, err := ParsePortRange("bad"); err == nil {
		t.Fatal("expected error for invalid port range")
	}
	if _, err := ParsePortRange("500-400"); err == nil {
		t.Fatal("expected error for reversed port range")
	}

	// Mock local Caddy decoy HTTP server.
	decoyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen decoy: %v", err)
	}
	defer decoyLn.Close()
	go func() {
		c, err := decoyLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 512)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nREAL_DECOY!"))
	}()

	handler := NewReverseDecoyHandler(decoyLn.Addr().String())
	p1, p2 := net.Pipe()
	defer p1.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler(p2)
	}()

	_, _ = p1.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	resp := make([]byte, 256)
	n, _ := p1.Read(resp)
	if !strings.Contains(string(resp[:n]), "REAL_DECOY!") {
		t.Fatalf("expected reverse decoy body, got %q", string(resp[:n]))
	}
	// Even without closing p1, handler must finish promptly once upstream closes
	// (must NOT hang 10s waiting for decoyTimeout).
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("NewReverseDecoyHandler hung instead of exiting promptly after upstream finished")
	}
}

func TestAbortedStreamDuringSmearKeepsTunnelAlive(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("smear-isolation-psk"), cn, sn)
	prof := DefaultMimicProfile()
	acCli, err := NewAEADFrameConn(c1, prof, keys, false, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	acSrv, err := NewAEADFrameConn(c2, prof, keys, true, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	// Stream A aborts immediately during burst smearing.
	stA := newMuxStream(1)
	stA.burstSmear = true
	stA.abort()

	l1, l2 := net.Pipe()
	defer l1.Close()
	defer l2.Close()
	_, _, err = stA.relay(acCli, l1, time.Second)
	if err == nil {
		t.Fatal("expected aborted stream A to return error")
	}

	// Stream B on the SAME AEADFrameConn must still send/receive cleanly.
	done := make(chan []byte, 1)
	go func() {
		_, p, _, rerr := acSrv.ReadFrame()
		if rerr != nil {
			done <- nil
			return
		}
		_, data, derr := decodeStreamFrame(p)
		if derr != nil {
			done <- nil
			return
		}
		done <- data
	}()
	if err := writeStreamData(acCli, 2, []byte("STILL_ALIVE")); err != nil {
		t.Fatalf("tunnel was killed by aborted stream A: %v", err)
	}
	if got := <-done; string(got) != "STILL_ALIVE" {
		t.Fatalf("expected STILL_ALIVE on stream B, got %q", string(got))
	}
}
