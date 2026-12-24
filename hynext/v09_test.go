package hynext

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

func TestClientHelloSplitterAndDesyncConn(t *testing.T) {
	s := NewClientHelloSplitter()
	var _ PacketDesync = s

	fakeHello := make([]byte, 128)
	fakeHello[0] = 0x16 // TLS handshake
	fakeHello[1] = 0x03
	fakeHello[2] = 0x01
	chunks, err := s.TransformOutbound(fakeHello)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 3 {
		t.Fatalf("expected 3 split chunks, got %d", len(chunks))
	}
	if !bytes.Equal(bytes.Join(chunks, nil), fakeHello) {
		t.Fatalf("rejoined chunks do not match original ClientHello")
	}

	// Non-TLS payload must pass through untouched.
	plain := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	plainChunks, err := s.TransformOutbound(plain)
	if err != nil || len(plainChunks) != 1 {
		t.Fatalf("expected single chunk for plain HTTP, got %d (err=%v)", len(plainChunks), err)
	}

	// End-to-end TLS 1.3 handshake with ClientHelloSplitter must succeed.
	sTLSCfg, err := ServerTLSConfig("", "", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, sTLSCfg)
	defer tlsLn.Close()
	go func() {
		c, err := tlsLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var buf [64]byte
		_, _ = c.Read(buf[:])
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	}()

	c, err := DialUTLS13WithDesync(rawLn.Addr().String(), "example.com", true, "chrome", s, 3*time.Second)
	if err != nil {
		t.Fatalf("DialUTLS13WithDesync: %v", err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	resp, _ := io.ReadAll(c)
	if !bytes.Contains(resp, []byte("200 OK")) {
		t.Fatalf("unexpected response over desync TLS 1.3: %q", resp)
	}
}

func TestHealthAwarePoolPrefersFastAndRecyclesSlow(t *testing.T) {
	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr: "127.0.0.1:1",
		PSK:        []byte("pool-health-psk"),
		Mux:        true,
		PoolSize:   2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	p1, p2 := net.Pipe()
	q1, q2 := net.Pipe()
	defer p2.Close()
	defer q2.Close()
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("pool-health-psk"), cn, sn)
	acSlow, _ := NewAEADFrameConn(p1, DefaultMimicProfile(), keys, false, time.Second)
	acFast, _ := NewAEADFrameConn(q1, DefaultMimicProfile(), keys, false, time.Second)

	slowSess := newMuxClientSession(acSlow, nil)
	fastSess := newMuxClientSession(acFast, nil)

	// 1 slow transfer must NOT mark a tunnel unhealthy (could be a slow origin server).
	slowSess.recordThroughput(1024*1024, 10*time.Second)
	if slowSess.unhealthy.Load() {
		t.Fatal("single slow transfer should not mark tunnel unhealthy")
	}
	// 2nd consecutive slow bulk transfer MUST mark it unhealthy.
	slowSess.recordThroughput(1024*1024, 10*time.Second)
	if !slowSess.unhealthy.Load() {
		t.Fatal("two consecutive slow transfers should mark tunnel unhealthy")
	}

	fastSess.recordThroughput(4*1024*1024, time.Second) // ~4 MB/s => healthy
	if !fastSess.isHealthy() {
		t.Fatal("expected fast session to remain healthy")
	}

	// Graceful draining: retiring a session with an active stream must NOT close it yet.
	slowSess.mu.Lock()
	slowSess.streams[99] = newMuxStream(99)
	slowSess.mu.Unlock()
	slowSess.retire()
	if slowSess.isClosed() {
		t.Fatal("retire() must not close session while active streams remain")
	}
	if slowSess.isHealthy() {
		t.Fatal("draining session must not be reported as healthy")
	}
	slowSess.mu.Lock()
	delete(slowSess.streams, 99)
	slowSess.mu.Unlock()
	slowSess.retire()
	if !slowSess.isClosed() {
		t.Fatal("retire() must close idle draining session")
	}

	// With both healthy, pool must pick the faster tunnel.
	p3, p4 := net.Pipe()
	defer p4.Close()
	acMed, _ := NewAEADFrameConn(p3, DefaultMimicProfile(), keys, false, time.Second)
	medSess := newMuxClientSession(acMed, nil)
	medSess.ewmaBps.Store(1 * 1024 * 1024)
	fastSess.ewmaBps.Store(5 * 1024 * 1024)
	cli.muxPool = []*MuxClientSession{medSess, fastSess}
	cli.slotDialing = []bool{false, false}

	for i := 0; i < 5; i++ {
		got, err := cli.getOrCreateMux()
		if err != nil {
			t.Fatalf("getOrCreateMux: %v", err)
		}
		if got != fastSess {
			t.Fatalf("iteration %d: expected fast session, got medium session", i)
		}
	}
}

func TestAdaptiveHumanCCSingleBackoffPerEpochAndBurstPacer(t *testing.T) {
	cc := NewAdaptiveHumanCC(0, 0)
	now := monotime.Now()
	ds := congestion.ByteCount(congestion.InitialPacketSize)

	// Send 20 packets in flight.
	for pkt := congestion.PacketNumber(1); pkt <= 20; pkt++ {
		cc.OnPacketSent(now, ds*congestion.ByteCount(pkt), pkt, ds, true)
	}
	cwndBefore := cc.GetCongestionWindow()
	rateBefore := cc.SendRateBps()

	// Report 15 lost packets from the SAME congestion epoch (pkts 1..15).
	// RFC 9002 §7.3.2 guard must apply backoff ONCE (~10%), NOT 0.90^15.
	for pkt := congestion.PacketNumber(1); pkt <= 15; pkt++ {
		cc.OnCongestionEvent(pkt, ds, ds*20)
	}
	cwndAfter := cc.GetCongestionWindow()
	rateAfter := cc.SendRateBps()
	if cwndAfter < congestion.ByteCount(float64(cwndBefore)*0.85) {
		t.Fatalf("cwnd collapsed across same-epoch losses: before=%d after=%d", cwndBefore, cwndAfter)
	}
	if rateAfter < uint64(float64(rateBefore)*0.85) {
		t.Fatalf("rate collapsed across same-epoch losses: before=%d after=%d", rateBefore, rateAfter)
	}

	// Token-bucket pacer must allow a 10-packet burst monotonically, then pause until refill.
	cc2 := NewAdaptiveHumanCC(0, 0)
	t0 := monotime.Now()
	for i := 0; i < pacerMaxBurstPackets; i++ {
		if !cc2.HasPacingBudget(t0) {
			t.Fatalf("expected pacing budget available at burst packet %d", i)
		}
		cc2.OnPacketSent(t0, 0, congestion.PacketNumber(i+1), ds, true)
	}
	if cc2.HasPacingBudget(t0) {
		t.Fatalf("expected pacing budget exhausted after %d-packet burst", pacerMaxBurstPackets)
	}
	if !cc2.HasPacingBudget(t0.Add(20 * time.Millisecond)) {
		t.Fatalf("expected pacing budget refilled after 20ms")
	}
}

func TestHighFixesRegressionSuite(t *testing.T) {
	t.Run("MuxServerReset", testMuxServerReset)
	t.Run("MuxClientReset", testMuxClientReset)
	t.Run("MuxFINThenEOF", testMuxFinishAndDrain)
	t.Run("MuxOneWay", testMuxOneWay)
	t.Run("PartialFrame", testPartialFrame)
	t.Run("PartialWrite", testPartialWrite)
	t.Run("ActiveShutdown", testActiveShutdown)
	t.Run("StreamLimits", testStreamLimits)
	t.Run("PoolLifecycle", testPoolLifecycle)
	t.Run("LateDial", testLateDial)

	// HIGH #1: Queue overflow aborts stream (aborted=true) so no silent truncation occurs.
	st := newMuxStream(1)
	for i := 0; i < streamQueueDepth; i++ {
		if !enqueueStreamData(st, []byte("x")) {
			t.Fatalf("unexpected enqueue failure at %d", i)
		}
	}
	if enqueueStreamData(st, []byte("overflow")) {
		t.Fatal("expected overflow enqueue to fail")
	}
	if !st.aborted.Load() {
		t.Fatal("overflow must set st.aborted=true to prevent clean FIN truncation")
	}

	// HIGH #2: Concurrent Close() during getOrCreateMux() must never panic.
	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr:       "127.0.0.1:1",
		PSK:              []byte("close-race-psk"),
		Mux:              true,
		PoolSize:         3,
		HandshakeTimeout: 200 * time.Millisecond,
		DialRemote: func(addr string, timeout time.Duration) (net.Conn, error) {
			time.Sleep(30 * time.Millisecond)
			return nil, io.EOF
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = cli.getOrCreateMux()
		}()
	}
	time.Sleep(10 * time.Millisecond)
	cli.Close()
	wg.Wait()
	if _, err := cli.getOrCreateMux(); !errors.Is(err, ErrMuxClosed) {
		t.Fatalf("expected ErrMuxClosed after Close(), got %v", err)
	}

	// HIGH #4: AEAD write error poisons connection so sendSeq cannot desync.
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("poison-psk"), cn, sn)
	c1, c2 := net.Pipe()
	_ = c2.Close()
	ac, err := NewAEADFrameConn(c1, DefaultMimicProfile(), keys, false, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ac.WriteData([]byte("first-fail")); err == nil {
		t.Fatal("expected write error on closed pipe")
	}
	if _, err := ac.WriteData([]byte("second-must-fail")); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("expected ErrStreamClosed on poisoned AEAD conn, got %v", err)
	}

	// HIGH #3: Active unidirectional download lasting > 2x IOTimeout must NOT be cut.
	unidirLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer unidirLn.Close()
	const chunks = 6
	const chunkSize = 1024
	go func() {
		c, err := unidirLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		chunk := bytes.Repeat([]byte("A"), chunkSize)
		for i := 0; i < chunks; i++ {
			_, _ = c.Write(chunk)
			time.Sleep(80 * time.Millisecond) // total ~480ms > 2x IOTimeout (200ms)
		}
	}()

	psk := []byte("unidir-timeout-psk")
	socksAddr, _, stopStack := startProxyStack(t, psk, 200*time.Millisecond, nil)
	defer stopStack()
	host, portStr, _ := net.SplitHostPort(unidirLn.Addr().String())
	port, _ := strconv.Atoi(portStr)
	conn := socks5Dial(t, socksAddr, host, uint16(port), false)
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("unidirectional download failed: %v", err)
	}
	if len(got) != chunks*chunkSize {
		t.Fatalf("unidirectional download truncated: got %d, want %d", len(got), chunks*chunkSize)
	}
}
