package hynext

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

func framePair(t *testing.T, timeout time.Duration) (*AEADFrameConn, *AEADFrameConn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	keys := DeriveSessionKeys([]byte("test"), [NonceSize]byte{1}, [NonceSize]byte{2})
	client, err := NewAEADFrameConn(a, nil, keys, false, timeout)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewAEADFrameConn(b, nil, keys, true, timeout)
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

func wantFrame(t *testing.T, ac *AEADFrameConn, typ byte) []byte {
	t.Helper()
	ft, p, _, err := ac.ReadFrame()
	if err != nil || ft != typ {
		t.Fatalf("expected type %x, got %x: %v", typ, ft, err)
	}
	return p
}

func checkReply(t *testing.T, app net.Conn) {
	t.Helper()
	var reply [10]byte
	if _, err := io.ReadFull(app, reply[:]); err != nil || reply[0] != 5 || reply[1] != 0 {
		t.Fatalf("SOCKS reply %x: %v", reply, err)
	}
}

func tcpListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// A target that never reads must produce a reset at the SOCKS socket, even
// when the sender has already half-closed. No error bytes may follow CONNECT.
func testMuxServerReset(t *testing.T) {
	key := []byte("test")
	up, target := net.Pipe()
	defer target.Close()
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK: key, MaxQueueBytes: 8,
		Dial: func(string, string, time.Duration) (net.Conn, error) { return up, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy, socks := tcpListener(t), tcpListener(t)
	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{PSK: key, ServerAddr: proxy.Addr().String(), Mux: true})
	if err != nil {
		t.Fatal(err)
	}
	serverDone, clientDone := make(chan error, 1), make(chan error, 1)
	go func() { serverDone <- srv.Serve(proxy) }()
	go func() { clientDone <- cli.Serve(socks) }()
	defer func() {
		cli.Close()
		socks.Close()
		proxy.Close()
		<-clientDone
		<-serverDone
		if srv.queue.used.Load() != 0 || len(srv.targets) != 0 {
			t.Error("server retained quota after reset")
		}
	}()
	app := socks5Dial(t, socks.Addr().String(), "127.0.0.1", 80, false)
	defer app.Close()
	app.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := app.Write([]byte("too large for the queue")); err != nil {
		t.Fatal(err)
	}
	app.(*net.TCPConn).CloseWrite()
	if got, err := io.ReadAll(app); len(got) != 0 || err == nil || isTimeoutErr(err) {
		t.Fatalf("expected immediate reset without a second SOCKS response: %x, %v", got, err)
	}
}

func testMuxClientReset(t *testing.T) {
	x, y := framePair(t, 3*time.Second)
	m := newMuxClientSession(x, nil)
	defer m.close()
	local, app := net.Pipe()
	defer app.Close()
	result := make(chan error, 1)
	go func() { result <- m.Relay(local, "127.0.0.1:80", time.Second) }()
	id := wantFrame(t, y, FrameTypeStreamOpen)[:4]
	if err := y.WriteControlFrame(FrameTypeStreamOK, id); err != nil {
		t.Fatal(err)
	}
	checkReply(t, app)
	// Leave the application blocked. One frame may be in Write already.
	go func() {
		for range streamQueueDepth + 2 {
			if writeStreamData(y, 1, []byte{1}) != nil {
				return
			}
		}
	}()
	if p := wantFrame(t, y, FrameTypeStreamReset); !bytes.Equal(id, p) {
		t.Fatalf("reset for wrong stream: %x", p)
	}
	if err := <-result; !errors.Is(err, ErrStreamReset) || m.isClosed() {
		t.Fatalf("expected only the slow stream to fail: %v", err)
	}
}

// This side has no more requests, but its Write still blocks until app reads.
type requestEnded struct{ net.Conn }

func (requestEnded) Read([]byte) (int, error) { return 0, io.EOF }

func testMuxFinishAndDrain(t *testing.T) {
	x, y := framePair(t, 3*time.Second)
	closed := make(chan struct{})
	m := newMuxClientSession(x, func() { close(closed) })
	defer m.close()
	local, app := net.Pipe()
	defer app.Close()
	app.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan error, 1)
	go func() { done <- m.Relay(requestEnded{local}, "127.0.0.1:80", 2*time.Second) }()
	id := wantFrame(t, y, FrameTypeStreamOpen)[:4]
	if err := y.WriteControlFrame(FrameTypeStreamOK, id); err != nil {
		t.Fatal(err)
	}
	checkReply(t, app)
	wantFrame(t, y, FrameTypeStreamClose)
	want := []byte("queued reply")
	for _, b := range want {
		if err := writeStreamData(y, 1, []byte{b}); err != nil {
			t.Fatal(err)
		}
	}
	if err := y.WriteControlFrame(FrameTypeStreamClose, id); err != nil {
		t.Fatal(err)
	}
	y.Close()
	<-closed
	got, err := io.ReadAll(app)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("after FIN and tunnel EOF: %q, %v", got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func testMuxOneWay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const clientTimeout = 10 * time.Second
		const serverTimeout = 30 * time.Second
		x, y := framePair(t, clientTimeout)
		y.timeout = serverTimeout
		local, app := net.Pipe()
		up, target := net.Pipe()
		defer target.Close()
		defer app.Close()
		srv, err := NewProxyServer(ProxyServerConfig{
			PSK: []byte("test"), IOTimeout: serverTimeout,
			Dial: func(string, string, time.Duration) (net.Conn, error) { return up, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		m := newMuxClientSession(x, nil)
		defer m.close()
		go m.Relay(local, "127.0.0.1:80", clientTimeout)
		open := wantFrame(t, y, FrameTypeStreamOpen)
		go srv.ServeMuxSession(y, open)
		checkReply(t, app)
		// Five minutes in each direction on the virtual clock. Include both
		// small writes and bulk transfers spanning the initial framing window.
		for _, flow := range [][2]net.Conn{{app, target}, {target, app}} {
			for i := range 60 {
				size := 1
				if i%2 == 0 {
					size = AdaptiveBulkMaxPayload - streamIDSize
				}
				payload := bytes.Repeat([]byte{byte(i)}, size)
				if _, err := flow[0].Write(payload); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, size)
				if _, err := io.ReadFull(flow[1], got); err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("one-way block %d: %v", i, err)
				}
				time.Sleep(5 * time.Second)
			}
		}
		// Session keepalives must not keep an idle logical stream alive.
		time.Sleep(3 * clientTimeout)
		app.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := app.Write([]byte{1}); err == nil || isTimeoutErr(err) || m.isClosed() {
			t.Fatalf("idle stream or session lifetime: write=%v, closed=%t", err, m.isClosed())
		}
	})
}

func testPartialFrame(t *testing.T) {
	for _, prefix := range []int{1, 2, 7} {
		synctest.Test(t, func(t *testing.T) {
			x, y := framePair(t, time.Second)
			go x.WriteData([]byte("reply"))
			wire := make([]byte, 2048)
			n, err := y.conn.Read(wire)
			if err != nil || n <= prefix {
				t.Fatal(n, err)
			}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			y.conn = b
			go func() {
				a.Write(wire[:prefix])
				time.Sleep(1500 * time.Millisecond)
				a.Write(wire[prefix:n])
			}()
			if got := wantFrame(t, y, FrameTypeData); string(got) != "reply" {
				t.Fatalf("split at %d: %q", prefix, got)
			}
		})
	}
	synctest.Test(t, func(t *testing.T) {
		x, y := framePair(t, time.Second)
		go func() {
			x.conn.Write([]byte{0})
			time.Sleep(1500 * time.Millisecond)
			x.conn.Write([]byte{64})
		}()
		start := time.Now()
		_, _, _, err := y.readActiveFrame()
		if !errors.Is(err, ErrTruncatedFrame) || time.Since(start) != 2*time.Second {
			t.Fatalf("incomplete frame: %v after %s", err, time.Since(start))
		}
	})
}

func testPartialWrite(t *testing.T) {
	x, y := framePair(t, time.Second)
	go func() {
		io.ReadFull(y.conn, make([]byte, 3))
		y.Close()
	}()
	if err := x.WriteControlFrame(FrameTypePad, nil); err == nil {
		t.Fatal("partial write succeeded")
	}
	if err := x.WriteClose(); !errors.Is(err, ErrStreamClosed) || x.sendSeq != 1 {
		t.Fatalf("write after partial frame: %v, seq=%d", err, x.sendSeq)
	}
}

func testActiveShutdown(t *testing.T) {
	key := []byte("test")
	target, stop := startTCPEchoTarget(t)
	defer stop()
	srv, err := NewProxyServer(ProxyServerConfig{PSK: key, IOTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ln := tcpListener(t)
	defer ln.Close()
	cfg, err := ServerQUICTLSConfig("", "", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	qLn, err := ListenQUICWithObfs("127.0.0.1:0", cfg, key)
	if err != nil {
		t.Fatal(err)
	}
	defer qLn.Close()
	addr := qLn.Addr().String()
	done := make(chan error, 1)
	qDone := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	go func() { qDone <- srv.ServeQUIC(qLn) }()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q, err := DialQUICWithObfs(addr, "localhost", true, key, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	for _, conn := range []net.Conn{c, q} {
		keys, err := ClientHandshakeSession(conn, key, time.Second, nil)
		if err != nil {
			t.Fatal(err)
		}
		ac, err := NewAEADFrameConn(conn, nil, keys, false, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := ac.WriteControlFrame(FrameTypeConnect, []byte(target)); err != nil {
			t.Fatal(err)
		}
		wantFrame(t, ac, FrameTypeConnectOK)
		if _, err := ac.WriteData([]byte("active")); err != nil {
			t.Fatal(err)
		}
		if string(wantFrame(t, ac, FrameTypeData)) != "active" {
			t.Fatal("echo mismatch before shutdown")
		}
	}
	if len(srv.targets) != 2 {
		t.Fatal("both transports must have active targets")
	}
	ln.Close()
	qLn.Close()
	deadline := time.After(2 * time.Second)
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("TCP shutdown: %v", err)
		}
	case <-deadline:
		t.Fatal("still waiting for active TCP client")
	}
	select {
	case err := <-qDone:
		if !errors.Is(err, quic.ErrServerClosed) {
			t.Fatalf("QUIC shutdown: %v", err)
		}
	case <-deadline:
		t.Fatal("still waiting for active QUIC client")
	}
	if len(srv.targets) != 0 || len(srv.ingress) != 0 {
		t.Fatal("shutdown left resources allocated")
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("UDP port still in use: %v", err)
	}
	pc.Close()
}

func testStreamLimits(t *testing.T) {
	const count = maxMuxStreamsPerSession
	entered := make(chan struct{}, count+1)
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK: []byte("test"), MaxTargets: count + 1, MaxPendingDials: count + 1,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			entered <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	open := func(id uint32) []byte { return encodeStreamFrame(id, []byte("127.0.0.1:80")) }
	x, y := framePair(t, 3*time.Second)
	done := make(chan struct{})
	go func() { srv.ServeMuxSession(y, open(1)); close(done) }()
	for i := 2; i <= count+1; i++ {
		if err := x.WriteControlFrame(FrameTypeStreamOpen, open(uint32(i))); err != nil {
			t.Fatal(err)
		}
	}
	id, _, err := decodeStreamFrame(wantFrame(t, x, FrameTypeStreamClose))
	if err != nil || id != count+1 {
		t.Fatalf("unexpected rejected stream %d, %v", id, err)
	}
	deadline := time.After(2 * time.Second)
	for range count {
		select {
		case <-entered:
		case <-deadline:
			t.Fatal("dials did not start")
		}
	}
	if !srv.reserveTarget() {
		t.Fatal("session limit consumed another session's quota")
	}
	x2, y2 := framePair(t, time.Second)
	go srv.ServeMuxSession(y2, open(1))
	wantFrame(t, x2, FrameTypeStreamClose)
	srv.releaseTarget()
	x2.Close()
	x.Close()
	<-done
	if len(srv.targets) != 0 || len(srv.dials) != 0 || len(entered) != 0 {
		t.Fatal("leaked quota or accepted excess connection")
	}
}

func TestPendingDialLimitAndReset(t *testing.T) {
	started := make(chan struct{}, 2)
	stopped := make(chan struct{}, 2)
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK: []byte("test"), MaxPendingDials: 1,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			started <- struct{}{}
			<-ctx.Done()
			stopped <- struct{}{}
			return nil, ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	x, y := framePair(t, 3*time.Second)
	done := make(chan struct{})
	open := func(id uint32) []byte { return encodeStreamFrame(id, []byte("127.0.0.1:80")) }
	go func() { srv.ServeMuxSession(y, open(1)); close(done) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("missing dial")
	}
	if err := x.WriteControlFrame(FrameTypeStreamOpen, open(2)); err != nil {
		t.Fatal(err)
	}
	if p := wantFrame(t, x, FrameTypeStreamClose); !bytes.Equal(p, encodeStreamFrame(2, nil)) {
		t.Fatalf("expected rejection of second dial, got %x", p)
	}
	if err := x.WriteControlFrame(FrameTypeStreamReset, encodeStreamFrame(1, nil)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("reset failed to cancel pending dial")
	}
	x.Close()
	<-done
	if len(started) != 0 || len(srv.dials) != 0 || len(srv.targets) != 0 {
		t.Fatal("extra dial or leaked quota")
	}
}

func testPoolLifecycle(t *testing.T) {
	entered := make(chan struct{})
	first := true
	c, err := NewSOCKS5Client(SOCKS5ClientConfig{
		PSK: []byte("test"), ServerAddr: "127.0.0.1:1", Mux: true, PoolSize: 2,
		DialRemoteContext: func(ctx context.Context, _ string) (net.Conn, error) {
			if first {
				first = false
				return nil, io.EOF
			}
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	x, _ := framePair(t, 3*time.Second)
	y, _ := framePair(t, 3*time.Second)
	old, good := newMuxClientSession(x, nil), newMuxClientSession(y, nil)
	old.mu.Lock()
	old.streams[1] = newMuxStream(1)
	old.mu.Unlock()
	old.unhealthy.Store(true)
	c.muxPool = []*MuxClientSession{old, good}
	c.slotDialing = make([]bool, 2)
	if s, err := c.getOrCreateMux(); err != nil || s != good || !old.draining.Load() || old.isClosed() {
		t.Fatalf("failed to select healthy fallback: %v", err)
	}
	c.retryAfter = time.Time{}
	done := make(chan error, 1)
	go func() { _, e := c.getOrCreateMux(); done <- e }()
	<-entered
	c.Close()
	select {
	case err := <-done:
		if !errors.Is(err, ErrMuxClosed) {
			t.Fatalf("canceled dial: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel pending dial")
	}
	if !old.isClosed() || !good.isClosed() {
		t.Fatal("Close left a retired or active session open")
	}
}

func testLateDial(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	client, err := NewSOCKS5Client(SOCKS5ClientConfig{
		PSK: []byte("test"), ServerAddr: "127.0.0.1:1", Mux: true,
		DialRemote: func(string, time.Duration) (net.Conn, error) {
			close(entered)
			<-release
			return a, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := client.getOrCreateMux(); done <- err }()
	<-entered
	client.Close()
	close(release)
	b.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := b.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected close before handshake, got %d bytes: %v", n, err)
	}
	if err := <-done; !errors.Is(err, ErrMuxClosed) {
		t.Fatal(err)
	}
}

type fixedRTT struct{ congestion.RTTStatsProvider }

func (fixedRTT) SmoothedRTT() time.Duration { return 100 * time.Millisecond }

func TestRecoveryAndRateCap(t *testing.T) {
	cc := NewAdaptiveHumanCC(2<<20, 1<<20)
	if cc.SendRateBps() > 1<<20 || NewAdaptiveHumanCC(0, 1024).SendRateBps() > 1024 {
		t.Fatal("configured maximum exceeded")
	}
	cc.SetRTTStatsProvider(fixedRTT{})
	now := monotime.Now()
	cc.OnPacketSent(now, 0, 5, 1200, true)
	cc.MaybeExitSlowStart()
	if !cc.InSlowStart() {
		t.Fatal("left slow start on ordinary RTT update")
	}
	cc.OnCongestionEvent(1, 1200, 1200)
	window := cc.GetCongestionWindow()
	cc.windowStart = time.Now().Add(-time.Second)
	cc.OnPacketAcked(5, 1200, 1200, now)
	if !cc.InRecovery() || cc.GetCongestionWindow() != window {
		t.Fatal("old ACK undid backoff")
	}
	cc.OnPacketSent(now, 0, 6, 1200, true)
	cc.OnPacketAcked(6, 1200, 1200, now)
	if cc.InRecovery() {
		t.Fatal("did not leave recovery")
	}
	cc.OnLoss(1200)
	cc.OnAck(1200, time.Millisecond)
	if cc.InRecovery() {
		t.Fatal("byte-level recovery stuck")
	}
}

func TestReplayCapacityAndSkew(t *testing.T) {
	cache, err := serverReplayCache(nil, time.Minute)
	if err != nil || cache.ttl != 2*time.Minute {
		t.Fatal("incorrect cache duration")
	}
	rc := NewReplayCache(2, time.Minute)
	if _, err := serverReplayCache(rc, time.Minute); err == nil {
		t.Fatal("accepted short TTL")
	}
	start := time.Now()
	a, b, c := [NonceSize]byte{1}, [NonceSize]byte{2}, [NonceSize]byte{3}
	if !rc.CheckAndRecord(a, start) || !rc.CheckAndRecord(b, start.Add(time.Second)) ||
		rc.CheckAndRecord(c, start.Add(time.Minute)) || rc.CheckAndRecord(a, start.Add(time.Minute)) {
		t.Fatal("live nonce evicted while cache full")
	}
	for i := range 20 {
		if !rc.CheckAndRecord(c, start.Add(time.Duration(i+2)*time.Minute+time.Duration(i)*time.Second)) {
			t.Fatal("ring failed to expire an entry")
		}
	}
}

func TestControlAndPartialBulkSizes(t *testing.T) {
	profile, err := LoadMimicProfile("testdata/https_stream.mimic.json")
	if err != nil {
		t.Fatal(err)
	}
	x, y := framePair(t, time.Second)
	x.profile = profile
	x.SetAdaptive(true)
	x.sendBytes = AdaptiveBulkThresholdBytes
	payload := bytes.Repeat([]byte{42}, 8192)
	done := make(chan error, 1)
	go func() {
		if err := x.WriteControlFrame(FrameTypeConnectOK, nil); err != nil {
			done <- err
			return
		}
		_, err := x.WriteData(payload)
		done <- err
	}()
	ft, _, size, err := y.ReadFrame()
	if err != nil || ft != FrameTypeConnectOK || size > 256 {
		t.Fatalf("control frame: type=%x size=%d err=%v", ft, size, err)
	}
	ft, got, size, err := y.ReadFrame()
	if err != nil || ft != FrameTypeData || size > len(payload)+FrameHeaderSize+256 || !bytes.Equal(payload, got) {
		t.Fatalf("partial bulk frame: type=%x size=%d err=%v", ft, size, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTLS13ProfilesRejectTLS12BeforeHandshake(t *testing.T) {
	cfg, err := ServerTLSConfig("", "", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	ln := tls.NewListener(tcpListener(t), cfg)
	defer ln.Close()
	for _, fp := range []string{"chrome", "firefox", "go", ""} {
		done := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err == nil {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(2 * time.Second))
				err = conn.(*tls.Conn).Handshake()
			}
			done <- err
		}()
		conn, err := DialUTLS13(ln.Addr().String(), "localhost", true, fp, 2*time.Second)
		if conn != nil {
			conn.Close()
		}
		select {
		case peerErr := <-done:
			if err == nil || peerErr == nil || isTimeoutErr(err) || isTimeoutErr(peerErr) {
				t.Fatalf("TLS 1.2 with %q: client=%v server=%v", fp, err, peerErr)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("server did not complete for profile %q", fp)
		}
	}
}

func TestQUICStreamCloseInterruptsIO(t *testing.T) {
	cfg, err := ServerQUICTLSConfig("", "", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ListenQUIC("127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := DialQUIC(ln.Addr().String(), "localhost", true, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	qc, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer qc.CloseWithError(0, "")
	client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	st, err := qc.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	server := &quicStreamConn{stream: st, conn: qc}
	if _, err := io.ReadFull(server, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	// Leave the send blocked on the client's receive window. Closing the
	// server-side stream must unblock both halves without closing its owner.
	done := make(chan error, 2)
	go func() { _, err := server.Read(make([]byte, 1)); done <- err }()
	go func() { _, err := server.Write(make([]byte, quicInitStreamRecvWin+65536)); done <- err }()
	if _, err := io.ReadFull(client, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case err := <-done:
			if err == nil || isTimeoutErr(err) {
				t.Fatalf("expected interrupted I/O: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("stream I/O not interrupted")
		}
	}
	if qc.Context().Err() != nil {
		t.Fatal("stream close terminated its connection")
	}
	if _, err := server.Write([]byte{1}); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}
