package hynext

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestWave1_TenThousandStreamsNoFDOrGoroutineLeak(t *testing.T) {
	psk := []byte("wave1-10k-streams-psk")
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var b [1]byte
				if _, err := io.ReadFull(conn, b[:]); err == nil {
					_, _ = conn.Write(b[:])
				}
			}(c)
		}
	}()

	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:              psk,
		HandshakeTimeout: 3 * time.Second,
		IOTimeout:        5 * time.Second,
		MaxTargets:       256,
		MaxPendingDials:  256,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(srvLn) }()

	out, err := NewOutbound(SOCKS5ClientConfig{
		ServerAddr:       srvLn.Addr().String(),
		PSK:              psk,
		HandshakeTimeout: 3 * time.Second,
		IOTimeout:        5 * time.Second,
		Mux:              true,
		PoolSize:         2,
		SendHello:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()

	// Warm up pool before taking goroutine baseline.
	ctx := context.Background()
	c0, err := out.DialContext(ctx, "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c0.Write([]byte{0x42})
	var r0 [1]byte
	if _, err := io.ReadFull(c0, r0[:]); err != nil || r0[0] != 0x42 {
		t.Fatalf("warmup failed: %v %x", err, r0)
	}
	_ = c0.Close()
	time.Sleep(50 * time.Millisecond)
	runtime.GC()
	baseG := runtime.NumGoroutine()

	const total = 10000
	const workers = 32
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	var failCount atomic.Int64
	for range total {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			conn, err := out.DialContext(ctx, "tcp", echoLn.Addr().String())
			if err != nil {
				failCount.Add(1)
				return
			}
			_, err = conn.Write([]byte{0x7f})
			if err != nil {
				_ = conn.Close()
				failCount.Add(1)
				return
			}
			var r [1]byte
			if _, err := io.ReadFull(conn, r[:]); err != nil || r[0] != 0x7f {
				failCount.Add(1)
			}
			_ = conn.Close()
		}()
	}
	wg.Wait()
	if f := failCount.Load(); f > 0 {
		t.Fatalf("10k streams had %d failures", f)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.ActiveTargets() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := srv.ActiveTargets(); got != 0 {
		t.Fatalf("expected active_targets=0 after 10k streams, got %d", got)
	}
	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	afterG := runtime.NumGoroutine()
	if afterG > baseG+40 {
		t.Fatalf("goroutine leak after 10k streams: base=%d after=%d", baseG, afterG)
	}
	t.Logf("10k streams OK: active_targets=0 goroutines base=%d after=%d", baseG, afterG)
}

func TestWave1_AbandonedStreamReclaimsServerTargets(t *testing.T) {
	origGrace := defaultHalfCloseGrace
	defaultHalfCloseGrace = 120 * time.Millisecond
	t.Cleanup(func() { defaultHalfCloseGrace = origGrace })

	targetStop := make(chan struct{})
	defer close(targetStop)

	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()

	var dialNum atomic.Int32
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:              []byte("wave1-p0-1-psk"),
		HandshakeTimeout: 2 * time.Second,
		IOTimeout:        10 * time.Minute,
		MaxTargets:       1,
		MaxPendingDials:  2,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			n := dialNum.Add(1)
			a, b := halfClosePipe()
			go func() {
				defer b.Close()
				if n == 1 {
					// Read client's FIN, send 1 byte then keep trickling forever.
					var buf [64]byte
					_, _ = b.Read(buf[:])
					time.Sleep(25 * time.Millisecond)
					if _, err := b.Write([]byte("x")); err != nil {
						return
					}
					ticker := time.NewTicker(40 * time.Millisecond)
					defer ticker.Stop()
					for {
						select {
						case <-targetStop:
							return
						case <-ticker.C:
							if _, err := b.Write([]byte("y")); err != nil {
								return
							}
						}
					}
				} else {
					var buf [4]byte
					if _, err := b.Read(buf[:]); err == nil {
						_, _ = b.Write([]byte("ok"))
					}
				}
			}()
			return a, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(srvLn) }()

	out, err := NewOutbound(SOCKS5ClientConfig{
		ServerAddr:       srvLn.Addr().String(),
		PSK:              []byte("wave1-p0-1-psk"),
		HandshakeTimeout: 2 * time.Second,
		IOTimeout:        10 * time.Minute,
		Mux:              true,
		PoolSize:         1,
		SendHello:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c1, err := out.DialContext(ctx, "tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	cw, ok := c1.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("Outbound.DialContext conn must support CloseWrite")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// Abandon stream completely (client stops reading and closes).
	_ = c1.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.ActiveTargets() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := srv.ActiveTargets(); got != 0 {
		t.Fatalf("expected server to reclaim MaxTargets=1 after client abandoned stream, got %d", got)
	}

	c2, err := out.DialContext(ctx, "tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatalf("second stream rejected after abandoned stream: %v", err)
	}
	defer c2.Close()
	_, _ = c2.Write([]byte("hi"))
	var resp [8]byte
	n, err := c2.Read(resp[:])
	if err != nil || string(resp[:n]) != "ok" {
		t.Fatalf("unexpected second stream reply: %q err=%v", resp[:n], err)
	}
}

func TestWave1_HalfCloseResponseAt45sWith10mTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ioTimeout = 10 * time.Minute
		x, y := framePair(t, ioTimeout)
		local, app := halfClosePipe()
		up, target := halfClosePipe()
		defer app.Close()
		defer target.Close()

		srv, err := NewProxyServer(ProxyServerConfig{
			PSK:       []byte("test"),
			IOTimeout: ioTimeout,
			Dial:      func(string, string, time.Duration) (net.Conn, error) { return up, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		m := newMuxClientSession(x, nil)
		defer m.close()
		go m.Relay(local, "127.0.0.1:80", ioTimeout)
		open := wantFrame(t, y, FrameTypeStreamOpen)
		go srv.ServeMuxSession(y, open)
		checkReply(t, app)

		// Client sends request and calls CloseWrite().
		if _, err := app.Write([]byte("REQ")); err != nil {
			t.Fatal(err)
		}
		if err := app.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		req, err := io.ReadAll(target)
		if err != nil || string(req) != "REQ" {
			t.Fatalf("target got %q err=%v", req, err)
		}

		// Target replies 45s later (inside 60s defaultHalfCloseGrace).
		time.Sleep(45 * time.Second)
		if _, err := target.Write([]byte("LATE_OK")); err != nil {
			t.Fatalf("target write at 45s failed: %v", err)
		}
		resp := make([]byte, 16)
		n, err := app.Read(resp)
		if err != nil || string(resp[:n]) != "LATE_OK" {
			t.Fatalf("expected LATE_OK at 45s, got %q err=%v", resp[:n], err)
		}
		// Now target stays silent; server must release ActiveTargets() after ~60s (NOT 10m).
		time.Sleep(62 * time.Second)
		synctest.Wait()
		if got := srv.ActiveTargets(); got != 0 {
			t.Fatalf("expected active_targets=0 after 60s silence post-half-close, got %d", got)
		}
	})
}

func TestWave1_ActiveOneWayTransferPastHalfCloseGrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ioTimeout = 10 * time.Minute
		x, y := framePair(t, ioTimeout)
		local, app := halfClosePipe()
		up, target := halfClosePipe()
		defer app.Close()
		defer target.Close()

		srv, err := NewProxyServer(ProxyServerConfig{
			PSK:       []byte("test"),
			IOTimeout: ioTimeout,
			Dial:      func(string, string, time.Duration) (net.Conn, error) { return up, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		m := newMuxClientSession(x, nil)
		defer m.close()
		go m.Relay(local, "127.0.0.1:80", ioTimeout)
		open := wantFrame(t, y, FrameTypeStreamOpen)
		go srv.ServeMuxSession(y, open)
		checkReply(t, app)

		if err := app.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		// Target sends every 30s for 3 minutes (3x 60s halfCloseGrace).
		for i := range 6 {
			time.Sleep(30 * time.Second)
			chunk := []byte{byte('A' + i)}
			if _, err := target.Write(chunk); err != nil {
				t.Fatalf("one-way write %d failed: %v", i, err)
			}
			got := make([]byte, 1)
			if _, err := io.ReadFull(app, got); err != nil || got[0] != chunk[0] {
				t.Fatalf("one-way read %d failed: %q err=%v", i, got, err)
			}
		}
		_ = target.Close()
		synctest.Wait()
	})
}

func TestWave1_SingleOwnerFINNoDataAfterFIN(t *testing.T) {
	cSide, sSide := halfClosePipe()
	defer cSide.Close()
	defer sSide.Close()

	var cn, sn [NonceSize]byte
	cKeys := DeriveSessionKeys([]byte("wave1-single-fin"), cn, sn)
	sKeys := *cKeys
	cAC, err := NewAEADFrameConn(cSide, DefaultMimicProfile(), cKeys, false, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sAC, err := NewAEADFrameConn(sSide, DefaultMimicProfile(), &sKeys, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	var dataAfterFIN atomic.Int32
	var finMu sync.Mutex
	finPerStream := make(map[uint32]int)
	doneRead := make(chan struct{})
	go func() {
		defer close(doneRead)
		for {
			ft, p, _, rerr := sAC.ReadFrame()
			if rerr != nil {
				return
			}
			sid, _, derr := decodeStreamFrame(p)
			if derr != nil {
				continue
			}
			switch ft {
			case FrameTypeStreamClose:
				finMu.Lock()
				finPerStream[sid]++
				finMu.Unlock()
			case FrameTypeStreamData:
				finMu.Lock()
				saw := finPerStream[sid] > 0
				finMu.Unlock()
				if saw {
					dataAfterFIN.Add(1)
				}
			}
		}
	}()

	const streams = 20
	for i := range streams {
		app, local := halfClosePipe()
		st := newMuxStream(uint32(i + 1))
		st.burstSmear = true
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _, _ = st.relay(cAC, local, 80*time.Millisecond)
		}()
		_, _ = app.Write(bytes.Repeat([]byte("D"), 1024))
		time.Sleep(85 * time.Millisecond)
		_, _ = app.Write(bytes.Repeat([]byte("E"), 512))
		_ = app.Close()
		<-done
	}
	_ = cAC.Close()
	<-doneRead

	if n := dataAfterFIN.Load(); n > 0 {
		t.Fatalf("observed %d DATA frames after FIN", n)
	}
	finMu.Lock()
	defer finMu.Unlock()
	for i := range streams {
		sid := uint32(i + 1)
		if got := finPerStream[sid]; got != 1 {
			t.Fatalf("stream %d: expected exactly 1 FIN, got %d", sid, got)
		}
	}
}

func TestWave1_StuckLocalWriteBoundedOnClose(t *testing.T) {
	origDrain := defaultCloseWriteDrainTimeout
	origGrace := defaultHalfCloseGrace
	defaultCloseWriteDrainTimeout = 80 * time.Millisecond
	defaultHalfCloseGrace = 120 * time.Millisecond
	t.Cleanup(func() {
		defaultCloseWriteDrainTimeout = origDrain
		defaultHalfCloseGrace = origGrace
	})

	cSide, sSide := halfClosePipe()
	defer cSide.Close()
	defer sSide.Close()
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("wave1-stuck-write"), cn, sn)
	cAC, _ := NewAEADFrameConn(cSide, DefaultMimicProfile(), keys, false, 10*time.Second)
	sAC, _ := NewAEADFrameConn(sSide, DefaultMimicProfile(), keys, true, 10*time.Second)
	go func() {
		for {
			if _, _, _, err := sAC.ReadFrame(); err != nil {
				return
			}
		}
	}()

	// Small buffer that fills immediately because nobody reads app.
	in := newPipeHalf(16)
	out := newPipeHalf(16)
	local := &halfCloseConn{in: in, out: out}
	defer local.Close()

	st := newMuxStream(1)
	// Queue a 64B chunk that will block in local.Write (cap=16).
	st.recvCh <- bytes.Repeat([]byte("W"), 64)
	// Peer already sent FIN right behind the chunk.
	st.finish()

	start := time.Now()
	_, _, _ = st.relay(cAC, local, 10*time.Second)
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("stuck local.Write was not bounded by closeWriteDrain: %v", elapsed)
	}
	t.Logf("stuck local.Write exited in %v", elapsed)
}

func TestWave1_OutboundDialContextSupportsHalfClose(t *testing.T) {
	psk := []byte("wave1-halfclose-conn")
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()
	serverGot := make(chan string, 1)
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:       psk,
		IOTimeout: 5 * time.Second,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			a, b := halfClosePipe()
			go func() {
				defer b.Close()
				// Server sends FIN immediately after greeting, then keeps reading.
				_, _ = b.Write([]byte("HELLO"))
				_ = b.CloseWrite()
				got, _ := io.ReadAll(b)
				serverGot <- string(got)
			}()
			return a, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(srvLn) }()

	out, err := NewOutbound(SOCKS5ClientConfig{
		ServerAddr: srvLn.Addr().String(),
		PSK:        psk,
		IOTimeout:  5 * time.Second,
		Mux:        true,
		PoolSize:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()

	conn, err := out.DialContext(context.Background(), "tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	cw, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		_ = conn.Close()
		t.Fatal("expected Outbound.DialContext conn to implement CloseWrite")
	}
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "HELLO" {
		_ = conn.Close()
		t.Fatalf("client read got %q err=%v", got, err)
	}
	if _, err := conn.Write([]byte("AFTER_PEER_FIN")); err != nil {
		_ = conn.Close()
		t.Fatalf("client Write after peer FIN failed: %v", err)
	}
	_ = cw.CloseWrite()
	_ = conn.Close()

	select {
	case s := <-serverGot:
		if s != "AFTER_PEER_FIN" {
			t.Fatalf("server did not receive post-FIN client data: %q", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server to receive post-FIN data")
	}
}

type partialTimeoutConn struct {
	net.Conn
	mu          sync.Mutex
	buf         bytes.Buffer
	firstWrite  bool
	partialSize int
}

func (c *partialTimeoutConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.firstWrite {
		c.firstWrite = true
		n := c.partialSize
		if n > len(p) {
			n = len(p)
		}
		c.buf.Write(p[:n])
		return n, os.ErrDeadlineExceeded
	}
	return c.buf.Write(p)
}
func (c *partialTimeoutConn) SetWriteDeadline(time.Time) error { return nil }
func (c *partialTimeoutConn) Close() error                     { return nil }

func TestWave1_PartialUDPWriteClosesAssociationNoCorruption(t *testing.T) {
	stub := &partialTimeoutConn{partialSize: 123}
	pctx, cancel := context.WithCancel(context.Background())
	pc := &outboundPacketConn{
		ctx:     pctx,
		cancel:  cancel,
		stream:  stub,
		inRing:  newUDPRingQueue(8),
		rWakeCh: make(chan struct{}),
	}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}

	_, err := pc.WriteTo(bytes.Repeat([]byte("A"), 20000), addr)
	if err == nil {
		t.Fatal("expected error from partial UDP write timeout")
	}
	if !pc.closed.Load() {
		t.Fatal("expected outboundPacketConn to close irreversibly after partial UDP write")
	}
	_, err = pc.WriteTo(bytes.Repeat([]byte("B"), 9000), addr)
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed on subsequent WriteTo, got %v", err)
	}
	stub.mu.Lock()
	written := stub.buf.Len()
	stub.mu.Unlock()
	if written != 123 {
		t.Fatalf("subsequent datagram corrupted stream: wrote %d bytes total, want 123", written)
	}
}

type blockingDatagramConn struct {
	block chan struct{}
	recv  chan struct{}
}

func (b *blockingDatagramConn) SendDatagram([]byte) error {
	<-b.block
	return nil
}

func (b *blockingDatagramConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-b.recv:
		return nil, net.ErrClosed
	}
}

func TestWave1_BlockedSendDatagramDoesNotBlockCloseAndLiveDeadlinesWake(t *testing.T) {
	dc := &blockingDatagramConn{
		block: make(chan struct{}),
		recv:  make(chan struct{}),
	}
	defer close(dc.block)

	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("wave1-dg-block"), cn, sn)
	dgAEAD, err := NewDatagramAEAD(keys, false)
	if err != nil {
		t.Fatal(err)
	}
	dg := newDatagramMux(dc, dgAEAD)
	dgCtx, dgCancel := context.WithCancel(context.Background())
	defer dgCancel()
	go dg.run(dgCtx)

	appConn, relayConn := halfClosePipe()
	defer relayConn.Close()
	pctx, cancel := context.WithCancel(context.Background())
	pc := &outboundPacketConn{
		ctx:      pctx,
		cancel:   cancel,
		stream:   appConn,
		dg:       dg,
		streamID: 1,
		inRing:   newUDPRingQueue(8),
		rWakeCh:  make(chan struct{}),
	}

	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	for range 64 {
		if _, err := pc.WriteTo([]byte("ping"), addr); err != nil {
			t.Fatalf("WriteTo blocked or failed with blocked SendDatagram: %v", err)
		}
	}

	// Verify live SetReadDeadline wakes an already-blocked ReadFrom.
	readErr := make(chan error, 1)
	go func() {
		var buf [64]byte
		_, _, rerr := pc.ReadFrom(buf[:])
		readErr <- rerr
	}()
	time.Sleep(20 * time.Millisecond)
	_ = pc.SetReadDeadline(time.Now())
	select {
	case err := <-readErr:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected os.ErrDeadlineExceeded from live deadline wakeup, got %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("SetReadDeadline(time.Now()) did not wake blocked ReadFrom")
	}

	// Close must return immediately even while SendDatagram is blocked.
	closed := make(chan struct{})
	go func() {
		_ = pc.Close()
		dg.close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Close() hung while SendDatagram was blocked")
	}
}

func TestWave1_BurstSmearRespectsCumulativePaddingBudgetOnWarmedTunnel(t *testing.T) {
	cSide, sSide := halfClosePipe()
	defer cSide.Close()
	defer sSide.Close()

	prof := DefaultMimicProfile()
	prof.Timing.PadOverheadPct = 10
	prof.Timing.BurstGapMinMs = 0
	prof.Timing.BurstGapMaxMs = 1

	var cn, sn [NonceSize]byte
	cKeys := DeriveSessionKeys([]byte("wave1-smear-budget"), cn, sn)
	sKeys := *cKeys
	cAC, err := NewAEADFrameConn(cSide, prof, cKeys, false, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sAC, err := NewAEADFrameConn(sSide, prof, &sKeys, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Warm the tunnel past AdaptiveBulkThresholdBytes so pickWriteSizing would
	// otherwise return 12-15 KB targetBody frames.
	cAC.SetAdaptive(true)
	cAC.writeMu.Lock()
	cAC.sendBytes = AdaptiveBulkThresholdBytes + 1024*1024
	cAC.writeMu.Unlock()

	var totalBodyBytes, totalPayloadBytes, totalPadBytes atomic.Uint64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			ft, payload, bodyLen, rerr := sAC.ReadFrame()
			if rerr != nil {
				return
			}
			if ft == FrameTypeClose {
				return
			}
			if ft == FrameTypeStreamData {
				_, data, _ := decodeStreamFrame(payload)
				padLen := bodyLen - FrameHeaderSize - len(payload)
				if padLen < 0 {
					padLen = 0
				}
				totalBodyBytes.Add(uint64(2 + bodyLen + GCMTagSize))
				totalPayloadBytes.Add(uint64(len(data)))
				totalPadBytes.Add(uint64(padLen))
			}
		}
	}()

	const streamSize = 12 * 1024
	var sent, sentPad uint64
	if err := writeStreamDataSmear(cAC, 1, bytes.Repeat([]byte("S"), streamSize), true, &sent, &sentPad, nil); err != nil {
		t.Fatal(err)
	}
	_ = cAC.WriteClose()
	<-done

	wire := totalBodyBytes.Load()
	payloadGot := totalPayloadBytes.Load()
	pad := totalPadBytes.Load()
	maxAllowedPad := (uint64(streamSize) * 10) / 100
	t.Logf("warmed-tunnel 12 KiB smear: wire=%d payload=%d pad=%d (budget<=%d)",
		wire, payloadGot, pad, maxAllowedPad)
	if payloadGot != streamSize {
		t.Fatalf("payload mismatch: got %d want %d", payloadGot, streamSize)
	}
	if pad > maxAllowedPad {
		t.Fatalf("cumulative padding %d exceeded 10%% budget %d", pad, maxAllowedPad)
	}
}
