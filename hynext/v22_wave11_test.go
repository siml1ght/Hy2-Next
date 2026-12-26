package hynext

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// 1. Concurrent partial UDP write must close association BEFORE releasing writeMu
// so no concurrent WriteTo can append onto a partially written frame.
func TestWave11_ConcurrentPartialUDPWrite(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	for iter := range 200 {
		stub := &partialTimeoutConn{partialSize: 123}
		pctx, cancel := context.WithCancel(context.Background())
		pc := &outboundPacketConn{
			ctx:     pctx,
			cancel:  cancel,
			stream:  stub,
			inRing:  newUDPRingQueue(8),
			rWakeCh: make(chan struct{}),
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make([]error, 2)
		wg.Add(2)
		for i := range 2 {
			go func(idx int) {
				defer wg.Done()
				<-start
				payload := bytes.Repeat([]byte{byte('A' + idx)}, 200)
				_, errs[idx] = pc.WriteTo(payload, addr)
			}(i)
		}
		close(start)
		wg.Wait()

		stub.mu.Lock()
		written := stub.buf.Len()
		stub.mu.Unlock()
		if written != 123 {
			t.Fatalf("iter %d: concurrent WriteTo appended onto corrupted stream: wrote %d bytes, want 123 (errs=%v)", iter, written, errs)
		}
		if !pc.closed.Load() {
			t.Fatalf("iter %d: expected association closed after partial write", iter)
		}
	}
}

// 2. Half-close grace starts when sender exits (CloseWrite), NOT from pre-FIN idle.
func TestWave11_HalfCloseAfterLongIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ioTimeout = 10 * time.Minute
		x, y := framePair(t, ioTimeout)
		local, app := halfClosePipe()
		up, target := halfClosePipe()
		defer app.Close()
		defer target.Close()

		srv, err := NewProxyServer(ProxyServerConfig{
			PSK:       []byte("wave11-long-idle"),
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

		// Idle for 70s (> 60s halfCloseGrace) BEFORE calling CloseWrite().
		time.Sleep(70 * time.Second)
		if err := app.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		// Target responds 10s after CloseWrite() — must NOT have been RST at 0s!
		time.Sleep(10 * time.Second)
		if _, err := target.Write([]byte("DELAYED_REPLY")); err != nil {
			t.Fatalf("target write 10s after CloseWrite failed: %v", err)
		}
		buf := make([]byte, 32)
		n, err := app.Read(buf)
		if err != nil || string(buf[:n]) != "DELAYED_REPLY" {
			t.Fatalf("expected DELAYED_REPLY, got %q err=%v", buf[:n], err)
		}
		_ = target.Close()
		synctest.Wait()
	})
}

// 3. Peer FIN racing with sender SetReadDeadline must never restore full IOTimeout.
type delayingReadDeadlineConn struct {
	net.Conn
	hookOnce sync.Once
	onFirst  func()
}

func (c *delayingReadDeadlineConn) SetReadDeadline(t time.Time) error {
	c.hookOnce.Do(func() {
		if c.onFirst != nil {
			c.onFirst()
		}
	})
	return c.Conn.SetReadDeadline(t)
}

func (c *delayingReadDeadlineConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func TestWave11_PeerFINConcurrentReadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ioTimeout = 10 * time.Minute
		x, y := framePair(t, ioTimeout)
		localA, localB := halfClosePipe()
		defer localB.Close()

		st := newMuxStream(1)
		wrapped := &delayingReadDeadlineConn{
			Conn: localA,
			onFirst: func() {
				// Simulate peer FIN arriving concurrently as sender arms its first deadline.
				go st.onPeerFIN()
			},
		}

		// Drain tunnel writes so sender never blocks on framePipe.
		gotFIN := make(chan struct{}, 1)
		go func() {
			for {
				ft, _, _, err := y.ReadFrame()
				if err != nil {
					return
				}
				if ft == FrameTypeStreamClose {
					select {
					case gotFIN <- struct{}{}:
					default:
					}
				}
			}
		}()

		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			_, _, _ = st.relay(x, wrapped, ioTimeout)
		}()

		select {
		case <-gotFIN:
			if elapsed := time.Since(start); elapsed > 90*time.Second {
				t.Fatalf("peer FIN concurrent read deadline waited %v (want ~60s, not 10m)", elapsed)
			}
		case <-time.After(2 * time.Minute):
			t.Fatal("sender did not send FIN within 2m after concurrent peer FIN")
		}
		<-done
		_ = x.Close()
		_ = y.Close()
		synctest.Wait()
	})
}

// 4. Peer FIN arriving while local.Write is already blocked must shorten WriteDeadline.
func TestWave11_PeerFINDuringBlockedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ioTimeout = 10 * time.Minute
		x, y := framePair(t, ioTimeout)
		go func() {
			for {
				if _, _, _, err := y.ReadFrame(); err != nil {
					return
				}
			}
		}()

		in := newPipeHalf(16)
		out := newPipeHalf(16)
		local := &halfCloseConn{in: in, out: out}
		defer local.Close()

		st := newMuxStream(1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _, _ = st.relay(x, local, ioTimeout)
		}()

		// Enqueue more than pipe capacity (16) so drain blocks in local.Write.
		st.recvCh <- bytes.Repeat([]byte("W"), 64)
		synctest.Wait()
		finAt := time.Now()
		// Now deliver peer FIN while local.Write is blocked!
		st.onPeerFIN()

		select {
		case <-done:
			elapsed := time.Since(finAt)
			if elapsed > 2*defaultCloseWriteDrainTimeout {
				t.Fatalf("blocked Write after peer FIN took %v (want <= %v)", elapsed, defaultCloseWriteDrainTimeout)
			}
		case <-time.After(time.Minute):
			t.Fatal("blocked Write stayed stuck after peer FIN")
		}
		_ = x.Close()
		_ = y.Close()
		synctest.Wait()
	})
}

// 5. Rejected StreamOpen must send ONLY one control frame (StreamClose), no extra RST.
func TestWave11_RejectedOpenSingleControlFrame(t *testing.T) {
	x, y := framePair(t, 2*time.Second)
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:        []byte("wave11-reject-psk"),
		IOTimeout:  2 * time.Second,
		MaxTargets: 1,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		_ = x.WriteControlFrame(FrameTypeStreamOpen, encodeStreamFrame(42, []byte("127.0.0.1:80")))
	}()
	open := wantFrame(t, y, FrameTypeStreamOpen)
	go srv.ServeMuxSession(y, open)

	// Read first frame — must be FrameTypeStreamClose.
	ft, _, _, err := x.readFrameWithTimeout(2 * time.Second)
	if err != nil || ft != FrameTypeStreamClose {
		t.Fatalf("expected FrameTypeStreamClose on rejected open, got ft=0x%02x err=%v", ft, err)
	}
	// Ensure no extra FrameTypeStreamReset follows.
	ft2, _, _, err2 := x.readFrameWithTimeout(100 * time.Millisecond)
	if err2 == nil {
		t.Fatalf("unexpected second control frame 0x%02x after rejected StreamOpen", ft2)
	}
	if got := srv.ActiveTargets(); got != 0 {
		t.Fatalf("expected active_targets=0 after rejected open, got %d", got)
	}
	_ = x.Close()
	_ = y.Close()
}

// 6. Expired write deadline must reject QUIC DATAGRAM send without queuing.
func TestWave11_ExpiredDatagramWriteDeadline(t *testing.T) {
	dc := &blockingDatagramConn{block: make(chan struct{}), recv: make(chan struct{})}
	defer close(dc.block)
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("wave11-exp-dl"), cn, sn)
	dgAEAD, _ := NewDatagramAEAD(keys, false)
	dg := newDatagramMux(dc, dgAEAD)
	defer dg.close()

	app, relay := halfClosePipe()
	defer app.Close()
	defer relay.Close()
	pctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pc := &outboundPacketConn{
		ctx:      pctx,
		cancel:   cancel,
		stream:   app,
		dg:       dg,
		streamID: 1,
		inRing:   newUDPRingQueue(8),
		rWakeCh:  make(chan struct{}),
	}
	_ = pc.SetWriteDeadline(time.Now().Add(-time.Second))
	_, err := pc.WriteTo([]byte("late"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353})
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
	}
	dg.sendRing.mu.Lock()
	queued := dg.sendRing.hiCount + dg.sendRing.loCount
	dg.sendRing.mu.Unlock()
	if queued != 0 {
		t.Fatalf("expired deadline must not enqueue datagram, got queued=%d", queued)
	}
}

// 7. WriteTo after association context cancellation must fail and not enqueue.
func TestWave11_WriteAfterAssociationCanceled(t *testing.T) {
	dc := &blockingDatagramConn{block: make(chan struct{}), recv: make(chan struct{})}
	defer close(dc.block)
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("wave11-canceled"), cn, sn)
	dgAEAD, _ := NewDatagramAEAD(keys, false)
	dg := newDatagramMux(dc, dgAEAD)
	defer dg.close()

	app, relay := halfClosePipe()
	defer app.Close()
	defer relay.Close()
	pctx, cancel := context.WithCancel(context.Background())
	pc := &outboundPacketConn{
		ctx:      pctx,
		cancel:   cancel,
		stream:   app,
		dg:       dg,
		streamID: 1,
		inRing:   newUDPRingQueue(8),
		rWakeCh:  make(chan struct{}),
	}
	cancel()
	_, err := pc.WriteTo([]byte("gone"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353})
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after cancel, got %v", err)
	}
	dg.sendRing.mu.Lock()
	queued := dg.sendRing.hiCount + dg.sendRing.loCount
	dg.sendRing.mu.Unlock()
	if queued != 0 {
		t.Fatalf("canceled association must not enqueue datagram, got queued=%d", queued)
	}
}

// 8. Concurrent SetWriteDeadline(time.Now()) must wake an active WriteTo.
func TestWave11_ConcurrentWriteDeadlineUpdate(t *testing.T) {
	app, relay := halfClosePipe()
	defer relay.Close()
	pctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pc := &outboundPacketConn{
		ctx:     pctx,
		cancel:  cancel,
		stream:  app,
		inRing:  newUDPRingQueue(8),
		rWakeCh: make(chan struct{}),
	}
	defer pc.Close()

	// Fill app's outbound buffer so the next WriteTo blocks.
	if _, err := app.Write(bytes.Repeat([]byte("F"), defaultPipeBufSize)); err != nil {
		t.Fatal(err)
	}

	writeDone := make(chan error, 1)
	go func() {
		_, err := pc.WriteTo([]byte("blocked"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353})
		writeDone <- err
	}()
	time.Sleep(25 * time.Millisecond)
	_ = pc.SetWriteDeadline(time.Now())

	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("expected blocked WriteTo to fail after SetWriteDeadline(now)")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("SetWriteDeadline(now) did not wake blocked WriteTo")
	}
}

// 9. datagramMux sendLoop must exit observably when transport closes.
type closableDatagramConn struct {
	closed atomic.Bool
	ch     chan struct{}
}

func (c *closableDatagramConn) SendDatagram([]byte) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	<-c.ch
	return net.ErrClosed
}

func (c *closableDatagramConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ch:
		return nil, net.ErrClosed
	}
}

func (c *closableDatagramConn) Close() {
	if c.closed.CompareAndSwap(false, true) {
		close(c.ch)
	}
}

func TestWave11_DatagramSenderExitsOnTransportClose(t *testing.T) {
	dc := &closableDatagramConn{ch: make(chan struct{})}
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("wave11-sendloop-exit"), cn, sn)
	dgAEAD, _ := NewDatagramAEAD(keys, false)
	dg := newDatagramMux(dc, dgAEAD)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dg.register(1)
	go dg.run(ctx)

	if err := dg.send(1, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	cancel()
	dc.Close()
	dg.close()

	select {
	case <-dg.SendDone():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("sendLoop did not exit after transport close")
	}
	_, errs, _ := dg.Stats()
	if errs == 0 {
		t.Fatal("expected sendErrors counter to record closed transport error")
	}
}

// 10. Explicit CloseRead must immediately reject reading even buffered bytes.
func TestWave11_CloseReadWithBufferedData(t *testing.T) {
	a, b := halfClosePipe()
	defer a.Close()
	defer b.Close()

	if _, err := a.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if err := b.CloseRead(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	n, err := b.Read(buf)
	if !errors.Is(err, net.ErrClosed) || n != 0 {
		t.Fatalf("expected (0, net.ErrClosed) after CloseRead with buffered data, got (%d, %v)", n, err)
	}

	// Verify peer CloseWrite still allows draining buffered bytes before EOF.
	c, d := halfClosePipe()
	defer c.Close()
	defer d.Close()
	if _, err := c.Write([]byte("xyz")); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(d)
	if err != nil || string(got) != "xyz" {
		t.Fatalf("expected xyz before EOF after peer CloseWrite, got %q err=%v", got, err)
	}
}

// Benchmark comparing new ring-buffer halfClosePipe vs net.Pipe.
func BenchmarkHalfClosePipeVsNetPipe(b *testing.B) {
	for _, size := range []int{1024, 4096, 16384} {
		label := "1KiB"
		if size == 4096 {
			label = "4KiB"
		} else if size == 16384 {
			label = "16KiB"
		}
		payload := bytes.Repeat([]byte("X"), size)
		b.Run("halfClosePipe/"+label, func(b *testing.B) {
			a, c := halfClosePipe()
			defer a.Close()
			defer c.Close()
			b.SetBytes(int64(size))
			go func() {
				buf := make([]byte, size)
				for {
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
				}
			}()
			b.ResetTimer()
			for range b.N {
				if _, err := a.Write(payload); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("netPipe/"+label, func(b *testing.B) {
			a, c := net.Pipe()
			defer a.Close()
			defer c.Close()
			b.SetBytes(int64(size))
			go func() {
				buf := make([]byte, size)
				for {
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
				}
			}()
			b.ResetTimer()
			for range b.N {
				if _, err := a.Write(payload); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
