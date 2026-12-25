package hynext

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

// 1. P0-1A: Slow reader draining 120,000 B at 4,096 B/s after peer FIN must
// receive all 120,000 B with err == nil (no silent truncation at FIN+10s).
func TestWave12_SlowReaderAfterPeerFIN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ioTimeout = 10 * time.Minute
		x, y := framePair(t, ioTimeout)
		m := newMuxClientSession(x, nil)
		defer m.close()

		app, relay := halfClosePipe()
		defer app.Close()

		const numFrames = 8
		const frameSize = 15000
		const totalSize = numFrames * frameSize
		expected := make([]byte, 0, totalSize)
		for i := range numFrames {
			chunk := bytes.Repeat([]byte{byte('A' + i)}, frameSize)
			expected = append(expected, chunk...)
		}

		relayErrCh := make(chan error, 1)
		readyCh := make(chan error, 1)
		go func() {
			replied, rerr := m.relay(relay, "127.0.0.1:80", ioTimeout, func() error {
				readyCh <- nil
				return nil
			})
			if !replied {
				readyCh <- rerr
			}
			if rerr != nil {
				_ = relay.Abort(rerr)
			} else {
				_ = relay.Close()
			}
			relayErrCh <- rerr
		}()

		openPayload := wantFrame(t, y, FrameTypeStreamOpen)
		streamID, _, err := decodeStreamFrame(openPayload)
		if err != nil {
			t.Fatal(err)
		}
		if err := y.WriteControlFrame(FrameTypeStreamOK, encodeStreamFrame(streamID, nil)); err != nil {
			t.Fatal(err)
		}
		if err := <-readyCh; err != nil {
			t.Fatal(err)
		}

		// Server sends 8 x 15,000 B frames followed by FIN, then drains client frames
		// (keepalive / StreamClose) so unbuffered net.Pipe does not block writeMu.
		go func() {
			for i := range numFrames {
				chunk := bytes.Repeat([]byte{byte('A' + i)}, frameSize)
				if err := y.WriteControlFrame(FrameTypeStreamData, encodeStreamFrame(streamID, chunk)); err != nil {
					t.Errorf("server write data frame %d: %v", i, err)
					return
				}
			}
			if err := y.WriteControlFrame(FrameTypeStreamClose, encodeStreamFrame(streamID, nil)); err != nil {
				t.Errorf("server write FIN: %v", err)
			}
			for {
				if _, _, _, err := y.ReadFrame(); err != nil {
					return
				}
			}
		}()

		// App reads slowly: 4,096 B every 1s for the duration of the response.
		var got []byte
		buf := make([]byte, 4096)
		for {
			n, err := app.Read(buf)
			if n > 0 {
				got = append(got, buf[:n]...)
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				t.Fatalf("unexpected read error at %d/%d bytes: %v", len(got), totalSize, err)
			}
			if len(got) < totalSize {
				time.Sleep(time.Second)
			}
		}
		if len(got) != totalSize {
			t.Fatalf("silent truncation: got %d/%d bytes", len(got), totalSize)
		}
		if !bytes.Equal(got, expected) {
			t.Fatal("received payload bytes differ from sent payload")
		}
		if rerr := <-relayErrCh; rerr != nil {
			t.Fatalf("expected nil relay error, got %v", rerr)
		}
		_ = x.Close()
		_ = y.Close()
		synctest.Wait()
	})
}

// 2. P0-1B: Forced StreamReset mid-response must surface as an error (ErrStreamReset),
// never as a clean io.EOF.
func TestWave12_ResetMustNotBecomeEOF(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ioTimeout = 10 * time.Minute
		x, y := framePair(t, ioTimeout)
		m := newMuxClientSession(x, nil)
		defer m.close()

		app, relay := halfClosePipe()
		defer app.Close()

		readyCh := make(chan error, 1)
		relayErrCh := make(chan error, 1)
		go func() {
			replied, rerr := m.relay(relay, "127.0.0.1:80", ioTimeout, func() error {
				readyCh <- nil
				return nil
			})
			if !replied {
				readyCh <- rerr
			}
			if rerr != nil {
				_ = relay.Abort(rerr)
			} else {
				_ = relay.Close()
			}
			relayErrCh <- rerr
		}()

		openPayload := wantFrame(t, y, FrameTypeStreamOpen)
		streamID, _, err := decodeStreamFrame(openPayload)
		if err != nil {
			t.Fatal(err)
		}
		if err := y.WriteControlFrame(FrameTypeStreamOK, encodeStreamFrame(streamID, nil)); err != nil {
			t.Fatal(err)
		}
		if err := <-readyCh; err != nil {
			t.Fatal(err)
		}

		go func() {
			for {
				if _, _, _, err := y.ReadFrame(); err != nil {
					return
				}
			}
		}()
		if err := y.WriteControlFrame(FrameTypeStreamData, encodeStreamFrame(streamID, []byte("PARTIAL"))); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if err := y.WriteControlFrame(FrameTypeStreamReset, encodeStreamFrame(streamID, nil)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		_, err = io.ReadAll(app)
		if !errors.Is(err, ErrStreamReset) {
			t.Fatalf("expected ErrStreamReset on aborted stream, got %v", err)
		}
		if rerr := <-relayErrCh; !errors.Is(rerr, ErrStreamReset) {
			t.Fatalf("expected relay ErrStreamReset, got %v", rerr)
		}
		_ = x.Close()
		_ = y.Close()
		synctest.Wait()
	})
}

// 3. P0-1A/B: A completely stalled reader after peer FIN must still time out
// in a bounded window and abort with ErrStreamReset (not hang forever, not EOF).
func TestWave12_BlockedReaderStillTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ioTimeout = 10 * time.Minute
		x, y := framePair(t, ioTimeout)
		m := newMuxClientSession(x, nil)
		defer m.close()

		app, relay := halfClosePipe()
		defer app.Close()

		readyCh := make(chan error, 1)
		relayErrCh := make(chan error, 1)
		go func() {
			replied, rerr := m.relay(relay, "127.0.0.1:80", ioTimeout, func() error {
				readyCh <- nil
				return nil
			})
			if !replied {
				readyCh <- rerr
			}
			if rerr != nil {
				_ = relay.Abort(rerr)
			} else {
				_ = relay.Close()
			}
			relayErrCh <- rerr
		}()

		openPayload := wantFrame(t, y, FrameTypeStreamOpen)
		streamID, _, err := decodeStreamFrame(openPayload)
		if err != nil {
			t.Fatal(err)
		}
		if err := y.WriteControlFrame(FrameTypeStreamOK, encodeStreamFrame(streamID, nil)); err != nil {
			t.Fatal(err)
		}
		if err := <-readyCh; err != nil {
			t.Fatal(err)
		}

		go func() {
			for i := range 8 {
				chunk := bytes.Repeat([]byte{byte('X' + i)}, 15000)
				if err := y.WriteControlFrame(FrameTypeStreamData, encodeStreamFrame(streamID, chunk)); err != nil {
					return
				}
			}
			_ = y.WriteControlFrame(FrameTypeStreamClose, encodeStreamFrame(streamID, nil))
			for {
				if _, _, _, err := y.ReadFrame(); err != nil {
					return
				}
			}
		}()

		start := time.Now()
		select {
		case rerr := <-relayErrCh:
			elapsed := time.Since(start)
			if elapsed > 2*defaultCloseWriteDrainTimeout {
				t.Fatalf("stalled reader took %v (want <= %v)", elapsed, 2*defaultCloseWriteDrainTimeout)
			}
			if !errors.Is(rerr, ErrStreamReset) {
				t.Fatalf("expected relay ErrStreamReset, got %v", rerr)
			}
		case <-time.After(time.Minute):
			t.Fatal("stalled reader did not time out within 1m")
		}

		_, err = io.ReadAll(app)
		if !errors.Is(err, ErrStreamReset) {
			t.Fatalf("expected app read to surface ErrStreamReset, got %v", err)
		}
		_ = x.Close()
		_ = y.Close()
		synctest.Wait()
	})
}

// 4. P1-1: Rejected dial on server must release s.targets quota BEFORE writing
// the potentially blocking StreamClose rejection frame.
func TestWave12_RejectedDialReleasesTargetBeforeReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ioTimeout = 10 * time.Minute
		x, y := framePair(t, ioTimeout)
		defer x.Close()
		defer y.Close()

		dialErr := errors.New("connection refused")
		srv, err := NewProxyServer(ProxyServerConfig{
			PSK:        []byte("wave12-reject-quota"),
			IOTimeout:  ioTimeout,
			MaxTargets: 1,
			Dial: func(string, string, time.Duration) (net.Conn, error) {
				return nil, dialErr
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Do NOT read from x yet so server's WriteControlFrame(StreamClose) blocks.
		go srv.ServeMuxSession(y, encodeStreamFrame(1, []byte("127.0.0.1:80")))
		time.Sleep(time.Minute)
		synctest.Wait()

		if got := srv.ActiveTargets(); got != 0 {
			t.Fatalf("server held target quota while rejection frame was blocked: active_targets=%d want 0", got)
		}
		_ = wantFrame(t, x, FrameTypeStreamClose)
		synctest.Wait()
	})
}

// 5. P1-2: Canceling DialContext / ListenPacket while waiting for StreamOK must
// send StreamReset and remove the stream from m.streams; canceling after open
// succeeds must NOT kill the live stream.
func TestWave12_CanceledOpenReleasesStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ioTimeout = 10 * time.Minute
		x, y := framePair(t, ioTimeout)
		defer x.Close()
		defer y.Close()

		m := newMuxClientSession(x, nil)
		defer m.close()

		// Drain client control frames and record resets.
		rstCh := make(chan struct{}, 4)
		openCh := make(chan uint32, 4)
		go func() {
			for {
				ft, payload, _, err := y.ReadFrame()
				if err != nil {
					return
				}
				switch ft {
				case FrameTypeStreamOpen:
					id, _, _ := decodeStreamFrame(payload)
					openCh <- id
				case FrameTypeStreamReset:
					rstCh <- struct{}{}
				}
			}
		}()

		// TCP open canceled while waiting for StreamOK.
		openCtx, cancel := context.WithCancel(context.Background())
		appConn, relayConn := halfClosePipe()
		errCh := make(chan error, 1)
		go func() {
			_, err := m.relayContext(openCtx, relayConn, "127.0.0.1:80", ioTimeout, nil)
			_ = relayConn.Close()
			errCh <- err
		}()

		<-openCh
		cancel()
		_ = appConn.Close()

		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled for TCP open, got %v", err)
		}
		select {
		case <-rstCh:
		case <-time.After(time.Second):
			t.Fatal("expected StreamReset after canceling TCP open")
		}
		m.mu.Lock()
		tcpStreams := len(m.streams)
		m.mu.Unlock()
		if tcpStreams != 0 {
			t.Fatalf("expected 0 active streams after canceled TCP open, got %d", tcpStreams)
		}

		// UDP open canceled while waiting for StreamOK.
		uCtx, uCancel := context.WithCancel(context.Background())
		uApp, uRelay := halfClosePipe()
		uErrCh := make(chan error, 1)
		go func() {
			_, err := m.relayWithDGContext(uCtx, uRelay, udpAssocTarget, ioTimeout, nil)
			_ = uRelay.Close()
			uErrCh <- err
		}()
		<-openCh
		uCancel()
		_ = uApp.Close()

		if err := <-uErrCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled for UDP open, got %v", err)
		}
		select {
		case <-rstCh:
		case <-time.After(time.Second):
			t.Fatal("expected StreamReset after canceling UDP open")
		}
		m.mu.Lock()
		udpStreams := len(m.streams)
		m.mu.Unlock()
		if udpStreams != 0 {
			t.Fatalf("expected 0 active streams after canceled UDP open, got %d", udpStreams)
		}

		// Once StreamOK arrives, canceling the dial context must NOT kill the live stream.
		liveCtx, liveCancel := context.WithCancel(context.Background())
		lApp, lRelay := halfClosePipe()
		defer lApp.Close()
		liveReady := make(chan struct{})
		liveDone := make(chan error, 1)
		go func() {
			_, err := m.relayContext(liveCtx, lRelay, "127.0.0.1:80", ioTimeout, func() error {
				close(liveReady)
				return nil
			})
			_ = lRelay.Close()
			liveDone <- err
		}()
		liveID := <-openCh
		if err := y.WriteControlFrame(FrameTypeStreamOK, encodeStreamFrame(liveID, nil)); err != nil {
			t.Fatal(err)
		}
		<-liveReady
		liveCancel()
		time.Sleep(5 * time.Second)
		select {
		case err := <-liveDone:
			t.Fatalf("live stream closed when dial ctx was canceled after StreamOK: %v", err)
		default:
		}
		m.mu.Lock()
		liveCount := len(m.streams)
		m.mu.Unlock()
		if liveCount != 1 {
			t.Fatalf("expected live stream to remain registered, got %d", liveCount)
		}
		_ = y.WriteControlFrame(FrameTypeStreamClose, encodeStreamFrame(liveID, nil))
		_ = lApp.CloseWrite()
		<-liveDone
		synctest.Wait()
	})
}

// 6. P1-3: Expired ReadDeadline on halfCloseConn must return os.ErrDeadlineExceeded
// even when buffered data is present, and data must remain readable after clearing deadline.
func TestWave12_ExpiredReadDeadlineBufferedTCP(t *testing.T) {
	a, b := halfClosePipe()
	defer a.Close()
	defer b.Close()

	if _, err := a.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if err := b.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if n, err := b.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) || n != 0 {
		t.Fatalf("expected (0, ErrDeadlineExceeded), got (%d, %v)", n, err)
	}
	if err := b.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	n, err := b.Read(buf)
	if err != nil || string(buf[:n]) != "abc" {
		t.Fatalf("expected buffered \"abc\" after clearing deadline, got %q err=%v", buf[:n], err)
	}
}

// 7. P1-3: Expired ReadDeadline on outboundPacketConn/udpRingQueue must return
// os.ErrDeadlineExceeded even when queued datagrams exist, and data must remain
// readable after clearing deadline.
func TestWave12_ExpiredReadDeadlineBufferedUDP(t *testing.T) {
	ring := newUDPRingQueue(8)
	frame, err := encodeUDPFrame("127.0.0.1:5353", []byte("abc"))
	if err != nil {
		t.Fatal(err)
	}
	ring.Push(frame)

	pctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pc := &outboundPacketConn{
		ctx:     pctx,
		cancel:  cancel,
		inRing:  ring,
		rWakeCh: make(chan struct{}),
	}
	if err := pc.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if n, _, err := pc.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) || n != 0 {
		t.Fatalf("expected (0, ErrDeadlineExceeded), got (%d, %v)", n, err)
	}
	if err := pc.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	n, addr, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "abc" || addr.String() != "127.0.0.1:5353" {
		t.Fatalf("expected buffered UDP \"abc\" after clearing deadline, got %q addr=%v err=%v", buf[:n], addr, err)
	}
}

// 8. P0 regression: when peer FIN and StreamData arrive right at the half-close
// grace boundary (racing with timer.C), relay must finish draining recvCh and
// never silently truncate data with err == nil.
func TestWave12_TimerRaceWithPeerFINNeverTruncates(t *testing.T) {
	const payloadSize = 16384
	expected := bytes.Repeat([]byte{0x5A}, payloadSize)

	for trial := range 40 {
		synctest.Test(t, func(t *testing.T) {
			const ioTimeout = 10 * time.Minute
			x, y := framePair(t, ioTimeout)
			m := newMuxClientSession(x, nil)
			defer m.close()

			app, relay := halfClosePipe()
			defer app.Close()

			readyCh := make(chan error, 1)
			relayErrCh := make(chan error, 1)
			go func() {
				replied, rerr := m.relay(relay, "127.0.0.1:80", ioTimeout, func() error {
					readyCh <- nil
					return nil
				})
				if !replied {
					readyCh <- rerr
				}
				if rerr != nil {
					_ = relay.Abort(rerr)
				} else {
					_ = relay.Close()
				}
				relayErrCh <- rerr
			}()

			openPayload := wantFrame(t, y, FrameTypeStreamOpen)
			streamID, _, err := decodeStreamFrame(openPayload)
			if err != nil {
				t.Fatal(err)
			}
			if err := y.WriteControlFrame(FrameTypeStreamOK, encodeStreamFrame(streamID, nil)); err != nil {
				t.Fatal(err)
			}
			if err := <-readyCh; err != nil {
				t.Fatal(err)
			}

			// Start background drainer on server side so client's FIN/keepalive never blocks.
			go func() {
				for {
					if _, _, _, err := y.ReadFrame(); err != nil {
						return
					}
				}
			}()

			// Client finishes writing; drain arms timer for defaultHalfCloseGrace.
			if err := app.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			// Deliver response + FIN right at the grace boundary to race timer.C.
			time.Sleep(defaultHalfCloseGrace)
			if err := y.WriteControlFrame(FrameTypeStreamData, encodeStreamFrame(streamID, expected)); err != nil {
				t.Fatal(err)
			}
			if err := y.WriteControlFrame(FrameTypeStreamClose, encodeStreamFrame(streamID, nil)); err != nil {
				t.Fatal(err)
			}

			got, appErr := io.ReadAll(app)
			rerr := <-relayErrCh
			if len(got) != payloadSize && appErr == nil {
				t.Fatalf("trial %d: silent truncation! got=%d/%d appErr=<nil> relayErr=%v", trial, len(got), payloadSize, rerr)
			}
			if appErr == nil && !bytes.Equal(got, expected) {
				t.Fatalf("trial %d: payload mismatch with nil err", trial)
			}
			_ = x.Close()
			_ = y.Close()
			synctest.Wait()
		})
	}
}

// 9. P1 + P2 regressions:
//   - Canceling DialContext right after readyCh <- nil aborts appConn with ctx.Err()
//     so sender emits FrameTypeStreamReset (not FIN) and clears stream immediately.
//   - ListenPacket with pre-canceled ctx returns ctx.Err() without dialing a mux tunnel.
//   - pipeHalf.Write(nil) enforces closed, aborted, and expired write-deadline states.
func TestWave12_CanceledDialRaceSendsResetNotFIN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ioTimeout = 10 * time.Minute
		x, y := framePair(t, ioTimeout)
		defer x.Close()
		defer y.Close()

		m := newMuxClientSession(x, nil)
		defer m.close()

		finCh := make(chan struct{}, 2)
		rstCh := make(chan struct{}, 2)
		openCh := make(chan uint32, 2)
		go func() {
			for {
				ft, payload, _, err := y.ReadFrame()
				if err != nil {
					return
				}
				switch ft {
				case FrameTypeStreamOpen:
					id, _, _ := decodeStreamFrame(payload)
					openCh <- id
				case FrameTypeStreamClose:
					finCh <- struct{}{}
				case FrameTypeStreamReset:
					rstCh <- struct{}{}
				}
			}
		}()

		appConn, relayConn := halfClosePipe()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := m.relayContext(ctx, relayConn, "127.0.0.1:80", ioTimeout, func() error {
				// Simulate StreamOK completing just before DialContext selects <-ctx.Done().
				cancel()
				_ = appConn.Abort(ctx.Err())
				return nil
			})
			_ = relayConn.Close()
			done <- err
		}()

		id := <-openCh
		if err := y.WriteControlFrame(FrameTypeStreamOK, encodeStreamFrame(id, nil)); err != nil {
			t.Fatal(err)
		}
		<-done

		select {
		case <-rstCh:
		case <-finCh:
			t.Fatal("expected StreamReset (not StreamClose/FIN) on canceled DialContext race")
		case <-time.After(time.Second):
			t.Fatal("expected StreamReset after aborted DialContext")
		}
		m.mu.Lock()
		remaining := len(m.streams)
		m.mu.Unlock()
		if remaining != 0 {
			t.Fatalf("expected 0 active streams after aborted DialContext, got %d", remaining)
		}
		synctest.Wait()
	})

	// ListenPacket with pre-canceled ctx must not dial a mux tunnel.
	var dialCalls int
	out, err := NewOutbound(SOCKS5ClientConfig{
		ServerAddr: "127.0.0.1:1",
		PSK:        []byte("wave12-precancel-udp"),
		Mux:        true,
		DialRemoteContext: func(context.Context, string) (net.Conn, error) {
			dialCalls++
			return nil, errors.New("should not dial")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if pc, err := out.ListenPacket(cctx, "udp", ""); !errors.Is(err, context.Canceled) || pc != nil {
		t.Fatalf("expected (nil, context.Canceled), got (%v, %v)", pc, err)
	}
	if dialCalls != 0 {
		t.Fatalf("ListenPacket dialed %d times on pre-canceled ctx (want 0)", dialCalls)
	}

	// pipeHalf.Write(nil) must respect expired deadline, close, and abort.
	a, b := halfClosePipe()
	if err := a.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write(nil); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Write(nil) with expired deadline: got %v, want ErrDeadlineExceeded", err)
	}
	_ = a.SetWriteDeadline(time.Time{})
	_ = b.Abort(ErrStreamReset)
	if _, err := a.Write(nil); !errors.Is(err, ErrStreamReset) {
		t.Fatalf("Write(nil) after peer Abort: got %v, want ErrStreamReset", err)
	}
	_ = a.CloseWrite()
	if _, err := a.Write(nil); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write(nil) after CloseWrite: got %v, want ErrClosedPipe", err)
	}
}
