package hynext

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

func TestWave2_AdaptiveCCDecimalMbps(t *testing.T) {
	defer SetDefaultMaxRateMbps(0)

	if got := DefaultMaxRateMbps(); got != 2000 {
		t.Fatalf("default DefaultMaxRateMbps = %d, want 2000", got)
	}
	if got := NewAdaptiveHumanCC(0, 0).maxRateBps; got != 250_000_000 {
		t.Fatalf("adaptive guard = %d, want 250000000 decimal B/s", got)
	}
	SetDefaultMaxRateMbps(180)
	cc := NewAdaptiveHumanCC(0, 0)
	if cc.maxRateBps != 22_500_000 {
		t.Fatalf("180 Mbps maxRateBps = %d, want 22500000 decimal B/s", cc.maxRateBps)
	}

	SetDefaultMaxRateMbps(100)
	if got := DefaultMaxRateMbps(); got != 100 {
		t.Fatalf("DefaultMaxRateMbps = %d, want 100", got)
	}
	cc2 := NewAdaptiveHumanCC(0, 0)
	if cc2.maxRateBps != 12_500_000 {
		t.Fatalf("100 Mbps maxRateBps = %d, want 12500000 decimal B/s", cc2.maxRateBps)
	}
}

func TestWave2_AdaptiveCCDelayStopsProbingAndBoundsCwnd(t *testing.T) {
	cc := NewAdaptiveHumanCC(10_000_000, 22_500_000)
	base := monotime.Now()

	// Establish a clean 30ms baseline minRTT.
	cc.mu.Lock()
	cc.windowStart = base
	cc.ackedBytes = 2_000_000
	cc.recomputeRateLocked(30*time.Millisecond, base.Add(300*time.Millisecond))
	rateAtBaseline := cc.targetRateBps
	minRTT := cc.minRTT
	cwndAtBaseline := cc.cwnd
	cc.mu.Unlock()

	if minRTT != 30*time.Millisecond {
		t.Fatalf("expected minRTT=30ms, got %v", minRTT)
	}

	// Simulate rising 90ms RTT (3x baseline, queueing delay = 60ms) with 0% loss.
	// Old CC probed +12% upward and inflated cwnd using 90ms; Wave 2 must back off
	// and keep cwnd anchored to minRTT (30ms).
	now := base.Add(600 * time.Millisecond)
	cc.mu.Lock()
	for range 3 {
		cc.ackedBytes = 1_500_000
		cc.lostBytes = 0
		cc.recomputeRateLocked(90*time.Millisecond, now)
		now = now.Add(300 * time.Millisecond)
	}
	rateAfterDelay := cc.targetRateBps
	cwndAfterDelay := cc.cwnd
	delayActive := cc.delayBackoffActive
	cc.mu.Unlock()

	if !delayActive {
		t.Fatal("expected delayBackoffActive=true when RTT rose from 30ms to 90ms")
	}
	if rateAfterDelay >= rateAtBaseline {
		t.Fatalf("target rate probed upward under queue delay: baseline=%d after=%d", rateAtBaseline, rateAfterDelay)
	}
	if cwndAfterDelay > cwndAtBaseline {
		t.Fatalf("cwnd inflated from bloated RTT: baseline=%d after=%d", cwndAtBaseline, cwndAfterDelay)
	}
	// Verify cwnd never exceeds what 90ms BDP would have produced (must stay near 30ms BDP).
	bloatedCwnd := congestion.ByteCount(float64(rateAfterDelay) * (90 * time.Millisecond).Seconds() * 2.0)
	if cwndAfterDelay >= bloatedCwnd {
		t.Fatalf("cwnd %d should stay far below bloated 90ms BDP %d", cwndAfterDelay, bloatedCwnd)
	}
}

func TestWave2_AdaptiveCCMinRTTRefreshesAfterWindow(t *testing.T) {
	cc := NewAdaptiveHumanCC(10_000_000, 22_500_000)
	base := monotime.Now()

	cc.mu.Lock()
	cc.updateMinRTTLocked(25*time.Millisecond, base)
	cc.updateMinRTTLocked(60*time.Millisecond, base.Add(2*time.Second))
	if cc.minRTT != 25*time.Millisecond {
		t.Fatalf("minRTT should not rise inside window: got %v", cc.minRTT)
	}
	// After minRTTWindow, baseline adapts to genuine route change.
	cc.updateMinRTTLocked(60*time.Millisecond, base.Add(minRTTWindow+time.Second))
	got := cc.minRTT
	cc.mu.Unlock()

	if got != 60*time.Millisecond {
		t.Fatalf("expected minRTT to refresh to 60ms after window, got %v", got)
	}
}

type captureDGConn struct {
	sent [][]byte
	ch   chan []byte
}

func (c *captureDGConn) SendDatagram(pkt []byte) error {
	cp := append([]byte(nil), pkt...)
	c.sent = append(c.sent, cp)
	if c.ch != nil {
		c.ch <- cp
	}
	return nil
}

func (c *captureDGConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestWave2_DatagramQoSPrioritizesInteractiveAndSkipsClosedAndStale(t *testing.T) {
	keys := DeriveSessionKeys([]byte("wave2-dg-qos-psk"), [NonceSize]byte{1}, [NonceSize]byte{2})
	sendAEAD, err := NewDatagramAEAD(keys, false)
	if err != nil {
		t.Fatal(err)
	}
	recvAEAD, err := NewDatagramAEAD(keys, true)
	if err != nil {
		t.Fatal(err)
	}
	dc := &captureDGConn{ch: make(chan []byte, 32)}
	mux := newDatagramMux(dc, sendAEAD)
	mux.register(1)
	mux.register(2)

	bulkFrame, err := encodeUDPFrame("1.1.1.1:443", bytes.Repeat([]byte("B"), 900))
	if err != nil {
		t.Fatal(err)
	}
	voiceFrame, err := encodeUDPFrame("162.159.130.233:50000", bytes.Repeat([]byte("V"), 100))
	if err != nil {
		t.Fatal(err)
	}
	dnsFrame, err := encodeUDPFrame("1.1.1.1:53", bytes.Repeat([]byte("D"), 400))
	if err != nil {
		t.Fatal(err)
	}

	// Enqueue 2 bulk frames, then 5 interactive frames, then 1 closed-stream frame,
	// then 1 stale interactive frame BEFORE starting sendLoop.
	if err := mux.send(1, bulkFrame); err != nil {
		t.Fatal(err)
	}
	if err := mux.send(1, bulkFrame); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if err := mux.send(1, voiceFrame); err != nil {
			t.Fatal(err)
		}
	}
	if err := mux.send(1, dnsFrame); err != nil {
		t.Fatal(err)
	}
	if err := mux.send(2, voiceFrame); err != nil {
		t.Fatal(err)
	}
	mux.unregister(2) // stream 2 closed while its packet is still queued

	// Directly push a stale interactive datagram past TTL.
	stalePlain := make([]byte, streamIDSize+len(voiceFrame))
	binary.BigEndian.PutUint32(stalePlain[0:streamIDSize], 1)
	copy(stalePlain[streamIDSize:], voiceFrame)
	mux.sendRing.Push(dgSendItem{
		streamID:    1,
		enqueuedAt:  time.Now().Add(-2 * defaultInteractiveDatagramTTL),
		interactive: true,
		plain:       stalePlain,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mux.sendOnce.Do(func() { go mux.sendLoop(ctx) })

	// Expected first 6 delivered packets: 4 interactive, then 1 bulk (4:1 anti-starvation),
	// then remaining 1 interactive (DNS), then 1 bulk. Closed + stale must be skipped.
	const wantDelivered = 7
	var classes []byte
	for range wantDelivered {
		select {
		case pkt := <-dc.ch:
			plain, err := recvAEAD.Open(pkt)
			if err != nil {
				t.Fatalf("open packet: %v", err)
			}
			sid := binary.BigEndian.Uint32(plain[0:streamIDSize])
			if sid != 1 {
				t.Fatalf("closed stream %d packet leaked onto wire", sid)
			}
			_, data, err := decodeUDPFrame(plain[streamIDSize:])
			if err != nil {
				t.Fatalf("decodeUDPFrame: %v", err)
			}
			classes = append(classes, data[0])
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for datagrams, got %q", string(classes))
		}
	}
	wantOrder := "VVVVBDB"
	if string(classes) != wantOrder {
		t.Fatalf("QoS send order = %q, want %q", string(classes), wantOrder)
	}

	// Give sendLoop a moment to drain and count the closed + stale entries.
	deadline := time.Now().Add(time.Second)
	var expired, skipped uint64
	for time.Now().Before(deadline) {
		expired, skipped = mux.QoSStats()
		if expired == 1 && skipped == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if expired != 1 || skipped != 1 {
		t.Fatalf("QoSStats = (expired=%d, skipped=%d), want (1, 1)", expired, skipped)
	}
	cancel()
	mux.close()
	<-mux.SendDone()
}

func TestWave2_ShareURIValidateRoundTrip(t *testing.T) {
	cases := []struct {
		name      string
		addr      string
		pool      int
		transport string
		wantErr   bool
	}{
		{"valid ipv6", "[::1]:443", 8, "tcp", false},
		{"invalid port 0", "example.org:0", 2, "tcp", true},
		{"invalid pool 9", "example.org:443", 9, "tcp", true},
		{"invalid transport", "example.org:443", 2, "other", true},
		{"invalid port plus", "example.com:+443", 2, "tcp", true},
		{"invalid port leading zero", "example.com:0443", 2, "tcp", true},
		{"invalid host space", "bad host:443", 2, "tcp", true},
		{"invalid host leading space", " example.com:443", 2, "tcp", true},
		{"invalid host query", "a?obfs=0:443", 2, "tcp", true},
		{"invalid host frag", "a#frag:443", 2, "tcp", true},
		{"invalid host slash", "a/path:443", 2, "tcp", true},
		{"invalid host at", "a@b.com:443", 2, "tcp", true},
		{"invalid bracketed domain", "[example.com]:443", 2, "tcp", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := ClientProfile{
				ServerAddr: tc.addr,
				PoolSize:   tc.pool,
				Transport:  tc.transport,
				PSK:        "example-only-psk",
				Name:       "Тест #1",
				QUICObfs:   true,
				BurstSmear: true,
				SendHello:  true,
				Mux:        true,
				TLSDesync:  true,
				MimicHop:   false,
			}
			uri, err := p.FormatShareURI()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected FormatShareURI to reject %+v, got %q", tc, uri)
				}
				return
			}
			if err != nil {
				t.Fatalf("FormatShareURI: %v", err)
			}
			got, err := ParseShareURI(uri)
			if err != nil {
				t.Fatalf("ParseShareURI rejected formatted URI: %v", err)
			}
			if got.ServerAddr != p.ServerAddr || got.PoolSize != p.PoolSize || got.Transport != p.Transport || got.Name != p.Name {
				t.Fatalf("round-trip mismatch: got=%+v want=%+v", got, p)
			}
			if !got.MimicHopSet || got.MimicHop {
				t.Fatalf("expected MimicHopSet=true MimicHop=false, got set=%v hop=%v", got.MimicHopSet, got.MimicHop)
			}
		})
	}
}

func TestWave2_HandshakeSkewCheckedBeforeUserStoreMatch(t *testing.T) {
	store := NewUserStore()
	if err := store.Set("alice", []byte("alice-secret-psk-0123456789")); err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Unix(1_700_000_000, 0)
	staleTS := fixedNow.Add(-10 * time.Minute).Unix()
	var nonce [NonceSize]byte
	nonce[0] = 0x42
	env := make([]byte, ClientEnvelopeSize)
	copy(env[0:NonceSize], nonce[:])
	binary.BigEndian.PutUint64(env[NonceSize:NonceSize+8], uint64(staleTS))

	cPipe, sPipe := net.Pipe()
	defer cPipe.Close()
	defer sPipe.Close()

	go func() {
		_, _ = cPipe.Write(env)
	}()
	ok, _, _, _, err := ServerHandshakeMulti(sPipe, store, nil, 30*time.Second, time.Second, func() time.Time { return fixedNow })
	if ok || !errors.Is(err, ErrClockSkew) {
		t.Fatalf("expected (false, ErrClockSkew), got (%v, %v)", ok, err)
	}
}

func TestWave2_QoSReorderDoesNotTriggerReplayWindow(t *testing.T) {
	keys := DeriveSessionKeys([]byte("wave2-qos-replay-psk"), [NonceSize]byte{3}, [NonceSize]byte{4})
	sendAEAD, err := NewDatagramAEAD(keys, false)
	if err != nil {
		t.Fatal(err)
	}
	recvAEAD, err := NewDatagramAEAD(keys, true)
	if err != nil {
		t.Fatal(err)
	}
	const bulkCount = 80
	const voiceCount = 4
	const total = bulkCount + voiceCount
	dc := &captureDGConn{ch: make(chan []byte, total)}
	mux := newDatagramMux(dc, sendAEAD)
	mux.register(1)

	bulkFrame, err := encodeUDPFrame("1.1.1.1:443", bytes.Repeat([]byte("B"), 900))
	if err != nil {
		t.Fatal(err)
	}
	voiceFrame, err := encodeUDPFrame("162.159.130.233:50000", bytes.Repeat([]byte("V"), 100))
	if err != nil {
		t.Fatal(err)
	}
	for range bulkCount {
		if err := mux.send(1, bulkFrame); err != nil {
			t.Fatal(err)
		}
	}
	for range voiceCount {
		if err := mux.send(1, voiceFrame); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mux.sendOnce.Do(func() { go mux.sendLoop(ctx) })

	delivered := 0
	for range total {
		select {
		case pkt := <-dc.ch:
			if _, err := recvAEAD.Open(pkt); err != nil {
				t.Fatalf("packet %d rejected by receiver (replay window broken by QoS reorder): %v", delivered, err)
			}
			delivered++
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for datagram %d/%d", delivered, total)
		}
	}
	if delivered != total {
		t.Fatalf("delivered %d/%d packets", delivered, total)
	}
	cancel()
	mux.close()
	<-mux.SendDone()
}

func TestWave2_AdaptiveCCRouteShiftNoCollapse(t *testing.T) {
	// Case A: +20ms shift (30ms -> 50ms) stays within RU->EU jitter threshold; no collapse.
	cc := NewAdaptiveHumanCC(22_500_000, 22_500_000)
	base := monotime.Now()
	cc.mu.Lock()
	cc.windowStart = base
	cc.ackedBytes = 6_750_000
	cc.recomputeRateLocked(30*time.Millisecond, base.Add(300*time.Millisecond))
	now := base.Add(600 * time.Millisecond)
	for range 44 {
		cc.ackedBytes = uint64(float64(cc.targetRateBps) * 0.3)
		cc.lostBytes = 0
		cc.recomputeRateLocked(50*time.Millisecond, now)
		now = now.Add(300 * time.Millisecond)
	}
	rateA := cc.targetRateBps
	cc.mu.Unlock()
	if rateA != 22_500_000 {
		t.Fatalf("+20ms route shift collapsed rate to %d B/s (want 22500000)", rateA)
	}

	// Case B: +40ms flat route shift (30ms -> 70ms, 0% loss) must rebase minRTT
	// after delayRouteShiftWindows and never collapse below 100 Mbps (12.5 MB/s).
	cc2 := NewAdaptiveHumanCC(22_500_000, 22_500_000)
	cc2.mu.Lock()
	cc2.windowStart = base
	cc2.ackedBytes = 6_750_000
	cc2.recomputeRateLocked(30*time.Millisecond, base.Add(300*time.Millisecond))
	now = base.Add(600 * time.Millisecond)
	minSeenRate := cc2.targetRateBps
	for range 15 {
		cc2.ackedBytes = uint64(float64(cc2.targetRateBps) * 0.3)
		cc2.lostBytes = 0
		cc2.recomputeRateLocked(70*time.Millisecond, now)
		if cc2.targetRateBps < minSeenRate {
			minSeenRate = cc2.targetRateBps
		}
		now = now.Add(300 * time.Millisecond)
	}
	rebasedMin := cc2.minRTT
	cc2.mu.Unlock()
	if rebasedMin != 70*time.Millisecond {
		t.Fatalf("expected minRTT to rebase to 70ms after flat route shift, got %v", rebasedMin)
	}
	if minSeenRate < 12_500_000 {
		t.Fatalf("route shift dropped rate too low: %d B/s (want >= 12500000)", minSeenRate)
	}

	// Case C: Initial spike then flat plateau (30ms -> 80ms -> 74ms steady for 60s).
	// Must rebase to 74ms on the second observation epoch (no permanent 4 Mbps lock-up).
	cc3 := NewAdaptiveHumanCC(22_500_000, 22_500_000)
	cc3.mu.Lock()
	cc3.windowStart = base
	cc3.ackedBytes = 6_750_000
	cc3.recomputeRateLocked(30*time.Millisecond, base.Add(300*time.Millisecond))
	now = base.Add(600 * time.Millisecond)
	cc3.ackedBytes = uint64(float64(cc3.targetRateBps) * 0.3)
	cc3.recomputeRateLocked(80*time.Millisecond, now)
	now = now.Add(300 * time.Millisecond)
	for range 200 {
		cc3.ackedBytes = uint64(float64(cc3.targetRateBps) * 0.3)
		cc3.lostBytes = 0
		cc3.recomputeRateLocked(74*time.Millisecond, now)
		now = now.Add(300 * time.Millisecond)
	}
	rateC := cc3.targetRateBps
	minC := cc3.minRTT
	activeC := cc3.delayBackoffActive
	cc3.mu.Unlock()
	if minC != 74*time.Millisecond || activeC || rateC < 12_500_000 {
		t.Fatalf("spike+flat plateau locked up: rate=%d B/s minRTT=%v delayActive=%v", rateC, minC, activeC)
	}

	// Case D: Strictly growing queue (60 -> 80 -> 100 -> ... -> 240ms) must NOT
	// be mistaken for a route shift and must keep minRTT anchored at 30ms.
	cc4 := NewAdaptiveHumanCC(22_500_000, 22_500_000)
	cc4.mu.Lock()
	cc4.windowStart = base
	cc4.ackedBytes = 6_750_000
	cc4.recomputeRateLocked(30*time.Millisecond, base.Add(300*time.Millisecond))
	now = base.Add(600 * time.Millisecond)
	for i := range 10 {
		cc4.ackedBytes = uint64(50_000_000/8) * 3 / 10
		cc4.lostBytes = 0
		cc4.recomputeRateLocked(time.Duration(60+20*i)*time.Millisecond, now)
		now = now.Add(300 * time.Millisecond)
	}
	minD := cc4.minRTT
	rateD := cc4.targetRateBps
	activeD := cc4.delayBackoffActive
	cc4.mu.Unlock()
	if minD != 30*time.Millisecond || !activeD {
		t.Fatalf("growing queue falsely rebased minRTT: minRTT=%v rate=%d delayActive=%v", minD, rateD, activeD)
	}
}

func TestWave2_AdaptiveCCMinRTTNotPollutedDuringBufferbloat(t *testing.T) {
	cc := NewAdaptiveHumanCC(15_000_000, 22_500_000)
	base := monotime.Now()
	cc.mu.Lock()
	cc.windowStart = base
	cc.ackedBytes = 4_000_000
	cc.recomputeRateLocked(30*time.Millisecond, base.Add(300*time.Millisecond))
	if cc.minRTT != 30*time.Millisecond {
		cc.mu.Unlock()
		t.Fatalf("expected initial minRTT=30ms, got %v", cc.minRTT)
	}
	// Real draining queue (90ms -> 84ms -> 78ms -> 72ms) spanning past minRTTWindow.
	rtts := []time.Duration{90 * time.Millisecond, 84 * time.Millisecond, 78 * time.Millisecond, 72 * time.Millisecond}
	tCur := base.Add(600 * time.Millisecond)
	for i, r := range rtts {
		if i == 2 {
			tCur = base.Add(minRTTWindow + time.Second)
		}
		cc.ackedBytes = 2_000_000
		cc.lostBytes = 0
		cc.recomputeRateLocked(r, tCur)
		tCur = tCur.Add(300 * time.Millisecond)
	}
	gotMin := cc.minRTT
	cc.mu.Unlock()
	if gotMin != 30*time.Millisecond {
		t.Fatalf("minRTT was polluted during active queue drain: got %v, want 30ms", gotMin)
	}
}

func TestWave2_DGQueueHiStreakResetWhenLoEmpty(t *testing.T) {
	q := newDGSendQueue()
	ctx := context.Background()
	for range 10 {
		q.Push(dgSendItem{streamID: 1, interactive: true, plain: []byte("V")})
		if _, ok := q.Pop(ctx); !ok {
			t.Fatal("expected hi item")
		}
	}
	q.Push(dgSendItem{streamID: 1, interactive: false, plain: []byte("B")})
	q.Push(dgSendItem{streamID: 1, interactive: true, plain: []byte("V")})
	first, ok := q.Pop(ctx)
	if !ok || !first.interactive {
		t.Fatalf("expected interactive item first after empty lo, got interactive=%v ok=%v", first.interactive, ok)
	}
}

func TestWave2_ShareURICanonicalDefaults(t *testing.T) {
	p := ClientProfile{
		ServerAddr:   "example.org:443",
		PSK:          "example-only-psk",
		Transport:    " AUTO ",
		Fingerprint:  " Auto ",
		QUICObfsMode: " RAW ",
		UDPPortRange: " 19400-19499 ",
		QUICObfs:     true,
		BurstSmear:   true,
		SendHello:    true,
		Mux:          true,
		TLSDesync:    true,
		MimicHop:     true,
	}
	uri, err := p.FormatShareURI()
	if err != nil {
		t.Fatalf("FormatShareURI: %v", err)
	}
	if uri != "hynext://example-only-psk@example.org:443?udp_range=19400-19499" {
		t.Fatalf("expected canonical URI omitting defaults, got %q", uri)
	}
}
