package hynext

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
)

func waveAWait(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for mux probe or drain")
	}
}

func waveAClient(t *testing.T, fd *FailoverDialer, size int) (*Outbound, *ProxyServer) {
	t.Helper()
	psk := []byte("wave-a-loopback-test")
	srv, err := NewProxyServer(ProxyServerConfig{PSK: psk})
	if err != nil {
		t.Fatal(err)
	}
	ln := tcpListener(t)
	var wg sync.WaitGroup
	wg.Go(func() { _ = srv.Serve(ln) })
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	fd.PrimaryName, fd.FallbackName = "quic", "tcp"
	fd.FallbackDialContext = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	}
	out, err := NewOutbound(SOCKS5ClientConfig{
		PSK: psk, ServerAddr: ln.Addr().String(), PoolSize: size, Mux: true, SendHello: true,
		DialRemoteContext: func(ctx context.Context, addr string) (net.Conn, error) {
			return fd.DialContext(ctx, addr, 3*time.Second)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(out.client.Close)
	return out, srv
}

func TestWaveAProbeAndDrain(t *testing.T) {
	target, stop := startTCPEchoTarget(t)
	t.Cleanup(stop)
	tlsCfg, err := ServerQUICTLSConfig("", "", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ListenQUIC("127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	var server sync.WaitGroup
	t.Cleanup(func() { ln.Close(); server.Wait() })
	var seconds atomic.Int64
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	fd := &FailoverDialer{
		Now: func() time.Time { return time.Unix(seconds.Load(), 0) },
		PrimaryDialContext: func(ctx context.Context, _ string, timeout time.Duration) (net.Conn, error) {
			if calls.Add(1) != 2 {
				return nil, errors.New("UDP unavailable")
			}
			close(entered)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				return DialQUICWithObfsContext(ctx, ln.Addr().String(), "localhost", true, nil, timeout)
			}
		},
	}
	out, srv := waveAClient(t, fd, 2)
	server.Go(func() { _ = srv.ServeQUIC(ln) })
	c := out.client
	stream, err := out.DialContext(t.Context(), "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(5 * time.Second))
	second, err := c.getOrCreateMux()
	if err != nil {
		t.Fatal(err)
	}
	c.muxMu.Lock()
	first := c.muxPool[0]
	c.muxMu.Unlock()
	if first == second || first.transport.kind != "tcp" || second.transport.kind != "tcp" ||
		!first.isHealthy() || !second.isHealthy() || calls.Load() != 1 || fd.ReadyToReprobe() {
		t.Fatal("expected two healthy fallback sessions during soft cooldown")
	}

	seconds.Store(10)
	ctx, cancel := context.WithCancel(t.Context())
	_, err = c.getOrCreateMuxContext(ctx)
	cancel() // the probe belongs to the pool, not this request
	if err != nil {
		t.Fatal(err)
	}
	waveAWait(t, entered)
	c.muxMu.Lock()
	done := c.probeDone
	c.muxMu.Unlock()
	var lookups sync.WaitGroup
	for range 32 {
		lookups.Go(func() {
			if s, err := c.getOrCreateMux(); err != nil || (s != first && s != second) {
				t.Errorf("pool unavailable during probe: %v", err)
			}
		})
	}
	lookups.Wait()
	if _, err := stream.Write([]byte("during")); err != nil {
		t.Fatal(err)
	}
	var buf [6]byte
	if _, err := io.ReadFull(stream, buf[:]); err != nil || string(buf[:]) != "during" {
		t.Fatalf("traffic stalled during probe: %q, %v", buf, err)
	}
	close(release)
	waveAWait(t, done)
	c.muxMu.Lock()
	replacement, other := c.muxPool[0], c.muxPool[1]
	_, retired := c.retired[first]
	c.muxMu.Unlock()
	if calls.Load() != 2 || !retired || !first.draining.Load() || first.isClosed() || other != second ||
		replacement == nil || replacement.transport.kind != "quic" || !replacement.isHealthy() || replacement.dg == nil {
		t.Fatal("expected one negotiated QUIC replacement and a draining TCP session")
	}
	if _, err := stream.Write([]byte("after")); err != nil {
		t.Fatal(err)
	}
	if err := stream.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(stream); err != nil || string(got) != "after" {
		t.Fatalf("drain lost bytes or reset stream: %q, %v", got, err)
	}
	waveAWait(t, first.doneCh)
}

func TestWaveAProbeShutdown(t *testing.T) {
	t.Run("Close", func(t *testing.T) { checkWaveAProbeCancel(t, (*SOCKS5Client).Close) })
	t.Run("ResetSessions", func(t *testing.T) { checkWaveAProbeCancel(t, (*SOCKS5Client).ResetSessions) })
}

func checkWaveAProbeCancel(t *testing.T, stop func(*SOCKS5Client)) {
	entered, exited := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	fd := &FailoverDialer{
		Cooldown: 30 * time.Millisecond,
		PrimaryDialContext: func(ctx context.Context, _ string, _ time.Duration) (net.Conn, error) {
			if calls.Add(1) == 1 {
				return nil, io.EOF
			}
			close(entered)
			<-ctx.Done()
			close(exited)
			return nil, ctx.Err()
		},
	}
	out, _ := waveAClient(t, fd, 1)
	c := out.client
	if _, err := c.getOrCreateMux(); err != nil {
		t.Fatal(err)
	}
	waveAWait(t, entered) // timer fires without any new traffic
	c.muxMu.Lock()
	done := c.probeDone
	c.muxMu.Unlock()
	stop(c)
	waveAWait(t, exited)
	waveAWait(t, done)
	if calls.Load() != 2 || c.probeTimer != nil || c.muxPool[0] != nil || !fd.ReadyToReprobe() {
		t.Fatal("canceled probe left a session, timer or cooldown behind")
	}
}

func TestWaveAProbeHandshakeFailureCooldown(t *testing.T) {
	var seconds atomic.Int64
	var calls atomic.Int32
	a, b := net.Pipe()
	defer b.Close()
	fd := &FailoverDialer{
		Now: func() time.Time { return time.Unix(seconds.Load(), 0) },
		PrimaryDialContext: func(context.Context, string, time.Duration) (net.Conn, error) {
			if calls.Add(1) == 1 {
				return nil, io.EOF
			}
			return a, nil
		},
	}
	out, srv := waveAClient(t, fd, 1)
	c := out.client
	old, err := c.getOrCreateMux()
	if err != nil {
		t.Fatal(err)
	}
	seconds.Store(10)
	if s, err := c.getOrCreateMux(); err != nil || s != old {
		t.Fatal("failed to reuse fallback")
	}
	c.muxMu.Lock()
	done := c.probeDone
	c.muxMu.Unlock()
	b.Close() // transport dial worked, session handshake failed
	waveAWait(t, done)
	seconds.Store(39)
	for range 20 {
		if s, err := c.getOrCreateMux(); err != nil || s != old || !old.isHealthy() {
			t.Fatal("failure displaced healthy TCP")
		}
	}
	if fd.ReadyToReprobe() || calls.Load() != 2 || srv.stats.tcpConns.Load() != 1 {
		t.Fatal("failed probe retried early or redialed fallback")
	}
	seconds.Store(40)
	if !fd.ReadyToReprobe() {
		t.Fatal("full cooldown did not expire")
	}
}

type waveARTT struct {
	congestion.RTTStatsProvider
	rtt time.Duration
}

func (p *waveARTT) SmoothedRTT() time.Duration { return p.rtt }

func TestWaveADelayWithoutLoss(t *testing.T) {
	if targetDelay(time.Millisecond) != 3*time.Millisecond || targetDelay(40*time.Millisecond) != 6*time.Millisecond ||
		targetDelay(100*time.Millisecond) != 10*time.Millisecond {
		t.Fatal("wrong delay target")
	}
	cc := NewAdaptiveHumanCC(100*bytesPerMbps, 180*bytesPerMbps)
	path := &waveARTT{rtt: 20 * time.Millisecond}
	cc.SetRTTStatsProvider(path)
	now := cc.windowStart
	var n congestion.PacketNumber
	ack := func(ms int, mbps uint64) {
		n++
		path.rtt = time.Duration(ms) * time.Millisecond
		now = now.Add(250 * time.Millisecond)
		cc.OnPacketAcked(n, congestion.ByteCount(mbps*bytesPerMbps/4), 0, now)
	}
	ack(20, 64)
	if cc.targetRateBps != 100*bytesPerMbps {
		t.Fatal("probed despite a delivery shortfall")
	}
	baseWindow := cc.GetCongestionWindow()
	// +4 ms is already above target. Then simulate a saturated 120 ms
	// buffer for longer than the baseline window, including an ACK burst.
	for i := range 200 {
		prev := cc.targetRateBps
		switch i {
		case 0:
			ack(24, 64)
		case 1:
			ack(40, 180)
		default:
			ack(140, 64)
		}
		if !cc.delayBackoffActive || cc.targetRateBps > prev || cc.MinRTT() != 20*time.Millisecond ||
			cc.GetCongestionWindow() > baseWindow || cc.SendRateBps() > cc.targetRateBps {
			t.Fatalf("window %d: base=%s rate=%d cwnd=%d", i, cc.MinRTT(), cc.targetRateBps, cc.GetCongestionWindow())
		}
	}
	if cc.targetRateBps > 64*bytesPerMbps || baseWindow > 100*congestion.ByteCount(bytesPerMbps)*23/1000 {
		t.Fatalf("excess rate or headroom: rate=%d base window=%d", cc.targetRateBps, baseWindow)
	}
}

func TestWaveARollingMinimum(t *testing.T) {
	cc := NewAdaptiveHumanCC(0, 0)
	now := cc.windowStart
	cc.updateMinRTTLocked(20*time.Millisecond, now)
	cc.updateMinRTTLocked(21*time.Millisecond, now.Add(25*time.Second))
	cc.updateMinRTTLocked(30*time.Millisecond, now.Add(minRTTWindow+time.Second))
	if got := cc.MinRTT(); got != 21*time.Millisecond {
		t.Fatalf("lost unexpired minimum: %v", got)
	}
}

func TestWaveACCVersion(t *testing.T) {
	enabled := NewAdaptiveHumanCC(0, 0)
	SetDefaultAdaptiveCCV2(false)
	defer SetDefaultAdaptiveCCV2(true)
	legacy := NewAdaptiveHumanCC(0, 0)
	if !enabled.delayBased || legacy.delayBased {
		t.Fatal("the v2 switch must affect only new controllers")
	}
	legacy.updateMinRTTLocked(20*time.Millisecond, legacy.windowStart)
	legacy.updateMinRTTLocked(27*time.Millisecond, legacy.windowStart.Add(13*time.Second))
	if legacy.MinRTT() != 27*time.Millisecond {
		t.Fatal("legacy RTT window changed")
	}
}

func TestWaveAFlatQueueAfterAckBurst(t *testing.T) {
	cc := NewAdaptiveHumanCC(100*bytesPerMbps, 180*bytesPerMbps)
	path := &waveARTT{rtt: 20 * time.Millisecond}
	cc.SetRTTStatsProvider(path)
	now := cc.windowStart.Add(250 * time.Millisecond)
	cc.OnPacketAcked(1, 100*congestion.ByteCount(bytesPerMbps)/4-500, 0, now)
	if cc.targetRateBps != 100*bytesPerMbps {
		t.Fatal("a small delivery shortfall still triggered growth")
	}
	path.rtt = 140 * time.Millisecond
	for i := range 12 {
		mbps := uint64(64)
		if i == 0 {
			mbps = 180
		}
		now = now.Add(250 * time.Millisecond)
		cc.OnPacketAcked(congestion.PacketNumber(i+2), congestion.ByteCount(mbps*bytesPerMbps/4), 0, now)
		if cc.MinRTT() != 20*time.Millisecond {
			t.Fatal("mistook a constant bottleneck after an ACK burst for a new route")
		}
	}
}

func TestWaveAHighSpeedPacing(t *testing.T) {
	const ceiling = 180 * bytesPerMbps
	cc := NewAdaptiveHumanCC(0, ceiling)
	cc.rng.Seed(1)
	cc.SetRTTStatsProvider(&waveARTT{rtt: 20 * time.Millisecond})
	// Send only whole datagrams allowed by both the pacer and cwnd.
	// Deliver each batch after a fixed RTT; never inject synthetic goodput.
	var batches [20]congestion.ByteCount
	var flight, delivered congestion.ByteCount
	var packet congestion.PacketNumber
	now := cc.windowStart
	for ms := range 14000 {
		i := ms % len(batches)
		if acked := batches[i]; acked > 0 {
			cc.OnPacketAcked(congestion.PacketNumber(ms), acked, flight, now)
			flight -= acked
			batches[i] = 0
			if ms >= 10000 {
				delivered += acked
			}
		}
		for cc.CanSend(flight) && cc.HasPacingBudget(now) {
			packet++
			cc.OnPacketSent(now, flight, packet, defaultMaxDatagramSize, true)
			flight += defaultMaxDatagramSize
			batches[i] += defaultMaxDatagramSize
		}
		now = now.Add(time.Millisecond)
	}
	mbps := float64(delivered) / 4 / float64(bytesPerMbps)
	t.Logf("target %.1f Mbps, delivered %.2f Mbps over final 4 simulated seconds", float64(cc.targetRateBps)/float64(bytesPerMbps), mbps)
	if cc.targetRateBps != ceiling || mbps < 174 || mbps > 181 {
		t.Fatal("clean path failed to sustain the configured rate")
	}
}

func TestWaveACCNoAllocations(t *testing.T) {
	cc := NewAdaptiveHumanCC(0, 0)
	cc.SetRTTStatsProvider(&waveARTT{rtt: 20 * time.Millisecond})
	now := cc.windowStart
	if n := testing.AllocsPerRun(1000, func() {
		now = now.Add(250 * time.Millisecond)
		cc.HasPacingBudget(now)
		cc.TimeUntilSend(0)
		cc.CanSend(0)
		cc.OnPacketSent(now, 0, 1, 1200, true)
		cc.OnPacketAcked(1, 1200, 1200, now)
	}); n != 0 {
		t.Fatalf("CC hot path allocated %v times per run", n)
	}
}
