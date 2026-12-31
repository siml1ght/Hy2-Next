package hynext

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestSessionMetricsWindows(t *testing.T) {
	now := time.Now()
	m := &MuxClientSession{ac: &AEADFrameConn{}}
	a := &m.monitor
	a.snapshot = SessionMetrics{Transport: "tcp", ObservedAt: now, Stage: StageHandshake}
	tick := func() SessionMetrics {
		now = now.Add(time.Second)
		m.sample(now)
		return a.snapshot
	}
	a.active.Add(1)
	a.opens.Add(1)
	if s := tick(); s.Stage != StageStreamOpen || !s.AppLimited || s.Health != HealthUnknown {
		t.Fatal(s)
	}
	a.tx.Add(100)
	a.rx.Add(200)
	if s := tick(); s.Stage != StageFirstByte || s.TX.GoodputBytesPerSec != 100 || s.RX.GoodputBytesPerSec != 200 || s.Valid != HasGoodput {
		t.Fatal(s)
	}
	a.rx.Add(300)
	if s := tick(); s.Stage != StageSustainedBytes || s.RX.Bytes != 500 || s.RX.GoodputBytesPerSec != 300 || s.Health != Healthy {
		t.Fatal(s)
	}
	a.queued.Store(500)
	for range 4 {
		if s := tick(); s.Symptom != QueueDelayHigh || s.Health == Degraded {
			t.Fatal(s)
		}
	}
	a.queued.Store(0)
	a.txPending.Add(1)
	for range 4 {
		tick()
	}
	if a.snapshot.Health != Degraded || a.snapshot.Symptom != StallAfterBytes {
		t.Fatal(a.snapshot)
	}
	a.txPending.Add(-1)
	a.tx.Add(1)
	if s := tick(); s.Health != Healthy || s.TX.StallDuration != 0 {
		t.Fatal(s)
	}
	a.timeouts.Add(1)
	if s := tick(); s.Symptom != StreamOpenTimeout || s.Health != Suspect {
		t.Fatal(s)
	}
	if s := tick(); s.Symptom != NoSymptom || s.Health != HealthUnknown {
		t.Fatal(s)
	}
}

func TestPathHealthFreshness(t *testing.T) {
	var p healthTracker
	s := SessionMetrics{Valid: HasLoss, LossRatio: .15, SampleSeq: 1, ObservedAt: time.Now()}
	s.Symptom = classify(s, false)
	if s.Symptom != LossBurst {
		t.Fatal(s)
	}
	for range 5 {
		if p.observe(s, s.ObservedAt) != Suspect {
			t.Fatal("duplicate observation counted")
		}
	}
	if p.observe(s, s.ObservedAt.Add(3*time.Second)) != HealthUnknown {
		t.Fatal("stale observation counted")
	}
	for _, want := range []PathHealth{Suspect, Suspect, Degraded} {
		s.SampleSeq++
		s.ObservedAt = s.ObservedAt.Add(time.Second)
		if p.observe(s, s.ObservedAt) != want {
			t.Fatal(p)
		}
	}
	s.Valid = HasRTT
	s.ExcessRTT = 200 * time.Millisecond
	if classify(s, false) != ExcessRTTHigh {
		t.Fatal("missing delay signal")
	}
	s.AppLimited = true
	if classify(s, false) != NoSymptom {
		t.Fatal("idle treated as degradation")
	}
}

func TestSessionMetricsNoAlloc(t *testing.T) {
	m := &MuxClientSession{ac: &AEADFrameConn{}}
	c := &SOCKS5Client{muxPool: []*MuxClientSession{m}}
	stream := &streamMetrics{sessionCounters: &m.monitor.sessionCounters}
	now := time.Now()
	m.monitor.snapshot.ObservedAt = now
	if n := testing.AllocsPerRun(1000, func() {
		stream.enqueue(64)
		stream.dequeue()
		stream.queued.Add(-64)
		stream.rx.Add(64)
		now = now.Add(time.Second)
		m.sample(now)
		if s, ok := c.SessionMetrics(0); !ok || s.RX.Bytes == 0 {
			panic("snapshot missing")
		}
	}); n != 0 {
		t.Fatalf("metrics allocations: %v", n)
	}
}

func TestSupervisorProbeAndDrain(t *testing.T) {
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
	fd := &FailoverDialer{PrimaryDialContext: func(ctx context.Context, _ string, d time.Duration) (net.Conn, error) {
		return DialQUICWithObfsContext(ctx, ln.Addr().String(), "localhost", true, nil, d)
	}}
	out, srv := waveAClient(t, fd, 1)
	serverDone := make(chan struct{})
	go func() { defer close(serverDone); _ = srv.ServeQUIC(ln) }()
	defer func() { out.client.Close(); ln.Close(); waveAWait(t, serverDone) }()
	c := out.client
	c.cfg.ProbeEchoAddr = target
	conn, err := out.DialContext(t.Context(), "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	echo := func() {
		t.Helper()
		if _, err := conn.Write([]byte("alive")); err != nil {
			t.Fatal(err)
		}
		var b [5]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil || string(b[:]) != "alive" {
			t.Fatal(err, b)
		}
	}
	echo()
	c.muxMu.Lock()
	old := c.muxPool[0]
	c.muxMu.Unlock()
	deadline := time.Now().Add(time.Second)
	for old.monitor.rx.Load() != 5 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	c.muxMu.Lock()
	old.sample(time.Now())
	before := old.monitor.snapshot
	// Drive the same three independent bad windows without impairing the host.
	for range 3 {
		old.monitor.timeouts.Add(1)
		old.sample(old.monitor.snapshot.ObservedAt.Add(time.Second))
	}
	c.probeDegradedLocked(time.Now())
	done := c.probeDone
	c.muxMu.Unlock()
	if before.Transport != "quic" || before.Valid&HasTargetRate == 0 || before.TX.Bytes != 5 || before.RX.Bytes != 5 {
		t.Fatal(before)
	}
	waveAWait(t, done)
	after, ok := out.SessionMetrics(0)
	if !ok || after.Transport != "tcp" || after.ProbeStage != StageSustainedBytes || after.SessionID == before.SessionID || after.RX.Bytes != 0 || !old.draining.Load() || old.isClosed() || fd.ReadyToReprobe() {
		t.Fatal(after)
	}
	echo()
	fd.ResetCooldown()
	c.muxMu.Lock()
	c.maybeProbeLocked()
	done = c.probeDone
	c.muxMu.Unlock()
	waveAWait(t, done)
	back, _ := out.SessionMetrics(0)
	if back.Transport != "quic" || back.ProbeStage != StageSustainedBytes {
		t.Fatal(back)
	}
	echo()
}

func TestSupervisorRejectsTruncatedProbe(t *testing.T) {
	ln := tcpListener(t)
	defer ln.Close()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		// The handshake, logical open, and first 16 KiB succeed.
		_, _ = io.CopyN(conn, conn, 16*1024)
	}()
	fd := &FailoverDialer{PrimaryDialContext: func(ctx context.Context, addr string, d time.Duration) (net.Conn, error) {
		return (&net.Dialer{Timeout: d}).DialContext(ctx, "tcp", addr)
	}}
	out, _ := waveAClient(t, fd, 1)
	c := out.client
	c.cfg.ProbeEchoAddr = ln.Addr().String()
	old, err := c.getOrCreateMux()
	if err != nil {
		t.Fatal(err)
	}
	c.muxMu.Lock()
	old.monitor.snapshot.Health = Degraded
	c.probeDegradedLocked(time.Now())
	done := c.probeDone
	c.muxMu.Unlock()
	waveAWait(t, finished)
	waveAWait(t, done)
	s, ok := c.SessionMetrics(0)
	if !ok || !s.ProbeFailed || s.ProbeStage != StageFirstByte || s.Transport != "quic" ||
		old.draining.Load() || !old.isHealthy() || !fd.ReadyToReprobe() {
		t.Fatal(s)
	}
}

func TestSupervisorResetDuringEcho(t *testing.T) {
	ln := tcpListener(t)
	defer ln.Close()
	entered := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		close(entered)
		<-release
	}()
	fd := &FailoverDialer{PrimaryDialContext: func(ctx context.Context, addr string, d time.Duration) (net.Conn, error) {
		return (&net.Dialer{Timeout: d}).DialContext(ctx, "tcp", addr)
	}}
	out, _ := waveAClient(t, fd, 1)
	c := out.client
	old, err := c.getOrCreateMux()
	if err != nil {
		t.Fatal(err)
	}
	c.muxMu.Lock()
	old.monitor.snapshot.Health = Degraded
	c.probeDegradedLocked(time.Now())
	observing := c.probeDone == nil
	c.cfg.ProbeEchoAddr = ln.Addr().String()
	c.probeDegradedLocked(time.Now())
	done := c.probeDone
	c.muxMu.Unlock()
	if !observing {
		t.Fatal("observation alone started a probe")
	}
	waveAWait(t, entered)
	if s, _ := c.SessionMetrics(0); s.Supervisor != SupervisorProbing {
		t.Fatal(s)
	}
	c.ResetSessions()
	waveAWait(t, done)
	if _, ok := c.SessionMetrics(0); ok || !fd.ReadyToReprobe() {
		t.Fatal("canceled probe changed the next generation")
	}
}
