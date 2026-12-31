package hynext

import (
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go/monotime"
)

type SessionStage uint8

const (
	StageConnect SessionStage = iota
	StageHandshake
	StageStreamOpen
	StageFirstByte
	StageSustainedBytes
)

type MetricMask uint8

const (
	HasRTT MetricMask = 1 << iota
	HasLoss
	HasBtlBw
	HasTargetRate
	HasQueueDelay
	HasGoodput
)

type DirectionMetrics struct {
	Bytes, GoodputBytesPerSec uint64
	LastProgress              time.Time
	QuietFor                  time.Duration // silence after progress; may be intentional
	StallDuration             time.Duration
}

// SessionMetrics describes client mux payload, excluding control frames and
// out-of-band datagrams. TX means submitted to the tunnel, not acknowledged.
// RX means delivered to the local writer. Loss is local QUIC TX only.
type SessionMetrics struct {
	SessionID, SampleSeq                 uint64
	ObservedAt, ConnectedAt, HandshakeAt time.Time
	Transport                            string
	Stage                                SessionStage
	ProbeStage                           SessionStage // last probe, separate from organic application progress
	ProbeFailed                          bool
	ProbeTransport                       string
	ProbeAt                              time.Time
	TX, RX                               DirectionMetrics
	MinRTT, SRTT, RTTVar, ExcessRTT      time.Duration
	QueueDelay                           time.Duration // peak local RX queue wait in this interval
	QueuedBytes                          int64
	LossRatio                            float64
	BtlBwBytesPerSec, TargetBytesPerSec  uint64
	BtlBwAge                             time.Duration
	ActiveStreams                        int32
	StreamOpenTimeouts                   uint64
	AppLimited                           bool // no observed payload demand in this interval
	Valid                                MetricMask
	Symptom                              Symptom
	Health                               PathHealth
	Supervisor                           SupervisorState
}

// The relay only updates counters. One sampler per pool publishes immutable
// values under muxMu; reading a snapshot never advances the sample sequence.
type sessionCounters struct {
	tx, rx            atomic.Uint64
	txPending, active atomic.Int32
	opens, timeouts   atomic.Uint64
	queued, peakWait  atomic.Int64
}

var metricOrigin = time.Now()

// One timestamp per recvCh entry and one for the frame being dequeued.
// The mux reader owns tail; the relay owns head. No allocation per frame.
type streamMetrics struct {
	*sessionCounters
	times      [streamQueueDepth + 1]atomic.Int64
	head, tail int
}

func (s *streamMetrics) enqueue(n int) {
	s.queued.Add(int64(n))
	s.times[s.tail].Store(int64(time.Since(metricOrigin)))
	s.tail = (s.tail + 1) % len(s.times)
}

func (s *streamMetrics) dequeue() {
	wait := int64(time.Since(metricOrigin)) - s.times[s.head].Load()
	s.head = (s.head + 1) % len(s.times)
	for prev := s.peakWait.Load(); wait > prev; prev = s.peakWait.Load() {
		if s.peakWait.CompareAndSwap(prev, wait) {
			break
		}
	}
}

type sessionMonitor struct {
	sessionCounters
	snapshot             SessionMetrics
	sent, lost, received uint64
	path                 healthTracker
}

func (c *SOCKS5Client) SessionMetrics(slot int) (SessionMetrics, bool) {
	c.muxMu.Lock()
	defer c.muxMu.Unlock()
	if slot < 0 || slot >= len(c.muxPool) || c.muxPool[slot] == nil {
		return SessionMetrics{}, false
	}
	s := c.muxPool[slot].monitor.snapshot
	s.Supervisor = c.supervisor.state
	if s.Supervisor == SupervisorIdle && (c.probeTimer != nil || time.Now().Before(c.supervisor.retryAt)) {
		s.Supervisor = SupervisorCooldown
	}
	return s, true
}

func (o *Outbound) SessionMetrics(slot int) (SessionMetrics, bool) {
	if o == nil || o.client == nil {
		return SessionMetrics{}, false
	}
	return o.client.SessionMetrics(slot)
}

func sampleDirection(prev DirectionMetrics, total uint64, now time.Time, elapsed time.Duration, pending bool) DirectionMetrics {
	d := DirectionMetrics{Bytes: total, LastProgress: prev.LastProgress}
	if total > prev.Bytes {
		d.GoodputBytesPerSec = uint64(float64(total-prev.Bytes) / elapsed.Seconds())
		d.LastProgress = now // resolution: one sample interval
	} else if pending {
		d.StallDuration = prev.StallDuration + elapsed
	}
	if !d.LastProgress.IsZero() {
		d.QuietFor = now.Sub(d.LastProgress)
	}
	return d
}

func (m *MuxClientSession) sample(now time.Time) {
	a := &m.monitor
	s := a.snapshot
	dt := now.Sub(s.ObservedAt)
	if dt <= 0 {
		return
	}
	s.SampleSeq++
	s.Valid = HasGoodput
	s.ObservedAt = now
	s.ActiveStreams = a.active.Load()
	s.QueuedBytes = a.queued.Load()
	s.QueueDelay = time.Duration(a.peakWait.Swap(0))
	if s.QueueDelay > 0 {
		s.Valid |= HasQueueDelay
	}
	prevRX := s.RX
	s.TX = sampleDirection(s.TX, a.tx.Load(), now, dt, a.txPending.Load() > 0)
	s.RX = sampleDirection(prevRX, a.rx.Load(), now, dt, s.QueuedBytes > 0)
	s.AppLimited = s.TX.GoodputBytesPerSec == 0 && s.RX.GoodputBytesPerSec == 0 &&
		s.TX.StallDuration == 0 && s.RX.StallDuration == 0
	if a.opens.Load() > 0 && s.Stage < StageStreamOpen {
		s.Stage = StageStreamOpen
	}
	if s.RX.Bytes > prevRX.Bytes {
		if prevRX.Bytes == 0 {
			s.Stage = StageFirstByte
		} else {
			s.Stage = StageSustainedBytes
		}
	}
	if q, ok := m.ac.conn.(*quicStreamConn); ok && q.conn != nil {
		stats := q.conn.ConnectionStats()
		s.MinRTT, s.SRTT, s.RTTVar = stats.MinRTT, stats.SmoothedRTT, stats.MeanDeviation
		if cc := q.cc; cc != nil {
			cc.mu.Lock()
			s.TargetBytesPerSec, s.BtlBwBytesPerSec = cc.targetRateBps, cc.btlBw
			if cc.btlBw > 0 {
				s.BtlBwAge = monotime.Now().Sub(cc.btlBwUpdatedAt)
			}
			if cc.minRTT > 0 {
				s.MinRTT = cc.minRTT
			}
			cc.mu.Unlock()
			s.Valid |= HasTargetRate
			if s.BtlBwBytesPerSec > 0 && s.BtlBwAge < time.Duration(btlBwWindowSec)*time.Second {
				s.Valid |= HasBtlBw
			}
		}
		s.ExcessRTT = max(0, s.SRTT-s.MinRTT)
		if s.MinRTT > 0 && s.SRTT > 0 && stats.PacketsSent > a.sent && stats.PacketsReceived > a.received {
			s.Valid |= HasRTT
		}
		// Spurious losses can be reversed by a late ACK.
		s.LossRatio = 0
		if stats.PacketsSent >= a.sent && stats.PacketsSent-a.sent >= 32 && stats.PacketsLost >= a.lost {
			s.LossRatio = min(1, float64(stats.PacketsLost-a.lost)/float64(stats.PacketsSent-a.sent))
			s.Valid |= HasLoss
		}
		a.sent, a.lost, a.received = stats.PacketsSent, stats.PacketsLost, stats.PacketsReceived
	}
	s.StreamOpenTimeouts = a.timeouts.Load()
	s.Symptom = classify(s, s.StreamOpenTimeouts > a.snapshot.StreamOpenTimeouts)
	s.Health = a.path.observe(s, now)
	a.snapshot = s
}
