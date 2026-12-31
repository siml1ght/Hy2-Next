package hynext

import (
	"math/rand"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

const (
	defaultMaxDatagramSize = congestion.ByteCount(congestion.InitialPacketSize)
	minAdaptiveCwndPackets = 32
	maxAdaptiveCwndBytes   = congestion.ByteCount(16 * 1024 * 1024)
	bytesPerMbps           = uint64(1_000_000 / 8) // decimal Mbps (125,000 B/s)
	defaultMinRateBps      = 4 * bytesPerMbps      // 4 Mbps floor
	defaultMaxRateBps      = 2000 * bytesPerMbps   // 2 Gbps runaway guard (real ceiling is measured BDP/delay)
	pacerMaxBurstPackets   = 16
	delayMaxBurstPackets   = 512
	minRTTWindow           = 45 * time.Second
	btlBwWindowSec         = 10
	queueDelayAbsThreshold = 25 * time.Millisecond
	queueDelayRelFactor    = 1.35
	delayRouteShiftWindows = 5
	delayDropDelta         = 5 * time.Millisecond
)

var configuredMaxRateBps atomic.Uint64
var disableAdaptiveCCV2 atomic.Bool

// SetDefaultAdaptiveCCV2 selects the delay-based controller for new connections
// (enabled by default). Pass false to use the v0.25.3 tuning for comparison.
func SetDefaultAdaptiveCCV2(enabled bool) {
	disableAdaptiveCCV2.Store(!enabled)
}

type rttMinimum struct {
	at  monotime.Time
	rtt time.Duration
}

type bwSample struct {
	at  monotime.Time
	bps uint64
}

func mbpsToBytesPerSec(mbps uint64) uint64 {
	const maxMbps = ^uint64(0) / bytesPerMbps
	if mbps > maxMbps {
		return ^uint64(0)
	}
	return mbps * bytesPerMbps
}

// SetDefaultMaxRateMbps sets the process-wide AdaptiveHumanCC max rate ceiling
// in decimal Mbps (0 resets to the built-in 2000 Mbps runaway guard). Race-free.
func SetDefaultMaxRateMbps(mbps uint64) {
	if mbps == 0 {
		configuredMaxRateBps.Store(0)
		return
	}
	configuredMaxRateBps.Store(mbpsToBytesPerSec(mbps))
}

// DefaultMaxRateMbps returns the active AdaptiveHumanCC max rate ceiling in decimal Mbps.
func DefaultMaxRateMbps() uint64 {
	if v := configuredMaxRateBps.Load(); v > 0 {
		return v / bytesPerMbps
	}
	return defaultMaxRateBps / bytesPerMbps
}

// AdaptiveHumanCC implements both hynext.CongestionController and
// sagernet/quic-go/congestion.CongestionControl.
//
// Key design properties:
//   - RFC 9002 §7.3.2 recovery epoch guard: at most ONE gentle backoff per RTT
//     congestion epoch, preventing compound 0.9^N collapse on multi-packet bursts.
//   - Monotonic token bucket sized for coarse timer ticks at high rates.
//   - Gentle BBR-inspired gain wave + small per-burst jitter to avoid flat Brutal shelves.
type AdaptiveHumanCC struct {
	mu sync.Mutex

	rttProvider     congestion.RTTStatsProvider
	maxDatagramSize congestion.ByteCount
	cwnd            congestion.ByteCount
	minCwnd         congestion.ByteCount
	maxCwnd         congestion.ByteCount

	// Delivery rate & recovery epoch tracking
	targetRateBps      uint64
	minRateBps         uint64
	maxRateBps         uint64
	minRTT             time.Duration
	minRTTUpdatedAt    monotime.Time
	delayBased         bool
	rttWindow          [minRTTWindow/time.Second + 1]rttMinimum
	btlBw              uint64
	btlBwUpdatedAt     monotime.Time
	btlBwWindow        [btlBwWindowSec + 1]bwSample
	delayLastRate      uint64
	delayRateDrops     int
	delayMaxRTTSeen    time.Duration
	delayBackoffActive bool
	delayStreak        int
	delayStartRTT      time.Duration
	delayMinRTTSeen    time.Duration
	largestSentPacket  congestion.PacketNumber
	recoveryEndPacket congestion.PacketNumber
	hasRecoveryEpoch  bool
	ackedBytes        uint64
	lostBytes         uint64
	windowStart       monotime.Time
	waveStep          int
	slowStart         bool
	inRecovery        bool

	// Monotonic token-bucket pacer state
	budgetBytes float64
	lastRefill  monotime.Time
	jitterMult  float64
	rng         *rand.Rand
}

// Probe/cruise gain wave so throughput looks natural rather than flat Brutal.
var gainWave = [...]float64{1.25, 1.0, 0.90, 1.05, 1.15, 0.95, 1.0, 1.10}

// NewAdaptiveHumanCC constructs an AdaptiveHumanCC tuned for high-BDP routes.
func NewAdaptiveHumanCC(initialRateBps, maxRateBps uint64) *AdaptiveHumanCC {
	if initialRateBps == 0 {
		initialRateBps = 40 * bytesPerMbps // 40 Mbps (5.0 MB/s) initial ramp
	}
	if maxRateBps == 0 {
		if v := configuredMaxRateBps.Load(); v > 0 {
			maxRateBps = v
		} else {
			maxRateBps = defaultMaxRateBps
		}
	}
	minRate := min(defaultMinRateBps, maxRateBps)
	initialRateBps = min(maxRateBps, max(minRate, initialRateBps))
	ds := defaultMaxDatagramSize
	minCwnd := ds * minAdaptiveCwndPackets
	nowMono := monotime.Now()
	return &AdaptiveHumanCC{
		delayBased:      !disableAdaptiveCCV2.Load(),
		maxDatagramSize: ds,
		cwnd:            ds * 96,
		minCwnd:         minCwnd,
		maxCwnd:         maxAdaptiveCwndBytes,
		targetRateBps:   initialRateBps,
		minRateBps:      minRate,
		maxRateBps:      maxRateBps,
		windowStart:     nowMono,
		slowStart:       true,
		budgetBytes:     float64(ds * pacerMaxBurstPackets),
		lastRefill:      nowMono,
		jitterMult:      1.0,
		rng:             rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func (c *AdaptiveHumanCC) effectiveRateLocked() float64 {
	gain := gainWave[c.waveStep%len(gainWave)]
	eff := float64(c.targetRateBps) * gain * c.jitterMult
	if c.delayBased && c.delayBackoffActive {
		eff = min(eff, float64(c.targetRateBps))
	}
	if eff < float64(c.minRateBps) {
		eff = float64(c.minRateBps)
	}
	return min(eff, float64(c.maxRateBps))
}

func (c *AdaptiveHumanCC) maxBurstLocked() float64 {
	burst := float64(c.maxDatagramSize * pacerMaxBurstPackets)
	if !c.delayBased {
		return burst
	}
	// Scale pacer headroom dynamically with targetRateBps so coarse 1-2 ms OS
	// timers do not artificially cap gigabit links (capped at 512 datagrams).
	twoTicks := float64(c.targetRateBps) * (2 * congestion.MinPacingDelay).Seconds()
	return max(burst, min(twoTicks+float64(c.maxDatagramSize), float64(delayMaxBurstPackets*c.maxDatagramSize)))
}

func (c *AdaptiveHumanCC) refillBudgetLocked(now monotime.Time) {
	if c.lastRefill.IsZero() {
		c.lastRefill = now
		c.budgetBytes = c.maxBurstLocked()
		return
	}
	if !now.After(c.lastRefill) {
		return
	}
	elapsed := now.Sub(c.lastRefill).Seconds()
	c.budgetBytes += c.effectiveRateLocked() * elapsed
	maxB := c.maxBurstLocked()
	if c.budgetBytes > maxB {
		c.budgetBytes = maxB
	}
	c.lastRefill = now
}

func (c *AdaptiveHumanCC) applyGentleBackoffLocked() {
	c.inRecovery = true
	c.slowStart = false
	newRate := uint64(float64(c.targetRateBps) * 0.92)
	if newRate < c.minRateBps {
		newRate = c.minRateBps
	}
	c.targetRateBps = newRate
	newCwnd := congestion.ByteCount(float64(c.cwnd) * 0.90)
	if newCwnd < c.minCwnd {
		newCwnd = c.minCwnd
	}
	c.cwnd = newCwnd
}

// --- hynext.CongestionController interface ---

func (c *AdaptiveHumanCC) OnAck(bytes int, rtt time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if bytes > 0 {
		c.ackedBytes += uint64(bytes)
		// The byte-level API has no packet numbers. A positive delivery
		// sample ends recovery only for losses reported via OnLoss.
		if !c.hasRecoveryEpoch {
			c.inRecovery = false
		}
	}
	c.recomputeRateLocked(rtt, monotime.Now())
}

func (c *AdaptiveHumanCC) OnLoss(bytes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if bytes > 0 {
		c.lostBytes += uint64(bytes)
	}
	if !c.inRecovery {
		c.hasRecoveryEpoch = false
		c.applyGentleBackoffLocked()
	}
}

func (c *AdaptiveHumanCC) SendRateBps() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return uint64(c.effectiveRateLocked())
}

func (c *AdaptiveHumanCC) PacingDelay(packetSize int) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if packetSize <= 0 {
		return 0
	}
	return time.Duration(float64(packetSize) / c.effectiveRateLocked() * float64(time.Second))
}

func (c *AdaptiveHumanCC) updateMinRTTLocked(rtt time.Duration, now monotime.Time) {
	if rtt <= 0 {
		return
	}
	window := 12 * time.Second // v0.25.3
	if c.delayBased {
		// One minimum per second, plus the partially expired oldest bucket.
		window = minRTTWindow
		sec := uint64(now.Sub(0) / time.Second)
		b := &c.rttWindow[sec%uint64(len(c.rttWindow))]
		if b.rtt == 0 || uint64(b.at.Sub(0)/time.Second) != sec || rtt <= b.rtt {
			*b = rttMinimum{now, rtt}
		}
	}
	if c.minRTT == 0 || rtt <= c.minRTT {
		c.minRTT = rtt
		c.minRTTUpdatedAt = now
		return
	}
	// Do not overwrite minRTT on window expiry while actively draining a queue.
	if !c.delayBackoffActive && now.Sub(c.minRTTUpdatedAt) >= window {
		c.minRTT = rtt
		c.minRTTUpdatedAt = now
		if c.delayBased {
			// Only scan when the winning sample expires.
			for i := range c.rttWindow {
				m := c.rttWindow[i]
				if m.rtt > 0 && m.rtt < c.minRTT && now.Sub(m.at) < window {
					c.minRTT, c.minRTTUpdatedAt = m.rtt, m.at
				}
			}
		}
	}
}

func targetDelay(baseRTT time.Duration) time.Duration {
	return min(10*time.Millisecond, max(3*time.Millisecond, time.Duration(float64(baseRTT)*0.15)))
}

func (c *AdaptiveHumanCC) delayCwndLocked(queued bool) congestion.ByteCount {
	// Budget at most one target delay of headroom (and at most 25% of
	// propagation BDP on very short paths). Remove it while draining.
	flight := c.minRTT
	if !queued {
		flight += min(targetDelay(c.minRTT), c.minRTT/4)
	}
	bdp := min(float64(c.maxCwnd), float64(c.targetRateBps)*flight.Seconds())
	return max(c.minCwnd, congestion.ByteCount(bdp))
}

func (c *AdaptiveHumanCC) updateBtlBwLocked(bps uint64, now monotime.Time) {
	if bps == 0 {
		return
	}
	window := time.Duration(btlBwWindowSec) * time.Second
	sec := uint64(now.Sub(0) / time.Second)
	b := &c.btlBwWindow[sec%uint64(len(c.btlBwWindow))]
	if b.bps == 0 || uint64(b.at.Sub(0)/time.Second) != sec || bps >= b.bps {
		*b = bwSample{now, bps}
	}
	if c.btlBw == 0 || bps >= c.btlBw {
		c.btlBw = bps
		c.btlBwUpdatedAt = now
		return
	}
	if now.Sub(c.btlBwUpdatedAt) >= window {
		c.btlBw = bps
		c.btlBwUpdatedAt = now
		for i := range c.btlBwWindow {
			m := c.btlBwWindow[i]
			if m.bps > c.btlBw && now.Sub(m.at) < window {
				c.btlBw, c.btlBwUpdatedAt = m.bps, m.at
			}
		}
	}
}

// BtlBwBps returns the currently tracked windowed maximum delivery rate in B/s.
func (c *AdaptiveHumanCC) BtlBwBps() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.btlBw
}

// MinRTT returns the currently tracked baseline minimum RTT.
func (c *AdaptiveHumanCC) MinRTT() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.minRTT
}

func (c *AdaptiveHumanCC) recomputeRateLocked(rtt time.Duration, now monotime.Time) {
	if c.inRecovery {
		return
	}
	if now.IsZero() {
		now = monotime.Now()
	}
	c.updateMinRTTLocked(rtt, now)
	queueDelay := max(time.Duration(0), rtt-c.minRTT)
	delayElevated := c.minRTT > 0 && queueDelay > targetDelay(c.minRTT)
	if c.delayBased && c.slowStart && c.minRTT > 0 {
		// Bound the initial flight too, before the first rate window ends.
		c.cwnd = c.delayCwndLocked(delayElevated)
	}
	elapsed := now.Sub(c.windowStart)
	minWindow := 250 * time.Millisecond
	if c.slowStart {
		minWindow = 180 * time.Millisecond
	}
	if elapsed < minWindow {
		return
	}
	measuredBps := uint64(float64(c.ackedBytes) / elapsed.Seconds())
	total := c.ackedBytes + c.lostBytes
	lossRatio := 0.0
	if total > 0 {
		lossRatio = float64(c.lostBytes) / float64(total)
	}
	if c.delayBased && lossRatio < 0.02 && measuredBps > 0 {
		c.updateBtlBwLocked(measuredBps, now)
	}

	if !c.delayBased {
		relThresh := time.Duration(float64(c.minRTT) * (queueDelayRelFactor - 1.0))
		thresh := max(queueDelayAbsThreshold, relThresh)
		delayElevated = c.minRTT > 0 && queueDelay > thresh
	}

	if delayElevated {
		if c.delayStreak == 0 {
			c.delayStartRTT = rtt
			c.delayMinRTTSeen = rtt
			c.delayMaxRTTSeen = rtt
			c.delayRateDrops = 0
		} else {
			c.delayMinRTTSeen = min(c.delayMinRTTSeen, rtt)
			if measuredBps > 0 && measuredBps < c.delayLastRate-c.delayLastRate/20 {
				c.delayRateDrops++
			}
		}
		c.delayLastRate = measuredBps
		c.delayMaxRTTSeen = max(c.delayMaxRTTSeen, rtt)
		c.delayStreak++
		if c.delayStreak >= delayRouteShiftWindows {
			flat := c.delayMinRTTSeen > c.delayStartRTT-delayDropDelta && rtt <= c.delayStartRTT+delayDropDelta
			if c.delayBased {
				// A full buffer can also look flat. Delivery must follow at
				// least three of four rate cuts; one ACK burst isn't enough.
				flat = c.delayMaxRTTSeen-c.delayMinRTTSeen <= time.Millisecond && c.delayRateDrops >= 3
			}
			if lossRatio < 0.02 && flat {
				c.minRTT = c.delayMinRTTSeen
				c.minRTTUpdatedAt = now
				clear(c.rttWindow[:])
				c.delayStreak = 0
				c.delayBackoffActive = false
				c.delayStartRTT = 0
				c.delayMinRTTSeen = 0
				delayElevated = false
			} else {
				// Queue is still draining or still growing: roll a fresh
				// 5-window observation epoch while keeping delayBackoffActive=true
				// so a one-off initial spike (e.g. 80->74ms flat) can rebase cleanly.
				c.delayStartRTT = rtt
				c.delayMinRTTSeen = rtt
				c.delayMaxRTTSeen = rtt
				c.delayRateDrops = 0
				c.delayStreak = 1
			}
		}
	}

	if delayElevated {
		// Suspend upward probing when queueing delay grows above baseline minRTT
		// to prevent bufferbloat while preserving gainWave/jitterMult stealth.
		c.slowStart = false
		c.delayBackoffActive = true
		backedOff := uint64(float64(c.targetRateBps) * 0.90)
		// Under low loss, avoid collapsing far below actually delivered goodput.
		if lossRatio < 0.02 && measuredBps > 0 {
			ref := measuredBps
			if c.delayBased && c.btlBw > 0 && c.btlBw < ref {
				ref = c.btlBw
			}
			delayFloor := max(c.minRateBps, uint64(float64(ref)*0.80))
			if backedOff < delayFloor {
				backedOff = delayFloor
			}
		}
		if c.delayBased {
			// An ACK burst must never turn the delivery floor into an increase.
			backedOff = min(backedOff, c.targetRateBps)
		}
		c.targetRateBps = backedOff
	} else {
		c.delayStreak = 0
		c.delayBackoffActive = false
		c.delayStartRTT = 0
		c.delayMinRTTSeen = 0
		if c.delayBased {
			// Only round down the fractional byte in the delivery target.
			// When the path keeps delivering cleanly with flat delay, probe
			// upward naturally without hitting a low static ceiling.
			expected := float64(c.targetRateBps) * elapsed.Seconds()
			if lossRatio < 0.05 && c.ackedBytes > 0 && float64(c.ackedBytes)+1 > expected {
				mult := 1.12
				if c.slowStart {
					mult = 1.25
				}
				c.targetRateBps = uint64(float64(c.targetRateBps) * mult)
			}
		} else if measuredBps > c.targetRateBps {
			c.targetRateBps = uint64(float64(c.targetRateBps)*0.5 + float64(measuredBps)*0.5)
		} else if lossRatio < 0.05 {
			// Probe upward gently when loss is mild (typical evening ISP jitter).
			c.targetRateBps = uint64(float64(c.targetRateBps) * 1.12)
		}
	}
	if c.targetRateBps < c.minRateBps {
		c.targetRateBps = c.minRateBps
	}
	if c.targetRateBps > c.maxRateBps {
		c.targetRateBps = c.maxRateBps
	}

	// Anchor cwnd to baseline minRTT (never bloated RTT) so queue growth cannot
	// self-amplify into bufferbloat.
	baseRTT := c.minRTT
	if baseRTT <= 0 {
		baseRTT = rtt
	}
	if c.delayBased && baseRTT > 0 {
		c.cwnd = c.delayCwndLocked(delayElevated)
	} else if baseRTT > 0 {
		cwndMult := 2.0
		if delayElevated {
			cwndMult = 1.5
		}
		bdp := congestion.ByteCount(float64(c.targetRateBps) * baseRTT.Seconds() * cwndMult)
		if bdp < c.minCwnd {
			bdp = c.minCwnd
		}
		if bdp > c.maxCwnd {
			bdp = c.maxCwnd
		}
		c.cwnd = bdp
	}

	c.ackedBytes = 0
	c.lostBytes = 0
	c.windowStart = now
	c.waveStep++
	// Refresh gentle +/-5% pacing jitter once per 250ms window (not per packet!).
	c.jitterMult = 0.95 + c.rng.Float64()*0.10
	if c.waveStep >= 2 {
		c.slowStart = false
	}
}

// --- sagernet/quic-go/congestion.CongestionControl interface ---

func (c *AdaptiveHumanCC) SetRTTStatsProvider(provider congestion.RTTStatsProvider) {
	c.mu.Lock()
	c.rttProvider = provider
	c.mu.Unlock()
}

func (c *AdaptiveHumanCC) TimeUntilSend(bytesInFlight congestion.ByteCount) monotime.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := monotime.Now()
	if bytesInFlight >= c.cwnd {
		return now.Add(time.Millisecond)
	}
	c.refillBudgetLocked(now)
	if c.budgetBytes >= float64(c.maxDatagramSize) {
		return now
	}
	deficit := float64(c.maxDatagramSize) - c.budgetBytes
	wait := time.Duration(deficit / c.effectiveRateLocked() * float64(time.Second))
	if wait < congestion.MinPacingDelay {
		wait = congestion.MinPacingDelay
	}
	return now.Add(wait)
}

func (c *AdaptiveHumanCC) HasPacingBudget(now monotime.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refillBudgetLocked(now)
	return c.budgetBytes >= float64(c.maxDatagramSize)
}

func (c *AdaptiveHumanCC) OnPacketSent(sentTime monotime.Time, bytesInFlight congestion.ByteCount, packetNumber congestion.PacketNumber, bytes congestion.ByteCount, isRetransmittable bool) {
	c.mu.Lock()
	if packetNumber > c.largestSentPacket {
		c.largestSentPacket = packetNumber
	}
	c.refillBudgetLocked(sentTime)
	c.budgetBytes -= float64(bytes)
	if c.budgetBytes < -float64(c.maxDatagramSize) {
		c.budgetBytes = -float64(c.maxDatagramSize)
	}
	c.mu.Unlock()
}

func (c *AdaptiveHumanCC) CanSend(bytesInFlight congestion.ByteCount) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytesInFlight < c.cwnd
}

func (c *AdaptiveHumanCC) MaybeExitSlowStart() {
	c.mu.Lock()
	// quic-go calls this on ordinary RTT samples before OnPacketAcked.
	if c.inRecovery || c.waveStep >= 2 || c.cwnd >= c.maxCwnd {
		c.slowStart = false
	}
	c.mu.Unlock()
}

func (c *AdaptiveHumanCC) OnPacketAcked(number congestion.PacketNumber, ackedBytes congestion.ByteCount, priorInFlight congestion.ByteCount, eventTime monotime.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Late ACKs from the old flight cannot undo a backoff, even after exit.
	if c.hasRecoveryEpoch && number <= c.recoveryEndPacket {
		return
	}
	if ackedBytes > 0 {
		c.inRecovery = false
		c.ackedBytes += uint64(ackedBytes)
		if c.slowStart && !c.delayBased {
			next := c.cwnd + ackedBytes
			if next > c.maxCwnd {
				next = c.maxCwnd
			}
			c.cwnd = next
		}
	}
	var rtt time.Duration
	if c.rttProvider != nil {
		rtt = c.rttProvider.SmoothedRTT()
	}
	if !c.delayBased {
		eventTime = monotime.Now()
	}
	c.recomputeRateLocked(rtt, eventTime)
}

func (c *AdaptiveHumanCC) OnCongestionEvent(number congestion.PacketNumber, lostBytes congestion.ByteCount, priorInFlight congestion.ByteCount) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if lostBytes > 0 {
		c.lostBytes += uint64(lostBytes)
	}
	// RFC 9002 §7.3.2: ignore additional losses belonging to the same congestion epoch.
	if c.hasRecoveryEpoch && number <= c.recoveryEndPacket {
		return
	}
	c.recoveryEndPacket = c.largestSentPacket
	c.hasRecoveryEpoch = true
	c.applyGentleBackoffLocked()
}

func (c *AdaptiveHumanCC) OnRetransmissionTimeout(packetsRetransmitted bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if packetsRetransmitted {
		c.inRecovery = true
		c.slowStart = false
		c.recoveryEndPacket = c.largestSentPacket
		c.hasRecoveryEpoch = true
		next := congestion.ByteCount(float64(c.cwnd) * 0.75)
		if next < c.minCwnd {
			next = c.minCwnd
		}
		c.cwnd = next
	}
}

func (c *AdaptiveHumanCC) SetMaxDatagramSize(size congestion.ByteCount) {
	c.mu.Lock()
	if size > 0 {
		c.maxDatagramSize = size
		c.minCwnd = size * minAdaptiveCwndPackets
		if c.cwnd < c.minCwnd {
			c.cwnd = c.minCwnd
		}
	}
	c.mu.Unlock()
}

func (c *AdaptiveHumanCC) InSlowStart() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.slowStart
}

func (c *AdaptiveHumanCC) InRecovery() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inRecovery
}

func (c *AdaptiveHumanCC) GetCongestionWindow() congestion.ByteCount {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cwnd
}
