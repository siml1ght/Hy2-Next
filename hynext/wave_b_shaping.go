package hynext

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	mrand "math/rand"
	"sort"
	"sync"
	"time"
)

// FRONTConfig configures a Rayleigh-distributed startup padding schedule
// inspired by wfdef/transports/front (Gong & Goldberg, USENIX Security '20).
// Padding is emitted only during the opening window of a connection to confuse
// early-packet ML classifiers without adding steady-state bulk overhead.
type FRONTConfig struct {
	MinWindow  time.Duration // minimum Rayleigh scale parameter w (default 1s)
	MaxWindow  time.Duration // maximum Rayleigh scale parameter w (default 4s)
	MaxPackets int           // maximum dummy padding offsets sampled per connection (default 24)
	Seed       int64         // optional deterministic seed; 0 uses crypto/rand
}

func (c FRONTConfig) normalized() FRONTConfig {
	if c.MinWindow <= 0 {
		c.MinWindow = 1 * time.Second
	}
	if c.MaxWindow < c.MinWindow {
		c.MaxWindow = c.MinWindow
	}
	if c.MaxPackets <= 0 {
		c.MaxPackets = 24
	}
	return c
}

func newFrontRNG(seed int64) *mrand.Rand {
	if seed != 0 {
		return mrand.New(mrand.NewSource(seed))
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return mrand.New(mrand.NewSource(int64(binary.LittleEndian.Uint64(b[:]))))
	}
	return mrand.New(mrand.NewSource(time.Now().UnixNano()))
}

// NewFRONTSchedule generates sorted startup padding offsets drawn from a
// Rayleigh distribution (equivalent to Weibull(K=2, Lambda=sqrt(2)*w)) with
// per-connection randomized scale w and packet count n.
func NewFRONTSchedule(cfg FRONTConfig) []time.Duration {
	cfg = cfg.normalized()
	rng := newFrontRNG(cfg.Seed)

	wMin := cfg.MinWindow.Seconds()
	wMax := cfg.MaxWindow.Seconds()
	w := wMin + rng.Float64()*(wMax-wMin)
	n := 1 + rng.Intn(cfg.MaxPackets)

	offsets := make([]time.Duration, n)
	for i := 0; i < n; i++ {
		u := rng.Float64()
		if u >= 1.0 {
			u = 1.0 - 1e-12
		}
		// Rayleigh CDF inverse: F^-1(u) = w * sqrt(-2 * ln(1 - u))
		sec := w * math.Sqrt(-2.0*math.Log(1.0-u))
		offsets[i] = time.Duration(sec * float64(time.Second))
	}
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })
	return offsets
}

// ShaperState reflects the current anti-burst FSM state (inspired by
// wfdef/transports/regulator).
type ShaperState uint8

const (
	ShaperIdle ShaperState = iota
	ShaperSurge
	ShaperDecay
)

// BurstShaperConfig configures the RegulaTor-inspired anti-burst pacer that
// breaks up tight micro-bursts (HIGH_BURSTINESS) while preserving low latency
// for sparse interactive packets.
type BurstShaperConfig struct {
	BurstThreshold int           // packets within Window before entering surge shaping (default 6)
	Window         time.Duration // sliding micro-burst detection window (default 1ms)
	BaseGap        time.Duration // minimum spacing added per packet during surge (default 350µs)
	MaxGap         time.Duration // cap on smoothing delay so throughput stays healthy (default 2ms)
	DecayFactor    float64       // multiplicative decay after quiet window (default 0.5)
}

func (c BurstShaperConfig) normalized() BurstShaperConfig {
	if c.BurstThreshold <= 0 {
		c.BurstThreshold = 6
	}
	if c.Window <= 0 {
		c.Window = time.Millisecond
	}
	if c.BaseGap <= 0 {
		c.BaseGap = 350 * time.Microsecond
	}
	if c.MaxGap < c.BaseGap {
		c.MaxGap = 2 * time.Millisecond
	}
	if c.DecayFactor <= 0 || c.DecayFactor >= 1 {
		c.DecayFactor = 0.5
	}
	return c
}

// BurstShaper is a concurrency-safe anti-burst pacer.
type BurstShaper struct {
	mu           sync.Mutex
	cfg          BurstShaperConfig
	state        ShaperState
	windowStart  time.Time
	windowCount  int
	surgePackets int
	currentGap   time.Duration
}

// NewBurstShaper constructs a BurstShaper with sensible defaults.
func NewBurstShaper(cfg BurstShaperConfig) *BurstShaper {
	return &BurstShaper{
		cfg: cfg.normalized(),
	}
}

// State returns the current FSM state.
func (b *BurstShaper) State() ShaperState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// NextDelay records a packet transmission at now and returns the recommended
// extra pacing delay to break up tight micro-bursts.
func (b *BurstShaper) NextDelay(now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.windowStart.IsZero() || now.Sub(b.windowStart) >= b.cfg.Window {
		// New window: decay smoothly if we were surging.
		b.windowStart = now
		b.windowCount = 1
		if b.state == ShaperSurge || b.state == ShaperDecay {
			nextGap := time.Duration(float64(b.currentGap) * b.cfg.DecayFactor)
			if nextGap < b.cfg.BaseGap/2 {
				b.currentGap = 0
				b.surgePackets = 0
				b.state = ShaperIdle
			} else {
				b.currentGap = nextGap
				b.state = ShaperDecay
			}
		}
		return b.currentGap
	}

	b.windowCount++
	if b.windowCount <= b.cfg.BurstThreshold {
		if b.state == ShaperDecay {
			return b.currentGap
		}
		return 0
	}

	// Micro-burst detected: enter/extend surge smoothing with capped gap.
	b.state = ShaperSurge
	b.surgePackets++
	gap := time.Duration(b.surgePackets) * b.cfg.BaseGap
	if gap > b.cfg.MaxGap {
		gap = b.cfg.MaxGap
	}
	b.currentGap = gap
	return gap
}

// QoSConfig configures a 2-class priority queue separating small interactive
// frames (gaming, voice, ACKs, DNS) from bulk transfers.
type QoSConfig struct {
	InteractiveMaxBytes int // payloads <= this size enter the interactive queue (default 256)
	InteractiveCap      int // max queued interactive frames (default 128)
	BulkCap             int // max queued bulk frames (default 128)
	AntiStarvationRatio int // consecutive interactive pops before forcing 1 bulk pop (default 8)
}

func (c QoSConfig) normalized() QoSConfig {
	if c.InteractiveMaxBytes <= 0 {
		c.InteractiveMaxBytes = 256
	}
	if c.InteractiveCap <= 0 {
		c.InteractiveCap = 128
	}
	if c.BulkCap <= 0 {
		c.BulkCap = 128
	}
	if c.AntiStarvationRatio <= 0 {
		c.AntiStarvationRatio = 8
	}
	return c
}

// QoSQueue is a bounded, concurrency-safe 2-class priority queue with
// anti-starvation scheduling.
type QoSQueue[T any] struct {
	mu              sync.Mutex
	notEmpty        *sync.Cond
	cfg             QoSConfig
	interactive     []T
	bulk            []T
	consecInterPops int
	closed          bool
}

// NewQoSQueue constructs a 2-class QoSQueue.
func NewQoSQueue[T any](cfg QoSConfig) *QoSQueue[T] {
	cfg = cfg.normalized()
	q := &QoSQueue[T]{
		cfg:         cfg,
		interactive: make([]T, 0, cfg.InteractiveCap),
		bulk:        make([]T, 0, cfg.BulkCap),
	}
	q.notEmpty = sync.NewCond(&q.mu)
	return q
}

// Enqueue classifies an item by byteSize and pushes it if the target class has
// room. Returns false if the queue is closed or the class is full.
func (q *QoSQueue[T]) Enqueue(item T, byteSize int) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return false
	}
	if byteSize <= q.cfg.InteractiveMaxBytes {
		if len(q.interactive) >= q.cfg.InteractiveCap {
			return false
		}
		q.interactive = append(q.interactive, item)
	} else {
		if len(q.bulk) >= q.cfg.BulkCap {
			return false
		}
		q.bulk = append(q.bulk, item)
	}
	q.notEmpty.Signal()
	return true
}

// Dequeue blocks until an item is available or the queue is closed and drained.
// Returns (zero, false) once closed and empty.
func (q *QoSQueue[T]) Dequeue() (T, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	for len(q.interactive) == 0 && len(q.bulk) == 0 && !q.closed {
		q.notEmpty.Wait()
	}
	var zero T
	if len(q.interactive) == 0 && len(q.bulk) == 0 {
		return zero, false
	}

	useBulk := len(q.interactive) == 0 ||
		(len(q.bulk) > 0 && q.consecInterPops >= q.cfg.AntiStarvationRatio)

	if useBulk {
		item := q.bulk[0]
		q.bulk[0] = zero
		q.bulk = q.bulk[1:]
		if len(q.bulk) == 0 {
			q.bulk = q.bulk[:0]
		}
		q.consecInterPops = 0
		return item, true
	}

	item := q.interactive[0]
	q.interactive[0] = zero
	q.interactive = q.interactive[1:]
	if len(q.interactive) == 0 {
		q.interactive = q.interactive[:0]
	}
	q.consecInterPops++
	return item, true
}

// Close stops accepting new items and wakes all blocked Dequeue callers.
func (q *QoSQueue[T]) Close() {
	q.mu.Lock()
	q.closed = true
	q.notEmpty.Broadcast()
	q.mu.Unlock()
}
