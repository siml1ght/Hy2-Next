package hynext

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
)

const (
	// defaultUDPRingCap bounds queued datagrams per UDP relay ring buffer.
	// When full, the oldest datagram is dropped to eliminate head-of-line blocking.
	defaultUDPRingCap           = 256
	datagramSeqSize             = 8
	defaultMaxDatagramWireBytes = 1150
)

var (
	// ErrDatagramTooShort indicates a truncated encrypted QUIC DATAGRAM frame.
	ErrDatagramTooShort = errors.New("hynext: datagram shorter than header+tag")
	// ErrDatagramTooLarge indicates a datagram payload exceeds the safe wire limit
	// and must fall back to the ordered stream transport.
	ErrDatagramTooLarge = errors.New("hynext: datagram exceeds max wire size")
)

// DatagramConn represents an unreliable RFC 9221 datagram transport (e.g. QUIC).
type DatagramConn interface {
	SendDatagram(p []byte) error
	ReceiveDatagram(ctx context.Context) ([]byte, error)
}

// udpRingQueue is a bounded, non-blocking, drop-oldest ring buffer for real-time
// UDP traffic (voice, games, HTTP/3). Push never blocks the reader goroutine.
type udpRingQueue struct {
	mu      sync.Mutex
	buf     [][]byte
	head    int
	count   int
	closed  bool
	notify  chan struct{}
	dropped atomic.Uint64
}

func newUDPRingQueue(capacity int) *udpRingQueue {
	if capacity <= 0 {
		capacity = defaultUDPRingCap
	}
	return &udpRingQueue{
		buf:    make([][]byte, capacity),
		notify: make(chan struct{}, 1),
	}
}

// Push appends pkt (making a copy only if not nil) and drops the oldest entry
// if the ring is full. Never blocks.
func (q *udpRingQueue) Push(pkt []byte) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	capLen := len(q.buf)
	if q.count == capLen {
		// Drop oldest to keep latency low for real-time UDP streams.
		q.buf[q.head] = nil
		q.head = (q.head + 1) % capLen
		q.count--
		q.dropped.Add(1)
	}
	tail := (q.head + q.count) % capLen
	q.buf[tail] = pkt
	q.count++
	q.mu.Unlock()

	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// Pop returns the oldest datagram, waiting until one arrives or ctx is canceled.
func (q *udpRingQueue) Pop(ctx context.Context) ([]byte, bool) {
	for {
		q.mu.Lock()
		if q.count > 0 {
			pkt := q.buf[q.head]
			q.buf[q.head] = nil
			q.head = (q.head + 1) % len(q.buf)
			q.count--
			q.mu.Unlock()
			return pkt, true
		}
		if q.closed {
			q.mu.Unlock()
			return nil, false
		}
		q.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, false
		case <-q.notify:
		}
	}
}

// PopWait returns the oldest datagram without spawning helper goroutines.
// When wake is closed, it returns wokeByDeadlineChange=true so callers can
// re-read their updated deadline immediately.
func (q *udpRingQueue) PopWait(ctx context.Context, deadline time.Time, wake <-chan struct{}) ([]byte, bool, error) {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return nil, false, net.ErrClosed
		}
		if ctx.Err() != nil {
			q.mu.Unlock()
			return nil, false, net.ErrClosed
		}
		// Expired ReadDeadline must be respected even when datagrams are queued (Wave 1.2 P1-3).
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			q.mu.Unlock()
			return nil, false, os.ErrDeadlineExceeded
		}
		if q.count > 0 {
			pkt := q.buf[q.head]
			q.buf[q.head] = nil
			q.head = (q.head + 1) % len(q.buf)
			q.count--
			q.mu.Unlock()
			return pkt, false, nil
		}
		q.mu.Unlock()

		var timerCh <-chan time.Time
		if !deadline.IsZero() {
			rem := time.Until(deadline)
			if rem <= 0 {
				return nil, false, os.ErrDeadlineExceeded
			}
			if timer == nil {
				timer = time.NewTimer(rem)
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(rem)
			}
			timerCh = timer.C
		}

		select {
		case <-ctx.Done():
			return nil, false, net.ErrClosed
		case <-wake:
			return nil, true, nil
		case <-timerCh:
			return nil, false, os.ErrDeadlineExceeded
		case <-q.notify:
		}
	}
}

// Close wakes any waiting Pop call and stops accepting new packets.
func (q *udpRingQueue) Close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// CloseAndDrain closes the queue and drops any buffered packets so callers never
// continue transmitting stale datagrams after teardown.
func (q *udpRingQueue) CloseAndDrain() {
	q.mu.Lock()
	q.closed = true
	clear(q.buf)
	q.head = 0
	q.count = 0
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// Dropped returns the number of datagrams evicted due to ring saturation.
func (q *udpRingQueue) Dropped() uint64 {
	return q.dropped.Load()
}

type dgRecvState struct {
	aead   cipher.AEAD
	base   [GCMNonceSize]byte
	epoch  uint32
	repMu  sync.Mutex
	maxSeq uint64
	mask   uint64
}

// DatagramAEAD encrypts unreliable RFC 9221 QUIC datagrams using directional
// AES-256-GCM keys (no ChaCha20) with an explicit 8-byte sequence header so
// out-of-order or lost datagrams never desynchronize decryption.
// Open enforces a 64-packet sliding anti-replay window after AEAD verification
// and retains both previous-epoch (grace) and pre-derived next-epoch receive states.
type DatagramAEAD struct {
	isServer bool

	mu        sync.RWMutex
	sendAEAD  cipher.AEAD
	sendBase  [GCMNonceSize]byte
	sendEpoch uint32
	sendSeq   atomic.Uint64

	curRecv  *dgRecvState
	prevRecv *dgRecvState
	nextRecv *dgRecvState
}

// NewDatagramAEAD derives independent directional AES-256-GCM datagram keys
// from session keys and pre-derives epoch 1 for zero-loss early-packet receive.
func NewDatagramAEAD(keys *SessionKeys, isServer bool) (*DatagramAEAD, error) {
	if keys == nil {
		return nil, errors.New("hynext: nil session keys for datagram AEAD")
	}
	c2sKey := deriveDatagramKey(keys.C2SKey, "c2s-dg-aes256gcm")
	s2cKey := deriveDatagramKey(keys.S2CKey, "s2c-dg-aes256gcm")
	c2sBase := deriveDatagramNonce(keys.C2SNonceBase, "c2s-dg-nonce")
	s2cBase := deriveDatagramNonce(keys.S2CNonceBase, "s2c-dg-nonce")

	sendKey, recvKey := c2sKey, s2cKey
	sendBase, recvBase := c2sBase, s2cBase
	streamRecvKey := keys.S2CKey
	if isServer {
		sendKey, recvKey = s2cKey, c2sKey
		sendBase, recvBase = s2cBase, c2sBase
		streamRecvKey = keys.C2SKey
	}
	clear(c2sKey[:])
	clear(s2cKey[:])
	clear(c2sBase[:])
	clear(s2cBase[:])

	sendAEAD, err := newAES256GCM(sendKey)
	clear(sendKey[:])
	if err != nil {
		clear(recvKey[:])
		clear(sendBase[:])
		clear(recvBase[:])
		clear(streamRecvKey[:])
		return nil, err
	}
	recvAEAD, err := newAES256GCM(recvKey)
	clear(recvKey[:])
	if err != nil {
		clear(sendBase[:])
		clear(recvBase[:])
		clear(streamRecvKey[:])
		return nil, err
	}
	dg := &DatagramAEAD{
		isServer: isServer,
		sendAEAD: sendAEAD,
		sendBase: sendBase,
		curRecv: &dgRecvState{
			aead:  recvAEAD,
			base:  recvBase,
			epoch: 0,
		},
	}
	clear(sendBase[:])
	clear(recvBase[:])

	kLabel, nLabel := dg.recvLabels()
	nextStreamKey, nextStreamBase := deriveNextEpoch(streamRecvKey, 1)
	clear(streamRecvKey[:])
	nextDGKey := deriveDatagramKey(nextStreamKey, kLabel)
	nextDGBase := deriveDatagramNonce(nextStreamBase, nLabel)
	clear(nextStreamKey[:])
	clear(nextStreamBase[:])
	nextAEAD, err := newAES256GCM(nextDGKey)
	clear(nextDGKey[:])
	if err != nil {
		clear(nextDGBase[:])
		return nil, err
	}
	dg.nextRecv = &dgRecvState{
		aead:  nextAEAD,
		base:  nextDGBase,
		epoch: 1,
	}
	clear(nextDGBase[:])
	return dg, nil
}

func (d *DatagramAEAD) sendLabels() (string, string) {
	if d.isServer {
		return "s2c-dg-aes256gcm", "s2c-dg-nonce"
	}
	return "c2s-dg-aes256gcm", "c2s-dg-nonce"
}

func (d *DatagramAEAD) recvLabels() (string, string) {
	if d.isServer {
		return "c2s-dg-aes256gcm", "c2s-dg-nonce"
	}
	return "s2c-dg-aes256gcm", "s2c-dg-nonce"
}

// RotateSend derives and installs a new outgoing datagram key for epoch.
func (d *DatagramAEAD) RotateSend(streamSendKey [AES256KeySize]byte, streamSendBase [GCMNonceSize]byte, epoch uint32) error {
	kLabel, nLabel := d.sendLabels()
	nextKey := deriveDatagramKey(streamSendKey, kLabel)
	nextBase := deriveDatagramNonce(streamSendBase, nLabel)
	nextAEAD, err := newAES256GCM(nextKey)
	clear(nextKey[:])
	if err != nil {
		clear(nextBase[:])
		return err
	}
	d.mu.Lock()
	if epoch > d.sendEpoch {
		d.sendAEAD = nextAEAD
		d.sendBase = nextBase
		d.sendEpoch = epoch
		d.sendSeq.Store(0)
	}
	d.mu.Unlock()
	clear(nextBase[:])
	return nil
}

// RotateRecv derives and installs a new incoming datagram key for epoch,
// preserving the previous epoch for late packets and promoting the pre-derived
// nextRecv state (keeping its replay window) when rotating sequentially.
func (d *DatagramAEAD) RotateRecv(streamRecvKey [AES256KeySize]byte, streamRecvBase [GCMNonceSize]byte, epoch uint32) error {
	kLabel, nLabel := d.recvLabels()
	targetKey := deriveDatagramKey(streamRecvKey, kLabel)
	targetBase := deriveDatagramNonce(streamRecvBase, nLabel)
	targetAEAD, err := newAES256GCM(targetKey)
	clear(targetKey[:])
	if err != nil {
		clear(targetBase[:])
		return err
	}

	futureStreamKey, futureStreamBase := deriveNextEpoch(streamRecvKey, epoch+1)
	futureDGKey := deriveDatagramKey(futureStreamKey, kLabel)
	futureDGBase := deriveDatagramNonce(futureStreamBase, nLabel)
	clear(futureStreamKey[:])
	clear(futureStreamBase[:])
	futureAEAD, err := newAES256GCM(futureDGKey)
	clear(futureDGKey[:])
	if err != nil {
		clear(targetBase[:])
		clear(futureDGBase[:])
		return err
	}
	futureRecv := &dgRecvState{
		aead:  futureAEAD,
		base:  futureDGBase,
		epoch: epoch + 1,
	}
	clear(futureDGBase[:])

	d.mu.Lock()
	if d.curRecv != nil && epoch <= d.curRecv.epoch {
		d.mu.Unlock()
		clear(targetBase[:])
		return nil
	}
	var nextCur *dgRecvState
	if d.nextRecv != nil && d.nextRecv.epoch == epoch && d.nextRecv.base == targetBase {
		nextCur = d.nextRecv
	} else {
		nextCur = &dgRecvState{
			aead:  targetAEAD,
			base:  targetBase,
			epoch: epoch,
		}
	}
	d.prevRecv = d.curRecv
	d.curRecv = nextCur
	d.nextRecv = futureRecv
	d.mu.Unlock()
	clear(targetBase[:])
	return nil
}

// Seal encrypts one datagram into [seq(8)][ciphertext+tag].
func (d *DatagramAEAD) Seal(plaintext []byte) []byte {
	d.mu.RLock()
	defer d.mu.RUnlock()
	seq := d.sendSeq.Add(1)
	nonce := makeNonce(d.sendBase, seq)
	out := make([]byte, datagramSeqSize, datagramSeqSize+len(plaintext)+GCMTagSize)
	binary.BigEndian.PutUint64(out[0:datagramSeqSize], seq)
	return d.sendAEAD.Seal(out, nonce[:], plaintext, out[0:datagramSeqSize])
}

// Open decrypts and authenticates a datagram produced by Seal.
// Safe for out-of-order and lossy delivery; rejects replayed or too-old seqs.
// Falls back to prevRecv (late epoch N-1) and nextRecv (early epoch N+1) across
// key rotation boundaries for zero-loss rekey.
func (d *DatagramAEAD) Open(packet []byte) ([]byte, error) {
	if len(packet) < datagramSeqSize+GCMTagSize {
		return nil, ErrDatagramTooShort
	}
	d.mu.RLock()
	cur, prev, next := d.curRecv, d.prevRecv, d.nextRecv
	d.mu.RUnlock()

	plain, err := openWithState(cur, packet)
	if err == nil {
		return plain, nil
	}
	replaySeen := errors.Is(err, ErrReplayDetected)
	if prev != nil {
		plainPrev, prevErr := openWithState(prev, packet)
		if prevErr == nil {
			return plainPrev, nil
		}
		if errors.Is(prevErr, ErrReplayDetected) {
			replaySeen = true
		}
	}
	if next != nil {
		plainNext, nextErr := openWithState(next, packet)
		if nextErr == nil {
			return plainNext, nil
		}
		if errors.Is(nextErr, ErrReplayDetected) {
			replaySeen = true
		}
	}
	if replaySeen {
		return nil, ErrReplayDetected
	}
	return nil, ErrAuthFailed
}

func openWithState(st *dgRecvState, packet []byte) ([]byte, error) {
	seq := binary.BigEndian.Uint64(packet[0:datagramSeqSize])
	if seq == 0 {
		return nil, ErrAuthFailed
	}
	// Pre-check replay window before AEAD Open to drop obvious replays cheaply.
	if !st.checkReplayWindow(seq, false) {
		return nil, ErrReplayDetected
	}
	nonce := makeNonce(st.base, seq)
	plain, err := st.aead.Open(nil, nonce[:], packet[datagramSeqSize:], packet[0:datagramSeqSize])
	if err != nil {
		return nil, ErrAuthFailed
	}
	// Commit seq into the sliding window only after AEAD authentication succeeds.
	if !st.checkReplayWindow(seq, true) {
		return nil, ErrReplayDetected
	}
	return plain, nil
}

func (st *dgRecvState) checkReplayWindow(seq uint64, commit bool) bool {
	st.repMu.Lock()
	defer st.repMu.Unlock()
	if seq > st.maxSeq {
		if commit {
			shift := seq - st.maxSeq
			if shift >= 64 {
				st.mask = 1
			} else {
				st.mask = (st.mask << shift) | 1
			}
			st.maxSeq = seq
		}
		return true
	}
	diff := st.maxSeq - seq
	if diff >= 64 {
		return false
	}
	bit := uint64(1) << diff
	if st.mask&bit != 0 {
		return false
	}
	if commit {
		st.mask |= bit
	}
	return true
}

const (
	defaultInteractiveDatagramMaxBytes = 320
	defaultInteractiveDatagramTTL      = 250 * time.Millisecond
	dgHiRingCap                        = 128
	dgLoRingCap                        = 256
	dgHiBurstLimit                     = 4
)

type dgSendItem struct {
	streamID    uint32
	enqueuedAt  time.Time
	interactive bool
	plain       []byte
}

// dgSendQueue is a bounded two-class (interactive / bulk) priority ring queue
// with 4:1 weighted scheduling so interactive voice/DNS datagrams cut ahead of
// bulk UDP without starving bulk traffic.
type dgSendQueue struct {
	mu        sync.Mutex
	hi        []dgSendItem
	hiHead    int
	hiCount   int
	lo        []dgSendItem
	loHead    int
	loCount   int
	hiStreak  int
	closed    bool
	droppedHi atomic.Uint64
	droppedLo atomic.Uint64
	notify    chan struct{}
}

func newDGSendQueue() *dgSendQueue {
	return &dgSendQueue{
		hi:     make([]dgSendItem, dgHiRingCap),
		lo:     make([]dgSendItem, dgLoRingCap),
		notify: make(chan struct{}, 1),
	}
}

func (q *dgSendQueue) Push(item dgSendItem) bool {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return false
	}
	if item.interactive {
		if q.hiCount == len(q.hi) {
			q.hi[q.hiHead] = dgSendItem{}
			q.hiHead = (q.hiHead + 1) % len(q.hi)
			q.hiCount--
			q.droppedHi.Add(1)
		}
		tail := (q.hiHead + q.hiCount) % len(q.hi)
		q.hi[tail] = item
		q.hiCount++
	} else {
		if q.loCount == len(q.lo) {
			q.lo[q.loHead] = dgSendItem{}
			q.loHead = (q.loHead + 1) % len(q.lo)
			q.loCount--
			q.droppedLo.Add(1)
		}
		tail := (q.loHead + q.loCount) % len(q.lo)
		q.lo[tail] = item
		q.loCount++
	}
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return true
}

func (q *dgSendQueue) Pop(ctx context.Context) (dgSendItem, bool) {
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return dgSendItem{}, false
		}
		if q.hiCount > 0 && (q.loCount == 0 || q.hiStreak < dgHiBurstLimit) {
			item := q.hi[q.hiHead]
			q.hi[q.hiHead] = dgSendItem{}
			q.hiHead = (q.hiHead + 1) % len(q.hi)
			q.hiCount--
			if q.loCount > 0 {
				q.hiStreak++
			} else {
				q.hiStreak = 0
			}
			q.mu.Unlock()
			return item, true
		}
		if q.loCount > 0 {
			item := q.lo[q.loHead]
			q.lo[q.loHead] = dgSendItem{}
			q.loHead = (q.loHead + 1) % len(q.lo)
			q.loCount--
			q.hiStreak = 0
			q.mu.Unlock()
			return item, true
		}
		q.mu.Unlock()

		select {
		case <-ctx.Done():
			return dgSendItem{}, false
		case <-q.notify:
		}
	}
}

func (q *dgSendQueue) CloseAndDrain() {
	q.mu.Lock()
	q.closed = true
	clear(q.hi)
	clear(q.lo)
	q.hiHead = 0
	q.hiCount = 0
	q.loHead = 0
	q.loCount = 0
	q.hiStreak = 0
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *dgSendQueue) Dropped() uint64 {
	return q.droppedHi.Load() + q.droppedLo.Load()
}

// isInteractiveUDPFrame classifies an encoded [addrLen(2)][addr][dataLen(2)][data]
// frame without allocations. DNS (:53) and small datagrams (<= 320 B, typical
// Opus voice / game ticks) are marked interactive.
func isInteractiveUDPFrame(frame []byte) bool {
	if len(frame) < 4 {
		return false
	}
	addrLen := int(binary.BigEndian.Uint16(frame[0:2]))
	if 2+addrLen+2 > len(frame) {
		return false
	}
	addr := frame[2 : 2+addrLen]
	if len(addr) >= 3 && addr[len(addr)-3] == ':' && addr[len(addr)-2] == '5' && addr[len(addr)-1] == '3' {
		return true
	}
	dataLen := int(binary.BigEndian.Uint16(frame[2+addrLen : 2+addrLen+2]))
	return dataLen <= defaultInteractiveDatagramMaxBytes
}

// datagramMux multiplexes unreliable RFC 9221 QUIC DATAGRAM frames across
// logical UDP stream IDs using [streamID(4)][udpFrame] inside DatagramAEAD.
// Outgoing sends are decoupled through a bounded priority send queue so callers
// (and Close) never block on quic-go's finite datagram queue.
type datagramMux struct {
	conn DatagramConn
	aead *DatagramAEAD

	sendRing           *dgSendQueue
	maxWireBytes       atomic.Int32
	sendOnce           sync.Once
	sendDone           chan struct{}
	sendErrors         atomic.Uint64
	sendTooLarge       atomic.Uint64
	expiredInteractive atomic.Uint64
	skippedClosed      atomic.Uint64

	mu      sync.RWMutex
	streams map[uint32]*udpRingQueue
	closed  bool
}

func newDatagramMux(conn DatagramConn, aead *DatagramAEAD) *datagramMux {
	m := &datagramMux{
		conn:     conn,
		aead:     aead,
		sendRing: newDGSendQueue(),
		sendDone: make(chan struct{}),
		streams:  make(map[uint32]*udpRingQueue),
	}
	m.maxWireBytes.Store(defaultMaxDatagramWireBytes)
	return m
}

// SendDone returns a channel that closes when sendLoop has exited (or
// immediately on close if run was never started).
func (m *datagramMux) SendDone() <-chan struct{} {
	return m.sendDone
}

// Stats returns (droppedFromRing, sendErrors, tooLargeErrors).
func (m *datagramMux) Stats() (dropped, errs, tooLarge uint64) {
	return m.sendRing.Dropped(), m.sendErrors.Load(), m.sendTooLarge.Load()
}

// QoSStats returns (expiredInteractive, skippedClosedStream).
func (m *datagramMux) QoSStats() (expiredInteractive, skippedClosed uint64) {
	return m.expiredInteractive.Load(), m.skippedClosed.Load()
}

func (m *datagramMux) isStreamActive(streamID uint32) bool {
	m.mu.RLock()
	_, ok := m.streams[streamID]
	m.mu.RUnlock()
	return ok
}

func (m *datagramMux) register(streamID uint32) *udpRingQueue {
	q := newUDPRingQueue(defaultUDPRingCap)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		q.Close()
		return q
	}
	if old, ok := m.streams[streamID]; ok {
		old.Close()
	}
	m.streams[streamID] = q
	m.mu.Unlock()
	return q
}

func (m *datagramMux) unregister(streamID uint32) {
	m.mu.Lock()
	q, ok := m.streams[streamID]
	if ok {
		delete(m.streams, streamID)
	}
	m.mu.Unlock()
	if ok {
		q.Close()
	}
}

func (m *datagramMux) send(streamID uint32, frame []byte) error {
	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()
	if closed {
		return ErrMuxClosed
	}
	wireLen := datagramSeqSize + streamIDSize + len(frame) + GCMTagSize
	if wireLen > int(m.maxWireBytes.Load()) {
		return ErrDatagramTooLarge
	}
	plain := make([]byte, streamIDSize+len(frame))
	binary.BigEndian.PutUint32(plain[0:streamIDSize], streamID)
	copy(plain[streamIDSize:], frame)
	if !m.sendRing.Push(dgSendItem{
		streamID:    streamID,
		enqueuedAt:  time.Now(),
		interactive: isInteractiveUDPFrame(frame),
		plain:       plain,
	}) {
		return ErrMuxClosed
	}
	return nil
}

// sendLoop drains sendRing onto the underlying QUIC DatagramConn. Closed-stream
// packets and stale interactive datagrams are skipped BEFORE AEAD sealing so
// seq numbers are assigned strictly in wire send order (never tripping the
// receiver's 64-packet sliding replay window when hi overtakes lo) and no CPU
// is wasted encrypting dropped packets.
func (m *datagramMux) sendLoop(ctx context.Context) {
	defer close(m.sendDone)
	for {
		item, ok := m.sendRing.Pop(ctx)
		if !ok {
			return
		}
		if !m.isStreamActive(item.streamID) {
			m.skippedClosed.Add(1)
			continue
		}
		if item.interactive && time.Since(item.enqueuedAt) > defaultInteractiveDatagramTTL {
			m.expiredInteractive.Add(1)
			continue
		}
		pkt := m.aead.Seal(item.plain)
		if err := m.conn.SendDatagram(pkt); err != nil {
			var tooLarge *quic.DatagramTooLargeError
			if errors.As(err, &tooLarge) && tooLarge.MaxDatagramPayloadSize > 0 {
				m.sendTooLarge.Add(1)
				m.maxWireBytes.Store(int32(tooLarge.MaxDatagramPayloadSize))
			} else {
				m.sendErrors.Add(1)
			}
		}
	}
}

func (m *datagramMux) run(ctx context.Context) {
	defer m.close()
	m.sendOnce.Do(func() { go m.sendLoop(ctx) })
	for {
		pkt, err := m.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		plain, err := m.aead.Open(pkt)
		if err != nil || len(plain) < streamIDSize {
			continue
		}
		streamID := binary.BigEndian.Uint32(plain[0:streamIDSize])
		frame := plain[streamIDSize:]

		m.mu.RLock()
		q := m.streams[streamID]
		m.mu.RUnlock()
		if q != nil {
			q.Push(frame)
		}
	}
}

func (m *datagramMux) close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	queues := make([]*udpRingQueue, 0, len(m.streams))
	for id, q := range m.streams {
		queues = append(queues, q)
		delete(m.streams, id)
	}
	m.mu.Unlock()
	m.sendRing.CloseAndDrain()
	// If run() never launched sendLoop, close sendDone now so waiters never hang.
	m.sendOnce.Do(func() { close(m.sendDone) })
	for _, q := range queues {
		q.CloseAndDrain()
	}
}
