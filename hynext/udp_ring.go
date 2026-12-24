package hynext

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
)

const (
	// defaultUDPRingCap bounds queued datagrams per UDP relay ring buffer.
	// When full, the oldest datagram is dropped to eliminate head-of-line blocking.
	defaultUDPRingCap = 256
	datagramSeqSize   = 8
)

var (
	// ErrDatagramTooShort indicates a truncated encrypted QUIC DATAGRAM frame.
	ErrDatagramTooShort = errors.New("hynext: datagram shorter than header+tag")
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

// Dropped returns the number of datagrams evicted due to ring saturation.
func (q *udpRingQueue) Dropped() uint64 {
	return q.dropped.Load()
}

// DatagramAEAD encrypts unreliable RFC 9221 QUIC datagrams using directional
// AES-256-GCM keys (no ChaCha20) with an explicit 8-byte sequence header so
// out-of-order or lost datagrams never desynchronize decryption.
// Open enforces a 64-packet sliding anti-replay window after AEAD verification.
type DatagramAEAD struct {
	sendAEAD cipher.AEAD
	sendBase [GCMNonceSize]byte
	sendSeq  atomic.Uint64

	recvAEAD cipher.AEAD
	recvBase [GCMNonceSize]byte

	replayMu     sync.Mutex
	replayMaxSeq uint64
	replayMask   uint64
}

// NewDatagramAEAD derives independent directional AES-256-GCM datagram keys
// from session keys.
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
	if isServer {
		sendKey, recvKey = s2cKey, c2sKey
		sendBase, recvBase = s2cBase, c2sBase
	}
	sendAEAD, err := newAES256GCM(sendKey)
	if err != nil {
		return nil, err
	}
	recvAEAD, err := newAES256GCM(recvKey)
	if err != nil {
		return nil, err
	}
	return &DatagramAEAD{
		sendAEAD: sendAEAD,
		sendBase: sendBase,
		recvAEAD: recvAEAD,
		recvBase: recvBase,
	}, nil
}

// Seal encrypts one datagram into [seq(8)][ciphertext+tag].
func (d *DatagramAEAD) Seal(plaintext []byte) []byte {
	seq := d.sendSeq.Add(1)
	nonce := makeNonce(d.sendBase, seq)
	out := make([]byte, datagramSeqSize, datagramSeqSize+len(plaintext)+GCMTagSize)
	binary.BigEndian.PutUint64(out[0:datagramSeqSize], seq)
	return d.sendAEAD.Seal(out, nonce[:], plaintext, out[0:datagramSeqSize])
}

// Open decrypts and authenticates a datagram produced by Seal.
// Safe for out-of-order and lossy delivery; rejects replayed or too-old seqs.
func (d *DatagramAEAD) Open(packet []byte) ([]byte, error) {
	if len(packet) < datagramSeqSize+GCMTagSize {
		return nil, ErrDatagramTooShort
	}
	seq := binary.BigEndian.Uint64(packet[0:datagramSeqSize])
	if seq == 0 {
		return nil, ErrAuthFailed
	}
	// Pre-check replay window before AEAD Open to drop obvious replays cheaply.
	if !d.checkReplayWindow(seq, false) {
		return nil, ErrReplayDetected
	}
	nonce := makeNonce(d.recvBase, seq)
	plain, err := d.recvAEAD.Open(nil, nonce[:], packet[datagramSeqSize:], packet[0:datagramSeqSize])
	if err != nil {
		return nil, ErrAuthFailed
	}
	// Commit seq into the sliding window only after AEAD authentication succeeds.
	if !d.checkReplayWindow(seq, true) {
		return nil, ErrReplayDetected
	}
	return plain, nil
}

func (d *DatagramAEAD) checkReplayWindow(seq uint64, commit bool) bool {
	d.replayMu.Lock()
	defer d.replayMu.Unlock()
	if seq > d.replayMaxSeq {
		if commit {
			shift := seq - d.replayMaxSeq
			if shift >= 64 {
				d.replayMask = 1
			} else {
				d.replayMask = (d.replayMask << shift) | 1
			}
			d.replayMaxSeq = seq
		}
		return true
	}
	diff := d.replayMaxSeq - seq
	if diff >= 64 {
		return false
	}
	bit := uint64(1) << diff
	if d.replayMask&bit != 0 {
		return false
	}
	if commit {
		d.replayMask |= bit
	}
	return true
}

// datagramMux multiplexes unreliable RFC 9221 QUIC DATAGRAM frames across
// logical UDP stream IDs using [streamID(4)][udpFrame] inside DatagramAEAD.
type datagramMux struct {
	conn DatagramConn
	aead *DatagramAEAD

	mu      sync.RWMutex
	streams map[uint32]*udpRingQueue
	closed  bool
}

func newDatagramMux(conn DatagramConn, aead *DatagramAEAD) *datagramMux {
	return &datagramMux{
		conn:    conn,
		aead:    aead,
		streams: make(map[uint32]*udpRingQueue),
	}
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
	plain := make([]byte, streamIDSize+len(frame))
	binary.BigEndian.PutUint32(plain[0:streamIDSize], streamID)
	copy(plain[streamIDSize:], frame)
	return m.conn.SendDatagram(m.aead.Seal(plain))
}

func (m *datagramMux) run(ctx context.Context) {
	defer m.close()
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
	for _, q := range queues {
		q.Close()
	}
}
