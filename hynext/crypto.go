package hynext

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

var aeadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, AdaptiveBulkFrameSize+GCMTagSize+2)
		return &b
	},
}

const (
	// AES256KeySize is the key length for AES-256-GCM.
	AES256KeySize = 32
	// GCMNonceSize is the standard 96-bit GCM nonce size.
	GCMNonceSize = 12
	// GCMTagSize is the standard 128-bit GCM authentication tag size.
	GCMTagSize = 16

	FrameTypeConnect     byte = 0x04
	FrameTypeConnectOK   byte = 0x05
	FrameTypeStreamOpen  byte = 0x06
	FrameTypeStreamOK    byte = 0x07
	FrameTypeStreamData  byte = 0x08
	FrameTypeStreamClose byte = 0x09
	// StreamClose is a directional FIN. StreamReset terminates both directions.
	FrameTypeStreamReset byte = 0x0a
	// Hello negotiates inner protocol version and capabilities inside AEAD.
	FrameTypeHello byte = 0x0b
	// Rekey rotates directional AES-256-GCM session keys inside a live tunnel.
	FrameTypeRekey byte = 0x0c

	// AdaptiveBulkThresholdBytes switches framing from shaped initial records
	// to larger bulk records after the first 32 KB window.
	AdaptiveBulkThresholdBytes uint64 = 32 * 1024
	// AdaptiveBulkMaxPayload is the max payload per frame in adaptive bulk mode.
	AdaptiveBulkMaxPayload = 15800
	// AdaptiveBulkFrameSize is the body size used during sustained bulk transfers.
	AdaptiveBulkFrameSize = 16000
)

var (
	ErrAuthFailed    = errors.New("hynext: AEAD authentication failed")
	ErrNonceExhaust  = errors.New("hynext: AEAD nonce counter exhausted")
	ErrInvalidTarget = errors.New("hynext: invalid connect target")
)

// SessionKeys holds directional AES-256-GCM keys and base IVs derived from
// the handshake PSK and both nonces (no ChaCha20).
type SessionKeys struct {
	C2SKey       [AES256KeySize]byte
	S2CKey       [AES256KeySize]byte
	C2SNonceBase [GCMNonceSize]byte
	S2CNonceBase [GCMNonceSize]byte
}

func hkdfExpandLabel(master []byte, label string) []byte {
	mac := hmac.New(sha256.New, master)
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

// DeriveSessionKeys computes directional AES-256-GCM keys and nonce bases
// using HMAC-SHA256.
func DeriveSessionKeys(psk []byte, clientNonce, serverNonce [NonceSize]byte) *SessionKeys {
	derived := deriveHandshakeKey(psk)
	mac := hmac.New(sha256.New, derived)
	mac.Write([]byte("hynext-session-aes256gcm-v2"))
	mac.Write(clientNonce[:])
	mac.Write(serverNonce[:])
	master := mac.Sum(nil)

	var sk SessionKeys
	copy(sk.C2SKey[:], hkdfExpandLabel(master, "c2s-aes256gcm-key"))
	copy(sk.S2CKey[:], hkdfExpandLabel(master, "s2c-aes256gcm-key"))
	copy(sk.C2SNonceBase[:], hkdfExpandLabel(master, "c2s-aes256gcm-nonce")[:GCMNonceSize])
	copy(sk.S2CNonceBase[:], hkdfExpandLabel(master, "s2c-aes256gcm-nonce")[:GCMNonceSize])
	return &sk
}

func makeNonce(base [GCMNonceSize]byte, seq uint64) [GCMNonceSize]byte {
	var nonce [GCMNonceSize]byte
	copy(nonce[:], base[:])
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= seqBuf[i]
	}
	return nonce
}

func newAES256GCM(key [AES256KeySize]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// AEADFrameConn wraps a net.Conn with AES-256-GCM encrypted, mimic-shaped frames.
// It is safe for concurrent full-duplex ReadFrame and WriteFrame calls.
type AEADFrameConn struct {
	conn    net.Conn
	profile *MimicProfile
	timeout time.Duration

	sendAEAD      cipher.AEAD
	sendKey       [AES256KeySize]byte
	sendNonceBase [GCMNonceSize]byte
	sendEpoch     uint32
	sendSeq       uint64
	sendBytes     uint64
	epochBytes    uint64
	rekeyBytes    uint64
	writeFailed   bool
	lastDataWrite atomic.Int64
	hopStart      time.Time
	hopBytes      uint64
	hopper        ProtocolHopper
	adaptive      bool
	onSendRekey   func(key [AES256KeySize]byte, base [GCMNonceSize]byte, epoch uint32)
	writeMu       sync.Mutex

	recvAEAD      cipher.AEAD
	recvKey       [AES256KeySize]byte
	recvNonceBase [GCMNonceSize]byte
	recvEpoch     uint32
	recvSeq       uint64
	onRecvRekey   func(key [AES256KeySize]byte, base [GCMNonceSize]byte, epoch uint32)
	readMu        sync.Mutex
}

// NewAEADFrameConn creates an AES-256-GCM framed connection.
// Set isServer=true on the server side so directions match the client.
func NewAEADFrameConn(conn net.Conn, profile *MimicProfile, keys *SessionKeys, isServer bool, timeout time.Duration) (*AEADFrameConn, error) {
	if keys == nil {
		return nil, errors.New("hynext: nil session keys")
	}
	if profile == nil {
		profile = DefaultMimicProfile()
	} else if err := profile.Validate(); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	sendKey, recvKey := keys.C2SKey, keys.S2CKey
	sendBase, recvBase := keys.C2SNonceBase, keys.S2CNonceBase
	if isServer {
		sendKey, recvKey = keys.S2CKey, keys.C2SKey
		sendBase, recvBase = keys.S2CNonceBase, keys.C2SNonceBase
	}

	sendAEAD, err := newAES256GCM(sendKey)
	if err != nil {
		return nil, err
	}
	recvAEAD, err := newAES256GCM(recvKey)
	if err != nil {
		return nil, err
	}
	return &AEADFrameConn{
		conn:          conn,
		profile:       profile,
		timeout:       timeout,
		sendAEAD:      sendAEAD,
		sendKey:       sendKey,
		sendNonceBase: sendBase,
		rekeyBytes:    defaultRekeyBytes,
		recvAEAD:      recvAEAD,
		recvKey:       recvKey,
		recvNonceBase: recvBase,
	}, nil
}

// SetAdaptive enables adaptive record sizing (shaped first 32 KB, then bulk 16 KB frames).
func (c *AEADFrameConn) SetAdaptive(enabled bool) {
	c.writeMu.Lock()
	c.adaptive = enabled
	c.writeMu.Unlock()
}

// SetHopper attaches a ProtocolHopper that rotates the active .mimic profile
// seamlessly during a live connection without dropping inner streams.
func (c *AEADFrameConn) SetHopper(h ProtocolHopper) {
	c.writeMu.Lock()
	c.hopper = h
	c.hopStart = time.Now()
	c.hopBytes = 0
	if h != nil {
		if p := h.CurrentProfile(); p != nil {
			c.profile = p
		}
	}
	c.writeMu.Unlock()
}

func (c *AEADFrameConn) maybeHopLocked(addedBytes uint64) {
	c.hopBytes += addedBytes
	if c.hopper == nil {
		return
	}
	if !c.hopper.ShouldHop(time.Since(c.hopStart), c.hopBytes) {
		return
	}
	next, err := c.hopper.NextProfile(context.Background())
	if err != nil || next == nil {
		return
	}
	c.profile = next
	c.hopStart = time.Now()
	c.hopBytes = 0
}

// currentProfile returns the active profile safely under writeMu.
func (c *AEADFrameConn) currentProfile() *MimicProfile {
	c.writeMu.Lock()
	p := c.profile
	c.writeMu.Unlock()
	return p
}

// pickWriteSizing returns (targetBody, maxChunk) for the next DATA frame.
// Cap unused space for partial writes, including the tail of a bulk transfer.
// When a ProfileHopper is attached, bulk frame sizes also rotate per active
// .mimic profile with mild jitter so sustained downloads do not form a flat wall.
func (c *AEADFrameConn) pickWriteSizing(remainingLen int) (int, int) {
	c.writeMu.Lock()
	useBulk := c.adaptive && c.sendBytes >= AdaptiveBulkThresholdBytes && remainingLen >= 4096
	prof := c.profile
	hasHopper := c.hopper != nil
	c.writeMu.Unlock()

	if useBulk {
		bulkMax := AdaptiveBulkMaxPayload
		bulkTarget := AdaptiveBulkFrameSize
		if hasHopper && prof != nil {
			switch prof.Mode {
			case "http3-cdn":
				bulkTarget = cryptoRandInt(12000, 15200)
			case "webrtc-media", "webrtc":
				bulkTarget = cryptoRandInt(9800, 13000)
			default:
				bulkTarget = cryptoRandInt(14200, AdaptiveBulkFrameSize)
			}
			if maxP := bulkTarget - FrameHeaderSize - 64; maxP >= 4096 && maxP < bulkMax {
				bulkMax = maxP
			}
		}
		return min(bulkTarget, remainingLen+FrameHeaderSize+256), bulkMax
	}
	targetBody := prof.PickFrameSize()
	maxChunk := targetBody - FrameHeaderSize
	if maxChunk > prof.MaxPayload {
		maxChunk = prof.MaxPayload
	}
	return max(prof.Padding.MinFrame, min(targetBody, min(remainingLen, maxChunk)+FrameHeaderSize+256)), maxChunk
}

// Close closes the underlying connection.
func (c *AEADFrameConn) Close() error {
	return c.conn.Close()
}

// WriteData encrypts and writes data as one or more mimic-shaped AES-256-GCM DATA frames.
func (c *AEADFrameConn) WriteData(data []byte) (FrameStats, error) {
	var stats FrameStats
	remaining := data
	for len(remaining) > 0 {
		targetBody, maxChunk := c.pickWriteSizing(len(remaining))
		if maxChunk < 1 {
			return stats, fmt.Errorf("hynext: bucket size %d too small for data frame", targetBody)
		}
		chunkLen := len(remaining)
		if chunkLen > maxChunk {
			chunkLen = maxChunk
		}
		chunk := remaining[:chunkLen]
		remaining = remaining[chunkLen:]

		if err := c.writeSingleFrame(FrameTypeData, chunk, targetBody); err != nil {
			return stats, err
		}
		stats.FrameSizes = append(stats.FrameSizes, targetBody)
		stats.DataBytes += chunkLen
		stats.PadBytes += targetBody - FrameHeaderSize - chunkLen
		stats.WireBytes += 2 + targetBody + GCMTagSize
	}
	return stats, nil
}

// WriteControlFrame encrypts and writes a control frame (CONNECT, CONNECT_OK, CLOSE, PAD)
// with randomized padding length so idle keepalives and control exchanges never emit
// a constant-size beacon (e.g. symmetric 274B <-> 274B pings).
func (c *AEADFrameConn) WriteControlFrame(frameType byte, payload []byte) error {
	needed := FrameHeaderSize + len(payload)
	if needed > MaxWireFrameBody {
		return fmt.Errorf("%w: control payload too large (%d)", ErrInvalidFrame, len(payload))
	}
	maxPad := 240
	if needed < 256 && needed+maxPad > 256 {
		maxPad = 256 - needed
	}
	targetBody := needed + cryptoRandInt(16, max(16, maxPad))
	if targetBody > MaxWireFrameBody {
		targetBody = MaxWireFrameBody
	}
	return c.writeSingleFrame(frameType, payload, targetBody)
}

// WriteClose sends an encrypted CLOSE frame.
func (c *AEADFrameConn) WriteClose() error {
	return c.WriteControlFrame(FrameTypeClose, nil)
}

// SendEpoch returns the current AES-256-GCM sending key epoch.
func (c *AEADFrameConn) SendEpoch() uint32 {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.sendEpoch
}

// RecvEpoch returns the current AES-256-GCM receiving key epoch.
func (c *AEADFrameConn) RecvEpoch() uint32 {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.recvEpoch
}

// ForceRekey immediately rotates the outgoing AES-256-GCM key by sending an
// encrypted FrameTypeRekey under the current key and switching send state.
func (c *AEADFrameConn) ForceRekey() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.forceRekeyLocked()
}

// SetRekeyHooks registers callbacks invoked after outgoing/incoming session
// keys rotate to a new epoch (used to keep DatagramAEAD keys synchronized).
func (c *AEADFrameConn) SetRekeyHooks(onSend, onRecv func(key [AES256KeySize]byte, base [GCMNonceSize]byte, epoch uint32)) {
	c.writeMu.Lock()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	defer c.writeMu.Unlock()
	c.onSendRekey = onSend
	c.onRecvRekey = onRecv
}

func (c *AEADFrameConn) forceRekeyLocked() error {
	if c.writeFailed {
		return ErrStreamClosed
	}
	var epBuf [4]byte
	nextEpoch := c.sendEpoch + 1
	binary.BigEndian.PutUint32(epBuf[:], nextEpoch)
	needed := FrameHeaderSize + len(epBuf)
	targetBody := needed + cryptoRandInt(32, 256)
	if targetBody > MaxWireFrameBody {
		targetBody = MaxWireFrameBody
	}
	if err := c.writeSingleFrameLocked(FrameTypeRekey, epBuf[:], targetBody); err != nil {
		return err
	}
	nextKey, nextBase := deriveNextEpoch(c.sendKey, nextEpoch)
	nextAEAD, err := newAES256GCM(nextKey)
	if err != nil {
		clear(nextKey[:])
		clear(nextBase[:])
		return err
	}
	clear(c.sendKey[:])
	clear(c.sendNonceBase[:])
	c.sendAEAD = nextAEAD
	c.sendKey = nextKey
	c.sendNonceBase = nextBase
	c.sendEpoch = nextEpoch
	c.sendSeq = 0
	c.epochBytes = 0
	if c.onSendRekey != nil {
		c.onSendRekey(nextKey, nextBase, nextEpoch)
	}
	return nil
}

// ApplyTLSBinding mixes RFC 8446 §7.5 TLS channel binding material into both
// directional AES-256-GCM keys and resets sequence counters to 0.
func (c *AEADFrameConn) ApplyTLSBinding(binding []byte) error {
	if len(binding) == 0 {
		return nil
	}
	c.writeMu.Lock()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	defer c.writeMu.Unlock()

	cur := &SessionKeys{
		C2SKey:       c.sendKey,
		S2CKey:       c.recvKey,
		C2SNonceBase: c.sendNonceBase,
		S2CNonceBase: c.recvNonceBase,
	}
	bound := BindSessionKeys(cur, binding)
	clear(cur.C2SKey[:])
	clear(cur.S2CKey[:])
	clear(cur.C2SNonceBase[:])
	clear(cur.S2CNonceBase[:])
	// BindSessionKeys mixes C2SKey with c2s label and S2CKey with s2c label;
	// keep direction symmetric by mixing send/recv with identical per-key binding.
	sendAEAD, err := newAES256GCM(bound.C2SKey)
	if err != nil {
		clear(bound.C2SKey[:])
		clear(bound.S2CKey[:])
		clear(bound.C2SNonceBase[:])
		clear(bound.S2CNonceBase[:])
		return err
	}
	recvAEAD, err := newAES256GCM(bound.S2CKey)
	if err != nil {
		clear(bound.C2SKey[:])
		clear(bound.S2CKey[:])
		clear(bound.C2SNonceBase[:])
		clear(bound.S2CNonceBase[:])
		return err
	}
	clear(c.sendKey[:])
	clear(c.sendNonceBase[:])
	clear(c.recvKey[:])
	clear(c.recvNonceBase[:])
	c.sendAEAD, c.sendKey, c.sendNonceBase, c.sendSeq = sendAEAD, bound.C2SKey, bound.C2SNonceBase, 0
	c.recvAEAD, c.recvKey, c.recvNonceBase, c.recvSeq = recvAEAD, bound.S2CKey, bound.S2CNonceBase, 0
	c.epochBytes = 0
	return nil
}

// RawConn returns the underlying net.Conn (used for TLS Exporter binding).
func (c *AEADFrameConn) RawConn() net.Conn {
	return c.conn
}

// SessionKeysSnapshot returns a copy of the active directional keys mapped to
// C2S/S2C (reflecting any TLS Exporter binding or rekey already applied).
func (c *AEADFrameConn) SessionKeysSnapshot(isServer bool) *SessionKeys {
	c.writeMu.Lock()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	defer c.writeMu.Unlock()
	if isServer {
		return &SessionKeys{
			C2SKey:       c.recvKey,
			S2CKey:       c.sendKey,
			C2SNonceBase: c.recvNonceBase,
			S2CNonceBase: c.sendNonceBase,
		}
	}
	return &SessionKeys{
		C2SKey:       c.sendKey,
		S2CKey:       c.recvKey,
		C2SNonceBase: c.sendNonceBase,
		S2CNonceBase: c.recvNonceBase,
	}
}

func (c *AEADFrameConn) rotateRecvKeyLocked(nextEpoch uint32) error {
	if nextEpoch != c.recvEpoch+1 {
		return ErrInvalidRekeyEpoch
	}
	nextKey, nextBase := deriveNextEpoch(c.recvKey, nextEpoch)
	nextAEAD, err := newAES256GCM(nextKey)
	if err != nil {
		clear(nextKey[:])
		clear(nextBase[:])
		return err
	}
	clear(c.recvKey[:])
	clear(c.recvNonceBase[:])
	c.recvAEAD = nextAEAD
	c.recvKey = nextKey
	c.recvNonceBase = nextBase
	c.recvEpoch = nextEpoch
	c.recvSeq = 0
	if c.onRecvRekey != nil {
		c.onRecvRekey(nextKey, nextBase, nextEpoch)
	}
	return nil
}

func (c *AEADFrameConn) writeSingleFrame(frameType byte, payload []byte, targetBody int) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.writeSingleFrameLocked(frameType, payload, targetBody); err != nil {
		return err
	}
	if frameType != FrameTypeRekey && c.rekeyBytes > 0 && c.epochBytes >= c.rekeyBytes {
		return c.forceRekeyLocked()
	}
	return nil
}

// writeSingleStreamFrame encodes [streamID(4)][chunk] directly into the pooled
// plaintext buffer, eliminating the per-frame 16 KB encodeStreamFrame allocation.
func (c *AEADFrameConn) writeSingleStreamFrame(streamID uint32, chunk []byte, targetBody int) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	payloadLen := streamIDSize + len(chunk)
	padLen := targetBody - FrameHeaderSize - payloadLen
	if padLen < 0 {
		return fmt.Errorf("%w: payload %d exceeds body %d", ErrInvalidFrame, payloadLen, targetBody)
	}
	cipherLen := targetBody + GCMTagSize
	if cipherLen > math.MaxUint16 {
		return fmt.Errorf("%w: encrypted frame length %d exceeds uint16", ErrInvalidFrame, cipherLen)
	}
	if c.writeFailed {
		return ErrStreamClosed
	}
	if c.sendSeq == math.MaxUint64 {
		return ErrNonceExhaust
	}

	plainPtr := aeadBufPool.Get().(*[]byte)
	plainBuf := *plainPtr
	if cap(plainBuf) < targetBody {
		plainBuf = make([]byte, targetBody)
	} else {
		plainBuf = plainBuf[:targetBody]
	}
	defer func() {
		*plainPtr = plainBuf
		aeadBufPool.Put(plainPtr)
	}()

	plainBuf[0] = FrameTypeStreamData
	binary.BigEndian.PutUint16(plainBuf[1:3], uint16(payloadLen))
	binary.BigEndian.PutUint32(plainBuf[3:7], streamID)
	copy(plainBuf[7:7+len(chunk)], chunk)
	if padLen > 0 {
		if err := c.profile.FillPadding(plainBuf[7+len(chunk):]); err != nil {
			return err
		}
	}

	if err := c.sealAndWriteLocked(FrameTypeStreamData, payloadLen, plainBuf); err != nil {
		return err
	}
	if c.rekeyBytes > 0 && c.epochBytes >= c.rekeyBytes {
		return c.forceRekeyLocked()
	}
	return nil
}

func (c *AEADFrameConn) sealAndWriteLocked(frameType byte, payloadLen int, plainBuf []byte) error {
	cipherLen := len(plainBuf) + GCMTagSize
	seq := c.sendSeq
	c.sendSeq++
	c.sendBytes += uint64(payloadLen)
	c.epochBytes += uint64(payloadLen)
	c.maybeHopLocked(uint64(payloadLen))

	wirePtr := aeadBufPool.Get().(*[]byte)
	wireBuf := *wirePtr
	totalWire := 2 + cipherLen
	if cap(wireBuf) < totalWire {
		wireBuf = make([]byte, 2, totalWire)
	} else {
		wireBuf = wireBuf[:2]
	}
	defer func() {
		*wirePtr = wireBuf
		aeadBufPool.Put(wirePtr)
	}()

	binary.BigEndian.PutUint16(wireBuf[0:2], uint16(cipherLen))
	var aad [10]byte
	copy(aad[0:2], wireBuf[0:2])
	binary.BigEndian.PutUint64(aad[2:10], seq)

	nonce := makeNonce(c.sendNonceBase, seq)
	wireBuf = c.sendAEAD.Seal(wireBuf, nonce[:], plainBuf, aad[:])

	_ = c.conn.SetWriteDeadline(time.Now().Add(c.timeout))
	n, err := c.conn.Write(wireBuf)
	if err == nil && n != len(wireBuf) {
		err = io.ErrShortWrite
	}
	if err != nil {
		c.writeFailed = true
		_ = c.conn.Close()
	} else if frameType == FrameTypeStreamData || frameType == FrameTypeData {
		c.lastDataWrite.Store(time.Now().UnixNano())
	}
	return err
}

func (c *AEADFrameConn) writeSingleFrameLocked(frameType byte, payload []byte, targetBody int) error {
	padLen := targetBody - FrameHeaderSize - len(payload)
	if padLen < 0 {
		return fmt.Errorf("%w: payload %d exceeds body %d", ErrInvalidFrame, len(payload), targetBody)
	}
	cipherLen := targetBody + GCMTagSize
	if cipherLen > math.MaxUint16 {
		return fmt.Errorf("%w: encrypted frame length %d exceeds uint16", ErrInvalidFrame, cipherLen)
	}

	if c.writeFailed {
		return ErrStreamClosed
	}
	if c.sendSeq == math.MaxUint64 {
		return ErrNonceExhaust
	}

	plainPtr := aeadBufPool.Get().(*[]byte)
	plainBuf := *plainPtr
	if cap(plainBuf) < targetBody {
		plainBuf = make([]byte, targetBody)
	} else {
		plainBuf = plainBuf[:targetBody]
	}
	defer func() {
		*plainPtr = plainBuf
		aeadBufPool.Put(plainPtr)
	}()

	plainBuf[0] = frameType
	binary.BigEndian.PutUint16(plainBuf[1:3], uint16(len(payload)))
	copy(plainBuf[3:3+len(payload)], payload)
	if padLen > 0 {
		if err := c.profile.FillPadding(plainBuf[3+len(payload):]); err != nil {
			return err
		}
	}

	seq := c.sendSeq
	c.sendSeq++
	c.sendBytes += uint64(len(payload))
	c.epochBytes += uint64(len(payload))
	c.maybeHopLocked(uint64(len(payload)))

	wirePtr := aeadBufPool.Get().(*[]byte)
	wireBuf := *wirePtr
	totalWire := 2 + cipherLen
	if cap(wireBuf) < totalWire {
		wireBuf = make([]byte, 2, totalWire)
	} else {
		wireBuf = wireBuf[:2]
	}
	defer func() {
		*wirePtr = wireBuf
		aeadBufPool.Put(wirePtr)
	}()

	binary.BigEndian.PutUint16(wireBuf[0:2], uint16(cipherLen))
	var aad [10]byte
	copy(aad[0:2], wireBuf[0:2])
	binary.BigEndian.PutUint64(aad[2:10], seq)

	nonce := makeNonce(c.sendNonceBase, seq)
	wireBuf = c.sendAEAD.Seal(wireBuf, nonce[:], plainBuf, aad[:])

	_ = c.conn.SetWriteDeadline(time.Now().Add(c.timeout))
	n, err := c.conn.Write(wireBuf)
	if err == nil && n != len(wireBuf) {
		err = io.ErrShortWrite
	}
	if err != nil {
		// Poison this AEAD stream on any write failure so sendSeq can never
		// desynchronize from the peer's recvSeq on subsequent frames.
		c.writeFailed = true
		_ = c.conn.Close()
	} else if frameType == FrameTypeStreamData || frameType == FrameTypeData {
		c.lastDataWrite.Store(time.Now().UnixNano())
	}
	return err
}

// A timeout at a frame boundary is retryable while the other direction is busy.
// PAD alone must not keep a dead peer alive.
// Never retry instant timeout errors (such as *quic.IdleTimeoutError on a dead
// QUIC connection), which would otherwise spin at 100% CPU until c.timeout.
func (c *AEADFrameConn) readActiveFrame() (byte, []byte, int, error) {
	for {
		start := time.Now()
		ft, p, size, err := c.ReadFrame()
		if !isTimeoutErr(err) {
			return ft, p, size, err
		}
		// Only retry genuine per-call SetReadDeadline expirations; an instant
		// timeout (e.g. closed/idle-timed-out QUIC conn) is fatal.
		if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) < c.timeout/2 {
			return ft, p, size, err
		}
		if time.Since(time.Unix(0, c.lastDataWrite.Load())) >= c.timeout {
			return ft, p, size, err
		}
	}
}

// readFrameWithTimeout reads a single frame using a per-call read deadline
// (e.g. HandshakeTimeout for Hello/ConnectOK) without mutating c.timeout.
func (c *AEADFrameConn) readFrameWithTimeout(d time.Duration) (byte, []byte, int, error) {
	if d <= 0 {
		return c.ReadFrame()
	}
	return c.readFrame(d)
}

// ReadFrame reads, decrypts, and authenticates a single AES-256-GCM frame.
func (c *AEADFrameConn) ReadFrame() (byte, []byte, int, error) {
	return c.readFrame(c.timeout)
}

func (c *AEADFrameConn) readFrame(timeout time.Duration) (byte, []byte, int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.recvSeq == math.MaxUint64 {
		return 0, nil, 0, ErrNonceExhaust
	}

	_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
	// Once any part of a frame is consumed, resume at the exact offset. Allow
	// one extra IO interval for the entire frame, never one per fragment.
	extended := false
	readPart := func(buf []byte, header bool) error {
		n, err := io.ReadFull(c.conn, buf)
		if err == nil || (header && n == 0) {
			return err
		}
		if isTimeoutErr(err) && !extended {
			extended = true
			_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
			_, err = io.ReadFull(c.conn, buf[n:])
		}
		if err != nil {
			_ = c.conn.Close()
			return ErrTruncatedFrame
		}
		return nil
	}
	var lenBuf [2]byte
	if err := readPart(lenBuf[:], true); err != nil {
		return 0, nil, 0, err
	}
	cipherLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if cipherLen < FrameHeaderSize+GCMTagSize || cipherLen > MaxWireFrameBody+GCMTagSize {
		return 0, nil, 0, fmt.Errorf("%w: encrypted length %d", ErrInvalidFrame, cipherLen)
	}

	cipherPtr := aeadBufPool.Get().(*[]byte)
	ciphertext := *cipherPtr
	if cap(ciphertext) < cipherLen {
		ciphertext = make([]byte, cipherLen)
	} else {
		ciphertext = ciphertext[:cipherLen]
	}
	defer func() {
		*cipherPtr = ciphertext
		aeadBufPool.Put(cipherPtr)
	}()
	if err := readPart(ciphertext, false); err != nil {
		return 0, nil, 0, err
	}

	seq := c.recvSeq
	var aad [10]byte
	copy(aad[0:2], lenBuf[:])
	binary.BigEndian.PutUint64(aad[2:10], seq)

	nonce := makeNonce(c.recvNonceBase, seq)
	plain, err := c.recvAEAD.Open(ciphertext[:0], nonce[:], ciphertext, aad[:])
	if err != nil {
		return 0, nil, 0, ErrAuthFailed
	}
	c.recvSeq++

	if len(plain) < FrameHeaderSize {
		return 0, nil, 0, ErrInvalidFrame
	}
	frameType := plain[0]
	payloadLen := int(binary.BigEndian.Uint16(plain[1:3]))
	if payloadLen > len(plain)-FrameHeaderSize {
		return 0, nil, 0, fmt.Errorf("%w: payload_len %d > body %d", ErrInvalidFrame, payloadLen, len(plain))
	}
	switch frameType {
	case FrameTypeRekey:
		if payloadLen != 4 {
			return 0, nil, 0, ErrInvalidRekeyEpoch
		}
		nextEpoch := binary.BigEndian.Uint32(plain[FrameHeaderSize : FrameHeaderSize+4])
		if err := c.rotateRecvKeyLocked(nextEpoch); err != nil {
			return 0, nil, 0, err
		}
		return frameType, nil, len(plain), nil
	case FrameTypeData, FrameTypePad, FrameTypeClose, FrameTypeConnect, FrameTypeConnectOK,
		FrameTypeStreamOpen, FrameTypeStreamOK, FrameTypeStreamData, FrameTypeStreamClose, FrameTypeStreamReset, FrameTypeHello:
	default:
		return 0, nil, 0, fmt.Errorf("%w: unknown type 0x%02x", ErrInvalidFrame, frameType)
	}
	payload := make([]byte, payloadLen)
	copy(payload, plain[FrameHeaderSize:FrameHeaderSize+payloadLen])
	return frameType, payload, len(plain), nil
}
