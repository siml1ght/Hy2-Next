package hynext

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// ObfsSaltSize is the per-packet 16-byte random IV prepended by ObfsPacketConn v2.
	ObfsSaltSize = aes.BlockSize // 16 bytes for AES-256-CTR IV

	obfsPadLenSize      = 1
	obfsMaxRandomPad    = 64
	obfsMaxPacketBytes  = 1420 // stay below 1500B Ethernet MTU to avoid fragmentation
	obfsDefaultBufSize  = 4096
	obfsMaxTrackedPeers = 4096
	obfsPeerTTL         = 15 * time.Minute

	stunHeaderSize = 20 // RFC 5389 §6: type(2) + length(2) + magic cookie(4) + transaction ID(12)
	dtlsHeaderSize = 13 // RFC 6347 §4.1: content_type(1) + version(2) + epoch(2) + seq(6) + length(2)

	dtlsContentTypeAppData byte = 0x17
	dtlsVersion12Major     byte = 0xfe
	dtlsVersion12Minor     byte = 0xfd
)

// ObfsMode selects the outer UDP wire framing used by ObfsPacketConn v2.
type ObfsMode string

const (
	// ObfsModeRaw sends pure AES-256-CTR ciphertext with 16B IV (default on client, v0.15+ compat).
	ObfsModeRaw ObfsMode = "raw"
	// ObfsModeSTUN prepends a 20-byte RFC 5389 STUN header (type, 4-byte-aligned
	// length, magic cookie, random 12-byte transaction ID) before the IV so
	// outer UDP packets resemble WebRTC/STUN traffic instead of white noise.
	ObfsModeSTUN ObfsMode = "stun"
	// ObfsModeDTLS prepends a 13-byte RFC 6347 DTLS 1.2 Application Data record
	// header (0x17, 0xfefd, epoch=1, monotonic 48-bit seq, length) before the IV.
	ObfsModeDTLS ObfsMode = "dtls"
	// ObfsModeAuto (server-side) accepts ObfsModeRaw, ObfsModeSTUN, and
	// ObfsModeDTLS simultaneously on the same UDP socket and replies to each
	// peer in the framing mode it last authenticated with.
	ObfsModeAuto ObfsMode = "auto"
)

const (
	obfsModeRawInt int32 = iota
	obfsModeSTUNInt
	obfsModeDTLSInt
	obfsModeAutoInt
)

func obfsModeToInt(mode ObfsMode) (int32, error) {
	switch mode {
	case "", ObfsModeRaw:
		return obfsModeRawInt, nil
	case ObfsModeSTUN:
		return obfsModeSTUNInt, nil
	case ObfsModeDTLS:
		return obfsModeDTLSInt, nil
	case ObfsModeAuto:
		return obfsModeAutoInt, nil
	default:
		return 0, fmt.Errorf("hynext: unsupported obfs mode %q (use raw, stun, dtls, or auto)", mode)
	}
}

func obfsIntToMode(v int32) ObfsMode {
	switch v {
	case obfsModeSTUNInt:
		return ObfsModeSTUN
	case obfsModeDTLSInt:
		return ObfsModeDTLS
	case obfsModeAutoInt:
		return ObfsModeAuto
	default:
		return ObfsModeRaw
	}
}

var (
	stunMagicCookie = [4]byte{0x21, 0x12, 0xA4, 0x42}
	// Request/indication types only (no 0x0101 response class on wire).
	stunMsgTypes = [2]uint16{0x0001, 0x0011}
)

func isValidSTUNMsgType(t uint16) bool {
	return t == 0x0001 || t == 0x0011
}

var defaultObfsMode atomic.Int32

// SetDefaultObfsMode configures the default outer UDP mode used by newly
// constructed ObfsPacketConn instances ("raw", "stun", or "auto"). Race-free.
func SetDefaultObfsMode(mode ObfsMode) error {
	v, err := obfsModeToInt(mode)
	if err != nil {
		return err
	}
	defaultObfsMode.Store(v)
	return nil
}

type peerModeEntry struct {
	mode     int32
	seenNano int64
	txSeq    *atomic.Uint64
}

var obfsBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, obfsDefaultBufSize)
		return &b
	},
}

// ObfsPacketConn wraps a UDP net.PacketConn with hardware-accelerated AES-256-CTR
// (no ChaCha20) using a fresh 16-byte random IV and randomized trailing padding
// (0..64 B) per datagram so neither QUIC Initial headers nor fixed 1208B lengths
// are exposed on the wire.
//
// Wire format: [iv(16)] || AES-256-CTR(key, iv, [padLen(1)][payload][randomPad(padLen)]).
type ObfsPacketConn struct {
	net.PacketConn
	block         cipher.Block
	mode          atomic.Int32
	quicFilter    atomic.Bool
	droppedProbes atomic.Uint64

	peerMu    sync.RWMutex
	peerModes map[string]peerModeEntry
	dtlsTxSeq atomic.Uint64

	hopEnabled   atomic.Bool
	hopRange     PortRange
	hopMin       time.Duration
	hopMax       time.Duration
	hopNextNano  atomic.Int64
	hopPort      atomic.Int32
	hopCount     atomic.Uint64
	hopMu        sync.Mutex
	hopCanonical atomic.Pointer[net.UDPAddr]
}

// SetPortHop enables transparent in-session UDP destination port hopping across
// pr every [minInterval, maxInterval] without interrupting the active QUIC session.
// Replies are mapped back to the original dialed remote address for quic-go.
func (o *ObfsPacketConn) SetPortHop(pr PortRange, minInterval, maxInterval time.Duration) {
	if pr.Start < 1 || pr.End > 65535 || pr.Start >= pr.End {
		return
	}
	if minInterval <= 0 {
		minInterval = 15 * time.Second
	}
	if maxInterval < minInterval {
		maxInterval = minInterval
	}
	o.hopMu.Lock()
	o.hopRange = pr
	o.hopMin = minInterval
	o.hopMax = maxInterval
	o.hopMu.Unlock()
	o.hopPort.Store(int32(cryptoRandInt(pr.Start, pr.End)))
	o.hopNextNano.Store(time.Now().Add(cryptoRandDuration(minInterval, maxInterval)).UnixNano())
	o.hopEnabled.Store(true)
}

// HopCount returns how many in-session destination port hops have occurred.
func (o *ObfsPacketConn) HopCount() uint64 {
	return o.hopCount.Load()
}

func (o *ObfsPacketConn) hopWriteAddr(addr net.Addr) net.Addr {
	if !o.hopEnabled.Load() {
		return addr
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return addr
	}
	now := time.Now().UnixNano()
	if now >= o.hopNextNano.Load() {
		o.hopMu.Lock()
		if now >= o.hopNextNano.Load() {
			nextPort := cryptoRandInt(o.hopRange.Start, o.hopRange.End)
			o.hopPort.Store(int32(nextPort))
			o.hopNextNano.Store(time.Now().Add(cryptoRandDuration(o.hopMin, o.hopMax)).UnixNano())
			o.hopCount.Add(1)
		}
		o.hopMu.Unlock()
	}
	if o.hopCanonical.Load() == nil {
		cp := *ua
		o.hopCanonical.CompareAndSwap(nil, &cp)
	}
	p := int(o.hopPort.Load())
	if p < 1 || p > 65535 || p == ua.Port {
		return addr
	}
	hopped := *ua
	hopped.Port = p
	return &hopped
}

func (o *ObfsPacketConn) restoreCanonicalAddr(addr net.Addr) net.Addr {
	if !o.hopEnabled.Load() {
		return addr
	}
	if canon := o.hopCanonical.Load(); canon != nil {
		return canon
	}
	return addr
}

// NewObfsPacketConn constructs an ObfsPacketConn v2 keyed from psk using AES-256.
func NewObfsPacketConn(inner net.PacketConn, psk []byte) *ObfsPacketConn {
	key := sha256.Sum256(append([]byte("hynext-quic-obfs-aes256ctr-v2:"), psk...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	o := &ObfsPacketConn{
		PacketConn: inner,
		block:      block,
	}
	o.mode.Store(defaultObfsMode.Load())
	o.dtlsTxSeq.Store(uint64(cryptoRandInt(1, 1024)))
	return o
}

// SetMode selects ObfsModeRaw, ObfsModeSTUN, or ObfsModeAuto (server dual-mode).
func (o *ObfsPacketConn) SetMode(mode ObfsMode) {
	if v, err := obfsModeToInt(mode); err == nil {
		o.mode.Store(v)
	}
}

// Mode returns the active ObfsMode of this connection.
func (o *ObfsPacketConn) Mode() ObfsMode {
	return obfsIntToMode(o.mode.Load())
}

func (o *ObfsPacketConn) recordPeerMode(addr net.Addr, mode int32) {
	if addr == nil {
		return
	}
	key := addr.String()
	now := time.Now().UnixNano()
	o.peerMu.RLock()
	if e, ok := o.peerModes[key]; ok && e.mode == mode && now-e.seenNano < int64(time.Minute) {
		o.peerMu.RUnlock()
		return
	}
	o.peerMu.RUnlock()

	o.peerMu.Lock()
	defer o.peerMu.Unlock()
	if o.peerModes == nil {
		o.peerModes = make(map[string]peerModeEntry, 64)
	}
	if _, exists := o.peerModes[key]; !exists && len(o.peerModes) >= obfsMaxTrackedPeers {
		cutoff := now - int64(obfsPeerTTL)
		evicted := 0
		for k, v := range o.peerModes {
			if v.seenNano < cutoff {
				delete(o.peerModes, k)
				evicted++
			}
		}
		if evicted == 0 {
			var oldestKey string
			var oldestTime int64 = 1<<63 - 1
			for k, v := range o.peerModes {
				if v.seenNano < oldestTime {
					oldestTime = v.seenNano
					oldestKey = k
				}
			}
			if oldestKey != "" {
				delete(o.peerModes, oldestKey)
			}
		}
	}
	var seq *atomic.Uint64
	if prev, ok := o.peerModes[key]; ok && prev.txSeq != nil {
		seq = prev.txSeq
	} else if mode == obfsModeDTLSInt {
		seq = new(atomic.Uint64)
		seq.Store(uint64(cryptoRandInt(1, 1024)))
	}
	o.peerModes[key] = peerModeEntry{mode: mode, seenNano: now, txSeq: seq}
}

func (o *ObfsPacketConn) peerModeAndSeq(addr net.Addr) (int32, uint64) {
	if addr == nil {
		return obfsModeRawInt, 0
	}
	key := addr.String()
	o.peerMu.RLock()
	e := o.peerModes[key]
	o.peerMu.RUnlock()
	if e.mode == obfsModeDTLSInt {
		if e.txSeq != nil {
			return obfsModeDTLSInt, e.txSeq.Add(1)
		}
		return obfsModeDTLSInt, o.dtlsTxSeq.Add(1)
	}
	return e.mode, 0
}

func isValidDTLSHeader(buf []byte, totalLen int) bool {
	if totalLen <= dtlsHeaderSize+ObfsSaltSize+obfsPadLenSize {
		return false
	}
	if buf[0] != dtlsContentTypeAppData || buf[1] != dtlsVersion12Major || buf[2] != dtlsVersion12Minor {
		return false
	}
	if binary.BigEndian.Uint16(buf[3:5]) < 1 {
		return false
	}
	return int(binary.BigEndian.Uint16(buf[11:13])) == totalLen-dtlsHeaderSize
}

func writeDTLSHeader(dst []byte, seq uint64, fragLen int) {
	dst[0] = dtlsContentTypeAppData
	dst[1] = dtlsVersion12Major
	dst[2] = dtlsVersion12Minor
	binary.BigEndian.PutUint16(dst[3:5], 1) // epoch = 1 (post-ChangeCipherSpec)
	s := seq & 0x0000ffffffffffff
	dst[5] = byte(s >> 40)
	dst[6] = byte(s >> 32)
	dst[7] = byte(s >> 24)
	dst[8] = byte(s >> 16)
	dst[9] = byte(s >> 8)
	dst[10] = byte(s)
	binary.BigEndian.PutUint16(dst[11:13], uint16(fragLen))
}

func isValidSTUNHeader(buf []byte, totalLen int) bool {
	if totalLen <= stunHeaderSize+ObfsSaltSize+obfsPadLenSize {
		return false
	}
	msgType := binary.BigEndian.Uint16(buf[0:2])
	msgLen := binary.BigEndian.Uint16(buf[2:4])
	return isValidSTUNMsgType(msgType) &&
		buf[4] == stunMagicCookie[0] && buf[5] == stunMagicCookie[1] &&
		buf[6] == stunMagicCookie[2] && buf[7] == stunMagicCookie[3] &&
		msgLen%4 == 0 && int(msgLen) == totalLen-stunHeaderSize
}

func (o *ObfsPacketConn) tryDecrypt(enc, scratch, dst []byte, checkQUIC bool) (int, bool) {
	if len(enc) <= ObfsSaltSize+obfsPadLenSize {
		return 0, false
	}
	ct := enc[ObfsSaltSize:]
	plain := scratch[:len(ct)]
	o.xorStream(plain, ct, enc[:ObfsSaltSize])
	padLen := int(plain[0])
	if padLen > obfsMaxRandomPad || 1+padLen >= len(plain) {
		return 0, false
	}
	payload := plain[1 : len(plain)-padLen]
	if len(payload) > len(dst) {
		payload = payload[:len(dst)]
	}
	if checkQUIC && !isPlausibleQUICPacket(payload) {
		return 0, false
	}
	copy(dst, payload)
	return len(payload), true
}

// SetQUICFilter enables stateless dropping of unscrambled payloads that do not
// resemble a valid QUIC v1/v2 packet header (mitigates active UDP probes).
func (o *ObfsPacketConn) SetQUICFilter(enabled bool) {
	o.quicFilter.Store(enabled)
}

// DroppedProbes returns the number of malformed or probe UDP packets silently dropped.
func (o *ObfsPacketConn) DroppedProbes() uint64 {
	return o.droppedProbes.Load()
}

func isPlausibleQUICPacket(p []byte) bool {
	if len(p) < 18 {
		return false
	}
	b0 := p[0]
	// RFC 9000 §17.2/17.3: Fixed Bit (0x40) is set on QUIC v1/v2 long & short headers.
	if b0&0x40 == 0 {
		return false
	}
	if b0&0x80 != 0 {
		// Long header: check QUIC v1 (0x00000001) or QUIC v2 (0x6b3343cf).
		ver := binary.BigEndian.Uint32(p[1:5])
		return ver == 0x00000001 || ver == 0x6b3343cf
	}
	// Short header (1-RTT): at least 1 header byte + DCID + 16-byte AEAD tag.
	return len(p) >= 21
}

// SetReadBuffer forwards UDP socket buffer tuning to the underlying *net.UDPConn.
func (o *ObfsPacketConn) SetReadBuffer(bytes int) error {
	if uc, ok := o.PacketConn.(*net.UDPConn); ok {
		return uc.SetReadBuffer(bytes)
	}
	return nil
}

// SetWriteBuffer forwards UDP socket buffer tuning to the underlying *net.UDPConn.
func (o *ObfsPacketConn) SetWriteBuffer(bytes int) error {
	if uc, ok := o.PacketConn.(*net.UDPConn); ok {
		return uc.SetWriteBuffer(bytes)
	}
	return nil
}

func (o *ObfsPacketConn) xorStream(dst, src, iv []byte) {
	cipher.NewCTR(o.block, iv).XORKeyStream(dst, src)
}

// WriteTo prepends a fresh 16-byte IV, adds randomized trailing padding (0..64 B
// within MTU), and encrypts the datagram with AES-256-CTR.
func (o *ObfsPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	wireMode := obfsModeRawInt
	var dtlsSeq uint64
	switch o.mode.Load() {
	case obfsModeSTUNInt:
		wireMode = obfsModeSTUNInt
	case obfsModeDTLSInt:
		wireMode = obfsModeDTLSInt
		dtlsSeq = o.dtlsTxSeq.Add(1)
	case obfsModeAutoInt:
		wireMode, dtlsSeq = o.peerModeAndSeq(addr)
	}
	prefixLen := 0
	switch wireMode {
	case obfsModeSTUNInt:
		prefixLen = stunHeaderSize
	case obfsModeDTLSInt:
		prefixLen = dtlsHeaderSize
	}
	padLen := 0
	limit := 0
	maxRoom := obfsMaxPacketBytes - (prefixLen + ObfsSaltSize + obfsPadLenSize + len(p))
	if maxRoom > 0 {
		limit = min(obfsMaxRandomPad, maxRoom)
		padLen = cryptoRandInt(0, limit)
	}
	if wireMode == obfsModeSTUNInt {
		// RFC 5389 §6: Message Length MUST be a multiple of 4 bytes.
		bodyLen := ObfsSaltSize + obfsPadLenSize + len(p) + padLen
		if rem := bodyLen % 4; rem != 0 {
			add := 4 - rem
			if padLen+add <= limit {
				padLen += add
			} else if padLen >= rem {
				padLen -= rem
			} else {
				padLen += add
			}
		}
	}
	need := prefixLen + ObfsSaltSize + obfsPadLenSize + len(p) + padLen
	var out []byte
	var pooled *[]byte
	if need <= obfsDefaultBufSize {
		pooled = obfsBufPool.Get().(*[]byte)
		out = (*pooled)[:need]
		defer obfsBufPool.Put(pooled)
	} else {
		out = make([]byte, need)
	}
	encStart := 0
	fragLen := ObfsSaltSize + obfsPadLenSize + len(p) + padLen
	switch wireMode {
	case obfsModeSTUNInt:
		// Valid 20-byte RFC 5389 STUN header with random type and transaction ID.
		msgType := stunMsgTypes[cryptoRandInt(0, len(stunMsgTypes)-1)]
		binary.BigEndian.PutUint16(out[0:2], msgType)
		binary.BigEndian.PutUint16(out[2:4], uint16(fragLen))
		copy(out[4:8], stunMagicCookie[:])
		if _, err := io.ReadFull(rand.Reader, out[8:20]); err != nil {
			return 0, err
		}
		encStart = stunHeaderSize
	case obfsModeDTLSInt:
		// Authentic 13-byte RFC 6347 DTLS 1.2 Application Data header.
		writeDTLSHeader(out[0:dtlsHeaderSize], dtlsSeq, fragLen)
		encStart = dtlsHeaderSize
	}
	if _, err := io.ReadFull(rand.Reader, out[encStart:encStart+ObfsSaltSize]); err != nil {
		return 0, err
	}
	// Build plaintext in-place after the 16B IV, then encrypt in-place with AES-256-CTR.
	body := out[encStart+ObfsSaltSize:]
	body[0] = byte(padLen)
	copy(body[1:1+len(p)], p)
	if padLen > 0 {
		clear(body[1+len(p):])
	}
	o.xorStream(body, body, out[encStart:encStart+ObfsSaltSize])
	_, err := o.PacketConn.WriteTo(out, o.hopWriteAddr(addr))
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// ReadFrom strips the 16-byte IV, decrypts with AES-256-CTR, strips trailing
// random padding, and optionally drops non-QUIC probes statelessly.
func (o *ObfsPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	mode := o.mode.Load()
	maxPrefix := 0
	switch mode {
	case obfsModeSTUNInt, obfsModeAutoInt:
		maxPrefix = stunHeaderSize
	case obfsModeDTLSInt:
		maxPrefix = dtlsHeaderSize
	}
	// Account for up to +3B alignment padding on maximal STUN packets.
	need := maxPrefix + ObfsSaltSize + obfsPadLenSize + len(p) + obfsMaxRandomPad + 4
	var buf []byte
	var pooled *[]byte
	if need <= obfsDefaultBufSize {
		pooled = obfsBufPool.Get().(*[]byte)
		buf = (*pooled)[:need]
		defer obfsBufPool.Put(pooled)
	} else {
		buf = make([]byte, need)
	}

	var scratch []byte
	var scratchPooled *[]byte
	if mode == obfsModeAutoInt {
		if need <= obfsDefaultBufSize {
			scratchPooled = obfsBufPool.Get().(*[]byte)
			scratch = (*scratchPooled)[:need]
			defer obfsBufPool.Put(scratchPooled)
		} else {
			scratch = make([]byte, need)
		}
	}

	for {
		n, addr, err := o.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		curMode := o.mode.Load()
		checkQUIC := o.quicFilter.Load()

		if curMode == obfsModeAutoInt {
			if len(scratch) < n {
				scratch = make([]byte, n)
			}
			if isValidDTLSHeader(buf, n) {
				if nPayload, ok := o.tryDecrypt(buf[dtlsHeaderSize:n], scratch, p, checkQUIC); ok {
					o.recordPeerMode(addr, obfsModeDTLSInt)
					return nPayload, o.restoreCanonicalAddr(addr), nil
				}
			}
			if isValidSTUNHeader(buf, n) {
				if nPayload, ok := o.tryDecrypt(buf[stunHeaderSize:n], scratch, p, checkQUIC); ok {
					o.recordPeerMode(addr, obfsModeSTUNInt)
					return nPayload, o.restoreCanonicalAddr(addr), nil
				}
			}
			if nPayload, ok := o.tryDecrypt(buf[:n], scratch, p, checkQUIC); ok {
				o.recordPeerMode(addr, obfsModeRawInt)
				return nPayload, o.restoreCanonicalAddr(addr), nil
			}
			o.droppedProbes.Add(1)
			continue
		}

		prefixLen := 0
		switch curMode {
		case obfsModeSTUNInt:
			prefixLen = stunHeaderSize
		case obfsModeDTLSInt:
			prefixLen = dtlsHeaderSize
		}
		if n <= prefixLen+ObfsSaltSize+obfsPadLenSize {
			o.droppedProbes.Add(1)
			continue
		}
		encStart := 0
		switch curMode {
		case obfsModeSTUNInt:
			if !isValidSTUNHeader(buf, n) {
				o.droppedProbes.Add(1)
				continue
			}
			encStart = stunHeaderSize
		case obfsModeDTLSInt:
			if !isValidDTLSHeader(buf, n) {
				o.droppedProbes.Add(1)
				continue
			}
			encStart = dtlsHeaderSize
		}
		body := buf[encStart+ObfsSaltSize : n]
		o.xorStream(body, body, buf[encStart:encStart+ObfsSaltSize])
		padLen := int(body[0])
		if padLen > obfsMaxRandomPad || 1+padLen >= len(body) {
			o.droppedProbes.Add(1)
			continue
		}
		payload := body[1 : len(body)-padLen]
		if len(payload) > len(p) {
			payload = payload[:len(p)]
		}
		if checkQUIC && !isPlausibleQUICPacket(payload) {
			o.droppedProbes.Add(1)
			continue
		}
		copy(p, payload)
		return len(payload), o.restoreCanonicalAddr(addr), nil
	}
}
