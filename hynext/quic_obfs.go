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

	obfsPadLenSize     = 1
	obfsMaxRandomPad   = 64
	obfsMaxPacketBytes = 1420 // stay below 1500B Ethernet MTU to avoid fragmentation
	obfsDefaultBufSize = 4096

	stunHeaderSize = 20 // RFC 5389 §6: type(2) + length(2) + magic cookie(4) + transaction ID(12)
)

// ObfsMode selects the outer UDP wire framing used by ObfsPacketConn v2.
type ObfsMode string

const (
	// ObfsModeRaw sends pure AES-256-CTR ciphertext with 16B IV (default, v0.15+ compat).
	ObfsModeRaw ObfsMode = "raw"
	// ObfsModeSTUN prepends a 20-byte RFC 5389 STUN header (type, 4-byte-aligned
	// length, magic cookie, random 12-byte transaction ID) before the IV so
	// outer UDP packets resemble WebRTC/STUN traffic instead of white noise.
	ObfsModeSTUN ObfsMode = "stun"
)

var (
	stunMagicCookie = [4]byte{0x21, 0x12, 0xA4, 0x42}
	// Request/indication types only (no 0x0101 response class on wire).
	stunMsgTypes = [2]uint16{0x0001, 0x0011}
)

func isValidSTUNMsgType(t uint16) bool {
	return t == 0x0001 || t == 0x0011
}

var defaultObfsSTUN atomic.Bool

// SetDefaultObfsMode configures the default outer UDP mode used by newly
// constructed ObfsPacketConn instances ("raw" or "stun"). Race-free.
func SetDefaultObfsMode(mode ObfsMode) error {
	switch mode {
	case "", ObfsModeRaw:
		defaultObfsSTUN.Store(false)
		return nil
	case ObfsModeSTUN:
		defaultObfsSTUN.Store(true)
		return nil
	default:
		return fmt.Errorf("hynext: unsupported obfs mode %q (use raw or stun)", mode)
	}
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
	stunMode      atomic.Bool
	quicFilter    atomic.Bool
	droppedProbes atomic.Uint64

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
	if defaultObfsSTUN.Load() {
		o.stunMode.Store(true)
	}
	return o
}

// SetMode selects ObfsModeRaw (default) or ObfsModeSTUN (20B RFC 5389 STUN header).
func (o *ObfsPacketConn) SetMode(mode ObfsMode) {
	o.stunMode.Store(mode == ObfsModeSTUN)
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
	prefixLen := 0
	if o.stunMode.Load() {
		prefixLen = stunHeaderSize
	}
	padLen := 0
	limit := 0
	maxRoom := obfsMaxPacketBytes - (prefixLen + ObfsSaltSize + obfsPadLenSize + len(p))
	if maxRoom > 0 {
		limit = min(obfsMaxRandomPad, maxRoom)
		padLen = cryptoRandInt(0, limit)
	}
	if prefixLen == stunHeaderSize {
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
	if prefixLen == stunHeaderSize {
		// Valid 20-byte RFC 5389 STUN header with random type and transaction ID.
		msgType := stunMsgTypes[cryptoRandInt(0, len(stunMsgTypes)-1)]
		binary.BigEndian.PutUint16(out[0:2], msgType)
		binary.BigEndian.PutUint16(out[2:4], uint16(ObfsSaltSize+obfsPadLenSize+len(p)+padLen))
		copy(out[4:8], stunMagicCookie[:])
		if _, err := io.ReadFull(rand.Reader, out[8:20]); err != nil {
			return 0, err
		}
		encStart = stunHeaderSize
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
	prefixLen := 0
	if o.stunMode.Load() {
		prefixLen = stunHeaderSize
	}
	// Account for up to +3B alignment padding on maximal STUN packets.
	need := prefixLen + ObfsSaltSize + obfsPadLenSize + len(p) + obfsMaxRandomPad + 4
	var buf []byte
	var pooled *[]byte
	if need <= obfsDefaultBufSize {
		pooled = obfsBufPool.Get().(*[]byte)
		buf = (*pooled)[:need]
		defer obfsBufPool.Put(pooled)
	} else {
		buf = make([]byte, need)
	}
	for {
		n, addr, err := o.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		if n <= prefixLen+ObfsSaltSize+obfsPadLenSize {
			o.droppedProbes.Add(1)
			continue
		}
		encStart := 0
		if prefixLen == stunHeaderSize {
			msgType := binary.BigEndian.Uint16(buf[0:2])
			msgLen := binary.BigEndian.Uint16(buf[2:4])
			if !isValidSTUNMsgType(msgType) ||
				buf[4] != stunMagicCookie[0] || buf[5] != stunMagicCookie[1] ||
				buf[6] != stunMagicCookie[2] || buf[7] != stunMagicCookie[3] ||
				msgLen%4 != 0 || int(msgLen) != n-stunHeaderSize {
				o.droppedProbes.Add(1)
				continue
			}
			encStart = stunHeaderSize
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
		if o.quicFilter.Load() && !isPlausibleQUICPacket(payload) {
			o.droppedProbes.Add(1)
			continue
		}
		copy(p, payload)
		return len(payload), o.restoreCanonicalAddr(addr), nil
	}
}
