package hynext

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

const (
	// ObfsSaltSize is the per-packet 16-byte random IV prepended by ObfsPacketConn v2.
	ObfsSaltSize = aes.BlockSize // 16 bytes for AES-256-CTR IV

	obfsPadLenSize     = 1
	obfsMaxRandomPad   = 64
	obfsMaxPacketBytes = 1420 // stay below 1500B Ethernet MTU to avoid fragmentation
	obfsDefaultBufSize = 4096
)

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
	quicFilter    atomic.Bool
	droppedProbes atomic.Uint64
}

// NewObfsPacketConn constructs an ObfsPacketConn v2 keyed from psk using AES-256.
func NewObfsPacketConn(inner net.PacketConn, psk []byte) *ObfsPacketConn {
	key := sha256.Sum256(append([]byte("hynext-quic-obfs-aes256ctr-v2:"), psk...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	return &ObfsPacketConn{
		PacketConn: inner,
		block:      block,
	}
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
	padLen := 0
	maxRoom := obfsMaxPacketBytes - (ObfsSaltSize + obfsPadLenSize + len(p))
	if maxRoom > 0 {
		limit := min(obfsMaxRandomPad, maxRoom)
		padLen = cryptoRandInt(0, limit)
	}
	need := ObfsSaltSize + obfsPadLenSize + len(p) + padLen
	var out []byte
	var pooled *[]byte
	if need <= obfsDefaultBufSize {
		pooled = obfsBufPool.Get().(*[]byte)
		out = (*pooled)[:need]
		defer obfsBufPool.Put(pooled)
	} else {
		out = make([]byte, need)
	}
	if _, err := io.ReadFull(rand.Reader, out[:ObfsSaltSize]); err != nil {
		return 0, err
	}
	// Build plaintext in-place after the 16B IV, then encrypt in-place with AES-256-CTR.
	body := out[ObfsSaltSize:]
	body[0] = byte(padLen)
	copy(body[1:1+len(p)], p)
	if padLen > 0 {
		// Deterministic zero/random tail is encrypted by AES-256-CTR with fresh IV,
		// so ciphertext is indistinguishable from uniform randomness with zero extra rand.Read.
		clear(body[1+len(p):])
	}
	o.xorStream(body, body, out[:ObfsSaltSize])
	_, err := o.PacketConn.WriteTo(out, addr)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// ReadFrom strips the 16-byte IV, decrypts with AES-256-CTR, strips trailing
// random padding, and optionally drops non-QUIC probes statelessly.
func (o *ObfsPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	need := ObfsSaltSize + obfsPadLenSize + len(p) + obfsMaxRandomPad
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
		if n <= ObfsSaltSize+obfsPadLenSize {
			o.droppedProbes.Add(1)
			continue
		}
		body := buf[ObfsSaltSize:n]
		o.xorStream(body, body, buf[:ObfsSaltSize])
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
		return len(payload), addr, nil
	}
}
