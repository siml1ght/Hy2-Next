package hynext

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

const (
	// ObfsSaltSize is the per-packet random salt prepended by ObfsPacketConn.
	ObfsSaltSize = 8

	obfsDefaultBufSize = 4096
)

var obfsBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, obfsDefaultBufSize)
		return &b
	},
}

// ObfsPacketConn wraps a UDP net.PacketConn with a PSK-keyed salted SHA-256
// stream scramble so raw QUIC Initial headers are not sent in the clear.
type ObfsPacketConn struct {
	net.PacketConn
	key           [32]byte
	quicFilter    atomic.Bool
	droppedProbes atomic.Uint64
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

// NewObfsPacketConn constructs an ObfsPacketConn keyed from psk.
func NewObfsPacketConn(inner net.PacketConn, psk []byte) *ObfsPacketConn {
	return &ObfsPacketConn{
		PacketConn: inner,
		key:        sha256.Sum256(append([]byte("hynext-quic-obfs-v1:"), psk...)),
	}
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

func (o *ObfsPacketConn) xorStream(dst, src, salt []byte) {
	var block [sha256.Size]byte
	var hInput [32 + ObfsSaltSize + 4]byte
	copy(hInput[0:32], o.key[:])
	copy(hInput[32:32+ObfsSaltSize], salt)
	var counter uint32
	for i := 0; i < len(src); i += sha256.Size {
		binary.BigEndian.PutUint32(hInput[32+ObfsSaltSize:], counter)
		counter++
		block = sha256.Sum256(hInput[:])
		end := i + sha256.Size
		if end > len(src) {
			end = len(src)
		}
		for j := i; j < end; j++ {
			dst[j] = src[j] ^ block[j-i]
		}
	}
}

// WriteTo prepends a fresh 8-byte salt and scrambles the payload before sending.
func (o *ObfsPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	need := ObfsSaltSize + len(p)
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
	o.xorStream(out[ObfsSaltSize:], p, out[:ObfsSaltSize])
	_, err := o.PacketConn.WriteTo(out, addr)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// ReadFrom strips the 8-byte salt and unscrambles the packet in place.
// Truncated/garbage packets shorter than ObfsSaltSize+1 are skipped cleanly.
func (o *ObfsPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	need := ObfsSaltSize + len(p)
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
		if n <= ObfsSaltSize {
			o.droppedProbes.Add(1)
			continue
		}
		payloadLen := n - ObfsSaltSize
		if payloadLen > len(p) {
			payloadLen = len(p)
		}
		o.xorStream(p[:payloadLen], buf[ObfsSaltSize:ObfsSaltSize+payloadLen], buf[:ObfsSaltSize])
		if o.quicFilter.Load() && !isPlausibleQUICPacket(p[:payloadLen]) {
			o.droppedProbes.Add(1)
			continue
		}
		return payloadLen, addr, nil
	}
}
