package hynext

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// ObfsSaltSize is the per-packet 16-byte random IV prepended by ObfsPacketConn v2/v3.
	ObfsSaltSize = aes.BlockSize // 16 bytes for AES-256-CTR IV

	obfsV3TagSize       = 16
	obfsProtoV2   uint8 = 2
	obfsProtoV3   uint8 = 3

	obfsPadLenSize      = 1
	obfsMaxRandomPad    = 64
	obfsMaxPacketBytes  = 1420 // stay below 1500B Ethernet MTU to avoid fragmentation
	obfsDefaultBufSize  = 4096
	obfsMaxTrackedPeers = 4096
	obfsPeerTTL         = 15 * time.Minute

	stunHeaderSize      = 20 // RFC 5389 §6: type(2) + length(2) + magic cookie(4) + transaction ID(12)
	stunDataAttrHdrSize = 4  // RFC 5766 §14.4 DATA TLV header: type(2) + length(2)
	stunFPAttrSize      = 8  // RFC 5389 §15.5 FINGERPRINT TLV: type(2) + length(2) + crc32(4)
	stunAttrData        = uint16(0x0013)
	stunAttrFingerprint = uint16(0x8028)
	stunFPXOR           = uint32(0x5354554E)
	stunMsgTypeSendInd  = uint16(0x0016) // RFC 5766 Send Indication (c2s)
	stunMsgTypeDataInd  = uint16(0x0017) // RFC 5766 Data Indication (s2c)
	dtlsHeaderSize      = 13             // RFC 6347 §4.1: content_type(1) + version(2) + epoch(2) + seq(6) + length(2)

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
	// Legacy request/indication types (kept for v2/pre-v0.25.3 receive compatibility).
	stunMsgTypes = [2]uint16{0x0001, 0x0011}
)

func isValidSTUNMsgType(t uint16) bool {
	return t == 0x0001 || t == 0x0011 || t == stunMsgTypeSendInd || t == stunMsgTypeDataInd
}

var defaultObfsMode atomic.Int32
var defaultObfsStrictV3 atomic.Bool
var defaultObfsBurstShaping atomic.Bool

// SetDefaultObfsBurstShaping toggles RegulaTor-inspired micro-burst pacing on
// newly constructed ObfsPacketConn instances. Disabled by default so low-ping
// gaming profiles incur zero extra pacing delay.
func SetDefaultObfsBurstShaping(enabled bool) {
	defaultObfsBurstShaping.Store(enabled)
}

// SetDefaultObfsMode configures the default outer UDP mode used by newly
// constructed ObfsPacketConn instances ("raw", "stun", "dtls", or "auto"). Race-free.
func SetDefaultObfsMode(mode ObfsMode) error {
	v, err := obfsModeToInt(mode)
	if err != nil {
		return err
	}
	defaultObfsMode.Store(v)
	return nil
}

// SetDefaultObfsStrictV3 configures whether newly constructed ObfsPacketConn
// servers in auto mode reject unauthenticated legacy v2 UDP obfs packets.
func SetDefaultObfsStrictV3(strict bool) {
	defaultObfsStrictV3.Store(strict)
}

type peerModeEntry struct {
	mode     int32
	proto    uint8
	seenNano atomic.Int64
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
// v3 wire format (default):
// [outerHdr][iv(16)] || AES-256-CTR(encKeyV3, iv, [padLen(1)][payload][pad]) || HMAC16(macKeyV3, ...).
// v2 legacy format (fallback in server auto mode unless strictV3 is enabled):
// [outerHdr][iv(16)] || AES-256-CTR(encKeyV2, iv, [padLen(1)][payload][pad]).
type ObfsPacketConn struct {
	net.PacketConn
	block         cipher.Block // legacy v2 AES-256-CTR key
	blockV3       cipher.Block // authenticated v3 AES-256-CTR key
	macPool       sync.Pool    // pooled HMAC-SHA256 hashers keyed for v3
	mode          atomic.Int32
	strictV3      atomic.Bool
	legacyV2      atomic.Bool
	quicFilter    atomic.Bool
	droppedProbes atomic.Uint64
	dtlsReplay    dtlsReplayCache

	peerMu    sync.RWMutex
	peerModes map[string]*peerModeEntry
	dtlsTxSeq atomic.Uint64

	burstShaping atomic.Bool
	shaper       *BurstShaper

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

// NewObfsPacketConn constructs an ObfsPacketConn (v3 authenticated by default,
// with server auto-mode v2 compatibility unless strictV3 is enabled).
func NewObfsPacketConn(inner net.PacketConn, psk []byte) *ObfsPacketConn {
	bufV2 := make([]byte, 0, len("hynext-quic-obfs-aes256ctr-v2:")+len(psk))
	bufV2 = append(bufV2, "hynext-quic-obfs-aes256ctr-v2:"...)
	bufV2 = append(bufV2, psk...)
	keyV2 := sha256.Sum256(bufV2)
	clear(bufV2)
	blockV2, err := aes.NewCipher(keyV2[:])
	clear(keyV2[:])
	if err != nil {
		panic(err)
	}

	bufV3 := make([]byte, 0, len("hynext-quic-obfs-aes256ctr-v3:")+len(psk))
	bufV3 = append(bufV3, "hynext-quic-obfs-aes256ctr-v3:"...)
	bufV3 = append(bufV3, psk...)
	keyV3 := sha256.Sum256(bufV3)
	clear(bufV3)
	blockV3, err := aes.NewCipher(keyV3[:])
	clear(keyV3[:])
	if err != nil {
		panic(err)
	}

	bufMAC := make([]byte, 0, len("hynext-quic-obfs-mac-v3:")+len(psk))
	bufMAC = append(bufMAC, "hynext-quic-obfs-mac-v3:"...)
	bufMAC = append(bufMAC, psk...)
	macKeySum := sha256.Sum256(bufMAC)
	clear(bufMAC)
	macKey := make([]byte, len(macKeySum))
	copy(macKey, macKeySum[:])
	clear(macKeySum[:])

	o := &ObfsPacketConn{
		PacketConn: inner,
		block:      blockV2,
		blockV3:    blockV3,
	}
	o.macPool.New = func() any {
		return hmac.New(sha256.New, macKey)
	}
	o.mode.Store(defaultObfsMode.Load())
	o.strictV3.Store(defaultObfsStrictV3.Load())
	o.burstShaping.Store(defaultObfsBurstShaping.Load())
	o.shaper = NewBurstShaper(BurstShaperConfig{})
	o.dtlsTxSeq.Store(uint64(cryptoRandInt(1, 1024)))
	return o
}

// SetStrictV3 configures whether server auto mode rejects unauthenticated legacy v2 packets.
func (o *ObfsPacketConn) SetStrictV3(strict bool) {
	o.strictV3.Store(strict)
}

// SetLegacyV2 configures fixed-mode connections to emit/expect legacy unauthenticated v2 packets.
func (o *ObfsPacketConn) SetLegacyV2(legacy bool) {
	o.legacyV2.Store(legacy)
}

func (o *ObfsPacketConn) computeMAC16(label string, parts ...[]byte) [16]byte {
	h := o.macPool.Get().(hash.Hash)
	h.Reset()
	var lblBuf [64]byte
	n := copy(lblBuf[:], label)
	_, _ = h.Write(lblBuf[:n])
	for _, part := range parts {
		if len(part) > 0 {
			_, _ = h.Write(part)
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	o.macPool.Put(h)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

func (o *ObfsPacketConn) computeV3Tag(modeByte byte, outerHdr, iv, ct []byte) [16]byte {
	h := o.macPool.Get().(hash.Hash)
	h.Reset()
	var prefix [15]byte
	copy(prefix[0:14], "hynext-obfs-v3")
	prefix[14] = modeByte
	_, _ = h.Write(prefix[:])
	if len(outerHdr) > 0 {
		_, _ = h.Write(outerHdr)
	}
	_, _ = h.Write(iv)
	_, _ = h.Write(ct)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	o.macPool.Put(h)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

// SetMode selects ObfsModeRaw, ObfsModeSTUN, ObfsModeDTLS, or ObfsModeAuto (server multi-mode).
func (o *ObfsPacketConn) SetMode(mode ObfsMode) {
	if v, err := obfsModeToInt(mode); err == nil {
		o.mode.Store(v)
	}
}

// Mode returns the active ObfsMode of this connection.
func (o *ObfsPacketConn) Mode() ObfsMode {
	return obfsIntToMode(o.mode.Load())
}

func (o *ObfsPacketConn) hasActiveNonDTLSV3Peer(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	key := addr.String()
	now := time.Now().UnixNano()
	o.peerMu.RLock()
	e := o.peerModes[key]
	o.peerMu.RUnlock()
	if e == nil {
		return false
	}
	return e.proto == obfsProtoV3 && e.mode != obfsModeDTLSInt && now-e.seenNano.Load() <= int64(obfsPeerTTL)
}

func (o *ObfsPacketConn) recordPeerMode(addr net.Addr, mode int32, proto uint8, resetSeq bool) {
	if addr == nil {
		return
	}
	key := addr.String()
	now := time.Now().UnixNano()
	o.peerMu.RLock()
	if e, ok := o.peerModes[key]; ok {
		if e.proto == obfsProtoV3 && proto == obfsProtoV2 {
			o.peerMu.RUnlock()
			return
		}
		if e.mode == mode && e.proto == proto && !resetSeq {
			e.seenNano.Store(now)
			o.peerMu.RUnlock()
			return
		}
	}
	o.peerMu.RUnlock()

	o.peerMu.Lock()
	defer o.peerMu.Unlock()
	if o.peerModes == nil {
		o.peerModes = make(map[string]*peerModeEntry, 64)
	}
	if prev, exists := o.peerModes[key]; exists {
		if prev.proto == obfsProtoV3 && proto == obfsProtoV2 {
			return
		}
		if prev.mode == mode && prev.proto == proto && !resetSeq {
			prev.seenNano.Store(now)
			return
		}
	} else if len(o.peerModes) >= obfsMaxTrackedPeers {
		cutoff := now - int64(obfsPeerTTL)
		evicted := 0
		for k, v := range o.peerModes {
			if v.seenNano.Load() < cutoff {
				delete(o.peerModes, k)
				evicted++
			}
		}
		if evicted == 0 {
			var oldestV2Key string
			var oldestV2Time int64 = 1<<63 - 1
			var oldestV3Key string
			var oldestV3Time int64 = 1<<63 - 1
			for k, v := range o.peerModes {
				ts := v.seenNano.Load()
				if v.proto == obfsProtoV2 {
					if ts < oldestV2Time {
						oldestV2Time = ts
						oldestV2Key = k
					}
				} else if ts < oldestV3Time {
					oldestV3Time = ts
					oldestV3Key = k
				}
			}
			if oldestV2Key != "" {
				delete(o.peerModes, oldestV2Key)
			} else if proto == obfsProtoV2 {
				// Never allow unauthenticated v2 floods to evict authenticated v3 peers.
				return
			} else if oldestV3Key != "" {
				delete(o.peerModes, oldestV3Key)
			}
		}
	}
	var seq *atomic.Uint64
	if prev, ok := o.peerModes[key]; ok && prev.txSeq != nil {
		seq = prev.txSeq
		if resetSeq {
			seq.Store(0)
		}
	} else if mode == obfsModeDTLSInt {
		seq = new(atomic.Uint64)
		if resetSeq {
			seq.Store(0)
		} else {
			seq.Store(uint64(cryptoRandInt(1, 1024)))
		}
	}
	entry := &peerModeEntry{mode: mode, proto: proto, txSeq: seq}
	entry.seenNano.Store(now)
	o.peerModes[key] = entry
}

func (o *ObfsPacketConn) peerWireState(addr net.Addr) (int32, uint8, uint64) {
	if addr == nil {
		return obfsModeRawInt, obfsProtoV3, 0
	}
	key := addr.String()
	o.peerMu.RLock()
	e := o.peerModes[key]
	o.peerMu.RUnlock()
	if e == nil {
		return obfsModeRawInt, obfsProtoV3, 0
	}
	if e.mode == obfsModeDTLSInt {
		if e.txSeq != nil {
			return obfsModeDTLSInt, e.proto, e.txSeq.Add(1)
		}
		return obfsModeDTLSInt, e.proto, o.dtlsTxSeq.Add(1)
	}
	return e.mode, e.proto, 0
}

func (o *ObfsPacketConn) peerModeAndSeq(addr net.Addr) (int32, uint64) {
	mode, _, seq := o.peerWireState(addr)
	return mode, seq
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

// parseSTUNTLVData validates RFC 5766/5389 TURN Indication TLV framing:
// DATA (0x0013, 4-byte padded) followed by FINGERPRINT (0x8028, CRC-32 XOR 0x5354554E).
func parseSTUNTLVData(buf []byte, totalLen int) (headerEnd int, data []byte, ok bool) {
	if totalLen < stunHeaderSize+stunDataAttrHdrSize+ObfsSaltSize+obfsPadLenSize+stunFPAttrSize {
		return 0, nil, false
	}
	if !isValidSTUNHeader(buf, totalLen) {
		return 0, nil, false
	}
	if binary.BigEndian.Uint16(buf[stunHeaderSize:stunHeaderSize+2]) != stunAttrData {
		return 0, nil, false
	}
	attrLen := int(binary.BigEndian.Uint16(buf[stunHeaderSize+2 : stunHeaderSize+4]))
	if attrLen <= ObfsSaltSize+obfsPadLenSize {
		return 0, nil, false
	}
	padded := (attrLen + 3) &^ 3
	fpStart := stunHeaderSize + stunDataAttrHdrSize + padded
	if fpStart+stunFPAttrSize != totalLen {
		return 0, nil, false
	}
	if binary.BigEndian.Uint16(buf[fpStart:fpStart+2]) != stunAttrFingerprint ||
		binary.BigEndian.Uint16(buf[fpStart+2:fpStart+4]) != 4 {
		return 0, nil, false
	}
	// RFC 5389 §15.5: CRC-32 is computed over the STUN message up to FINGERPRINT,
	// with the header message length already including the 8-byte FINGERPRINT attr.
	expected := crc32.ChecksumIEEE(buf[:fpStart]) ^ stunFPXOR
	actual := binary.BigEndian.Uint32(buf[fpStart+4 : fpStart+8])
	if actual != expected {
		return 0, nil, false
	}
	return stunHeaderSize + stunDataAttrHdrSize, buf[stunHeaderSize+stunDataAttrHdrSize : stunHeaderSize+stunDataAttrHdrSize+attrLen], true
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

func (o *ObfsPacketConn) tryOpenV3(modeByte byte, outerHdr, enc, scratch, dst []byte, checkQUIC bool) (int, bool) {
	if len(enc) <= ObfsSaltSize+obfsPadLenSize+obfsV3TagSize {
		return 0, false
	}
	iv := enc[:ObfsSaltSize]
	ctEnd := len(enc) - obfsV3TagSize
	ct := enc[ObfsSaltSize:ctEnd]
	gotTag := enc[ctEnd:]
	expected := o.computeV3Tag(modeByte, outerHdr, iv, ct)
	if !hmac.Equal(gotTag, expected[:]) {
		return 0, false
	}
	plain := scratch[:len(ct)]
	o.xorStreamV3(plain, ct, iv)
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

func (o *ObfsPacketConn) xorStream(dst, src, iv []byte) {
	cipher.NewCTR(o.block, iv).XORKeyStream(dst, src)
}

func (o *ObfsPacketConn) xorStreamV3(dst, src, iv []byte) {
	cipher.NewCTR(o.blockV3, iv).XORKeyStream(dst, src)
}

// EnableBurstShaping toggles micro-burst smoothing on this ObfsPacketConn.
func (o *ObfsPacketConn) EnableBurstShaping(enabled bool) {
	if o.shaper == nil {
		o.shaper = NewBurstShaper(BurstShaperConfig{})
	}
	o.burstShaping.Store(enabled)
}

// WriteTo prepends a fresh 16-byte IV, adds randomized trailing padding (0..64 B
// within MTU), encrypts with AES-256-CTR, and appends a 16-byte HMAC tag in v3 mode.
func (o *ObfsPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if o.burstShaping.Load() && o.shaper != nil {
		if d := o.shaper.NextDelay(time.Now()); d > 0 {
			time.Sleep(d)
		}
	}
	wireMode := obfsModeRawInt
	wireProto := obfsProtoV3
	if o.legacyV2.Load() {
		wireProto = obfsProtoV2
	}
	var dtlsSeq uint64
	switch o.mode.Load() {
	case obfsModeSTUNInt:
		wireMode = obfsModeSTUNInt
	case obfsModeDTLSInt:
		wireMode = obfsModeDTLSInt
		if addr != nil {
			o.peerMu.RLock()
			e := o.peerModes[addr.String()]
			o.peerMu.RUnlock()
			if e != nil && e.txSeq != nil {
				dtlsSeq = e.txSeq.Add(1)
			} else {
				dtlsSeq = o.dtlsTxSeq.Add(1)
			}
		} else {
			dtlsSeq = o.dtlsTxSeq.Add(1)
		}
	case obfsModeAutoInt:
		wireMode, wireProto, dtlsSeq = o.peerWireState(addr)
	}
	prefixLen := 0
	suffixLen := 0
	useSTUNTLV := false
	switch wireMode {
	case obfsModeSTUNInt:
		if wireProto == obfsProtoV3 {
			prefixLen = stunHeaderSize + stunDataAttrHdrSize
			suffixLen = stunFPAttrSize
			useSTUNTLV = true
		} else {
			prefixLen = stunHeaderSize
		}
	case obfsModeDTLSInt:
		prefixLen = dtlsHeaderSize
	}
	tagLen := 0
	if wireProto == obfsProtoV3 {
		tagLen = obfsV3TagSize
	}
	padLen := 0
	limit := 0
	maxRoom := obfsMaxPacketBytes - (prefixLen + suffixLen + ObfsSaltSize + obfsPadLenSize + len(p) + tagLen)
	if maxRoom > 0 {
		limit = min(obfsMaxRandomPad, maxRoom)
		padLen = cryptoRandInt(0, limit)
	}
	fragLen := ObfsSaltSize + obfsPadLenSize + len(p) + padLen + tagLen
	alignPad := 0
	if wireMode == obfsModeSTUNInt {
		// RFC 5389 §6: Message Length MUST be a multiple of 4 bytes.
		if useSTUNTLV {
			if rem := fragLen % 4; rem != 0 {
				alignPad = 4 - rem
			}
		} else {
			if rem := fragLen % 4; rem != 0 {
				add := 4 - rem
				if padLen+add <= limit {
					padLen += add
				} else if padLen >= rem {
					padLen -= rem
				} else {
					padLen += add
				}
				fragLen = ObfsSaltSize + obfsPadLenSize + len(p) + padLen + tagLen
			}
		}
	}
	need := prefixLen + fragLen + alignPad + suffixLen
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
	switch wireMode {
	case obfsModeSTUNInt:
		if useSTUNTLV {
			// RFC 5766 TURN Send Indication (client) / Data Indication (server auto)
			// wrapping encrypted body inside a valid DATA (0x0013) TLV + FINGERPRINT (0x8028).
			msgType := stunMsgTypeSendInd
			if o.mode.Load() == obfsModeAutoInt {
				msgType = stunMsgTypeDataInd
			}
			msgLen := stunDataAttrHdrSize + fragLen + alignPad + stunFPAttrSize
			binary.BigEndian.PutUint16(out[0:2], msgType)
			binary.BigEndian.PutUint16(out[2:4], uint16(msgLen))
			copy(out[4:8], stunMagicCookie[:])
			if _, err := io.ReadFull(rand.Reader, out[8:20]); err != nil {
				return 0, err
			}
			binary.BigEndian.PutUint16(out[20:22], stunAttrData)
			binary.BigEndian.PutUint16(out[22:24], uint16(fragLen))
			encStart = stunHeaderSize + stunDataAttrHdrSize
		} else {
			// Legacy v2 20-byte STUN header.
			msgType := stunMsgTypes[cryptoRandInt(0, len(stunMsgTypes)-1)]
			binary.BigEndian.PutUint16(out[0:2], msgType)
			binary.BigEndian.PutUint16(out[2:4], uint16(fragLen))
			copy(out[4:8], stunMagicCookie[:])
			if _, err := io.ReadFull(rand.Reader, out[8:20]); err != nil {
				return 0, err
			}
			encStart = stunHeaderSize
		}
	case obfsModeDTLSInt:
		// Authentic 13-byte RFC 6347 DTLS 1.2 Application Data header.
		writeDTLSHeader(out[0:dtlsHeaderSize], dtlsSeq, fragLen)
		encStart = dtlsHeaderSize
	}
	iv := out[encStart : encStart+ObfsSaltSize]
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return 0, err
	}
	// Build plaintext in-place after the 16B IV, then encrypt in-place with AES-256-CTR.
	encEnd := encStart + fragLen
	body := out[encStart+ObfsSaltSize : encEnd-tagLen]
	body[0] = byte(padLen)
	copy(body[1:1+len(p)], p)
	if padLen > 0 {
		clear(body[1+len(p):])
	}
	if wireProto == obfsProtoV3 {
		o.xorStreamV3(body, body, iv)
		tag := o.computeV3Tag(byte(wireMode), out[:encStart], iv, body)
		copy(out[encEnd-obfsV3TagSize:encEnd], tag[:])
	} else {
		o.xorStream(body, body, iv)
	}
	if useSTUNTLV {
		if alignPad > 0 {
			clear(out[encEnd : encEnd+alignPad])
		}
		fpStart := encEnd + alignPad
		binary.BigEndian.PutUint16(out[fpStart:fpStart+2], stunAttrFingerprint)
		binary.BigEndian.PutUint16(out[fpStart+2:fpStart+4], 4)
		fp := crc32.ChecksumIEEE(out[:fpStart]) ^ stunFPXOR
		binary.BigEndian.PutUint32(out[fpStart+4:fpStart+8], fp)
	}
	_, err := o.PacketConn.WriteTo(out, o.hopWriteAddr(addr))
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// ReadFrom handles DTLS 1.2 handshake preambles, authenticates/decrypts v3 packets
// (with legacy v2 fallback in auto mode unless strictV3 is enabled), strips trailing
// random padding, and optionally drops non-QUIC probes statelessly.
func (o *ObfsPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	mode := o.mode.Load()
	maxPrefix := 0
	switch mode {
	case obfsModeSTUNInt, obfsModeAutoInt:
		maxPrefix = stunHeaderSize + stunDataAttrHdrSize + stunFPAttrSize
	case obfsModeDTLSInt:
		maxPrefix = dtlsHeaderSize
	}
	// Account for DTLS ClientHello max size (512 B) and STUN alignment padding (+4 B).
	need := max(dtlsClientHelloMaxLen, maxPrefix+ObfsSaltSize+obfsPadLenSize+len(p)+obfsMaxRandomPad+obfsV3TagSize+4)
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
	if need <= obfsDefaultBufSize {
		scratchPooled = obfsBufPool.Get().(*[]byte)
		scratch = (*scratchPooled)[:need]
		defer obfsBufPool.Put(scratchPooled)
	} else {
		scratch = make([]byte, need)
	}

	for {
		n, addr, err := o.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		curMode := o.mode.Load()
		checkQUIC := o.quicFilter.Load()
		isLegacyFixed := o.legacyV2.Load()

		if curMode == obfsModeAutoInt || (curMode == obfsModeDTLSInt && !isLegacyFixed) {
			if n >= dtlsHeaderSize && buf[0] == dtlsContentTypeHandshake && buf[1] == dtlsVersion12Major && buf[2] == dtlsVersion12Minor && binary.BigEndian.Uint16(buf[3:5]) == 0 {
				if clientRand, ok := parseAndVerifyDTLSClientHello(buf[:n], o.computeMAC16); ok {
					if o.dtlsReplay.seenOrAdd(clientRand) || o.hasActiveNonDTLSV3Peer(addr) {
						o.droppedProbes.Add(1)
						continue
					}
					o.recordPeerMode(addr, obfsModeDTLSInt, obfsProtoV3, true)
					if flight, ferr := buildDTLSServerFlight(clientRand, o.computeMAC16); ferr == nil {
						_, _ = o.PacketConn.WriteTo(flight, addr)
					}
					continue
				}
				// Drop tampered or malformed DTLS 1.2 epoch=0 handshake records directly
				// so they cannot accidentally match legacy v2 CTR padding checks.
				o.droppedProbes.Add(1)
				continue
			}
			if n == dtlsClientFinishedLen && buf[0] == dtlsContentTypeChangeCipherSpec {
				if verifyDTLSClientFinished(buf[:n], o.computeMAC16) {
					continue
				}
			}
		}

		if len(scratch) < n {
			scratch = make([]byte, n)
		}

		if curMode == obfsModeAutoInt {
			// Authenticated v3 takes precedence over unauthenticated legacy v2.
			if isValidDTLSHeader(buf, n) {
				if nPayload, ok := o.tryOpenV3(byte(obfsModeDTLSInt), buf[:dtlsHeaderSize], buf[dtlsHeaderSize:n], scratch, p, checkQUIC); ok {
					o.recordPeerMode(addr, obfsModeDTLSInt, obfsProtoV3, false)
					return nPayload, o.restoreCanonicalAddr(addr), nil
				}
			}
			if hdrEnd, stunData, ok := parseSTUNTLVData(buf, n); ok {
				if nPayload, ok := o.tryOpenV3(byte(obfsModeSTUNInt), buf[:hdrEnd], stunData, scratch, p, checkQUIC); ok {
					o.recordPeerMode(addr, obfsModeSTUNInt, obfsProtoV3, false)
					return nPayload, o.restoreCanonicalAddr(addr), nil
				}
			}
			if isValidSTUNHeader(buf, n) {
				if nPayload, ok := o.tryOpenV3(byte(obfsModeSTUNInt), buf[:stunHeaderSize], buf[stunHeaderSize:n], scratch, p, checkQUIC); ok {
					o.recordPeerMode(addr, obfsModeSTUNInt, obfsProtoV3, false)
					return nPayload, o.restoreCanonicalAddr(addr), nil
				}
			}
			if nPayload, ok := o.tryOpenV3(byte(obfsModeRawInt), nil, buf[:n], scratch, p, checkQUIC); ok {
				o.recordPeerMode(addr, obfsModeRawInt, obfsProtoV3, false)
				return nPayload, o.restoreCanonicalAddr(addr), nil
			}
			if !o.strictV3.Load() {
				if isValidDTLSHeader(buf, n) {
					if nPayload, ok := o.tryDecrypt(buf[dtlsHeaderSize:n], scratch, p, checkQUIC); ok {
						o.recordPeerMode(addr, obfsModeDTLSInt, obfsProtoV2, false)
						return nPayload, o.restoreCanonicalAddr(addr), nil
					}
				}
				if isValidSTUNHeader(buf, n) {
					if nPayload, ok := o.tryDecrypt(buf[stunHeaderSize:n], scratch, p, checkQUIC); ok {
						o.recordPeerMode(addr, obfsModeSTUNInt, obfsProtoV2, false)
						return nPayload, o.restoreCanonicalAddr(addr), nil
					}
				}
				if nPayload, ok := o.tryDecrypt(buf[:n], scratch, p, checkQUIC); ok {
					o.recordPeerMode(addr, obfsModeRawInt, obfsProtoV2, false)
					return nPayload, o.restoreCanonicalAddr(addr), nil
				}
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
		encSlice := buf[:n]
		switch curMode {
		case obfsModeSTUNInt:
			if !isLegacyFixed {
				if hdrEnd, stunData, ok := parseSTUNTLVData(buf, n); ok {
					encStart = hdrEnd
					encSlice = stunData
					break
				}
			}
			if !isValidSTUNHeader(buf, n) {
				o.droppedProbes.Add(1)
				continue
			}
			encStart = stunHeaderSize
			encSlice = buf[encStart:n]
		case obfsModeDTLSInt:
			if !isValidDTLSHeader(buf, n) {
				o.droppedProbes.Add(1)
				continue
			}
			encStart = dtlsHeaderSize
			encSlice = buf[encStart:n]
		}
		if !isLegacyFixed {
			if nPayload, ok := o.tryOpenV3(byte(curMode), buf[:encStart], encSlice, scratch, p, checkQUIC); ok {
				return nPayload, o.restoreCanonicalAddr(addr), nil
			}
			o.droppedProbes.Add(1)
			continue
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
