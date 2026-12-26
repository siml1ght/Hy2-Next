package hynext

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"time"
)

const (
	// NonceSize is the byte length of client and server handshake nonces.
	NonceSize = 16
	// ClientEnvelopeSize = nonce(16) + unix_timestamp(8) + masked_pad_len(2) + hmac_sha256(32).
	ClientEnvelopeSize = NonceSize + 8 + 2 + sha256.Size
	// ServerAckSize = server_nonce(16) + masked_pad_len(2) + hmac_sha256(32).
	ServerAckSize = NonceSize + 2 + sha256.Size

	maxHandshakePad     = 1024
	clientHandshakeMinP = 120
	clientHandshakeMaxP = 480
	serverHandshakeMinP = 100
	serverHandshakeMaxP = 420

	// DefaultMaxClockSkew is the allowed timestamp drift for handshakes.
	DefaultMaxClockSkew = 30 * time.Second
	// DefaultMaxReplayEntries bounds the in-memory replay cache.
	DefaultMaxReplayEntries = 16384
)

var (
	ErrHandshakeFailed = errors.New("hynext: handshake verification failed")
	ErrReplayDetected  = errors.New("hynext: handshake replay detected")
	ErrClockSkew       = errors.New("hynext: handshake timestamp out of window")
	ErrBadServerAck    = errors.New("hynext: invalid server handshake ack")
)

func deriveHandshakeKey(psk []byte) []byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("hynext-psk-derive-v1"))
	return mac.Sum(nil)
}

func clientPadMask(derivedKey []byte, ts int64, nonce [NonceSize]byte) [2]byte {
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(ts))
	mac := hmac.New(sha256.New, derivedKey)
	mac.Write([]byte("hynext-hs-padmask-v15"))
	mac.Write(tsBuf[:])
	mac.Write(nonce[:])
	sum := mac.Sum(nil)
	return [2]byte{sum[0], sum[1]}
}

func maskClientPadLen(derivedKey []byte, ts int64, nonce [NonceSize]byte, padLen uint16) [2]byte {
	mask := clientPadMask(derivedKey, ts, nonce)
	var out [2]byte
	binary.BigEndian.PutUint16(out[:], padLen)
	out[0] ^= mask[0]
	out[1] ^= mask[1]
	return out
}

func unmaskClientPadLen(derivedKey []byte, ts int64, nonce [NonceSize]byte, masked [2]byte) uint16 {
	mask := clientPadMask(derivedKey, ts, nonce)
	var raw [2]byte
	raw[0] = masked[0] ^ mask[0]
	raw[1] = masked[1] ^ mask[1]
	return binary.BigEndian.Uint16(raw[:])
}

func serverPadMask(derivedKey []byte, clientNonce, serverNonce [NonceSize]byte) [2]byte {
	mac := hmac.New(sha256.New, derivedKey)
	mac.Write([]byte("hynext-hs-ack-padmask-v15"))
	mac.Write(clientNonce[:])
	mac.Write(serverNonce[:])
	sum := mac.Sum(nil)
	return [2]byte{sum[0], sum[1]}
}

func maskServerPadLen(derivedKey []byte, clientNonce, serverNonce [NonceSize]byte, padLen uint16) [2]byte {
	mask := serverPadMask(derivedKey, clientNonce, serverNonce)
	var out [2]byte
	binary.BigEndian.PutUint16(out[:], padLen)
	out[0] ^= mask[0]
	out[1] ^= mask[1]
	return out
}

func unmaskServerPadLen(derivedKey []byte, clientNonce, serverNonce [NonceSize]byte, masked [2]byte) uint16 {
	mask := serverPadMask(derivedKey, clientNonce, serverNonce)
	var raw [2]byte
	raw[0] = masked[0] ^ mask[0]
	raw[1] = masked[1] ^ mask[1]
	return binary.BigEndian.Uint16(raw[:])
}

func computeClientTag(derivedKey []byte, ts int64, nonce [NonceSize]byte, padLen uint16) []byte {
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(ts))
	var padBuf [2]byte
	binary.BigEndian.PutUint16(padBuf[:], padLen)
	mac := hmac.New(sha256.New, derivedKey)
	mac.Write([]byte("hynext-hs-v15"))
	mac.Write(tsBuf[:])
	mac.Write(nonce[:])
	mac.Write(padBuf[:])
	return mac.Sum(nil)
}

func computeServerTag(derivedKey []byte, clientNonce, serverNonce [NonceSize]byte, padLen uint16) []byte {
	var padBuf [2]byte
	binary.BigEndian.PutUint16(padBuf[:], padLen)
	mac := hmac.New(sha256.New, derivedKey)
	mac.Write([]byte("hynext-hs-ack-v15"))
	mac.Write(clientNonce[:])
	mac.Write(serverNonce[:])
	mac.Write(padBuf[:])
	return mac.Sum(nil)
}

// BuildClientEnvelope constructs a signed zero-signature client handshake envelope
// with zero trailing padding (primarily for tests/fixed-size callers).
func BuildClientEnvelope(psk []byte, now time.Time) (envelope [ClientEnvelopeSize]byte, nonce [NonceSize]byte, err error) {
	wire, n, err := buildClientEnvelopeWithPad(psk, now, 0)
	if err != nil {
		return envelope, nonce, err
	}
	copy(envelope[:], wire)
	return envelope, n, nil
}

// BuildPaddedClientEnvelope constructs a variable-length signed client handshake
// envelope with randomized padding (120..480 B) to eliminate fixed 56B signatures.
func BuildPaddedClientEnvelope(psk []byte, now time.Time) ([]byte, [NonceSize]byte, error) {
	padLen := uint16(cryptoRandInt(clientHandshakeMinP, clientHandshakeMaxP))
	return buildClientEnvelopeWithPad(psk, now, padLen)
}

func buildClientEnvelopeWithPad(psk []byte, now time.Time, padLen uint16) ([]byte, [NonceSize]byte, error) {
	var nonce [NonceSize]byte
	if len(psk) == 0 {
		return nil, nonce, errors.New("hynext: empty PSK")
	}
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, nonce, err
	}
	ts := now.Unix()
	derived := deriveHandshakeKey(psk)
	maskedPad := maskClientPadLen(derived, ts, nonce, padLen)
	tag := computeClientTag(derived, ts, nonce, padLen)

	out := make([]byte, ClientEnvelopeSize+int(padLen))
	copy(out[0:NonceSize], nonce[:])
	binary.BigEndian.PutUint64(out[NonceSize:NonceSize+8], uint64(ts))
	copy(out[NonceSize+8:NonceSize+10], maskedPad[:])
	copy(out[NonceSize+10:ClientEnvelopeSize], tag)
	if padLen > 0 {
		if _, err := io.ReadFull(rand.Reader, out[ClientEnvelopeSize:]); err != nil {
			return nil, nonce, err
		}
	}
	return out, nonce, nil
}

// ReplayCache stores recently accepted nonces to block replay/active-probing attacks.
// It is bounded and only records nonces whose cryptographic tag already verified.
type ReplayCache struct {
	mu      sync.Mutex
	entries map[[NonceSize]byte]time.Time
	order   [][NonceSize]byte
	head    int
	maxSize int
	ttl     time.Duration
}

// NewReplayCache constructs a bounded replay cache.
func NewReplayCache(maxSize int, ttl time.Duration) *ReplayCache {
	if maxSize <= 0 {
		maxSize = DefaultMaxReplayEntries
	}
	if ttl <= 0 {
		ttl = 2 * DefaultMaxClockSkew
	}
	return &ReplayCache{
		entries: make(map[[NonceSize]byte]time.Time),
		maxSize: maxSize,
		ttl:     ttl,
	}
}

func serverReplayCache(cache *ReplayCache, skew time.Duration) (*ReplayCache, error) {
	if skew <= 0 {
		skew = DefaultMaxClockSkew
	}
	if skew > math.MaxInt64/2 {
		return nil, errors.New("hynext: clock skew exceeds replay cache duration range")
	}
	if cache == nil {
		return NewReplayCache(DefaultMaxReplayEntries, 2*skew), nil
	}
	if cache.ttl < 2*skew {
		return nil, errors.New("hynext: replay cache TTL must cover twice MaxClockSkew")
	}
	return cache, nil
}

// CheckAndRecord rejects duplicates and refuses new entries when full. A live
// nonce must never be evicted just to make room for another handshake.
func (rc *ReplayCache) CheckAndRecord(nonce [NonceSize]byte, now time.Time) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()

	// The handshake accepts both endpoints of the skew window.
	for len(rc.entries) > 0 {
		oldest := rc.order[rc.head]
		if !now.After(rc.entries[oldest]) {
			break
		}
		delete(rc.entries, oldest)
		rc.head = (rc.head + 1) % rc.maxSize
	}
	if _, exists := rc.entries[nonce]; exists || len(rc.entries) >= rc.maxSize {
		return false
	}
	tail := (rc.head + len(rc.entries)) % rc.maxSize
	if tail == len(rc.order) {
		rc.order = append(rc.order, nonce)
	} else {
		rc.order[tail] = nonce
	}
	rc.entries[nonce] = now.Add(rc.ttl)
	return true
}

// Len returns the current number of cached nonces (useful for tests).
func (rc *ReplayCache) Len() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return len(rc.entries)
}

// replayConn replays peeked handshake bytes before reading from the underlying conn,
// allowing the DecoyHandler to see the exact original stream untouched.
type replayConn struct {
	net.Conn
	mu     sync.Mutex
	prefix []byte
}

func newReplayConn(conn net.Conn, prefix []byte) net.Conn {
	cp := make([]byte, len(prefix))
	copy(cp, prefix)
	return &replayConn{Conn: conn, prefix: cp}
}

func (r *replayConn) Read(p []byte) (int, error) {
	r.mu.Lock()
	if len(r.prefix) > 0 {
		n := copy(p, r.prefix)
		r.prefix = r.prefix[n:]
		r.mu.Unlock()
		return n, nil
	}
	r.mu.Unlock()
	return r.Conn.Read(p)
}

// ServerHandshake attempts to authenticate conn without leaking any protocol signature.
// On failure, it returns (false, replayConn, err) so the caller can hand replayConn directly
// to the DecoyHandler with all already-read bytes intact.
func ServerHandshake(conn net.Conn, psk []byte, cache *ReplayCache, maxSkew time.Duration, timeout time.Duration, now func() time.Time) (bool, net.Conn, error) {
	ok, nextConn, _, err := ServerHandshakeSession(conn, psk, cache, maxSkew, timeout, now)
	return ok, nextConn, err
}

// ServerHandshakeSession authenticates conn and derives directional AES-256-GCM session keys.
func ServerHandshakeSession(conn net.Conn, psk []byte, cache *ReplayCache, maxSkew time.Duration, timeout time.Duration, now func() time.Time) (bool, net.Conn, *SessionKeys, error) {
	store := NewUserStore()
	if len(psk) > 0 {
		_ = store.Set("default", psk)
	}
	ok, nextConn, keys, _, err := ServerHandshakeMulti(conn, store, cache, maxSkew, timeout, now)
	return ok, nextConn, keys, err
}

// ServerHandshakeMulti authenticates conn against a multi-user UserStore using
// the exact same Zero-Signature 56B/48B wire format and returns the matched userID.
func ServerHandshakeMulti(conn net.Conn, store *UserStore, cache *ReplayCache, maxSkew time.Duration, timeout time.Duration, now func() time.Time) (bool, net.Conn, *SessionKeys, string, error) {
	if maxSkew <= 0 {
		maxSkew = DefaultMaxClockSkew
	}
	if cache != nil {
		if _, err := serverReplayCache(cache, maxSkew); err != nil {
			return false, conn, nil, "", err
		}
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if now == nil {
		now = time.Now
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))

	var buf [ClientEnvelopeSize]byte
	got := 0
	for got < ClientEnvelopeSize {
		n, err := conn.Read(buf[got:])
		if n > 0 {
			got += n
			// Immediately hand plain HTTP/HTTP2 active probes (< 56 bytes, e.g.
			// "GET / HTTP/1.0\r\n\r\n") to DecoyHandler without a 5s stall.
			if got < ClientEnvelopeSize && looksLikePlainHTTPProbe(buf[:got]) {
				_ = conn.SetDeadline(time.Time{})
				return false, newReplayConn(conn, buf[:got]), nil, "", ErrHandshakeFailed
			}
		}
		if err != nil {
			_ = conn.SetDeadline(time.Time{})
			return false, newReplayConn(conn, buf[:got]), nil, "", ErrHandshakeFailed
		}
	}

	var clientNonce [NonceSize]byte
	copy(clientNonce[:], buf[0:NonceSize])
	ts := int64(binary.BigEndian.Uint64(buf[NonceSize : NonceSize+8]))
	var maskedPad [2]byte
	copy(maskedPad[:], buf[NonceSize+8:NonceSize+10])
	tag := buf[NonceSize+10:]

	tsTime := time.Unix(ts, 0)
	cur := now()
	skew := cur.Sub(tsTime).Abs()
	if skew > maxSkew {
		_ = conn.SetDeadline(time.Time{})
		return false, newReplayConn(conn, buf[:]), nil, "", ErrClockSkew
	}

	var userID string
	var matchedPSK []byte
	var clientPadLen uint16
	var tagOK bool
	if store != nil {
		userID, matchedPSK, clientPadLen, tagOK = store.Match(ts, clientNonce, maskedPad, tag)
	}
	if !tagOK || clientPadLen > maxHandshakePad {
		_ = conn.SetDeadline(time.Time{})
		return false, newReplayConn(conn, buf[:]), nil, "", ErrHandshakeFailed
	}

	if clientPadLen > 0 {
		padSink := make([]byte, clientPadLen)
		if _, err := io.ReadFull(conn, padSink); err != nil {
			_ = conn.SetDeadline(time.Time{})
			return false, conn, nil, "", ErrHandshakeFailed
		}
	}

	if cache != nil && !cache.CheckAndRecord(clientNonce, cur) {
		_ = conn.SetDeadline(time.Time{})
		return false, newReplayConn(conn, buf[:]), nil, "", ErrReplayDetected
	}

	var serverNonce [NonceSize]byte
	if _, err := io.ReadFull(rand.Reader, serverNonce[:]); err != nil {
		_ = conn.SetDeadline(time.Time{})
		return false, newReplayConn(conn, buf[:]), nil, "", err
	}
	derived := deriveHandshakeKey(matchedPSK)
	srvPadLen := uint16(cryptoRandInt(serverHandshakeMinP, serverHandshakeMaxP))
	maskedSrvPad := maskServerPadLen(derived, clientNonce, serverNonce, srvPadLen)
	serverTag := computeServerTag(derived, clientNonce, serverNonce, srvPadLen)

	ack := make([]byte, ServerAckSize+int(srvPadLen))
	copy(ack[0:NonceSize], serverNonce[:])
	copy(ack[NonceSize:NonceSize+2], maskedSrvPad[:])
	copy(ack[NonceSize+2:ServerAckSize], serverTag)
	if srvPadLen > 0 {
		if _, err := io.ReadFull(rand.Reader, ack[ServerAckSize:]); err != nil {
			return false, conn, nil, "", err
		}
	}
	if _, err := conn.Write(ack); err != nil {
		return false, conn, nil, "", err
	}
	keys := DeriveSessionKeys(matchedPSK, clientNonce, serverNonce)
	return true, conn, keys, userID, nil
}

// ClientHandshake sends the signed client envelope and verifies the server ack.
func ClientHandshake(conn net.Conn, psk []byte, timeout time.Duration, now func() time.Time) error {
	_, err := ClientHandshakeSession(conn, psk, timeout, now)
	return err
}

// ClientHandshakeSession authenticates with the server and derives directional AES-256-GCM session keys.
func ClientHandshakeSession(conn net.Conn, psk []byte, timeout time.Duration, now func() time.Time) (*SessionKeys, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if now == nil {
		now = time.Now
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	envelope, clientNonce, err := BuildPaddedClientEnvelope(psk, now())
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(envelope); err != nil {
		return nil, err
	}

	var ack [ServerAckSize]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		return nil, err
	}
	var serverNonce [NonceSize]byte
	copy(serverNonce[:], ack[0:NonceSize])
	var maskedSrvPad [2]byte
	copy(maskedSrvPad[:], ack[NonceSize:NonceSize+2])
	serverTag := ack[NonceSize+2:]

	derived := deriveHandshakeKey(psk)
	srvPadLen := unmaskServerPadLen(derived, clientNonce, serverNonce, maskedSrvPad)
	expected := computeServerTag(derived, clientNonce, serverNonce, srvPadLen)
	if !hmac.Equal(serverTag, expected) || srvPadLen > maxHandshakePad {
		return nil, ErrBadServerAck
	}
	if srvPadLen > 0 {
		padSink := make([]byte, srvPadLen)
		if _, err := io.ReadFull(conn, padSink); err != nil {
			return nil, ErrBadServerAck
		}
	}
	return DeriveSessionKeys(psk, clientNonce, serverNonce), nil
}

func looksLikePlainHTTPProbe(b []byte) bool {
	if len(b) >= 4 {
		switch string(b[:4]) {
		case "GET ", "HEAD", "POST", "PUT ", "OPTI", "DELE", "PATC", "PRI ":
			return true
		}
	}
	for i := 0; i+3 < len(b); i++ {
		if b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' && b[i+3] == '\n' {
			return true
		}
	}
	return false
}
