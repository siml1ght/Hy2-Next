package hynext

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	dtlsContentTypeChangeCipherSpec byte = 0x14
	dtlsContentTypeHandshake        byte = 0x16

	dtlsHandshakeTypeClientHello byte = 0x01
	dtlsHandshakeTypeServerHello byte = 0x02

	dtlsReplayRingSize    = 1024
	dtlsFinishedFragLen   = 48 // 8B explicit nonce + 12B DTLS hs hdr + 12B verify_data + 16B GCM tag
	dtlsClientFinishedLen = 14 + 13 + dtlsFinishedFragLen
	dtlsServerFlightLen   = 89 + 14 + (13 + dtlsFinishedFragLen) // 164 bytes (< 167 B min ClientHello)
	dtlsClientHelloMinLen = 63
	dtlsClientHelloMaxLen = 512
	dtlsHandshakeTimeout  = 1200 * time.Millisecond
	dtlsAttemptTimeout    = 400 * time.Millisecond
)

var (
	// Shared DTLS 1.2 ClientHello tail (cipher suites, compression, and core extensions
	// before RFC 7685 padding extension).
	dtlsClientHelloCoreExts = []byte{
		// extended_master_secret (0x0017)
		0x00, 0x17, 0x00, 0x00,
		// renegotiation_info (0xff01)
		0xff, 0x01, 0x00, 0x01, 0x00,
		// supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
		0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17,
		// ec_point_formats (0x000b): uncompressed
		0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
		// signature_algorithms (0x000d): ECDSA-P256-SHA256, RSA-PSS-SHA256, RSA-PKCS1-SHA256
		0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
		// use_srtp (0x000e): RFC 5764 SRTP_AES128_CM_HMAC_SHA1_80 + _32
		0x00, 0x0e, 0x00, 0x07, 0x00, 0x04, 0x00, 0x02, 0x00, 0x01, 0x00,
	}

	dtlsServerHelloExts = []byte{
		// extended_master_secret (0x0017)
		0x00, 0x17, 0x00, 0x00,
		// renegotiation_info (0xff01)
		0xff, 0x01, 0x00, 0x01, 0x00,
		// ec_point_formats (0x000b): uncompressed
		0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
		// use_srtp (0x000e): SRTP_AES128_CM_HMAC_SHA1_80 (RFC 5764)
		0x00, 0x0e, 0x00, 0x05, 0x00, 0x02, 0x00, 0x01, 0x00,
	}
)

type dtlsReplayCache struct {
	mu   sync.Mutex
	ring [dtlsReplayRingSize][16]byte
	seen map[[16]byte]struct{}
	idx  int
	full bool
}

func (c *dtlsReplayCache) seenOrAdd(nonce [16]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = make(map[[16]byte]struct{}, 64)
	}
	if _, exists := c.seen[nonce]; exists {
		return true
	}
	if c.full {
		delete(c.seen, c.ring[c.idx])
	}
	c.ring[c.idx] = nonce
	c.seen[nonce] = struct{}{}
	c.idx++
	if c.idx >= dtlsReplayRingSize {
		c.idx = 0
		c.full = true
	}
	return false
}

func putUint24(dst []byte, v int) {
	dst[0] = byte(v >> 16)
	dst[1] = byte(v >> 8)
	dst[2] = byte(v)
}

func getUint24(src []byte) int {
	return int(src[0])<<16 | int(src[1])<<8 | int(src[2])
}

func writeDTLSRecordHeader(dst []byte, contentType byte, epoch uint16, seq uint64, fragLen int) {
	dst[0] = contentType
	dst[1] = dtlsVersion12Major
	dst[2] = dtlsVersion12Minor
	binary.BigEndian.PutUint16(dst[3:5], epoch)
	s := seq & 0x0000ffffffffffff
	dst[5] = byte(s >> 40)
	dst[6] = byte(s >> 32)
	dst[7] = byte(s >> 24)
	dst[8] = byte(s >> 16)
	dst[9] = byte(s >> 8)
	dst[10] = byte(s)
	binary.BigEndian.PutUint16(dst[11:13], uint16(fragLen))
}

func buildDTLSClientHello(macFn func(label string, parts ...[]byte) [16]byte) ([]byte, [16]byte, error) {
	var clientRand [16]byte
	if _, err := io.ReadFull(rand.Reader, clientRand[:]); err != nil {
		return nil, clientRand, err
	}
	// RFC 7685 padding keeps ClientHello strictly larger (167..223 B) than the
	// 164 B server flight (amplification factor < 1.0x) with randomized lengths.
	padN := cryptoRandInt(40, 96)
	extsLen := len(dtlsClientHelloCoreExts) + 4 + padN
	// version(2) + random(32) + sid(1) + cookie(1) + csLen(2) + cs(8) + comp(2) + extsLen(2) + exts
	bodyLen := 2 + 32 + 1 + 1 + 2 + 8 + 2 + 2 + extsLen
	fragLen := 12 + bodyLen
	pkt := make([]byte, dtlsHeaderSize+fragLen)

	writeDTLSRecordHeader(pkt[0:dtlsHeaderSize], dtlsContentTypeHandshake, 0, 0, fragLen)
	pkt[13] = dtlsHandshakeTypeClientHello
	putUint24(pkt[14:17], bodyLen)
	// msg_seq = 0 (bytes 17..18), frag_off = 0 (bytes 19..21)
	putUint24(pkt[22:25], bodyLen)

	pkt[25] = dtlsVersion12Major
	pkt[26] = dtlsVersion12Minor
	copy(pkt[27:43], clientRand[:])
	tag := macFn("hynext-dtls-ch-v1", pkt[0:dtlsHeaderSize], clientRand[:])
	copy(pkt[43:59], tag[:])

	off := 59
	pkt[off] = 0 // session_id length
	off++
	pkt[off] = 0 // cookie length
	off++
	binary.BigEndian.PutUint16(pkt[off:off+2], 8) // cipher suites length
	off += 2
	copy(pkt[off:off+8], []byte{0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30})
	off += 8
	pkt[off] = 1 // compression methods length
	pkt[off+1] = 0
	off += 2
	binary.BigEndian.PutUint16(pkt[off:off+2], uint16(extsLen))
	off += 2
	copy(pkt[off:], dtlsClientHelloCoreExts)
	off += len(dtlsClientHelloCoreExts)
	// RFC 7685 padding extension (0x0015), zero-filled tail already allocated.
	binary.BigEndian.PutUint16(pkt[off:off+2], 0x0015)
	binary.BigEndian.PutUint16(pkt[off+2:off+4], uint16(padN))
	return pkt, clientRand, nil
}

func parseAndVerifyDTLSClientHello(pkt []byte, macFn func(label string, parts ...[]byte) [16]byte) ([16]byte, bool) {
	var clientRand [16]byte
	if len(pkt) < dtlsClientHelloMinLen || len(pkt) > dtlsClientHelloMaxLen {
		return clientRand, false
	}
	if pkt[0] != dtlsContentTypeHandshake || pkt[1] != dtlsVersion12Major || pkt[2] != dtlsVersion12Minor {
		return clientRand, false
	}
	if binary.BigEndian.Uint16(pkt[3:5]) != 0 {
		return clientRand, false
	}
	recLen := int(binary.BigEndian.Uint16(pkt[11:13]))
	if recLen != len(pkt)-dtlsHeaderSize || recLen < 12 {
		return clientRand, false
	}
	if pkt[13] != dtlsHandshakeTypeClientHello {
		return clientRand, false
	}
	hsLen := getUint24(pkt[14:17])
	fragOff := getUint24(pkt[19:22])
	fragLen := getUint24(pkt[22:25])
	if hsLen != recLen-12 || fragOff != 0 || fragLen != hsLen {
		return clientRand, false
	}
	if pkt[25] != dtlsVersion12Major || pkt[26] != dtlsVersion12Minor {
		return clientRand, false
	}
	expected := macFn("hynext-dtls-ch-v1", pkt[0:dtlsHeaderSize], pkt[27:43])
	if !hmac.Equal(pkt[43:59], expected[:]) {
		return clientRand, false
	}
	copy(clientRand[:], pkt[27:43])
	return clientRand, true
}

func buildDTLSServerFlight(clientRand [16]byte, macFn func(label string, parts ...[]byte) [16]byte) ([]byte, error) {
	var serverRand [16]byte
	if _, err := io.ReadFull(rand.Reader, serverRand[:]); err != nil {
		return nil, err
	}
	pkt := make([]byte, dtlsServerFlightLen)

	// Record 1: ServerHello (89 B: 13 record hdr + 12 hs hdr + 64 body)
	const shBodyLen = 64
	writeDTLSRecordHeader(pkt[0:13], dtlsContentTypeHandshake, 0, 0, 12+shBodyLen)
	pkt[13] = dtlsHandshakeTypeServerHello
	putUint24(pkt[14:17], shBodyLen)
	// msg_seq = 0, frag_off = 0
	putUint24(pkt[22:25], shBodyLen)
	pkt[25] = dtlsVersion12Major
	pkt[26] = dtlsVersion12Minor
	copy(pkt[27:43], serverRand[:])
	tag := macFn("hynext-dtls-sh-v1", clientRand[:], serverRand[:])
	copy(pkt[43:59], tag[:])
	pkt[59] = 0    // session_id length
	pkt[60] = 0xc0 // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	pkt[61] = 0x2b
	pkt[62] = 0 // compression method null
	binary.BigEndian.PutUint16(pkt[63:65], uint16(len(dtlsServerHelloExts)))
	copy(pkt[65:89], dtlsServerHelloExts)

	// Record 2: ChangeCipherSpec (14 B: epoch=0, seq=1, body=0x01)
	writeDTLSRecordHeader(pkt[89:102], dtlsContentTypeChangeCipherSpec, 0, 1, 1)
	pkt[102] = 0x01

	// Record 3: Encrypted Finished (61 B: epoch=1, seq=0, len=48)
	writeDTLSRecordHeader(pkt[103:116], dtlsContentTypeHandshake, 1, 0, dtlsFinishedFragLen)
	if _, err := io.ReadFull(rand.Reader, pkt[116:dtlsServerFlightLen]); err != nil {
		return nil, err
	}
	return pkt, nil
}

func verifyDTLSServerFlight(pkt []byte, clientRand [16]byte, macFn func(label string, parts ...[]byte) [16]byte) bool {
	if len(pkt) != dtlsServerFlightLen {
		return false
	}
	// Record 1: ServerHello
	if pkt[0] != dtlsContentTypeHandshake || pkt[1] != dtlsVersion12Major || pkt[2] != dtlsVersion12Minor {
		return false
	}
	if binary.BigEndian.Uint16(pkt[3:5]) != 0 || binary.BigEndian.Uint16(pkt[11:13]) != 76 {
		return false
	}
	if pkt[13] != dtlsHandshakeTypeServerHello || getUint24(pkt[14:17]) != 64 || getUint24(pkt[19:22]) != 0 || getUint24(pkt[22:25]) != 64 {
		return false
	}
	if pkt[25] != dtlsVersion12Major || pkt[26] != dtlsVersion12Minor {
		return false
	}
	expected := macFn("hynext-dtls-sh-v1", clientRand[:], pkt[27:43])
	if !hmac.Equal(pkt[43:59], expected[:]) {
		return false
	}
	// Record 2: ChangeCipherSpec (bytes 89..102: epoch=0, seq=1, len=1, body=0x01)
	if pkt[89] != dtlsContentTypeChangeCipherSpec || pkt[90] != dtlsVersion12Major || pkt[91] != dtlsVersion12Minor {
		return false
	}
	if binary.BigEndian.Uint16(pkt[92:94]) != 0 ||
		pkt[94] != 0 || pkt[95] != 0 || pkt[96] != 0 || pkt[97] != 0 || pkt[98] != 0 || pkt[99] != 1 ||
		binary.BigEndian.Uint16(pkt[100:102]) != 1 || pkt[102] != 0x01 {
		return false
	}
	// Record 3: Encrypted Finished (epoch=1, seq=0, len=48)
	if pkt[103] != dtlsContentTypeHandshake || pkt[104] != dtlsVersion12Major || pkt[105] != dtlsVersion12Minor {
		return false
	}
	if binary.BigEndian.Uint16(pkt[106:108]) != 1 || binary.BigEndian.Uint16(pkt[114:116]) != dtlsFinishedFragLen {
		return false
	}
	return true
}

func buildDTLSClientFinished(macFn func(label string, parts ...[]byte) [16]byte) ([]byte, error) {
	pkt := make([]byte, dtlsClientFinishedLen)
	// Record 1: ChangeCipherSpec (14 B)
	writeDTLSRecordHeader(pkt[0:13], dtlsContentTypeChangeCipherSpec, 0, 1, 1)
	pkt[13] = 0x01
	// Record 2: Encrypted Finished (61 B: 13 hdr + 32 random + 16 MAC)
	const macOff = dtlsClientFinishedLen - 16
	writeDTLSRecordHeader(pkt[14:27], dtlsContentTypeHandshake, 1, 0, dtlsFinishedFragLen)
	if _, err := io.ReadFull(rand.Reader, pkt[27:macOff]); err != nil {
		return nil, err
	}
	tag := macFn("hynext-dtls-fin-v1", pkt[14:27], pkt[27:macOff])
	copy(pkt[macOff:dtlsClientFinishedLen], tag[:])
	return pkt, nil
}

func verifyDTLSClientFinished(pkt []byte, macFn func(label string, parts ...[]byte) [16]byte) bool {
	if len(pkt) != dtlsClientFinishedLen {
		return false
	}
	if pkt[0] != dtlsContentTypeChangeCipherSpec || pkt[1] != dtlsVersion12Major || pkt[2] != dtlsVersion12Minor {
		return false
	}
	if binary.BigEndian.Uint16(pkt[3:5]) != 0 || binary.BigEndian.Uint16(pkt[11:13]) != 1 || pkt[13] != 0x01 {
		return false
	}
	if pkt[14] != dtlsContentTypeHandshake || pkt[15] != dtlsVersion12Major || pkt[16] != dtlsVersion12Minor {
		return false
	}
	if binary.BigEndian.Uint16(pkt[17:19]) != 1 || binary.BigEndian.Uint16(pkt[25:27]) != dtlsFinishedFragLen {
		return false
	}
	const macOff = dtlsClientFinishedLen - 16
	expected := macFn("hynext-dtls-fin-v1", pkt[14:27], pkt[27:macOff])
	return hmac.Equal(pkt[macOff:dtlsClientFinishedLen], expected[:])
}

func sameDTLSPeer(a, b net.Addr, allowPortHop bool) bool {
	ua, okA := a.(*net.UDPAddr)
	ub, okB := b.(*net.UDPAddr)
	if !okA || !okB {
		return true
	}
	if !ua.IP.Equal(ub.IP) {
		return false
	}
	if allowPortHop {
		return true
	}
	return ua.Port == ub.Port
}

// PerformDTLSHandshake sends a keyed RFC 6347 DTLS 1.2 epoch=0 handshake preamble
// before QUIC packets begin flowing under epoch=1 Application Data records.
func (o *ObfsPacketConn) PerformDTLSHandshake(ctx context.Context, remoteAddr net.Addr) error {
	if ctx == nil {
		ctx = context.Background()
	}
	hsCtx, cancel := context.WithTimeout(ctx, dtlsHandshakeTimeout)
	defer cancel()

	var dlMu sync.Mutex
	done := false
	stopCancel := context.AfterFunc(hsCtx, func() {
		dlMu.Lock()
		if !done {
			_ = o.PacketConn.SetDeadline(time.Now())
		}
		dlMu.Unlock()
	})
	defer func() {
		dlMu.Lock()
		done = true
		dlMu.Unlock()
		stopCancel()
		dlMu.Lock()
		_ = o.PacketConn.SetDeadline(time.Time{})
		dlMu.Unlock()
	}()

	target := o.hopWriteAddr(remoteAddr)
	buf := make([]byte, 2048)
	const maxAttempts = 2
	pendingRands := make([][16]byte, 0, maxAttempts)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if hsCtx.Err() != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.New("hynext: dtls preamble handshake timed out")
		}
		attemptDL := time.Now().Add(dtlsAttemptTimeout)
		if attempt == maxAttempts-1 {
			if dl, ok := hsCtx.Deadline(); ok {
				attemptDL = dl
			}
		} else if dl, ok := hsCtx.Deadline(); ok && dl.Before(attemptDL) {
			attemptDL = dl
		}
		chPkt, clientRand, err := buildDTLSClientHello(o.computeMAC16)
		if err != nil {
			return err
		}
		pendingRands = append(pendingRands, clientRand)
		dlMu.Lock()
		if hsCtx.Err() != nil {
			dlMu.Unlock()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.New("hynext: dtls preamble handshake timed out")
		}
		_ = o.PacketConn.SetDeadline(attemptDL)
		dlMu.Unlock()
		if _, err := o.PacketConn.WriteTo(chPkt, target); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		for {
			dlMu.Lock()
			if hsCtx.Err() != nil {
				dlMu.Unlock()
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return errors.New("hynext: dtls preamble handshake timed out")
			}
			_ = o.PacketConn.SetDeadline(attemptDL)
			dlMu.Unlock()
			n, from, rerr := o.PacketConn.ReadFrom(buf)
			if rerr != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if isTimeoutErr(rerr) {
					break
				}
				return rerr
			}
			if !sameDTLSPeer(from, target, o.hopEnabled.Load()) {
				continue
			}
			matched := false
			for _, randCandidate := range pendingRands {
				if verifyDTLSServerFlight(buf[:n], randCandidate, o.computeMAC16) {
					matched = true
					break
				}
			}
			if matched {
				finPkt, ferr := buildDTLSClientFinished(o.computeMAC16)
				if ferr != nil {
					return ferr
				}
				dlMu.Lock()
				if hsCtx.Err() != nil {
					dlMu.Unlock()
					if ctx.Err() != nil {
						return ctx.Err()
					}
					return errors.New("hynext: dtls preamble handshake timed out")
				}
				_ = o.PacketConn.SetWriteDeadline(attemptDL)
				dlMu.Unlock()
				if _, werr := o.PacketConn.WriteTo(finPkt, target); werr != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					return werr
				}
				// Next Application Data record starts cleanly at epoch=1, seq=1.
				o.dtlsTxSeq.Store(0)
				return nil
			}
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.New("hynext: dtls preamble handshake timed out")
}
