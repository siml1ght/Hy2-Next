package hynext

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// udpAssocTarget is the sentinel target opened over HyNext to establish
	// a SOCKS5 UDP ASSOCIATE relay stream (RFC 1928 cmd 0x03).
	udpAssocTarget = "udp-assoc"

	maxUDPAddrLen     = 260
	maxUDPPayload     = 65507
	udpReadBufSize    = 65535
	udpDNSTimeout     = 3 * time.Second
	udpDNSCacheTTL    = 30 * time.Second
	udpDNSCacheMaxLen = 128
)

var (
	errInvalidUDPFrame = errors.New("hynext: invalid UDP relay frame")
	errUDPFrag         = errors.New("hynext: fragmented SOCKS5 UDP not supported")
)

type udpDNSEntry struct {
	ip        net.IP
	expiresAt time.Time
}

type udpResolver struct {
	cache map[string]udpDNSEntry
}

func (r *udpResolver) resolve(ctx context.Context, target string, blockPrivate bool) (*net.UDPAddr, error) {
	if ap, err := netip.ParseAddrPort(target); err == nil {
		if blockPrivate && isPrivateOrSpecialIP(ap.Addr()) {
			return nil, ErrPrivateTarget
		}
		return net.UDPAddrFromAddrPort(ap), nil
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, ErrInvalidTarget
	}
	if ap, err := netip.ParseAddr(host); err == nil {
		if blockPrivate && isPrivateOrSpecialIP(ap) {
			return nil, ErrPrivateTarget
		}
		if ap.Zone() != "" {
			return &net.UDPAddr{IP: ap.AsSlice(), Port: port, Zone: ap.Zone()}, nil
		}
		return &net.UDPAddr{IP: ap.Unmap().AsSlice(), Port: port}, nil
	}

	now := time.Now()
	if r.cache != nil {
		if entry, ok := r.cache[host]; ok && now.Before(entry.expiresAt) {
			if blockPrivate {
				addr, ok := netip.AddrFromSlice(entry.ip)
				if !ok || isPrivateOrSpecialIP(addr) {
					return nil, ErrPrivateTarget
				}
			}
			return &net.UDPAddr{IP: entry.ip, Port: port}, nil
		}
	}

	resolveCtx, cancel := context.WithTimeout(ctx, udpDNSTimeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
	if err != nil || len(ips) == 0 {
		if err == nil {
			err = ErrInvalidTarget
		}
		return nil, err
	}
	chosen := ips[0].IP
	if blockPrivate {
		for _, candidate := range ips {
			addr, ok := netip.AddrFromSlice(candidate.IP)
			if !ok || candidate.Zone != "" || isPrivateOrSpecialIP(addr) {
				return nil, ErrPrivateTarget
			}
		}
	}
	for _, candidate := range ips {
		if ip4 := candidate.IP.To4(); ip4 != nil {
			chosen = ip4
			break
		}
	}
	if r.cache == nil {
		r.cache = make(map[string]udpDNSEntry, 16)
	}
	if len(r.cache) >= udpDNSCacheMaxLen {
		for k, v := range r.cache {
			if !now.Before(v.expiresAt) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= udpDNSCacheMaxLen {
			clear(r.cache)
		}
	}
	r.cache[host] = udpDNSEntry{ip: chosen, expiresAt: now.Add(udpDNSCacheTTL)}
	return &net.UDPAddr{IP: chosen, Port: port}, nil
}

// encodeUDPFrame encodes one datagram for transport over a HyNext stream:
// [uint16 addrLen][addr "host:port"][uint16 dataLen][data].
func encodeUDPFrame(addr string, data []byte) ([]byte, error) {
	if len(addr) == 0 || len(addr) > maxUDPAddrLen || len(data) > maxUDPPayload {
		return nil, errInvalidUDPFrame
	}
	buf := make([]byte, 4+len(addr)+len(data))
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(addr)))
	copy(buf[2:2+len(addr)], addr)
	binary.BigEndian.PutUint16(buf[2+len(addr):4+len(addr)], uint16(len(data)))
	copy(buf[4+len(addr):], data)
	return buf, nil
}

// decodeUDPFrame parses one complete encoded UDP frame from a datagram payload.
func decodeUDPFrame(frame []byte) (string, []byte, error) {
	if len(frame) < 4 {
		return "", nil, errInvalidUDPFrame
	}
	addrLen := int(binary.BigEndian.Uint16(frame[0:2]))
	if addrLen == 0 || addrLen > maxUDPAddrLen || len(frame) < 4+addrLen {
		return "", nil, errInvalidUDPFrame
	}
	addr := string(frame[2 : 2+addrLen])
	dataLen := int(binary.BigEndian.Uint16(frame[2+addrLen : 4+addrLen]))
	if dataLen > maxUDPPayload || len(frame) != 4+addrLen+dataLen {
		return "", nil, errInvalidUDPFrame
	}
	return addr, frame[4+addrLen:], nil
}

// writeFullUDPFrame writes an entire length-prefixed UDP frame to w.
// If an error interrupts writing after at least one byte was sent, partial is
// true and the underlying stream must be closed to prevent frame desync.
func writeFullUDPFrame(w net.Conn, frame []byte) (partial bool, err error) {
	total := 0
	for total < len(frame) {
		n, werr := w.Write(frame[total:])
		if n > 0 {
			total += n
		}
		if werr != nil {
			return total > 0, werr
		}
		if n == 0 {
			return total > 0, io.ErrShortWrite
		}
	}
	return false, nil
}

// readUDPFrameStrict reads one length-prefixed datagram from r and reports
// midFrame=true if an error occurred after at least the first frame byte was read.
func readUDPFrameStrict(r io.Reader) (string, []byte, bool, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[0:1]); err != nil {
		return "", nil, false, err
	}
	if _, err := io.ReadFull(r, hdr[1:2]); err != nil {
		return "", nil, true, err
	}
	addrLen := int(binary.BigEndian.Uint16(hdr[:]))
	if addrLen == 0 || addrLen > maxUDPAddrLen {
		return "", nil, true, errInvalidUDPFrame
	}
	addrBuf := make([]byte, addrLen+2)
	if _, err := io.ReadFull(r, addrBuf); err != nil {
		return "", nil, true, err
	}
	addr := string(addrBuf[:addrLen])
	dataLen := int(binary.BigEndian.Uint16(addrBuf[addrLen:]))
	if dataLen > maxUDPPayload {
		return "", nil, true, errInvalidUDPFrame
	}
	var data []byte
	if dataLen > 0 {
		data = make([]byte, dataLen)
		if _, err := io.ReadFull(r, data); err != nil {
			return "", nil, true, err
		}
	}
	return addr, data, false, nil
}

// readUDPFrame reads one length-prefixed datagram from r.
func readUDPFrame(r io.Reader) (string, []byte, error) {
	addr, data, _, err := readUDPFrameStrict(r)
	return addr, data, err
}

// parseSOCKS5UDPHeader parses RFC 1928 §7 UDP request header.
func parseSOCKS5UDPHeader(pkt []byte) (string, []byte, error) {
	if len(pkt) < 4 {
		return "", nil, errInvalidUDPFrame
	}
	if pkt[2] != 0x00 {
		return "", nil, errUDPFrag
	}
	var host string
	var off int
	switch pkt[3] {
	case 0x01: // IPv4
		if len(pkt) < 10 {
			return "", nil, errInvalidUDPFrame
		}
		host = net.IP(pkt[4:8]).String()
		off = 8
	case 0x03: // Domain
		if len(pkt) < 5 {
			return "", nil, errInvalidUDPFrame
		}
		dlen := int(pkt[4])
		if dlen == 0 || len(pkt) < 5+dlen+2 {
			return "", nil, errInvalidUDPFrame
		}
		host = string(pkt[5 : 5+dlen])
		off = 5 + dlen
	case 0x04: // IPv6
		if len(pkt) < 22 {
			return "", nil, errInvalidUDPFrame
		}
		host = net.IP(pkt[4:20]).String()
		off = 20
	default:
		return "", nil, errInvalidUDPFrame
	}
	port := binary.BigEndian.Uint16(pkt[off : off+2])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if err := validateTarget(target); err != nil {
		return "", nil, err
	}
	return target, pkt[off+2:], nil
}

// buildSOCKS5UDPHeader wraps payload with an RFC 1928 §7 UDP header.
func buildSOCKS5UDPHeader(srcAddr string, payload []byte) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(srcAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, ErrInvalidTarget
	}
	ip := net.ParseIP(host)
	var out []byte
	if ip4 := ip.To4(); ip4 != nil {
		out = make([]byte, 10+len(payload))
		out[3] = 0x01
		copy(out[4:8], ip4)
		binary.BigEndian.PutUint16(out[8:10], uint16(port))
		copy(out[10:], payload)
		return out, nil
	}
	if ip16 := ip.To16(); ip16 != nil {
		out = make([]byte, 22+len(payload))
		out[3] = 0x04
		copy(out[4:20], ip16)
		binary.BigEndian.PutUint16(out[20:22], uint16(port))
		copy(out[22:], payload)
		return out, nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, ErrInvalidTarget
	}
	out = make([]byte, 7+len(host)+len(payload))
	out[3] = 0x03
	out[4] = byte(len(host))
	copy(out[5:5+len(host)], host)
	binary.BigEndian.PutUint16(out[5+len(host):7+len(host)], uint16(port))
	copy(out[7+len(host):], payload)
	return out, nil
}

// buildSOCKS5BindReply constructs an RFC 1928 reply carrying the bound UDP IP:port.
func buildSOCKS5BindReply(addr *net.UDPAddr) []byte {
	if ip4 := addr.IP.To4(); ip4 != nil {
		rep := make([]byte, 10)
		rep[0] = 0x05
		rep[3] = 0x01
		copy(rep[4:8], ip4)
		binary.BigEndian.PutUint16(rep[8:10], uint16(addr.Port))
		return rep
	}
	ip16 := addr.IP.To16()
	if ip16 == nil {
		ip16 = net.IPv6loopback
	}
	rep := make([]byte, 22)
	rep[0] = 0x05
	rep[3] = 0x04
	copy(rep[4:20], ip16)
	binary.BigEndian.PutUint16(rep[20:22], uint16(addr.Port))
	return rep
}

// serveUDPAssoc runs the server-side UDP relay over a HyNext stream connection.
func (s *ProxyServer) serveUDPAssoc(ctx context.Context, stream net.Conn, ioTimeout time.Duration) {
	s.serveUDPAssocWithDG(ctx, stream, ioTimeout, nil, 0, nil, nil)
}

func (s *ProxyServer) serveUDPAssocWithDG(ctx context.Context, stream net.Conn, ioTimeout time.Duration, dg *datagramMux, streamID uint32, dgRing *udpRingQueue, onActivity func()) {
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		_ = stream.Close()
		return
	}
	assocCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer pc.Close()
	defer stream.Close()

	stop := context.AfterFunc(assocCtx, func() {
		_ = pc.Close()
		_ = stream.Close()
	})
	defer stop()

	var lastActivity atomic.Int64
	touch := func() {
		lastActivity.Store(time.Now().UnixNano())
		if onActivity != nil {
			onActivity()
		}
	}
	touch()

	var resolverMu sync.Mutex
	var resolver udpResolver
	forwardOut := func(target string, data []byte) {
		if validateTarget(target) != nil {
			return
		}
		resolverMu.Lock()
		raddr, err := resolver.resolve(assocCtx, target, s.cfg.BlockPrivateTargets)
		resolverMu.Unlock()
		if err != nil {
			return
		}
		if s.cfg.BlockPrivateTargets {
			addr, ok := netip.AddrFromSlice(raddr.IP)
			if !ok || raddr.Zone != "" || isPrivateOrSpecialIP(addr) {
				return
			}
		}
		_ = pc.SetWriteDeadline(time.Now().Add(ioTimeout))
		if _, err := pc.WriteTo(data, raddr); err == nil {
			touch()
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// stream -> outbound UDP (used directly on TCP or for oversized QUIC frames)
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			_ = stream.SetReadDeadline(time.Now().Add(ioTimeout))
			target, data, midFrame, err := readUDPFrameStrict(stream)
			if err != nil {
				if !midFrame && isTimeoutErr(err) && time.Since(time.Unix(0, lastActivity.Load())) < ioTimeout {
					continue
				}
				return
			}
			forwardOut(target, data)
		}
	}()

	// QUIC DATAGRAM ring -> outbound UDP (zero head-of-line blocking)
	if dgRing != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				frame, ok := dgRing.Pop(assocCtx)
				if !ok {
					return
				}
				target, data, err := decodeUDPFrame(frame)
				if err != nil {
					continue
				}
				forwardOut(target, data)
			}
		}()
	}

	// inbound UDP -> drop-oldest ring -> QUIC DATAGRAM (with decoupled ordered-stream writer)
	inRing := newUDPRingQueue(defaultUDPRingCap)
	streamOut := make(chan []byte, 32)
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			select {
			case <-assocCtx.Done():
				return
			case frame := <-streamOut:
				_ = stream.SetWriteDeadline(time.Now().Add(ioTimeout))
				if _, err := writeFullUDPFrame(stream, frame); err != nil {
					return
				}
				touch()
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer cancel()
		defer inRing.Close()
		for {
			frame, ok := inRing.Pop(assocCtx)
			if !ok {
				return
			}
			if dg != nil {
				if err := dg.send(streamID, frame); err == nil {
					touch()
					continue
				}
			}
			select {
			case streamOut <- frame:
			case <-assocCtx.Done():
				return
			default:
				// Drop oversized fallback frame rather than stalling interactive DATAGRAM traffic.
			}
		}
	}()

	go func() {
		defer wg.Done()
		defer cancel()
		defer inRing.Close()
		buf := make([]byte, udpReadBufSize)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(ioTimeout))
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				if isTimeoutErr(err) && time.Since(time.Unix(0, lastActivity.Load())) < ioTimeout {
					continue
				}
				return
			}
			frame, err := encodeUDPFrame(from.String(), buf[:n])
			if err != nil {
				continue
			}
			inRing.Push(frame)
		}
	}()

	wg.Wait()
}

// runClientUDPAssoc bridges a local SOCKS5 UDP socket to a HyNext UDP-assoc stream.
// It terminates immediately when any side closes (including the TCP control conn, RFC 1928 §6).
func runClientUDPAssoc(ctx context.Context, ctrlTCP net.Conn, localUDP net.PacketConn, stream net.Conn, allowedIP net.IP, ioTimeout time.Duration) {
	runClientUDPAssocWithDG(ctx, ctrlTCP, localUDP, stream, allowedIP, ioTimeout, nil, 0, nil, nil)
}

func runClientUDPAssocWithDG(ctx context.Context, ctrlTCP net.Conn, localUDP net.PacketConn, stream net.Conn, allowedIP net.IP, ioTimeout time.Duration, dg *datagramMux, streamID uint32, dgRing *udpRingQueue, onActivity func()) {
	assocCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer localUDP.Close()
	defer stream.Close()

	stop := context.AfterFunc(assocCtx, func() {
		_ = localUDP.Close()
		_ = stream.Close()
		_ = ctrlTCP.Close()
	})
	defer stop()

	var clientAddr atomic.Pointer[net.UDPAddr]
	var lastActivity atomic.Int64
	touch := func() {
		lastActivity.Store(time.Now().UnixNano())
		if onActivity != nil {
			onActivity()
		}
	}
	touch()

	deliverToLocal := func(srcAddr string, payload []byte) bool {
		ca := clientAddr.Load()
		if ca == nil {
			return true
		}
		pkt, err := buildSOCKS5UDPHeader(srcAddr, payload)
		if err != nil {
			return true
		}
		_ = localUDP.SetWriteDeadline(time.Now().Add(ioTimeout))
		if _, err := localUDP.WriteTo(pkt, ca); err != nil {
			return false
		}
		touch()
		return true
	}

	var wg sync.WaitGroup
	wg.Add(3)

	// Watch TCP control connection; closing it terminates the association.
	go func() {
		defer wg.Done()
		defer cancel()
		var tmp [1]byte
		for {
			_ = ctrlTCP.SetReadDeadline(time.Now().Add(ioTimeout))
			_, err := ctrlTCP.Read(tmp[:])
			if err != nil {
				if isTimeoutErr(err) && time.Since(time.Unix(0, lastActivity.Load())) < ioTimeout {
					continue
				}
				return
			}
			return
		}
	}()

	// local UDP -> drop-oldest ring -> QUIC DATAGRAM (with decoupled ordered-stream writer)
	outRing := newUDPRingQueue(defaultUDPRingCap)
	streamOut := make(chan []byte, 32)
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			select {
			case <-assocCtx.Done():
				return
			case frame := <-streamOut:
				_ = stream.SetWriteDeadline(time.Now().Add(ioTimeout))
				if _, err := writeFullUDPFrame(stream, frame); err != nil {
					return
				}
				touch()
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer cancel()
		defer outRing.Close()
		for {
			frame, ok := outRing.Pop(assocCtx)
			if !ok {
				return
			}
			if dg != nil {
				if err := dg.send(streamID, frame); err == nil {
					touch()
					continue
				}
			}
			select {
			case streamOut <- frame:
			case <-assocCtx.Done():
				return
			default:
				// Drop oversized fallback frame rather than stalling interactive DATAGRAM traffic.
			}
		}
	}()

	go func() {
		defer wg.Done()
		defer cancel()
		defer outRing.Close()
		buf := make([]byte, udpReadBufSize)
		for {
			_ = localUDP.SetReadDeadline(time.Now().Add(ioTimeout))
			n, from, err := localUDP.ReadFrom(buf)
			if err != nil {
				if isTimeoutErr(err) && time.Since(time.Unix(0, lastActivity.Load())) < ioTimeout {
					continue
				}
				return
			}
			udpFrom, ok := from.(*net.UDPAddr)
			if !ok {
				continue
			}
			if allowedIP != nil && !allowedIP.IsUnspecified() && !udpFrom.IP.Equal(allowedIP) && !udpFrom.IP.IsLoopback() {
				continue
			}
			target, payload, err := parseSOCKS5UDPHeader(buf[:n])
			if err != nil {
				continue
			}
			clientAddr.Store(udpFrom)
			frame, err := encodeUDPFrame(target, payload)
			if err != nil {
				continue
			}
			outRing.Push(frame)
		}
	}()

	// QUIC DATAGRAM ring -> local UDP (zero head-of-line blocking)
	if dgRing != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				frame, ok := dgRing.Pop(assocCtx)
				if !ok {
					return
				}
				srcAddr, payload, err := decodeUDPFrame(frame)
				if err != nil {
					continue
				}
				if !deliverToLocal(srcAddr, payload) {
					cancel()
					return
				}
			}
		}()
	}

	// stream -> local UDP (TCP or oversized QUIC frame fallback)
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			_ = stream.SetReadDeadline(time.Now().Add(ioTimeout))
			srcAddr, payload, midFrame, err := readUDPFrameStrict(stream)
			if err != nil {
				if !midFrame && isTimeoutErr(err) && time.Since(time.Unix(0, lastActivity.Load())) < ioTimeout {
					continue
				}
				return
			}
			if !deliverToLocal(srcAddr, payload) {
				return
			}
		}
	}()

	wg.Wait()
}
