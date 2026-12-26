package hynext

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

type queuePacketConn struct {
	ch   chan []byte
	addr net.Addr
}

func (q *queuePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	pkt, ok := <-q.ch
	if !ok {
		return 0, nil, io.EOF
	}
	return copy(p, pkt), q.addr, nil
}
func (q *queuePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	cp := append([]byte(nil), p...)
	q.ch <- cp
	return len(p), nil
}
func (q *queuePacketConn) Close() error                     { return nil }
func (q *queuePacketConn) LocalAddr() net.Addr              { return q.addr }
func (q *queuePacketConn) SetDeadline(time.Time) error      { return nil }
func (q *queuePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (q *queuePacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestV24_ObfsV3AuthenticatedRejectsRandomAndTampered(t *testing.T) {
	psk := []byte("v24-obfs-v3-auth-test-psk-0123456789")
	modes := []ObfsMode{ObfsModeAuto, ObfsModeRaw, ObfsModeSTUN, ObfsModeDTLS}

	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			const numRandom = 2000
			qpc := &queuePacketConn{
				ch:   make(chan []byte, numRandom+4),
				addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 45000},
			}
			sObfs := NewObfsPacketConn(qpc, psk)
			sObfs.SetMode(mode)
			sObfs.SetStrictV3(true)

			// 2000 random UDP packets -> 0 accepted, all 2000 deterministically dropped.
			for i := 0; i < numRandom; i++ {
				sz := 18 + (i % 140)
				pkt := make([]byte, sz)
				if _, err := io.ReadFull(rand.Reader, pkt); err != nil {
					t.Fatal(err)
				}
				// Ensure random garbage never accidentally triggers DTLS handshake branch.
				if pkt[0] == dtlsContentTypeHandshake || pkt[0] == dtlsContentTypeChangeCipherSpec {
					pkt[0] ^= 0x01
				}
				qpc.ch <- pkt
			}

			// Append one valid authenticated packet as sentinel so ReadFrom returns cleanly.
			clientMode := mode
			if mode == ObfsModeAuto {
				clientMode = ObfsModeSTUN
			}
			cObfs := NewObfsPacketConn(qpc, psk)
			cObfs.SetMode(clientMode)
			want := []byte("v24-sentinel-ok")
			if _, err := cObfs.WriteTo(want, qpc.addr); err != nil {
				t.Fatal(err)
			}

			buf := make([]byte, 2048)
			n, _, err := sObfs.ReadFrom(buf)
			if err != nil {
				t.Fatalf("expected sentinel packet, got err=%v", err)
			}
			if !bytes.Equal(buf[:n], want) {
				t.Fatalf("accepted non-sentinel/forged packet: len=%d", n)
			}
			if got := sObfs.DroppedProbes(); got != numRandom {
				t.Fatalf("mode=%s expected exactly %d dropped probes, got %d", mode, numRandom, got)
			}
		})
	}

	// 1-bit tamper tests across STUN header, DTLS header, IV, ciphertext, and MAC tag.
	for _, mode := range []ObfsMode{ObfsModeRaw, ObfsModeSTUN, ObfsModeDTLS} {
		sRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer sRaw.Close()
		capPC, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer capPC.Close()
		cRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer cRaw.Close()

		cObfs := NewObfsPacketConn(cRaw, psk)
		cObfs.SetMode(mode)
		sObfs := NewObfsPacketConn(sRaw, psk)
		sObfs.SetMode(ObfsModeAuto)
		sObfs.SetStrictV3(true)

		payload := bytes.Repeat([]byte{0x5A}, 64)
		if _, err := cObfs.WriteTo(payload, capPC.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		wire := make([]byte, 2048)
		_ = capPC.SetReadDeadline(time.Now().Add(time.Second))
		wn, _, err := capPC.ReadFrom(wire)
		if err != nil {
			t.Fatal(err)
		}
		validWire := wire[:wn]

		hdrLen := 0
		if mode == ObfsModeSTUN {
			hdrLen = stunHeaderSize
		} else if mode == ObfsModeDTLS {
			hdrLen = dtlsHeaderSize
		}
		offsets := []int{
			hdrLen,                // IV byte
			hdrLen + ObfsSaltSize, // ciphertext byte
			wn - 1,                // MAC tag byte
		}
		if hdrLen > 0 {
			offsets = append([]int{hdrLen - 3}, offsets...) // outer header byte (STUN txID or DTLS seq)
		}
		for _, off := range offsets {
			bad := append([]byte(nil), validWire...)
			bad[off] ^= 0x01
			if _, err := cRaw.WriteTo(bad, sRaw.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := cRaw.WriteTo(validWire, sRaw.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		_ = sObfs.SetReadDeadline(time.Now().Add(time.Second))
		out := make([]byte, 2048)
		rn, _, err := sObfs.ReadFrom(out)
		if err != nil || !bytes.Equal(out[:rn], payload) {
			t.Fatalf("mode=%s expected valid wire after tampered copies: n=%d err=%v", mode, rn, err)
		}
		if got := sObfs.DroppedProbes(); got != uint64(len(offsets)) {
			t.Fatalf("mode=%s expected %d dropped tampered packets, got %d", mode, len(offsets), got)
		}
	}
}

func TestV24_ObfsAutoV3AndLegacyV2SimultaneousAndSpoofImmunity(t *testing.T) {
	psk := []byte("v24-auto-v3-v2-compat-psk-0123456789")
	sRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sRaw.Close()
	sObfs := NewObfsPacketConn(sRaw, psk)
	sObfs.SetMode(ObfsModeAuto) // strictV3=false by default

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, addr, err := sObfs.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = sObfs.WriteTo(buf[:n], addr)
		}
	}()

	type clientCase struct {
		mode   ObfsMode
		legacy bool
	}
	cases := []clientCase{
		{ObfsModeRaw, false}, {ObfsModeSTUN, false}, {ObfsModeDTLS, false},
		{ObfsModeRaw, true}, {ObfsModeSTUN, true}, {ObfsModeDTLS, true},
	}

	var v3StunAddr net.Addr
	for _, tc := range cases {
		cRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cObfs := NewObfsPacketConn(cRaw, psk)
		cObfs.SetMode(tc.mode)
		cObfs.SetLegacyV2(tc.legacy)

		msg := []byte(fmt.Sprintf("echo-%s-v%d", tc.mode, map[bool]int{true: 2, false: 3}[tc.legacy]))
		if _, err := cObfs.WriteTo(msg, sRaw.LocalAddr()); err != nil {
			_ = cRaw.Close()
			t.Fatal(err)
		}
		_ = cObfs.SetReadDeadline(time.Now().Add(time.Second))
		rb := make([]byte, 2048)
		n, _, err := cObfs.ReadFrom(rb)
		if err != nil || !bytes.Equal(rb[:n], msg) {
			_ = cRaw.Close()
			t.Fatalf("case %+v mismatch: n=%d got=%q err=%v", tc, n, rb[:n], err)
		}
		if tc.mode == ObfsModeSTUN && !tc.legacy {
			v3StunAddr = cRaw.LocalAddr()
		}
		_ = cRaw.Close()
	}

	// Spoof immunity: legacy v2 raw record claiming to be the active v3 STUN peer
	// must NOT downgrade or flip peerModes.
	sObfs.recordPeerMode(v3StunAddr, obfsModeRawInt, obfsProtoV2, false)
	modeAfter, protoAfter, _ := sObfs.peerWireState(v3StunAddr)
	if modeAfter != obfsModeSTUNInt || protoAfter != obfsProtoV3 {
		t.Fatalf("v2 spoof flipped v3 peer: mode=%d proto=%d", modeAfter, protoAfter)
	}

	// Eviction immunity: flooding 5000 fake v2 peers must NEVER evict an active v3 peer.
	for i := 0; i < 5000; i++ {
		fake := &net.UDPAddr{IP: net.IPv4(198, 51, byte(i>>8), byte(i)), Port: 40000 + (i % 1000)}
		sObfs.recordPeerMode(fake, obfsModeRawInt, obfsProtoV2, false)
	}
	sObfs.peerMu.RLock()
	stillPresent := sObfs.peerModes[v3StunAddr.String()]
	sObfs.peerMu.RUnlock()
	if stillPresent == nil || stillPresent.proto != obfsProtoV3 || stillPresent.mode != obfsModeSTUNInt {
		t.Fatalf("active v3 peer was evicted by v2 flood: %+v", stillPresent)
	}

	_ = sRaw.Close()
	<-done
}

type dirPacket struct {
	c2s  bool
	data []byte
}

type capturingServerPC struct {
	net.PacketConn
	mu      sync.Mutex
	packets []dirPacket
}

func (c *capturingServerPC) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && n > 0 {
		cp := append([]byte(nil), p[:n]...)
		c.mu.Lock()
		c.packets = append(c.packets, dirPacket{c2s: true, data: cp})
		c.mu.Unlock()
	}
	return n, addr, err
}

func (c *capturingServerPC) WriteTo(p []byte, addr net.Addr) (int, error) {
	cp := append([]byte(nil), p...)
	c.mu.Lock()
	c.packets = append(c.packets, dirPacket{c2s: false, data: cp})
	c.mu.Unlock()
	return c.PacketConn.WriteTo(p, addr)
}

func TestV24_DTLS12HandshakePreambleWireAndReplayProtection(t *testing.T) {
	psk := []byte("v24-dtls-preamble-test-psk-0123456789")
	sRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sRaw.Close()

	capSrv := &capturingServerPC{PacketConn: sRaw}
	sObfs := NewObfsPacketConn(capSrv, psk)
	sObfs.SetMode(ObfsModeAuto)

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, addr, err := sObfs.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = sObfs.WriteTo(buf[:n], addr)
		}
	}()

	cRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cRaw.Close()
	cObfs := NewObfsPacketConn(cRaw, psk)
	cObfs.SetMode(ObfsModeDTLS)

	if err := cObfs.PerformDTLSHandshake(context.Background(), sRaw.LocalAddr()); err != nil {
		t.Fatalf("PerformDTLSHandshake: %v", err)
	}

	// Send two Application Data packets after handshake -> seq must start at 1, 2.
	for i := 0; i < 2; i++ {
		msg := []byte(fmt.Sprintf("app-%d", i+1))
		if _, err := cObfs.WriteTo(msg, sRaw.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		_ = cObfs.SetReadDeadline(time.Now().Add(time.Second))
		rb := make([]byte, 2048)
		n, _, err := cObfs.ReadFrom(rb)
		if err != nil || !bytes.Equal(rb[:n], msg) {
			t.Fatalf("post-handshake echo %d: n=%d got=%q err=%v", i+1, n, rb[:n], err)
		}
	}

	capSrv.mu.Lock()
	pkts := append([]dirPacket(nil), capSrv.packets...)
	capSrv.mu.Unlock()

	if len(pkts) < 7 {
		t.Fatalf("expected >= 7 captured packets (3 handshake + 4 app), got %d", len(pkts))
	}
	// Packet 1 (C->S): DTLS 1.2 ClientHello, epoch=0, seq=0, len > 156.
	p1 := pkts[0]
	if !p1.c2s || p1.data[0] != dtlsContentTypeHandshake || p1.data[1] != 0xfe || p1.data[2] != 0xfd ||
		binary.BigEndian.Uint16(p1.data[3:5]) != 0 || p1.data[13] != dtlsHandshakeTypeClientHello ||
		len(p1.data) <= dtlsServerFlightLen {
		t.Fatalf("invalid packet 1 ClientHello: c2s=%v len=%d hdr=%x", p1.c2s, len(p1.data), p1.data[:min(14, len(p1.data))])
	}
	// Packet 2 (S->C): ServerHello + CCS + Encrypted Finished (156 B, < ClientHello).
	p2 := pkts[1]
	if p2.c2s || len(p2.data) != dtlsServerFlightLen || p2.data[0] != dtlsContentTypeHandshake ||
		p2.data[13] != dtlsHandshakeTypeServerHello || p2.data[89] != dtlsContentTypeChangeCipherSpec ||
		p2.data[103] != dtlsContentTypeHandshake || binary.BigEndian.Uint16(p2.data[106:108]) != 1 {
		t.Fatalf("invalid packet 2 ServerFlight: c2s=%v len=%d", p2.c2s, len(p2.data))
	}
	// Packet 3 (C->S): CCS + Encrypted Finished (67 B), accepted silently (DroppedProbes == 0).
	p3 := pkts[2]
	if !p3.c2s || len(p3.data) != dtlsClientFinishedLen || p3.data[0] != dtlsContentTypeChangeCipherSpec ||
		p3.data[14] != dtlsContentTypeHandshake || binary.BigEndian.Uint16(p3.data[17:19]) != 1 {
		t.Fatalf("invalid packet 3 ClientFinished: c2s=%v len=%d", p3.c2s, len(p3.data))
	}
	// Packet 4 (C->S) & 5 (S->C): ApplicationData epoch=1, seq=1.
	p4, p5 := pkts[3], pkts[4]
	if !p4.c2s || p4.data[0] != dtlsContentTypeAppData || binary.BigEndian.Uint16(p4.data[3:5]) != 1 || p4.data[10] != 1 {
		t.Fatalf("invalid packet 4 AppData: c2s=%v hdr=%x", p4.c2s, p4.data[:min(13, len(p4.data))])
	}
	if p5.c2s || p5.data[0] != dtlsContentTypeAppData || binary.BigEndian.Uint16(p5.data[3:5]) != 1 || p5.data[10] != 1 {
		t.Fatalf("invalid packet 5 AppData reply: c2s=%v hdr=%x", p5.c2s, p5.data[:min(13, len(p5.data))])
	}
	if got := sObfs.DroppedProbes(); got != 0 {
		t.Fatalf("expected 0 dropped probes after clean DTLS handshake, got %d", got)
	}

	// Replay captured ClientHello -> must be dropped with no reply.
	probeRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer probeRaw.Close()
	if _, err := probeRaw.WriteTo(p1.data, sRaw.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	// Tampered ClientHello MAC -> must also be dropped with no reply.
	tamperedCH := append([]byte(nil), p1.data...)
	tamperedCH[43] ^= 0x80
	if _, err := probeRaw.WriteTo(tamperedCH, sRaw.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	_ = probeRaw.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	rb := make([]byte, 512)
	if n, _, rerr := probeRaw.ReadFrom(rb); rerr == nil {
		t.Fatalf("expected no reply to replayed/tampered ClientHello, got %d bytes", n)
	}
	if got := sObfs.DroppedProbes(); got < 2 {
		t.Fatalf("expected >= 2 dropped probes (replay + tampered CH), got %d", got)
	}

	_ = sRaw.Close()
	<-done
}

func TestV24_DatagramAEADEarlyNextEpochAndPromotionAntiReplay(t *testing.T) {
	var cn, sn [NonceSize]byte
	cn[0] = 0x55
	sn[0] = 0x66
	keys := DeriveSessionKeys([]byte("v24-dg-early-rekey-psk"), cn, sn)

	cli, err := NewDatagramAEAD(keys, false)
	if err != nil {
		t.Fatalf("cli NewDatagramAEAD: %v", err)
	}
	srv, err := NewDatagramAEAD(keys, true)
	if err != nil {
		t.Fatalf("srv NewDatagramAEAD: %v", err)
	}

	p0Late := cli.Seal([]byte("epoch0-late"))

	k1, b1 := deriveNextEpoch(keys.C2SKey, 1)
	if err := cli.RotateSend(k1, b1, 1); err != nil {
		t.Fatalf("cli.RotateSend(1): %v", err)
	}
	pEarly1 := cli.Seal([]byte("epoch1-early-1"))
	pEarly2 := cli.Seal([]byte("epoch1-early-2"))

	// Both epoch 1 packets must open BEFORE receiver calls RotateRecv(1).
	if got, err := srv.Open(pEarly1); err != nil || string(got) != "epoch1-early-1" {
		t.Fatalf("open pEarly1 before rotate: %q %v", got, err)
	}
	if got, err := srv.Open(pEarly2); err != nil || string(got) != "epoch1-early-2" {
		t.Fatalf("open pEarly2 before rotate: %q %v", got, err)
	}
	if _, err := srv.Open(pEarly1); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected on pEarly1 before rotate, got %v", err)
	}

	// RotateRecv(1) promotes nextRecv -> curRecv, keeping its anti-replay window.
	if err := srv.RotateRecv(k1, b1, 1); err != nil {
		t.Fatalf("srv.RotateRecv(1): %v", err)
	}
	if _, err := srv.Open(pEarly1); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected on pEarly1 after promotion, got %v", err)
	}
	if got, err := srv.Open(p0Late); err != nil || string(got) != "epoch0-late" {
		t.Fatalf("open p0Late via prevRecv: %q %v", got, err)
	}
	p1New := cli.Seal([]byte("epoch1-post-rotate"))
	if got, err := srv.Open(p1New); err != nil || string(got) != "epoch1-post-rotate" {
		t.Fatalf("open p1New: %q %v", got, err)
	}

	// RotateRecv(2) drops epoch 0.
	k2, b2 := deriveNextEpoch(k1, 2)
	if err := srv.RotateRecv(k2, b2, 2); err != nil {
		t.Fatalf("srv.RotateRecv(2): %v", err)
	}
	p0Dropped := cli.Seal([]byte("epoch1-still-prev"))
	_ = p0Dropped
	if _, err := srv.Open(p0Late); err == nil {
		t.Fatal("expected epoch 0 packet to fail after rotating to epoch 2")
	}
}

func TestV24_UTLSChromeAndFirefoxTLS13ResumptionAndBinding(t *testing.T) {
	profiles := []struct {
		fp  string
		sni string
	}{
		{"chrome", "chrome-resume.test"},
		{"firefox", "firefox-resume.test"},
	}

	for _, tc := range profiles {
		t.Run(tc.fp, func(t *testing.T) {
			srvTLS, err := ServerTLSConfigWithH2("", "", tc.sni)
			if err != nil {
				t.Fatalf("ServerTLSConfigWithH2: %v", err)
			}
			ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
			if err != nil {
				t.Fatalf("tls.Listen: %v", err)
			}
			defer ln.Close()

			srvBindCh := make(chan []byte, 4)
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					c, aerr := ln.Accept()
					if aerr != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						tc := conn.(*tls.Conn)
						if herr := tc.Handshake(); herr != nil {
							return
						}
						b, _ := ExportTLSChannelBinding(tc)
						srvBindCh <- b
						_, _ = tc.Write([]byte{0x42})
						var buf [1]byte
						_, _ = tc.Read(buf[:])
					}(c)
				}
			}()

			for i := 0; i < 2; i++ {
				conn, derr := DialUTLS13(ln.Addr().String(), tc.sni, true, tc.fp, 3*time.Second)
				if derr != nil {
					t.Fatalf("uTLS %s dial %d: %v", tc.fp, i, derr)
				}
				uConn := conn.(*utls.UConn)
				didResume := uConn.ConnectionState().DidResume
				if i == 0 && didResume {
					_ = uConn.Close()
					t.Fatalf("uTLS %s dial 0 unexpectedly resumed", tc.fp)
				}
				if i == 1 && !didResume {
					_ = uConn.Close()
					t.Fatalf("expected uTLS %s dial 1 to resume TLS 1.3 session (DidResume=true)", tc.fp)
				}
				cb, berr := ExportTLSChannelBinding(uConn)
				if berr != nil || len(cb) != tlsExporterLen {
					_ = uConn.Close()
					t.Fatalf("uTLS %s export %d: err=%v len=%d", tc.fp, i, berr, len(cb))
				}
				// Read 1 byte so post-handshake NewSessionTicket is processed into cache.
				var ack [1]byte
				if _, err := uConn.Read(ack[:]); err != nil {
					_ = uConn.Close()
					t.Fatalf("uTLS %s read ack %d: %v", tc.fp, i, err)
				}
				sb := <-srvBindCh
				if !bytes.Equal(cb, sb) {
					_ = uConn.Close()
					t.Fatalf("uTLS %s exporter binding mismatch on dial %d", tc.fp, i)
				}
				_ = uConn.Close()
			}
			_ = ln.Close()
			<-done
		})
	}
}

type noopPacketConn struct{}

func (noopPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, io.EOF }
func (noopPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}
func (noopPacketConn) Close() error                       { return nil }
func (noopPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (noopPacketConn) SetDeadline(time.Time) error        { return nil }
func (noopPacketConn) SetReadDeadline(time.Time) error    { return nil }
func (noopPacketConn) SetWriteDeadline(time.Time) error   { return nil }

func BenchmarkObfsV3RoundTrip1250(b *testing.B) {
	o := NewObfsPacketConn(noopPacketConn{}, []byte("bench-obfs-v3-psk-0123456789abcdef"))
	o.SetMode(ObfsModeRaw)
	src := make([]byte, 1250)
	dst := make([]byte, 1400)
	iv := make([]byte, ObfsSaltSize)
	scratch := make([]byte, 1400)
	enc := make([]byte, ObfsSaltSize+obfsPadLenSize+len(src)+obfsV3TagSize)
	copy(enc[:ObfsSaltSize], iv)

	b.SetBytes(int64(len(src)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ct := enc[ObfsSaltSize : len(enc)-obfsV3TagSize]
		ct[0] = 0
		copy(ct[1:], src)
		o.xorStreamV3(ct, ct, iv)
		tag := o.computeV3Tag(byte(obfsModeRawInt), nil, iv, ct)
		copy(enc[len(enc)-obfsV3TagSize:], tag[:])
		if _, ok := o.tryOpenV3(byte(obfsModeRawInt), nil, enc, scratch, dst, false); !ok {
			b.Fatal("tryOpenV3 failed")
		}
	}
}

func TestV24_FixedDTLSModeConcurrentReadWriteNoRace(t *testing.T) {
	psk := []byte("v24-fixed-dtls-race-psk-0123456789abcdef")
	sRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sRaw.Close()
	cRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cRaw.Close()

	sObfs := NewObfsPacketConn(sRaw, psk)
	sObfs.SetMode(ObfsModeDTLS) // peerModes starts nil

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 2048)
		for {
			if _, _, rerr := sObfs.ReadFrom(buf); rerr != nil {
				return
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		cObfs := NewObfsPacketConn(cRaw, psk)
		cObfs.SetMode(ObfsModeDTLS)
		for i := 0; i < 20; i++ {
			ch, _, err := buildDTLSClientHello(cObfs.computeMAC16)
			if err != nil {
				t.Errorf("buildDTLSClientHello: %v", err)
				return
			}
			_, _ = cRaw.WriteTo(ch, sRaw.LocalAddr())
			time.Sleep(time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		payload := bytes.Repeat([]byte{0x42}, 32)
		for i := 0; i < 40; i++ {
			if _, err := sObfs.WriteTo(payload, cRaw.LocalAddr()); err != nil {
				t.Errorf("WriteTo: %v", err)
				return
			}
			time.Sleep(500 * time.Microsecond)
		}
	}()
	wg.Wait()
	_ = sRaw.Close()
	<-readDone
}

type trackingDeadlinePC struct {
	net.PacketConn
	mu          sync.Mutex
	lastReadDL  time.Time
	onReadFirst func()
	fired       bool
}

func (p *trackingDeadlinePC) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	p.lastReadDL = t
	p.mu.Unlock()
	return p.PacketConn.SetReadDeadline(t)
}

func (p *trackingDeadlinePC) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := p.PacketConn.ReadFrom(b)
	if err == nil && p.onReadFirst != nil {
		p.mu.Lock()
		first := !p.fired
		p.fired = true
		p.mu.Unlock()
		if first {
			p.onReadFirst()
		}
	}
	return n, addr, err
}

func TestV24_PerformDTLSHandshakeCancelAndDeadlineClean(t *testing.T) {
	psk := []byte("v24-dtls-cancel-dl-psk-0123456789abcdef")

	// 1. Successful handshake must leave ReadDeadline cleared even if ctx cancels concurrently.
	sRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sRaw.Close()
	sObfs := NewObfsPacketConn(sRaw, psk)
	sObfs.SetMode(ObfsModeAuto)
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		buf := make([]byte, 2048)
		for {
			if _, _, err := sObfs.ReadFrom(buf); err != nil {
				return
			}
		}
	}()

	cRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cRaw.Close()
	ctx1, cancel1 := context.WithCancel(context.Background())
	track1 := &trackingDeadlinePC{
		PacketConn: cRaw,
		onReadFirst: func() {
			cancel1()
			time.Sleep(5 * time.Millisecond)
		},
	}
	cObfs1 := NewObfsPacketConn(track1, psk)
	cObfs1.SetMode(ObfsModeDTLS)
	if err := cObfs1.PerformDTLSHandshake(ctx1, sRaw.LocalAddr()); err != nil && !errors.Is(err, context.Canceled) {
		cancel1()
		t.Fatalf("expected nil or context.Canceled, got %v", err)
	}
	cancel1()
	track1.mu.Lock()
	dl := track1.lastReadDL
	track1.mu.Unlock()
	if !dl.IsZero() {
		t.Fatalf("expected ReadDeadline cleared (zero) after handshake, got %v", dl)
	}
	_ = sRaw.Close()
	<-srvDone

	// 2. Cancelling ctx while foreign UDP noise arrives must return promptly (<150ms), not wait +400ms.
	noiseSrv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer noiseSrv.Close()
	cRaw2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cRaw2.Close()

	stopNoise := make(chan struct{})
	noiseDone := make(chan struct{})
	go func() {
		defer close(noiseDone)
		garbage := []byte("foreign-udp-noise-packet")
		for {
			select {
			case <-stopNoise:
				return
			default:
				_, _ = noiseSrv.WriteTo(garbage, cRaw2.LocalAddr())
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()

	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel2()
	}()
	cObfs2 := NewObfsPacketConn(cRaw2, psk)
	cObfs2.SetMode(ObfsModeDTLS)
	start := time.Now()
	herr := cObfs2.PerformDTLSHandshake(ctx2, noiseSrv.LocalAddr())
	elapsed := time.Since(start)
	close(stopNoise)
	<-noiseDone

	if !errors.Is(herr, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", herr)
	}
	if elapsed > 150*time.Millisecond {
		t.Fatalf("PerformDTLSHandshake took %v after cancel (expected <150ms)", elapsed)
	}
}

func TestV24_ShareURIObfsV2RoundTrip(t *testing.T) {
	p := ClientProfile{
		Name:         "DTLS-v2-fallback",
		ServerAddr:   "example.org:19443",
		PSK:          "example-only-psk-0123456789abcdef",
		QUICObfs:     true,
		QUICObfsMode: "dtls",
		QUICObfsV2:   true,
		BurstSmear:   true,
		SendHello:    true,
		Mux:          true,
		TLSDesync:    true,
		MimicHop:     true,
	}
	uri, err := p.FormatShareURI()
	if err != nil {
		t.Fatalf("FormatShareURI: %v", err)
	}
	got, err := ParseShareURI(uri)
	if err != nil {
		t.Fatalf("ParseShareURI: %v", err)
	}
	if got.QUICObfsMode != "dtls" || !got.QUICObfsV2 {
		t.Fatalf("expected obfs_mode=dtls obfs_v2=true, got mode=%q v2=%v", got.QUICObfsMode, got.QUICObfsV2)
	}

	pDefault := p
	pDefault.QUICObfsV2 = false
	uriDef, err := pDefault.FormatShareURI()
	if err != nil {
		t.Fatalf("FormatShareURI default: %v", err)
	}
	gotDef, err := ParseShareURI(uriDef)
	if err != nil {
		t.Fatalf("ParseShareURI default: %v", err)
	}
	if gotDef.QUICObfsV2 {
		t.Fatalf("expected default obfs_v2=false, got true")
	}
}
