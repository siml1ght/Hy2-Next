package hynext

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestV23_DTLS12ObfsRoundTripAndHeaderValidity(t *testing.T) {
	psk := []byte("v23-dtls12-obfs-test-psk-0123456789")
	cRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cRaw.Close()
	sRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sRaw.Close()

	// Wrap server socket to inspect raw DTLS 1.2 wire headers before decryption.
	var mu sync.Mutex
	var lastWire [][]byte
	sInspect := &inspectPacketConn{
		PacketConn: sRaw,
		onRead: func(pkt []byte) {
			cp := append([]byte(nil), pkt...)
			mu.Lock()
			lastWire = append(lastWire, cp)
			mu.Unlock()
		},
	}

	cObfs := NewObfsPacketConn(cRaw, psk)
	cObfs.SetMode(ObfsModeDTLS)
	sObfs := NewObfsPacketConn(sInspect, psk)
	sObfs.SetMode(ObfsModeDTLS)

	var prevSeq uint64
	sizes := []int{1, 17, 64, 512, 1200, 1380}
	buf := make([]byte, 2048)
	for _, sz := range sizes {
		payload := bytes.Repeat([]byte{byte(sz%251 + 1)}, sz)
		if _, err := cObfs.WriteTo(payload, sRaw.LocalAddr()); err != nil {
			t.Fatalf("WriteTo size=%d: %v", sz, err)
		}
		_ = sObfs.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := sObfs.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom size=%d: %v", sz, err)
		}
		if !bytes.Equal(buf[:n], payload) {
			t.Fatalf("payload mismatch size=%d", sz)
		}
		mu.Lock()
		wire := lastWire[len(lastWire)-1]
		mu.Unlock()
		if len(wire) <= dtlsHeaderSize+ObfsSaltSize+obfsPadLenSize {
			t.Fatalf("wire packet too short: %d", len(wire))
		}
		if wire[0] != 0x17 || wire[1] != 0xfe || wire[2] != 0xfd {
			t.Fatalf("invalid DTLS 1.2 header prefix: %x", wire[:3])
		}
		epoch := binary.BigEndian.Uint16(wire[3:5])
		if epoch != 1 {
			t.Fatalf("expected epoch=1, got %d", epoch)
		}
		seq := uint64(wire[5])<<40 | uint64(wire[6])<<32 | uint64(wire[7])<<24 |
			uint64(wire[8])<<16 | uint64(wire[9])<<8 | uint64(wire[10])
		if seq <= prevSeq {
			t.Fatalf("DTLS seq not strictly monotonic: prev=%d cur=%d", prevSeq, seq)
		}
		prevSeq = seq
		fragLen := int(binary.BigEndian.Uint16(wire[11:13]))
		if fragLen != len(wire)-dtlsHeaderSize {
			t.Fatalf("DTLS length mismatch: header=%d actual=%d", fragLen, len(wire)-dtlsHeaderSize)
		}
	}

	// Send malformed DTLS packets (wrong version, epoch 0, bad length) and confirm drop.
	bad1 := bytes.Repeat([]byte{0x17, 0xfe, 0xff, 0, 1, 0, 0, 0, 0, 0, 1, 0, 30}, 4)
	bad2 := make([]byte, 64)
	bad2[0], bad2[1], bad2[2] = 0x17, 0xfe, 0xfd
	binary.BigEndian.PutUint16(bad2[3:5], 0) // epoch 0 rejected
	binary.BigEndian.PutUint16(bad2[11:13], uint16(len(bad2)-dtlsHeaderSize))
	bad3 := make([]byte, 64)
	bad3[0], bad3[1], bad3[2] = 0x17, 0xfe, 0xfd
	binary.BigEndian.PutUint16(bad3[3:5], 1)
	binary.BigEndian.PutUint16(bad3[11:13], 10) // length mismatch

	for _, b := range [][]byte{bad1, bad2, bad3} {
		_, _ = cRaw.WriteTo(b, sRaw.LocalAddr())
	}
	_ = sObfs.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	_, _, _ = sObfs.ReadFrom(buf)
	if sObfs.DroppedProbes() < 3 {
		t.Fatalf("expected >= 3 dropped malformed DTLS probes, got %d", sObfs.DroppedProbes())
	}
}

type inspectPacketConn struct {
	net.PacketConn
	onRead func([]byte)
}

func (c *inspectPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && c.onRead != nil {
		c.onRead(p[:n])
	}
	return n, addr, err
}

func TestV23_ObfsAutoThreeModesSimultaneous(t *testing.T) {
	psk := []byte("v23-auto-3modes-psk-0123456789abcdef")
	sRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sRaw.Close()
	sObfs := NewObfsPacketConn(sRaw, psk)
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

	modes := []ObfsMode{ObfsModeRaw, ObfsModeSTUN, ObfsModeDTLS}
	var wg sync.WaitGroup
	for _, m := range modes {
		wg.Add(1)
		go func(mode ObfsMode) {
			defer wg.Done()
			cRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Errorf("listen %s: %v", mode, err)
				return
			}
			defer cRaw.Close()
			cObfs := NewObfsPacketConn(cRaw, psk)
			cObfs.SetMode(mode)

			msg := []byte("echo-" + string(mode))
			for range 5 {
				if _, err := cObfs.WriteTo(msg, sRaw.LocalAddr()); err != nil {
					t.Errorf("write %s: %v", mode, err)
					return
				}
				_ = cObfs.SetReadDeadline(time.Now().Add(time.Second))
				rb := make([]byte, 2048)
				n, _, err := cObfs.ReadFrom(rb)
				if err != nil || !bytes.Equal(rb[:n], msg) {
					t.Errorf("mode %s mismatch: n=%d got=%q err=%v", mode, n, rb[:n], err)
					return
				}
			}
		}(m)
	}
	wg.Wait()
	_ = sRaw.Close()
	<-done
}

func TestV23_ShareURIDTLSModeRoundTrip(t *testing.T) {
	p := ClientProfile{
		Name:         "DTLS Profile",
		ServerAddr:   "example.org:19443",
		PSK:          "example-only-psk-0123456789abcdef",
		QUICObfs:     true,
		QUICObfsMode: "dtls",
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
	if got.QUICObfsMode != "dtls" {
		t.Fatalf("expected obfs_mode=dtls, got %q", got.QUICObfsMode)
	}
}

func TestV23_BlockPrivateTargetsSSRF(t *testing.T) {
	privateIPs := []string{
		"127.0.0.1", "127.255.255.254", "::1",
		"10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "fe80::1",
		"100.64.0.1", "0.0.0.0", "255.255.255.255",
		"192.0.0.1", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "240.0.0.1",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.1.2.3",
		"64:ff9b::169.254.169.254", "64:ff9b::127.0.0.1", "64:ff9b:1::10.0.0.1",
		"::127.0.0.1", "::ffff:0:127.0.0.1", "fec0::1", "2002:a9fe:a9fe::1",
		"2001::1", "100::1", "2001:db8::1",
		"64:ff9b::169.254.169.254%eth0", "64:ff9b::127.0.0.1%lo", "64:ff9b:1::10.0.0.1%eth0",
		"::127.0.0.1%lo", "::ffff:0:127.0.0.1%eth0", "fec0::1%eth0", "2002:a9fe:a9fe::1%eth0",
		"2001::1%eth0", "100::1%eth0", "2001:db8::1%eth0",
		"2606:4700:4700::1111%eth0", "::ffff:1.1.1.1%eth0",
	}
	for _, s := range privateIPs {
		addr := netip.MustParseAddr(s)
		if !isPrivateOrSpecialIP(addr) {
			t.Errorf("expected %s to be blocked as private/special", s)
		}
	}
	publicIPs := []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "::ffff:1.1.1.1"}
	for _, s := range publicIPs {
		addr := netip.MustParseAddr(s)
		if isPrivateOrSpecialIP(addr) {
			t.Errorf("expected public IP %s to be allowed", s)
		}
	}

	// E2E ProxyServer TCP dial block.
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:                 []byte("v23-ssrf-test-psk-0123456789"),
		BlockPrivateTargets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.dialTarget(context.Background(), "127.0.0.1:80"); !errors.Is(err, ErrPrivateTarget) {
		t.Fatalf("expected ErrPrivateTarget for TCP loopback, got %v", err)
	}
	if _, err := srv.dialTarget(context.Background(), "[::ffff:169.254.169.254]:80"); !errors.Is(err, ErrPrivateTarget) {
		t.Fatalf("expected ErrPrivateTarget for IPv4-mapped metadata, got %v", err)
	}
	for _, target := range []string{
		"[64:ff9b::169.254.169.254%eth0]:80",
		"[fec0::1%eth0]:80",
		"[::127.0.0.1%lo]:80",
		"[2606:4700:4700::1111%eth0]:443",
	} {
		if _, err := resolvePublicTarget(context.Background(), target); !errors.Is(err, ErrPrivateTarget) {
			t.Fatalf("expected ErrPrivateTarget for %s, got %v", target, err)
		}
	}

	// UDP resolver block.
	var r udpResolver
	if _, err := r.resolve(context.Background(), "127.0.0.1:53", true); !errors.Is(err, ErrPrivateTarget) {
		t.Fatalf("expected ErrPrivateTarget for UDP loopback, got %v", err)
	}
	if _, err := r.resolve(context.Background(), "[::ffff:10.0.0.1]:53", true); !errors.Is(err, ErrPrivateTarget) {
		t.Fatalf("expected ErrPrivateTarget for UDP mapped private IP, got %v", err)
	}
	for _, target := range []string{
		"[64:ff9b::169.254.169.254%eth0]:53",
		"[fec0::1%eth0]:53",
	} {
		if _, err := r.resolve(context.Background(), target, true); !errors.Is(err, ErrPrivateTarget) {
			t.Fatalf("expected ErrPrivateTarget for UDP %s, got %v", target, err)
		}
	}
}

func TestV23_ReverseDecoyByteCap(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		chunk := bytes.Repeat([]byte("A"), 64*1024)
		for range 100 { // ~6.4 MiB > 4 MiB cap
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	}()

	cA, cB := net.Pipe()
	defer cA.Close()
	handler := NewReverseDecoyHandler(ln.Addr().String())
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler(cB)
	}()

	total, err := io.Copy(io.Discard, cA)
	if err != nil {
		t.Fatalf("read from decoy: %v", err)
	}
	<-done
	if total != 4<<20 {
		t.Fatalf("expected decoy copy capped at 4 MiB (%d), got %d", 4<<20, total)
	}
}

func TestV23_ClientTLSConfigALPNParity(t *testing.T) {
	cfg := ClientTLSConfig("example.com", true)
	if len(cfg.NextProtos) != 2 || cfg.NextProtos[0] != "h2" || cfg.NextProtos[1] != "http/1.1" {
		t.Fatalf("expected ALPN [h2 http/1.1], got %v", cfg.NextProtos)
	}
}

func TestV23_DialQUICWithOptionsAcceptsDTLSMode(t *testing.T) {
	psk := []byte("v23-dial-dtls-options-psk-0123456789")
	sTLSCfg, err := ServerQUICTLSConfig("", "", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer SetDefaultObfsMode(ObfsModeRaw)
	if err := SetDefaultObfsMode(ObfsModeAuto); err != nil {
		t.Fatal(err)
	}
	qLn, err := ListenQUICWithObfs("127.0.0.1:0", sTLSCfg, psk)
	if err != nil {
		t.Fatal(err)
	}
	defer qLn.Close()
	go func() {
		conn, err := qLn.Accept(context.Background())
		if err == nil {
			_ = conn.CloseWithError(0, "")
		}
	}()

	conn, err := DialQUICWithOptions(context.Background(), QUICDialOptions{
		Addr:       qLn.Addr().String(),
		ServerName: "example.com",
		Insecure:   true,
		ObfsPSK:    psk,
		ObfsMode:   ObfsModeDTLS,
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialQUICWithOptions with ObfsModeDTLS failed: %v", err)
	}
	_ = conn.Close()
}
