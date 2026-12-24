package hynext

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestUDPRingQueueDropOldestNonBlocking(t *testing.T) {
	q := newUDPRingQueue(4)
	for i := 0; i < 10; i++ {
		q.Push([]byte{byte(i)})
	}
	if q.Dropped() != 6 {
		t.Fatalf("expected 6 dropped packets, got %d", q.Dropped())
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for want := 6; want < 10; want++ {
		pkt, ok := q.Pop(ctx)
		if !ok || len(pkt) != 1 || pkt[0] != byte(want) {
			t.Fatalf("expected packet %d, got %v (ok=%v)", want, pkt, ok)
		}
	}
	q.Close()
	if _, ok := q.Pop(ctx); ok {
		t.Fatal("expected closed empty ring to return ok=false")
	}
}

func TestDatagramAEADOutOfOrderAndTamper(t *testing.T) {
	var cn, sn [NonceSize]byte
	cn[0], sn[0] = 0xaa, 0xbb
	keys := DeriveSessionKeys([]byte("dg-test-psk-12345"), cn, sn)

	cli, err := NewDatagramAEAD(keys, false)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewDatagramAEAD(keys, true)
	if err != nil {
		t.Fatal(err)
	}

	d1 := cli.Seal([]byte("one"))
	d2 := cli.Seal([]byte("two"))
	d3 := cli.Seal([]byte("three"))

	// Decrypt completely out of order (simulating lossy/reordered UDP).
	for _, tc := range []struct {
		pkt  []byte
		want string
	}{
		{d3, "three"},
		{d1, "one"},
		{d2, "two"},
	} {
		got, err := srv.Open(tc.pkt)
		if err != nil || string(got) != tc.want {
			t.Fatalf("Open got %q (err=%v), want %q", got, err, tc.want)
		}
	}

	// Tampered packet must fail authentication.
	bad := append([]byte(nil), d1...)
	bad[len(bad)-1] ^= 0xff
	if _, err := srv.Open(bad); err != ErrAuthFailed {
		t.Fatalf("expected ErrAuthFailed, got %v", err)
	}
	if _, err := srv.Open([]byte{1, 2, 3}); err != ErrDatagramTooShort {
		t.Fatalf("expected ErrDatagramTooShort, got %v", err)
	}
}

func TestTLSExporterChannelBinding(t *testing.T) {
	srvTLS, err := ServerTLSConfig("", "", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvBindCh := make(chan []byte, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvBindCh <- nil
			return
		}
		defer raw.Close()
		tc := tls.Server(raw, srvTLS)
		if err := tc.Handshake(); err != nil {
			srvBindCh <- nil
			return
		}
		b, err := ExportTLSChannelBinding(tc)
		if err != nil {
			srvBindCh <- nil
			return
		}
		srvBindCh <- b
	}()

	cliConn, err := DialTLS13(ln.Addr().String(), ClientTLSConfig("example.com", true), 2*time.Second)
	if err != nil {
		t.Fatalf("DialTLS13: %v", err)
	}
	defer cliConn.Close()
	cliBind, err := ExportTLSChannelBinding(cliConn)
	if err != nil {
		t.Fatalf("client ExportTLSChannelBinding: %v", err)
	}
	srvBind := <-srvBindCh
	if len(cliBind) != 32 || !bytes.Equal(cliBind, srvBind) {
		t.Fatalf("TLS channel binding mismatch: cli=%x srv=%x", cliBind, srvBind)
	}

	var cn, sn [NonceSize]byte
	base := DeriveSessionKeys([]byte("bind-psk"), cn, sn)
	bound := BindSessionKeys(base, cliBind)
	if base.C2SKey == bound.C2SKey || base.S2CKey == bound.S2CKey {
		t.Fatal("expected TLS binding to change directional session keys")
	}
}

func TestAEADLiveRekeyMultipleEpochs(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("rekey-psk-999"), cn, sn)
	prof := DefaultMimicProfile()
	tx, err := NewAEADFrameConn(c1, prof, keys, false, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewAEADFrameConn(c2, prof, keys, true, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan [][]byte, 1)
	go func() {
		var out [][]byte
		for {
			ft, p, _, err := rx.ReadFrame()
			if err != nil {
				break
			}
			if ft == FrameTypeRekey {
				continue
			}
			if ft == FrameTypeClose {
				break
			}
			out = append(out, p)
		}
		done <- out
	}()

	if _, err := tx.WriteData([]byte("epoch0")); err != nil {
		t.Fatal(err)
	}
	if err := tx.ForceRekey(); err != nil {
		t.Fatalf("rekey 1: %v", err)
	}
	if _, err := tx.WriteData([]byte("epoch1")); err != nil {
		t.Fatal(err)
	}
	if err := tx.ForceRekey(); err != nil {
		t.Fatalf("rekey 2: %v", err)
	}
	if _, err := tx.WriteData([]byte("epoch2")); err != nil {
		t.Fatal(err)
	}
	if err := tx.WriteClose(); err != nil {
		t.Fatal(err)
	}

	msgs := <-done
	if len(msgs) != 3 || string(msgs[0]) != "epoch0" || string(msgs[1]) != "epoch1" || string(msgs[2]) != "epoch2" {
		t.Fatalf("unexpected rekeyed messages: %q", msgs)
	}
	if tx.SendEpoch() != 2 || rx.RecvEpoch() != 2 {
		t.Fatalf("expected epoch 2 on both sides, got tx=%d rx=%d", tx.SendEpoch(), rx.RecvEpoch())
	}
}

func TestClientHelloFlagNegotiation(t *testing.T) {
	psk := []byte("client-hello-neg-psk")
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:              psk,
		HandshakeTimeout: 2 * time.Second,
		IOTimeout:        2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(srvLn) }()

	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr:       srvLn.Addr().String(),
		PSK:              psk,
		HandshakeTimeout: 2 * time.Second,
		IOTimeout:        2 * time.Second,
		Mux:              true,
		PoolSize:         1,
		SendHello:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	sess, err := cli.getOrCreateMux()
	if err != nil {
		t.Fatalf("getOrCreateMux with SendHello: %v", err)
	}
	if sess.negotiatedVersion != ProtocolVersion {
		t.Fatalf("expected version %d, got %d", ProtocolVersion, sess.negotiatedVersion)
	}
	if sess.negotiatedCaps != DefaultCaps {
		t.Fatalf("expected caps %x, got %x", DefaultCaps, sess.negotiatedCaps)
	}
}

func TestAutoRekeyByBytesThreshold(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("auto-rekey-psk"), cn, sn)
	prof := DefaultMimicProfile()
	tx, err := NewAEADFrameConn(c1, prof, keys, false, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tx.rekeyBytes = 1024
	rx, err := NewAEADFrameConn(c2, prof, keys, true, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	payload := bytes.Repeat([]byte("R"), 4096)
	done := make(chan []byte, 1)
	go func() {
		var got []byte
		for {
			ft, p, _, err := rx.ReadFrame()
			if err != nil || ft == FrameTypeClose {
				break
			}
			if ft == FrameTypeRekey {
				continue
			}
			got = append(got, p...)
		}
		done <- got
	}()

	if _, err := tx.WriteData(payload); err != nil {
		t.Fatalf("WriteData: %v", err)
	}
	if err := tx.WriteClose(); err != nil {
		t.Fatalf("WriteClose: %v", err)
	}
	got := <-done
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %d want %d", len(got), len(payload))
	}
	if tx.SendEpoch() < 2 || rx.RecvEpoch() != tx.SendEpoch() {
		t.Fatalf("expected auto-rekey >= 2 and matching epochs, got tx=%d rx=%d", tx.SendEpoch(), rx.RecvEpoch())
	}
}

func TestHelloTLSExporterBindingEndToEnd(t *testing.T) {
	psk := []byte("tls-bind-e2e-psk-12345")
	srvTLS, err := ServerTLSConfig("", "", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		_, _ = c.Write(append([]byte("TLSBIND:"), buf[:n]...))
	}()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, srvTLS)
	defer tlsLn.Close()
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:              psk,
		HandshakeTimeout: 2 * time.Second,
		IOTimeout:        2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(tlsLn) }()

	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr:       rawLn.Addr().String(),
		PSK:              psk,
		HandshakeTimeout: 2 * time.Second,
		IOTimeout:        2 * time.Second,
		Mux:              true,
		PoolSize:         1,
		SendHello:        true,
		DialRemote: func(addr string, timeout time.Duration) (net.Conn, error) {
			return DialTLS13(addr, ClientTLSConfig("example.com", true), timeout)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	cliLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliLn.Close()
	go func() { _ = cli.Serve(cliLn) }()

	// Quick SOCKS5 CONNECT through the TLS-bound Hello Mux session.
	sc, err := net.DialTimeout("tcp", cliLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	_ = sc.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	var auth [2]byte
	if _, err := sc.Read(auth[:]); err != nil {
		t.Fatal(err)
	}
	addr := echoLn.Addr().(*net.TCPAddr)
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(addr.Port >> 8), byte(addr.Port)}
	_, _ = sc.Write(req)
	var rep [10]byte
	if _, err := sc.Read(rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks5 connect failed: rep=%x err=%v", rep, err)
	}
	_, _ = sc.Write([]byte("OK!"))
	resp := make([]byte, 32)
	n, err := sc.Read(resp)
	if err != nil || string(resp[:n]) != "TLSBIND:OK!" {
		t.Fatalf("expected TLSBIND:OK!, got %q err=%v", string(resp[:n]), err)
	}
}

func TestQUICDatagramUDPAssocEndToEnd(t *testing.T) {
	psk := []byte("quic-dg-udp-assoc-psk-12345")
	srvTLS, err := ServerQUICTLSConfig("", "", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	qLn, err := ListenQUIC("127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer qLn.Close()

	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:              psk,
		HandshakeTimeout: 3 * time.Second,
		IOTimeout:        3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeQUIC(qLn) }()

	// Local UDP echo target.
	echoPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoPC.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := echoPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echoPC.WriteTo(buf[:n], from)
		}
	}()
	echoAddr := echoPC.LocalAddr().(*net.UDPAddr)

	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr:       qLn.Addr().String(),
		PSK:              psk,
		HandshakeTimeout: 3 * time.Second,
		IOTimeout:        3 * time.Second,
		Mux:              true,
		PoolSize:         1,
		SendHello:        true,
		DialRemote: func(addr string, timeout time.Duration) (net.Conn, error) {
			return DialQUIC(addr, "example.com", true, timeout)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	cliLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliLn.Close()
	go func() { _ = cli.Serve(cliLn) }()

	sc, err := net.DialTimeout("tcp", cliLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	_ = sc.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	var auth [2]byte
	if _, err := sc.Read(auth[:]); err != nil {
		t.Fatal(err)
	}
	// SOCKS5 UDP ASSOCIATE (0x03)
	_, _ = sc.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	if _, err := sc.Read(rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE failed: rep=%x err=%v", rep, err)
	}
	relayPort := int(rep[8])<<8 | int(rep[9])
	relayAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relayPort}

	appUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer appUDP.Close()

	// Send both a small datagram (flies over RFC 9221 QUIC DATAGRAM)
	// and an oversized datagram (falls back seamlessly to ordered Mux stream).
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"small-datagram", []byte("voice-frame-hello")},
		{"oversized-fallback", bytes.Repeat([]byte("Z"), 2000)},
	} {
		pkt, err := buildSOCKS5UDPHeader(echoAddr.String(), tc.payload)
		if err != nil {
			t.Fatalf("%s: build header: %v", tc.name, err)
		}
		if _, err := appUDP.WriteTo(pkt, relayAddr); err != nil {
			t.Fatalf("%s: write: %v", tc.name, err)
		}
		_ = appUDP.SetReadDeadline(time.Now().Add(3 * time.Second))
		resp := make([]byte, 4096)
		n, _, err := appUDP.ReadFrom(resp)
		if err != nil {
			t.Fatalf("%s: read echo: %v", tc.name, err)
		}
		_, got, err := parseSOCKS5UDPHeader(resp[:n])
		if err != nil || !bytes.Equal(got, tc.payload) {
			t.Fatalf("%s: echo mismatch len=%d want=%d err=%v", tc.name, len(got), len(tc.payload), err)
		}
	}

	sess, err := cli.getOrCreateMux()
	if err != nil {
		t.Fatalf("getOrCreateMux: %v", err)
	}
	if sess.dg == nil {
		t.Fatal("expected live datagramMux to be attached on QUIC session with CapDatagram")
	}
}
