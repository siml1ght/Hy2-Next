package hynext

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestSOCKS5UDPHeaderRoundTripAndAdversarial(t *testing.T) {
	// IPv4
	pkt, err := buildSOCKS5UDPHeader("1.1.1.1:53", []byte("dns-query"))
	if err != nil {
		t.Fatalf("build IPv4: %v", err)
	}
	target, payload, err := parseSOCKS5UDPHeader(pkt)
	if err != nil || target != "1.1.1.1:53" || !bytes.Equal(payload, []byte("dns-query")) {
		t.Fatalf("parse IPv4: target=%q payload=%q err=%v", target, payload, err)
	}

	// Domain
	pkt, err = buildSOCKS5UDPHeader("example.com:443", []byte("quic"))
	if err != nil {
		t.Fatalf("build domain: %v", err)
	}
	target, payload, err = parseSOCKS5UDPHeader(pkt)
	if err != nil || target != "example.com:443" || !bytes.Equal(payload, []byte("quic")) {
		t.Fatalf("parse domain: target=%q payload=%q err=%v", target, payload, err)
	}

	// IPv6
	pkt, err = buildSOCKS5UDPHeader("[2001:4860:4860::8888]:53", []byte("v6"))
	if err != nil {
		t.Fatalf("build IPv6: %v", err)
	}
	target, payload, err = parseSOCKS5UDPHeader(pkt)
	if err != nil || target != "[2001:4860:4860::8888]:53" || !bytes.Equal(payload, []byte("v6")) {
		t.Fatalf("parse IPv6: target=%q payload=%q err=%v", target, payload, err)
	}

	// Reject fragmented packet (FRAG != 0)
	pkt[2] = 0x01
	if _, _, err := parseSOCKS5UDPHeader(pkt); err == nil {
		t.Fatal("expected error for fragmented SOCKS5 UDP packet")
	}

	// Reject truncated packet
	if _, _, err := parseSOCKS5UDPHeader([]byte{0, 0, 0, 0x01, 1, 2}); err == nil {
		t.Fatal("expected error for truncated packet")
	}
}

func runSOCKS5UDPAssocTest(t *testing.T, useMux bool) {
	t.Helper()
	psk := []byte("test-psk-udp-assoc-12345")

	// Start local UDP echo server.
	echoPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	defer echoPC.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echoPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echoPC.WriteTo(append([]byte("ECHO:"), buf[:n]...), from)
		}
	}()

	// Start HyNext ProxyServer.
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer srvLn.Close()
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:              psk,
		HandshakeTimeout: 2 * time.Second,
		IOTimeout:        2 * time.Second,
		DialTimeout:      2 * time.Second,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	go func() { _ = srv.Serve(srvLn) }()

	// Start HyNext SOCKS5Client.
	cliLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer cliLn.Close()
	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr:       srvLn.Addr().String(),
		PSK:              psk,
		HandshakeTimeout: 2 * time.Second,
		IOTimeout:        2 * time.Second,
		Mux:              useMux,
		PoolSize:         1,
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer cli.Close()
	go func() { _ = cli.Serve(cliLn) }()

	// Perform SOCKS5 NO AUTH + UDP ASSOCIATE (cmd 0x03).
	ctrl, err := net.DialTimeout("tcp", cliLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := ctrl.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	var authResp [2]byte
	if _, err := io.ReadFull(ctrl, authResp[:]); err != nil || authResp[0] != 0x05 || authResp[1] != 0x00 {
		t.Fatalf("auth failed: %v %x", err, authResp)
	}
	if _, err := ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatalf("write udp assoc: %v", err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(ctrl, rep[:]); err != nil || rep[0] != 0x05 || rep[1] != 0x00 {
		t.Fatalf("udp assoc failed: %v %x", err, rep)
	}
	relayPort := binary.BigEndian.Uint16(rep[8:10])
	if relayPort == 0 {
		t.Fatal("expected non-zero relay UDP port")
	}
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	// Send a SOCKS5-wrapped UDP packet to the echo server through HyNext.
	clientUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()
	_ = clientUDP.SetDeadline(time.Now().Add(3 * time.Second))

	wantPayload := []byte("hello-hynext-udp-assoc")
	dgram, err := buildSOCKS5UDPHeader(echoPC.LocalAddr().String(), wantPayload)
	if err != nil {
		t.Fatalf("build dgram: %v", err)
	}
	if _, err := clientUDP.WriteTo(dgram, relayAddr); err != nil {
		t.Fatalf("write dgram: %v", err)
	}

	respBuf := make([]byte, 2048)
	n, _, err := clientUDP.ReadFrom(respBuf)
	if err != nil {
		t.Fatalf("read udp resp: %v", err)
	}
	srcAddr, gotPayload, err := parseSOCKS5UDPHeader(respBuf[:n])
	if err != nil {
		t.Fatalf("parse udp resp: %v", err)
	}
	wantResp := append([]byte("ECHO:"), wantPayload...)
	if !bytes.Equal(gotPayload, wantResp) {
		t.Fatalf("got payload %q, want %q (from %s)", gotPayload, wantResp, srcAddr)
	}
}

func TestSOCKS5UDPAssociateMuxAndDirect(t *testing.T) {
	t.Run("Mux", func(t *testing.T) { runSOCKS5UDPAssocTest(t, true) })
	t.Run("Direct", func(t *testing.T) { runSOCKS5UDPAssocTest(t, false) })
}

func TestUDPAssocReviewFixesRegression(t *testing.T) {
	// HIGH #1: Server closing stream must unblock runClientUDPAssoc immediately
	// even with a long ioTimeout (must NOT wait 30s in ctrlTCP.Read).
	t.Run("ImmediateUnblockOnStreamClose", func(t *testing.T) {
		ctrlA, ctrlB := net.Pipe()
		defer ctrlA.Close()
		defer ctrlB.Close()
		streamA, streamB := net.Pipe()
		defer streamA.Close()
		defer streamB.Close()
		localUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		defer localUDP.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			runClientUDPAssoc(context.Background(), ctrlA, localUDP, streamA, net.ParseIP("127.0.0.1"), 30*time.Second)
		}()

		// Close server side of the stream while ctrlB stays open.
		_ = streamB.Close()
		select {
		case <-done:
		case <-time.After(1 * time.Second):
			t.Fatal("runClientUDPAssoc hung waiting on ctrlTCP instead of exiting immediately")
		}
	})

	// HIGH #2: Unreachable server must NOT produce a false SOCKS5 SUCCESS (0x00).
	t.Run("UnreachableServerReturnsFailure", func(t *testing.T) {
		cliLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen cli: %v", err)
		}
		defer cliLn.Close()
		cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
			ServerAddr:       "127.0.0.1:1",
			PSK:              []byte("test-psk-fail"),
			HandshakeTimeout: 300 * time.Millisecond,
			IOTimeout:        500 * time.Millisecond,
			Mux:              true,
			PoolSize:         1,
		})
		if err != nil {
			t.Fatalf("new cli: %v", err)
		}
		defer cli.Close()
		go func() { _ = cli.Serve(cliLn) }()

		ctrl, err := net.DialTimeout("tcp", cliLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer ctrl.Close()
		_ = ctrl.SetDeadline(time.Now().Add(3 * time.Second))

		_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
		var auth [2]byte
		if _, err := io.ReadFull(ctrl, auth[:]); err != nil {
			t.Fatalf("auth read: %v", err)
		}
		_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		var rep [10]byte
		if _, err := io.ReadFull(ctrl, rep[:]); err != nil {
			t.Fatalf("reply read: %v", err)
		}
		if rep[1] == 0x00 {
			t.Fatalf("expected non-zero SOCKS5 failure reply when server is unreachable, got 0x00")
		}
	})

	// HIGH #3: Fast-path IP resolution and canceled context aborting domain lookup.
	t.Run("UDPResolverFastPathAndCancel", func(t *testing.T) {
		var r udpResolver
		addr, err := r.resolve(context.Background(), "127.0.0.1:5353", false)
		if err != nil || !addr.IP.Equal(net.ParseIP("127.0.0.1")) || addr.Port != 5353 {
			t.Fatalf("fast IPv4 resolve failed: %v %v", addr, err)
		}
		addr6, err := r.resolve(context.Background(), "[::1]:5353", false)
		if err != nil || !addr6.IP.Equal(net.IPv6loopback) || addr6.Port != 5353 {
			t.Fatalf("fast IPv6 resolve failed: %v %v", addr6, err)
		}
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := r.resolve(canceledCtx, "nonexistent.invalid:53", false); err == nil {
			t.Fatal("expected error for canceled context domain lookup")
		}
	})

	// MEDIUM #6: Bind reply supports both IPv4 and IPv6.
	t.Run("SOCKS5BindReplyIPv4AndIPv6", func(t *testing.T) {
		r4 := buildSOCKS5BindReply(&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 4242})
		if len(r4) != 10 || r4[3] != 0x01 || binary.BigEndian.Uint16(r4[8:10]) != 4242 {
			t.Fatalf("unexpected IPv4 bind reply: %x", r4)
		}
		r6 := buildSOCKS5BindReply(&net.UDPAddr{IP: net.IPv6loopback, Port: 4243})
		if len(r6) != 22 || r6[3] != 0x04 || binary.BigEndian.Uint16(r6[20:22]) != 4243 {
			t.Fatalf("unexpected IPv6 bind reply: %x", r6)
		}
	})
}
