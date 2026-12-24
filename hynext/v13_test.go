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
