package hynext

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTLS13SessionResumptionWithExporterBinding(t *testing.T) {
	srvTLS, err := ServerTLSConfigWithH2("", "", "resumption.test")
	if err != nil {
		t.Fatalf("ServerTLSConfigWithH2: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	srvBindCh := make(chan []byte, 16)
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

	// 1. Go TLS resumption + exporter binding match.
	var didResume bool
	for i := 0; i < 2; i++ {
		cliCfg := ClientTLSConfig("resumption.test", true)
		conn, derr := DialTLS13(ln.Addr().String(), cliCfg, 3*time.Second)
		if derr != nil {
			t.Fatalf("go tls dial %d: %v", i, derr)
		}
		tc := conn.(*tls.Conn)
		if i == 1 {
			didResume = tc.ConnectionState().DidResume
		}
		cb, berr := ExportTLSChannelBinding(tc)
		if berr != nil || len(cb) != tlsExporterLen {
			_ = tc.Close()
			t.Fatalf("go tls client export %d: err=%v len=%d", i, berr, len(cb))
		}
		// Read one byte so Go's TLS 1.3 stack receives post-handshake NewSessionTicket.
		var ack [1]byte
		_, _ = tc.Read(ack[:])
		sb := <-srvBindCh
		if !bytes.Equal(cb, sb) {
			_ = tc.Close()
			t.Fatalf("go tls exporter binding mismatch on dial %d", i)
		}
		_ = tc.Close()
	}
	if !didResume {
		t.Fatal("expected Go TLS 1.3 second connection to resume session (DidResume=true)")
	}

	// 2. uTLS ("chrome" and "firefox") two sequential dials + exporter binding match.
	for _, fp := range []string{"chrome", "firefox"} {
		for i := 0; i < 2; i++ {
			conn, derr := DialUTLS13(ln.Addr().String(), "resumption.test", true, fp, 3*time.Second)
			if derr != nil {
				t.Fatalf("uTLS %s dial %d: %v", fp, i, derr)
			}
			cb, berr := ExportTLSChannelBinding(conn)
			if berr != nil || len(cb) != tlsExporterLen {
				_ = conn.Close()
				t.Fatalf("uTLS %s client export %d: err=%v len=%d", fp, i, berr, len(cb))
			}
			sb := <-srvBindCh
			if !bytes.Equal(cb, sb) {
				_ = conn.Close()
				t.Fatalf("uTLS %s exporter binding mismatch on dial %d", fp, i)
			}
			_ = conn.Close()
		}
	}

	_ = ln.Close()
	<-done

	// 3. QUIC two sequential dials + exporter binding match.
	qSrvTLS, err := ServerQUICTLSConfig("", "", "quic-resume.test")
	if err != nil {
		t.Fatalf("ServerQUICTLSConfig: %v", err)
	}
	psk := []byte("v21-quic-resumption-psk")
	qLn, err := ListenQUICWithObfs("127.0.0.1:0", qSrvTLS, psk)
	if err != nil {
		t.Fatalf("ListenQUICWithObfs: %v", err)
	}
	defer qLn.Close()

	qSrvBind := make(chan []byte, 4)
	go func() {
		for {
			qc, aerr := qLn.Accept(context.Background())
			if aerr != nil {
				return
			}
			go func() {
				st, serr := qc.AcceptStream(context.Background())
				if serr != nil {
					return
				}
				stTLS := qc.ConnectionState().TLS
				b, _ := stTLS.ExportKeyingMaterial(tlsExporterLabel, nil, tlsExporterLen)
				qSrvBind <- b
				var buf [1]byte
				_, _ = st.Read(buf[:])
				_ = st.Close()
			}()
		}
	}()

	for i := 0; i < 2; i++ {
		c, derr := DialQUICWithObfs(qLn.Addr().String(), "quic-resume.test", true, psk, 3*time.Second)
		if derr != nil {
			t.Fatalf("QUIC dial %d: %v", i, derr)
		}
		cb, berr := ExportTLSChannelBinding(c)
		if berr != nil || len(cb) != tlsExporterLen {
			_ = c.Close()
			t.Fatalf("QUIC client export %d: err=%v len=%d", i, berr, len(cb))
		}
		_, _ = c.Write([]byte{1})
		sb := <-qSrvBind
		if !bytes.Equal(cb, sb) {
			_ = c.Close()
			t.Fatalf("QUIC exporter binding mismatch on dial %d", i)
		}
		_ = c.Close()
	}
}

func TestDatagramAEADRekeyGraceAndAntiReplay(t *testing.T) {
	var cn, sn [NonceSize]byte
	cn[0] = 0x11
	sn[0] = 0x22
	keys := DeriveSessionKeys([]byte("dg-rekey-psk"), cn, sn)

	cli, err := NewDatagramAEAD(keys, false)
	if err != nil {
		t.Fatalf("client NewDatagramAEAD: %v", err)
	}
	srv, err := NewDatagramAEAD(keys, true)
	if err != nil {
		t.Fatalf("server NewDatagramAEAD: %v", err)
	}

	p1 := cli.Seal([]byte("epoch0-pkt1"))
	p2 := cli.Seal([]byte("epoch0-pkt2")) // arrives late after epoch 1 rotation
	if got, err := srv.Open(p1); err != nil || string(got) != "epoch0-pkt1" {
		t.Fatalf("open p1: %q %v", got, err)
	}

	k1, b1 := deriveNextEpoch(keys.C2SKey, 1)
	if err := cli.RotateSend(k1, b1, 1); err != nil {
		t.Fatalf("cli.RotateSend(1): %v", err)
	}
	if err := srv.RotateRecv(k1, b1, 1); err != nil {
		t.Fatalf("srv.RotateRecv(1): %v", err)
	}

	// seq=1 in epoch 1 overlaps with seq=1 in epoch 0.
	p3 := cli.Seal([]byte("epoch1-pkt1"))
	if got, err := srv.Open(p3); err != nil || string(got) != "epoch1-pkt1" {
		t.Fatalf("open p3: %q %v", got, err)
	}
	// Late epoch 0 packet must succeed via 1-epoch grace window.
	if got, err := srv.Open(p2); err != nil || string(got) != "epoch0-pkt2" {
		t.Fatalf("open late p2: %q %v", got, err)
	}
	// Replay of p2 must still be rejected.
	if _, err := srv.Open(p2); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected on replayed p2, got %v", err)
	}

	// Rotate to epoch 2: epoch 0 packet must now fail to open.
	k2, b2 := deriveNextEpoch(k1, 2)
	if err := cli.RotateSend(k2, b2, 2); err != nil {
		t.Fatalf("cli.RotateSend(2): %v", err)
	}
	if err := srv.RotateRecv(k2, b2, 2); err != nil {
		t.Fatalf("srv.RotateRecv(2): %v", err)
	}
	if _, err := srv.Open(p2); err == nil {
		t.Fatal("expected epoch 0 packet to fail after rotating to epoch 2")
	}
	p4 := cli.Seal([]byte("epoch2-pkt1"))
	if got, err := srv.Open(p4); err != nil || string(got) != "epoch2-pkt1" {
		t.Fatalf("open p4: %q %v", got, err)
	}
}

func TestMuxDatagramRekeyEndToEnd(t *testing.T) {
	cPipe, sPipe := net.Pipe()
	defer cPipe.Close()
	defer sPipe.Close()

	var cn, sn [NonceSize]byte
	cn[0] = 0x33
	sn[0] = 0x44
	keys := DeriveSessionKeys([]byte("mux-dg-rekey"), cn, sn)

	cAC, err := NewAEADFrameConn(cPipe, DefaultMimicProfile(), keys, false, 3*time.Second)
	if err != nil {
		t.Fatalf("client AEADFrameConn: %v", err)
	}
	sAC, err := NewAEADFrameConn(sPipe, DefaultMimicProfile(), keys, true, 3*time.Second)
	if err != nil {
		t.Fatalf("server AEADFrameConn: %v", err)
	}
	cDG, err := NewDatagramAEAD(cAC.SessionKeysSnapshot(false), false)
	if err != nil {
		t.Fatalf("cDG: %v", err)
	}
	sDG, err := NewDatagramAEAD(sAC.SessionKeysSnapshot(true), true)
	if err != nil {
		t.Fatalf("sDG: %v", err)
	}
	cAC.SetRekeyHooks(
		func(k [AES256KeySize]byte, b [GCMNonceSize]byte, ep uint32) { _ = cDG.RotateSend(k, b, ep) },
		func(k [AES256KeySize]byte, b [GCMNonceSize]byte, ep uint32) { _ = cDG.RotateRecv(k, b, ep) },
	)
	sAC.SetRekeyHooks(
		func(k [AES256KeySize]byte, b [GCMNonceSize]byte, ep uint32) { _ = sDG.RotateSend(k, b, ep) },
		func(k [AES256KeySize]byte, b [GCMNonceSize]byte, ep uint32) { _ = sDG.RotateRecv(k, b, ep) },
	)

	errCh := make(chan error, 1)
	go func() {
		errCh <- cAC.ForceRekey()
	}()
	ft, _, _, err := sAC.ReadFrame()
	if err != nil || ft != FrameTypeRekey {
		t.Fatalf("server read rekey: ft=0x%02x err=%v", ft, err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client ForceRekey: %v", err)
	}

	pkt := cDG.Seal([]byte("after-rekey"))
	if got, err := sDG.Open(pkt); err != nil || string(got) != "after-rekey" {
		t.Fatalf("post-rekey datagram open: %q %v", got, err)
	}
}

func TestHTTPAssetServerSweeperEvictsIdleSessions(t *testing.T) {
	assetSrv := NewHTTPAssetServer("/assets/chunk-", nil)
	assetSrv.ttl = 50 * time.Millisecond
	stop := assetSrv.StartSweeper(20 * time.Millisecond)
	defer stop()

	ts := httptest.NewServer(assetSrv)
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/assets/chunk-abcdef123456.bin", "application/octet-stream", bytes.NewReader([]byte("hi")))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	_ = resp.Body.Close()

	assetSrv.mu.Lock()
	before := len(assetSrv.sess)
	assetSrv.mu.Unlock()
	if before != 1 {
		t.Fatalf("expected 1 active session, got %d", before)
	}

	time.Sleep(140 * time.Millisecond)

	assetSrv.mu.Lock()
	after := len(assetSrv.sess)
	assetSrv.mu.Unlock()
	if after != 0 {
		t.Fatalf("expected sweeper to evict idle session, got %d remaining", after)
	}
}
