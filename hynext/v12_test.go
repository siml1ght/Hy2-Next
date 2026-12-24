package hynext

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMultiUserHandshakeAndDecoyFallback(t *testing.T) {
	store := NewUserStore()
	if err := store.Set("alice", []byte("alice-secret-psk-111")); err != nil {
		t.Fatal(err)
	}
	if err := store.Set("bob", []byte("bob-secret-psk-222")); err != nil {
		t.Fatal(err)
	}
	if store.Count() != 2 {
		t.Fatalf("expected 2 users, got %d", store.Count())
	}
	if err := store.Set("", []byte("x")); err == nil {
		t.Fatal("expected error for empty user id")
	}

	// Alice authenticates as alice.
	c1, c2 := net.Pipe()
	done := make(chan string, 1)
	go func() {
		ok, _, _, uid, err := ServerHandshakeMulti(c2, store, nil, 0, 2*time.Second, nil)
		_ = c2.Close()
		if ok && err == nil {
			done <- uid
		} else {
			done <- ""
		}
	}()
	if _, err := ClientHandshakeSession(c1, []byte("alice-secret-psk-111"), 2*time.Second, nil); err != nil {
		t.Fatalf("alice handshake: %v", err)
	}
	_ = c1.Close()
	if got := <-done; got != "alice" {
		t.Fatalf("expected user alice, got %q", got)
	}

	// Bob authenticates as bob.
	c1, c2 = net.Pipe()
	go func() {
		ok, _, _, uid, err := ServerHandshakeMulti(c2, store, nil, 0, 2*time.Second, nil)
		_ = c2.Close()
		if ok && err == nil {
			done <- uid
		} else {
			done <- ""
		}
	}()
	if _, err := ClientHandshakeSession(c1, []byte("bob-secret-psk-222"), 2*time.Second, nil); err != nil {
		t.Fatalf("bob handshake: %v", err)
	}
	_ = c1.Close()
	if got := <-done; got != "bob" {
		t.Fatalf("expected user bob, got %q", got)
	}

	// Unknown PSK fails cleanly for decoy fallback.
	c1, c2 = net.Pipe()
	go func() {
		ok, _, _, uid, _ := ServerHandshakeMulti(c2, store, nil, 0, 2*time.Second, nil)
		_ = c2.Close()
		if ok {
			done <- uid
		} else {
			done <- "REJECTED"
		}
	}()
	if _, err := ClientHandshakeSession(c1, []byte("wrong-psk"), 2*time.Second, nil); err == nil {
		t.Fatal("expected unknown PSK to fail")
	}
	_ = c1.Close()
	if got := <-done; got != "REJECTED" {
		t.Fatalf("expected REJECTED, got %q", got)
	}
}

func TestLoadUsersFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if err := os.WriteFile(path, []byte(`{"u1":"psk-one","u2":"psk-two"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := LoadUsersFile(path)
	if err != nil {
		t.Fatalf("LoadUsersFile: %v", err)
	}
	if store.Count() != 2 {
		t.Fatalf("expected 2 users, got %d", store.Count())
	}
	emptyPath := filepath.Join(dir, "empty.json")
	_ = os.WriteFile(emptyPath, []byte(`{}`), 0o600)
	if _, err := LoadUsersFile(emptyPath); err == nil {
		t.Fatal("expected error for empty users file")
	}
}

func TestHelloCapabilityNegotiation(t *testing.T) {
	// Round-trip encode/decode.
	raw := EncodeHello(ProtocolVersion, DefaultCaps)
	ver, caps, err := DecodeHello(raw)
	if err != nil || ver != ProtocolVersion || caps != DefaultCaps {
		t.Fatalf("hello roundtrip failed: ver=%d caps=%x err=%v", ver, caps, err)
	}
	if _, _, err := DecodeHello([]byte{1, 2}); err == nil {
		t.Fatal("expected error for truncated hello")
	}

	// End-to-end encrypted Hello over ProxyServer.
	psk := []byte("hello-test-psk-123456")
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

	conn, err := net.DialTimeout("tcp", srvLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	keys, err := ClientHandshakeSession(conn, psk, 2*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	ac, err := NewAEADFrameConn(conn, DefaultMimicProfile(), keys, false, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	clientCaps := CapStreamReset | CapUDPAssoc | (1 << 30) // include unknown future bit
	if err := ac.WriteControlFrame(FrameTypeHello, EncodeHello(ProtocolVersion+5, clientCaps)); err != nil {
		t.Fatal(err)
	}
	ft, payload, _, err := ac.ReadFrame()
	if err != nil || ft != FrameTypeHello {
		t.Fatalf("expected FrameTypeHello reply, got ft=0x%02x err=%v", ft, err)
	}
	negVer, negCaps, err := DecodeHello(payload)
	if err != nil {
		t.Fatal(err)
	}
	if negVer != ProtocolVersion {
		t.Fatalf("expected negotiated version %d, got %d", ProtocolVersion, negVer)
	}
	if negCaps != (CapStreamReset | CapUDPAssoc) {
		t.Fatalf("expected intersected caps, got %x", negCaps)
	}
}

func TestBulkShapeRotationVariesByProfile(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("bulk-rot-psk"), cn, sn)
	h3, err := LoadMimicProfile("testdata/http3_cdn.mimic.json")
	if err != nil {
		t.Fatal(err)
	}
	rtc, err := LoadMimicProfile("testdata/webrtc_media.mimic.json")
	if err != nil {
		t.Fatal(err)
	}
	hopper, err := NewProfileHopper([]*MimicProfile{h3, rtc}, time.Hour, 1<<30)
	if err != nil {
		t.Fatal(err)
	}

	ac, err := NewAEADFrameConn(c1, h3, keys, false, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ac.SetAdaptive(true)
	ac.SetHopper(hopper)
	ac.writeMu.Lock()
	ac.sendBytes = AdaptiveBulkThresholdBytes + 1024
	ac.writeMu.Unlock()

	targetH3, _ := ac.pickWriteSizing(64 * 1024)
	if targetH3 < 12000 || targetH3 > 15200 {
		t.Fatalf("expected http3-cdn bulk target in [12000,15200], got %d", targetH3)
	}

	ac.writeMu.Lock()
	ac.profile = rtc
	ac.writeMu.Unlock()
	targetRTC, _ := ac.pickWriteSizing(64 * 1024)
	if targetRTC < 9800 || targetRTC > 13000 {
		t.Fatalf("expected webrtc bulk target in [9800,13000], got %d", targetRTC)
	}
}
