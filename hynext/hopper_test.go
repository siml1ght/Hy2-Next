package hynext

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"testing"
	"time"
)

func TestProfileHopperRotationByBytesAndTime(t *testing.T) {
	p1, err := LoadMimicProfile("testdata/http3_cdn.mimic.json")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := LoadMimicProfile("testdata/webrtc_media.mimic.json")
	if err != nil {
		t.Fatal(err)
	}
	p3, err := LoadMimicProfile("testdata/https_stream.mimic.json")
	if err != nil {
		t.Fatal(err)
	}

	h, err := NewProfileHopper([]*MimicProfile{p1, p2, p3}, 30*time.Second, 8*1024)
	if err != nil {
		t.Fatalf("NewProfileHopper: %v", err)
	}

	if h.CurrentProfile().Name != p1.Name {
		t.Fatalf("expected initial profile %q, got %q", p1.Name, h.CurrentProfile().Name)
	}
	if h.ShouldHop(5*time.Second, 4*1024) {
		t.Fatalf("should not hop below both thresholds")
	}
	if !h.ShouldHop(5*time.Second, 8*1024) {
		t.Fatalf("should hop at byte threshold")
	}
	if !h.ShouldHop(30*time.Second, 100) {
		t.Fatalf("should hop at time threshold")
	}

	next, err := h.NextProfile(context.Background())
	if err != nil || next.Name != p2.Name {
		t.Fatalf("expected %q, got %v (err=%v)", p2.Name, next, err)
	}
	next, err = h.NextProfile(context.Background())
	if err != nil || next.Name != p3.Name {
		t.Fatalf("expected %q, got %v (err=%v)", p3.Name, next, err)
	}
	next, err = h.NextProfile(context.Background())
	if err != nil || next.Name != p1.Name {
		t.Fatalf("expected wrap to %q, got %v (err=%v)", p1.Name, next, err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.NextProfile(canceled); err == nil {
		t.Fatalf("expected error on canceled context")
	}
}

func TestAEADFrameConnHopperLiveRotation(t *testing.T) {
	p1, err := LoadMimicProfile("testdata/http3_cdn.mimic.json")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := LoadMimicProfile("testdata/webrtc_media.mimic.json")
	if err != nil {
		t.Fatal(err)
	}
	hopper, err := NewProfileHopper([]*MimicProfile{p1, p2}, time.Hour, 4*1024)
	if err != nil {
		t.Fatal(err)
	}

	psk := []byte("hopper-live-psk-000111222333")
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys(psk, cn, sn)

	c1, c2 := net.Pipe()
	sender, err := NewAEADFrameConn(c1, p1, keys, false, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sender.SetHopper(hopper)
	receiver, err := NewAEADFrameConn(c2, p1, keys, true, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	payload := make([]byte, 32*1024)
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(payload)

	go func() {
		defer c1.Close()
		_, _ = sender.WriteData(payload)
		_ = sender.WriteClose()
	}()

	var got []byte
	for {
		ft, data, _, err := receiver.ReadFrame()
		if err != nil {
			t.Fatalf("ReadFrame during live hop: %v", err)
		}
		if ft == FrameTypeClose {
			break
		}
		got = append(got, data...)
	}
	_ = receiver.Close()

	if sha256.Sum256(got) != want {
		t.Fatalf("sha256 mismatch across live profile hops (got %d)", len(got))
	}
}

func TestReplayCacheO1Eviction(t *testing.T) {
	rc := NewReplayCache(10, 10*time.Second)
	t0 := time.Unix(1798000000, 0)
	var n1, n2, n3 [NonceSize]byte
	n1[0], n2[0], n3[0] = 1, 2, 3

	if !rc.CheckAndRecord(n1, t0) {
		t.Fatal("n1 first insert should succeed")
	}
	if !rc.CheckAndRecord(n2, t0.Add(6*time.Second)) {
		t.Fatal("n2 insert should succeed")
	}
	// At t0+11s: n1 is expired (exp=t0+10s), n2 is still valid (exp=t0+16s).
	if !rc.CheckAndRecord(n3, t0.Add(11*time.Second)) {
		t.Fatal("n3 insert should succeed")
	}
	if rc.Len() != 2 {
		t.Fatalf("expected 2 live entries after head eviction, got %d", rc.Len())
	}
	// n2 must still be rejected as replay; n1 must now be accepted again.
	if rc.CheckAndRecord(n2, t0.Add(12*time.Second)) {
		t.Fatal("n2 should still be rejected as replay")
	}
	if !rc.CheckAndRecord(n1, t0.Add(12*time.Second)) {
		t.Fatal("n1 should be accepted after TTL expiration")
	}
}

func TestLoadMimicProfilesCSVAndConfigValidation(t *testing.T) {
	csv := "testdata/https_stream.mimic.json, testdata/http3_cdn.mimic.json, testdata/webrtc_media.mimic.json"
	profiles, err := LoadMimicProfilesCSV(csv)
	if err != nil {
		t.Fatalf("LoadMimicProfilesCSV: %v", err)
	}
	if len(profiles) != 3 {
		t.Fatalf("expected 3 profiles, got %d", len(profiles))
	}
	if _, err := LoadMimicProfilesCSV(" , "); err == nil {
		t.Fatal("expected error for empty CSV")
	}

	psk := []byte("hopper-cfg-test-psk")
	if _, err := NewProxyServer(ProxyServerConfig{PSK: psk, HopProfiles: []*MimicProfile{nil}}); err == nil {
		t.Fatal("expected error for nil hop profile in ProxyServer")
	}
	if _, err := NewSOCKS5Client(SOCKS5ClientConfig{ServerAddr: "127.0.0.1:19443", PSK: psk, HopProfiles: []*MimicProfile{nil}}); err == nil {
		t.Fatal("expected error for nil hop profile in SOCKS5Client")
	}
}
