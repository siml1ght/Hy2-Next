package hynext

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestShortHTTPProbeGetsInstantDecoyWithoutTimeoutStall(t *testing.T) {
	psk := []byte("instant-decoy-probe-psk")
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		ok, replay, _, err := ServerHandshakeSession(c2, psk, nil, DefaultMaxClockSkew, 5*time.Second, nil)
		elapsed := time.Since(start)
		if ok || err == nil {
			t.Errorf("expected probe to fail auth, got ok=%v err=%v", ok, err)
		}
		buf := make([]byte, 64)
		n, _ := replay.Read(buf)
		if string(buf[:n]) != "GET / HTTP/1.0\r\n\r\n" {
			t.Errorf("replay mismatch: %q", string(buf[:n]))
		}
		done <- elapsed
	}()

	_, _ = c1.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	elapsed := <-done
	if elapsed > 500*time.Millisecond {
		t.Fatalf("short HTTP probe stalled %v (must fail-open to decoy immediately, not wait 5s)", elapsed)
	}
}

func TestControlFrameSizesAreRandomizedNotConstantBeacon(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("ctrl-rand-psk"), cn, sn)
	prof := DefaultMimicProfile()
	tx, err := NewAEADFrameConn(c1, prof, keys, false, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewAEADFrameConn(c2, prof, keys, true, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	sizesCh := make(chan map[int]bool, 1)
	go func() {
		seen := make(map[int]bool)
		for range 20 {
			_, _, sz, err := rx.ReadFrame()
			if err != nil {
				break
			}
			seen[sz] = true
		}
		sizesCh <- seen
	}()

	for range 20 {
		if err := tx.WriteControlFrame(FrameTypePad, nil); err != nil {
			t.Fatal(err)
		}
	}
	seen := <-sizesCh
	if len(seen) < 5 {
		t.Fatalf("expected randomized control frame sizes (>=5 distinct), got %d: %v", len(seen), seen)
	}
}

func TestDatagramAEADAntiReplayWindow(t *testing.T) {
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("dg-replay-psk"), cn, sn)
	cli, err := NewDatagramAEAD(keys, false)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewDatagramAEAD(keys, true)
	if err != nil {
		t.Fatal(err)
	}

	p1 := cli.Seal([]byte("pkt1"))
	p2 := cli.Seal([]byte("pkt2"))
	if _, err := srv.Open(p2); err != nil {
		t.Fatalf("open p2: %v", err)
	}
	if _, err := srv.Open(p1); err != nil {
		t.Fatalf("out-of-order open p1: %v", err)
	}
	// Exact replay must be rejected.
	if _, err := srv.Open(p1); err != ErrReplayDetected {
		t.Fatalf("expected ErrReplayDetected on duplicate p1, got %v", err)
	}
	// Advance window by >64 packets and verify old seq is rejected.
	oldPkt := cli.Seal([]byte("old"))
	for range 70 {
		pkt := cli.Seal([]byte("advance"))
		if _, err := srv.Open(pkt); err != nil {
			t.Fatalf("advance open failed: %v", err)
		}
	}
	if _, err := srv.Open(oldPkt); err != ErrReplayDetected {
		t.Fatalf("expected ErrReplayDetected for stale packet outside 64-window, got %v", err)
	}
}

func TestQUICConfigDisablesFixedPingMetronome(t *testing.T) {
	cfg := defaultQUICConfig(0)
	if cfg.KeepAlivePeriod != 0 {
		t.Fatalf("expected KeepAlivePeriod=0 (no fixed 10s QUIC ping metronome), got %v", cfg.KeepAlivePeriod)
	}
}

func TestClientHelloSplitterRandomizesOffsets(t *testing.T) {
	sp := NewClientHelloSplitter()
	fakeCH := append([]byte{0x16, 0x03, 0x01, 0x01, 0x00}, bytes.Repeat([]byte("X"), 300)...)
	firstLens := make(map[int]bool)
	for range 30 {
		chunks, err := sp.TransformOutbound(fakeCH)
		if err != nil || len(chunks) < 2 {
			t.Fatalf("TransformOutbound failed: chunks=%d err=%v", len(chunks), err)
		}
		firstLens[len(chunks[0])] = true
	}
	if len(firstLens) < 2 {
		t.Fatalf("expected randomized split offsets, got only %v", firstLens)
	}
}
