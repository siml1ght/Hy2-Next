package hynext

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestObfsSTUNModeRoundTripAndRejectsGarbage(t *testing.T) {
	psk := []byte("v17-stun-obfs-psk")
	srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvRaw.Close()
	cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()

	obfsSrv := NewObfsPacketConn(srvRaw, psk)
	obfsSrv.SetMode(ObfsModeSTUN)
	obfsSrv.SetQUICFilter(true)

	obfsCli := NewObfsPacketConn(cliRaw, psk)
	obfsCli.SetMode(ObfsModeSTUN)

	// Verify wire bytes start with RFC 5389 STUN header + magic cookie.
	peekPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peekPC.Close()
	pkt := make([]byte, 40)
	pkt[0] = 0xC0
	pkt[4] = 0x01 // QUIC v1
	if _, err := obfsCli.WriteTo(pkt, peekPC.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, 2048)
	_ = peekPC.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := peekPC.ReadFrom(wire)
	if err != nil {
		t.Fatal(err)
	}
	if n < stunPrefixSize+ObfsSaltSize || wire[0] != 0x00 || !bytes.Equal(wire[4:8], stunMagicCookie[:]) {
		t.Fatalf("expected RFC 5389 STUN prefix on wire, got %x", wire[:min(8, n)])
	}

	// Non-STUN garbage must be silently dropped; valid STUN-wrapped QUIC passes.
	_, _ = cliRaw.WriteTo(bytes.Repeat([]byte{0xAA}, 48), srvRaw.LocalAddr())
	if _, err := obfsCli.WriteTo(pkt, srvRaw.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 2048)
	_ = srvRaw.SetReadDeadline(time.Now().Add(time.Second))
	rn, _, err := obfsSrv.ReadFrom(out)
	if err != nil || !bytes.Equal(out[:rn], pkt) {
		t.Fatalf("STUN round-trip failed: rn=%d err=%v", rn, err)
	}
	if obfsSrv.DroppedProbes() < 1 {
		t.Fatalf("expected non-STUN garbage to be dropped")
	}
}

func TestAdaptiveCCMaxRateMbpsConfig(t *testing.T) {
	defer SetDefaultMaxRateMbps(0)
	SetDefaultMaxRateMbps(250)
	if got := DefaultMaxRateMbps(); got != 250 {
		t.Fatalf("DefaultMaxRateMbps = %d, want 250", got)
	}
	cc := NewAdaptiveHumanCC(0, 0)
	wantBytes := uint64(250 * 1024 * 1024 / 8)
	if cc.maxRateBps != wantBytes {
		t.Fatalf("maxRateBps = %d, want %d", cc.maxRateBps, wantBytes)
	}
}

func TestUserStoreReplaceFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if err := os.WriteFile(path, []byte(`{"alice":"psk-a","bob":"psk-b"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st := NewUserStore()
	if err := st.ReplaceFromFile(path, nil); err != nil {
		t.Fatal(err)
	}
	if st.Count() != 2 {
		t.Fatalf("expected 2 users, got %d", st.Count())
	}
	if err := os.WriteFile(path, []byte(`{"alice":"psk-a2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceFromFile(path, []byte("def-psk")); err != nil {
		t.Fatal(err)
	}
	if st.Count() != 2 {
		t.Fatalf("expected alice+default (2 users), got %d", st.Count())
	}
}
