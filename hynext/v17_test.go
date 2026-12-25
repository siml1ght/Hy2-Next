package hynext

import (
	"bytes"
	"encoding/binary"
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
	if n < stunHeaderSize+ObfsSaltSize || !isValidSTUNMsgType(binary.BigEndian.Uint16(wire[0:2])) || !bytes.Equal(wire[4:8], stunMagicCookie[:]) {
		t.Fatalf("expected RFC 5389 STUN 20B header on wire, got %x", wire[:min(20, n)])
	}
	msgLen := binary.BigEndian.Uint16(wire[2:4])
	if msgLen%4 != 0 || int(msgLen) != n-stunHeaderSize {
		t.Fatalf("invalid STUN message length: msgLen=%d packetLen=%d", msgLen, n)
	}
	if bytes.Equal(wire[8:20], make([]byte, 12)) {
		t.Fatalf("expected non-zero STUN transaction ID")
	}

	// Non-STUN garbage, malformed STUN (bad length), and response-class (0x0101) must be dropped.
	_, _ = cliRaw.WriteTo(bytes.Repeat([]byte{0xAA}, 48), srvRaw.LocalAddr())
	badSTUN := make([]byte, stunHeaderSize+ObfsSaltSize+17)
	binary.BigEndian.PutUint16(badSTUN[0:2], 0x0001)
	binary.BigEndian.PutUint16(badSTUN[2:4], 17) // neither %4==0 nor matching body length
	copy(badSTUN[4:8], stunMagicCookie[:])
	_, _ = cliRaw.WriteTo(badSTUN, srvRaw.LocalAddr())
	respClass := make([]byte, stunHeaderSize+ObfsSaltSize+20)
	binary.BigEndian.PutUint16(respClass[0:2], 0x0101) // response class disallowed
	binary.BigEndian.PutUint16(respClass[2:4], ObfsSaltSize+20)
	copy(respClass[4:8], stunMagicCookie[:])
	_, _ = cliRaw.WriteTo(respClass, srvRaw.LocalAddr())
	if _, err := obfsCli.WriteTo(pkt, srvRaw.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 2048)
	_ = srvRaw.SetReadDeadline(time.Now().Add(time.Second))
	rn, _, err := obfsSrv.ReadFrom(out)
	if err != nil || !bytes.Equal(out[:rn], pkt) {
		t.Fatalf("STUN round-trip failed: rn=%d err=%v", rn, err)
	}
	if obfsSrv.DroppedProbes() < 3 {
		t.Fatalf("expected garbage, malformed STUN, and 0x0101 packets to be dropped, got %d", obfsSrv.DroppedProbes())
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
