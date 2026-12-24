package hynext

import (
	"net"
	"testing"
	"time"
)

func TestObfsInSessionPortHopping(t *testing.T) {
	psk := []byte("v16-in-session-hop-psk")
	cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()

	// Bind two distinct "redirected" destination sockets simulating nftables range.
	dst1, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dst1.Close()
	p1 := dst1.LocalAddr().(*net.UDPAddr).Port

	obfsCli := NewObfsPacketConn(cliRaw, psk)
	obfsCli.SetPortHop(PortRange{Start: p1, End: p1 + 5}, 1*time.Millisecond, 2*time.Millisecond)

	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p1}
	payload := make([]byte, 32)
	payload[0] = 0x40
	for range 10 {
		if _, err := obfsCli.WriteTo(payload, target); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Millisecond)
	}
	if obfsCli.HopCount() < 2 {
		t.Fatalf("expected >= 2 in-session port hops, got %d", obfsCli.HopCount())
	}
}
