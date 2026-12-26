package hynext

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestV253_FailoverConcurrentFailuresSingleEpisode(t *testing.T) {
	base := time.Date(2026, 12, 26, 20, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	cur := base
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return cur
	}
	release := make(chan struct{})
	var entered atomic.Int32
	var primaryCalls atomic.Int32

	fd := &FailoverDialer{
		PrimaryName:  "quic",
		FallbackName: "tcp",
		Cooldown:     30 * time.Second,
		Now:          nowFn,
		PrimaryDialContext: func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
			primaryCalls.Add(1)
			if entered.Add(1) == 2 {
				close(release)
			}
			<-release
			return nil, errors.New("udp timeout")
		},
		FallbackDialContext: func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
			a, b := net.Pipe()
			_ = b.Close()
			return a, nil
		},
	}

	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := fd.DialContext(context.Background(), "127.0.0.1:8443", time.Second)
			if err == nil {
				_ = c.Close()
			}
		}()
	}
	wg.Wait()

	fd.mu.Lock()
	streak := fd.failStreak
	cdDur := fd.cooldownUntil.Sub(base)
	fd.mu.Unlock()
	if streak != 1 {
		t.Fatalf("expected concurrent failures to count as streak=1, got %d", streak)
	}
	if cdDur != 10*time.Second {
		t.Fatalf("expected soft 10s cooldown on first wave, got %v", cdDur)
	}
}

func TestV253_FailoverConcurrentSuccessClearsCooldown(t *testing.T) {
	base := time.Date(2026, 12, 26, 20, 0, 0, 0, time.UTC)
	bothInPrimary := make(chan struct{})
	failDone := make(chan struct{})
	var entered atomic.Int32

	fd := &FailoverDialer{
		PrimaryName:  "quic",
		FallbackName: "tcp",
		Cooldown:     30 * time.Second,
		Now:          func() time.Time { return base },
		PrimaryDialContext: func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
			n := entered.Add(1)
			if n == 2 {
				close(bothInPrimary)
			}
			<-bothInPrimary
			if n == 1 {
				return nil, errors.New("transient udp loss")
			}
			<-failDone
			a, b := net.Pipe()
			_ = b.Close()
			return a, nil
		},
		FallbackDialContext: func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
			select {
			case <-failDone:
			default:
				close(failDone)
			}
			a, b := net.Pipe()
			_ = b.Close()
			return a, nil
		},
	}

	var wg sync.WaitGroup
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			c, _ := fd.DialContext(context.Background(), "127.0.0.1:8443", time.Second)
			if c != nil {
				_ = c.Close()
			}
		}()
	}
	wg.Wait()

	fd.mu.Lock()
	cd := fd.cooldownUntil
	streak := fd.failStreak
	fd.mu.Unlock()
	if streak != 0 || !cd.IsZero() {
		t.Fatalf("expected success to clear streak and cooldownUntil, got streak=%d cd=%v", streak, cd)
	}
}

func TestV253_DTLSHandshakeAcceptsLateReplyFromFirstAttempt(t *testing.T) {
	cPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cPC.Close()
	sPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sPC.Close()

	psk := []byte("0123456789abcdef0123456789abcdef")
	client := NewObfsPacketConn(cPC, psk)
	client.SetMode(ObfsModeDTLS)
	server := NewObfsPacketConn(sPC, psk)
	server.SetMode(ObfsModeDTLS)

	serverErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		n, addr, err := server.PacketConn.ReadFrom(buf)
		if err != nil {
			serverErr <- err
			return
		}
		clientRand, ok := parseAndVerifyDTLSClientHello(buf[:n], server.computeMAC16)
		if !ok {
			serverErr <- errors.New("server failed to parse first DTLS ClientHello")
			return
		}
		// Delay longer than dtlsAttemptTimeout (400ms) so client starts attempt #2
		// with a new clientRand; drop attempt #2 on purpose.
		time.Sleep(500 * time.Millisecond)
		flight, err := buildDTLSServerFlight(clientRand, server.computeMAC16)
		if err != nil {
			serverErr <- err
			return
		}
		_, err = server.PacketConn.WriteTo(flight, addr)
		serverErr <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if err := client.PerformDTLSHandshake(ctx, sPC.LocalAddr()); err != nil {
		t.Fatalf("expected late reply from attempt #1 to succeed, got: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1200*time.Millisecond {
		t.Fatalf("handshake took too long: %v", elapsed)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server error: %v", err)
	}
}

func TestV253_STUNModeValidRFC5766TLVAndFingerprint(t *testing.T) {
	cRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cRaw.Close()
	sRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sRaw.Close()
	tapRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tapRaw.Close()

	psk := []byte("0123456789abcdef0123456789abcdef")
	client := NewObfsPacketConn(cRaw, psk)
	client.SetMode(ObfsModeSTUN)
	server := NewObfsPacketConn(sRaw, psk)
	server.SetMode(ObfsModeAuto)

	// Send client -> tap and verify exact RFC 5766/5389 TLV + FINGERPRINT CRC-32.
	payload := make([]byte, 513) // odd length exercises 4-byte alignment padding
	for i := range payload {
		payload[i] = byte(i)
	}
	if _, err := client.WriteTo(payload, tapRaw.LocalAddr()); err != nil {
		t.Fatalf("client WriteTo: %v", err)
	}
	wire := make([]byte, 2048)
	n, _, err := tapRaw.ReadFrom(wire)
	if err != nil {
		t.Fatalf("tap ReadFrom: %v", err)
	}
	msgType := (uint16(wire[0]) << 8) | uint16(wire[1])
	if msgType != stunMsgTypeSendInd {
		t.Fatalf("expected c2s TURN Send Indication (0x0016), got 0x%04x", msgType)
	}
	hdrEnd, stunData, ok := parseSTUNTLVData(wire[:n], n)
	if !ok {
		t.Fatalf("wire packet failed RFC 5766/5389 TLV + FINGERPRINT validation (len=%d)", n)
	}
	if hdrEnd != 24 || len(stunData) == 0 {
		t.Fatalf("unexpected hdrEnd=%d dataLen=%d", hdrEnd, len(stunData))
	}

	// Forward wire packet to server(auto) and verify decryption + s2c Data Indication (0x0017).
	if _, err := tapRaw.WriteTo(wire[:n], sRaw.LocalAddr()); err != nil {
		t.Fatalf("forward c2s: %v", err)
	}
	recv := make([]byte, 2048)
	rn, from, err := server.ReadFrom(recv)
	if err != nil {
		t.Fatalf("server ReadFrom: %v", err)
	}
	if rn != len(payload) {
		t.Fatalf("expected payload len %d, got %d", len(payload), rn)
	}
	if _, err := server.WriteTo([]byte("pong"), from); err != nil {
		t.Fatalf("server WriteTo: %v", err)
	}
	n2, _, err := tapRaw.ReadFrom(wire)
	if err != nil {
		t.Fatalf("tap ReadFrom s2c: %v", err)
	}
	s2cType := (uint16(wire[0]) << 8) | uint16(wire[1])
	if s2cType != stunMsgTypeDataInd {
		t.Fatalf("expected s2c TURN Data Indication (0x0017), got 0x%04x", s2cType)
	}
	if _, _, ok := parseSTUNTLVData(wire[:n2], n2); !ok {
		t.Fatalf("s2c wire packet failed RFC 5766/5389 TLV + FINGERPRINT validation (len=%d)", n2)
	}
}
