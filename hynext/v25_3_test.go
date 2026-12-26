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
