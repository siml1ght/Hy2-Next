//go:build linux

package hynext

import (
	"context"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func countOpenFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	return len(entries)
}

func waitActiveTargetsZero(srv *ProxyServer, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if srv.ActiveTargets() == 0 {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return srv.ActiveTargets() == 0
}

func TestWave11_LinuxNoFDLeak(t *testing.T) {
	psk := []byte("wave11-linux-fd-leak-psk")
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var b [1]byte
				if _, err := io.ReadFull(conn, b[:]); err == nil {
					_, _ = conn.Write(b[:])
				}
			}(c)
		}
	}()

	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:              psk,
		HandshakeTimeout: 3 * time.Second,
		IOTimeout:        5 * time.Second,
		MaxTargets:       256,
		MaxPendingDials:  256,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(srvLn) }()

	out, err := NewOutbound(SOCKS5ClientConfig{
		ServerAddr:       srvLn.Addr().String(),
		PSK:              psk,
		HandshakeTimeout: 3 * time.Second,
		IOTimeout:        5 * time.Second,
		Mux:              true,
		PoolSize:         2,
		SendHello:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()

	// Warm up both pool connections before taking FD baseline.
	ctx := context.Background()
	for i := range 2 {
		c, err := out.DialContext(ctx, "tcp", echoLn.Addr().String())
		if err != nil {
			t.Fatalf("warmup %d dial: %v", i, err)
		}
		if _, err := c.Write([]byte{0x11}); err != nil {
			t.Fatalf("warmup %d write: %v", i, err)
		}
		var r [1]byte
		if _, err := io.ReadFull(c, r[:]); err != nil || r[0] != 0x11 {
			t.Fatalf("warmup %d read: err=%v byte=%x", i, err, r[0])
		}
		_ = c.Close()
	}
	if !waitActiveTargetsZero(srv, 2*time.Second) {
		t.Fatalf("warmup left active_targets=%d", srv.ActiveTargets())
	}
	time.Sleep(80 * time.Millisecond)
	runtime.GC()
	baseFDs := countOpenFDs(t)

	// 5 consecutive rounds x 2,000 streams = 10,000 verified echo streams.
	const rounds = 5
	const perRound = 2000
	var roundFDs [rounds]int
	var failures atomic.Int64
	for r := range rounds {
		sem := make(chan struct{}, 24)
		var wg sync.WaitGroup
		for i := range perRound {
			sem <- struct{}{}
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				defer func() { <-sem }()
				conn, err := out.DialContext(ctx, "tcp", echoLn.Addr().String())
				if err != nil {
					failures.Add(1)
					t.Errorf("round %d stream %d dial: %v", r, idx, err)
					return
				}
				want := byte(0x20 + ((r + idx) % 64))
				if _, err := conn.Write([]byte{want}); err != nil {
					failures.Add(1)
					t.Errorf("round %d stream %d write: %v", r, idx, err)
					_ = conn.Close()
					return
				}
				var got [1]byte
				if _, err := io.ReadFull(conn, got[:]); err != nil || got[0] != want {
					failures.Add(1)
					t.Errorf("round %d stream %d read: err=%v got=%x want=%x", r, idx, err, got[0], want)
				}
				_ = conn.Close()
			}(i)
		}
		wg.Wait()
		if !waitActiveTargetsZero(srv, 3*time.Second) {
			t.Fatalf("round %d left active_targets=%d", r, srv.ActiveTargets())
		}
		time.Sleep(80 * time.Millisecond)
		runtime.GC()
		roundFDs[r] = countOpenFDs(t)
		t.Logf("Linux /proc/self/fd round %d: fds=%d (base=%d) active_targets=%d", r+1, roundFDs[r], baseFDs, srv.ActiveTargets())
	}
	if failures.Load() != 0 {
		t.Fatalf("echo verification had %d failures", failures.Load())
	}
	if roundFDs[rounds-1] > baseFDs+4 {
		t.Fatalf("FD leak vs baseline: base=%d roundFDs=%v", baseFDs, roundFDs)
	}
	if roundFDs[rounds-1] > roundFDs[0]+2 {
		t.Fatalf("monotonic FD growth across rounds: roundFDs=%v", roundFDs)
	}
}
