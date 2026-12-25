//go:build linux

package hynext

import (
	"context"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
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

	// Warm up pool before taking FD baseline.
	ctx := context.Background()
	c0, err := out.DialContext(ctx, "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c0.Write([]byte{0x11})
	var r0 [1]byte
	_, _ = io.ReadFull(c0, r0[:])
	_ = c0.Close()
	time.Sleep(80 * time.Millisecond)
	runtime.GC()
	baseFDs := countOpenFDs(t)

	const total = 2000
	sem := make(chan struct{}, 24)
	var wg sync.WaitGroup
	for range total {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			conn, err := out.DialContext(ctx, "tcp", echoLn.Addr().String())
			if err != nil {
				t.Errorf("dial: %v", err)
				return
			}
			_, _ = conn.Write([]byte{0x22})
			var r [1]byte
			_, _ = io.ReadFull(conn, r[:])
			_ = conn.Close()
		}()
	}
	wg.Wait()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.ActiveTargets() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	afterFDs := countOpenFDs(t)
	t.Logf("Linux /proc/self/fd: base=%d after=%d active_targets=%d", baseFDs, afterFDs, srv.ActiveTargets())
	if srv.ActiveTargets() != 0 {
		t.Fatalf("expected active_targets=0, got %d", srv.ActiveTargets())
	}
	if afterFDs > baseFDs+4 {
		t.Fatalf("FD leak detected: base=%d after=%d", baseFDs, afterFDs)
	}
}
