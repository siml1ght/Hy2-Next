package main

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/siml1ght/Hy2-Next/hynext"
)

func TestPeekTLSListenerSlowlorisDoesNotBlockOtherClients(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := hynext.ServerTLSConfig("", "", "example.com")
	if err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	ln := newPeekTLSListener(raw, tlsCfg, 5*time.Second, nil)
	defer ln.Close()

	// 1. Silent TCP client that sends zero bytes (slowloris).
	silent, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	// 2. Plain HTTP probe must receive decoy immediately, NOT wait 5s for silent.
	start := time.Now()
	probe, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	_ = probe.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := probe.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, err := io.ReadAll(probe)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp), "HTTP/1.1 200 OK") {
		t.Fatalf("expected 200 OK decoy response, got %q", string(resp))
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("silent client blocked HTTP probe for %v", elapsed)
	}
}

func TestPeekTLSListenerEvictsOldestWhenCapReached(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := hynext.ServerTLSConfig("", "", "example.com")
	if err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	ln := newPeekTLSListener(raw, tlsCfg, 5*time.Second, nil)
	defer ln.Close()

	// Fill past defaultMaxPendingPeeks with silent clients.
	silents := make([]net.Conn, 0, defaultMaxPendingPeeks+10)
	for range defaultMaxPendingPeeks + 10 {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		silents = append(silents, c)
	}
	defer func() {
		for _, c := range silents {
			_ = c.Close()
		}
	}()

	// A fresh client must still be accepted and served immediately.
	start := time.Now()
	probe, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	_ = probe.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := probe.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, err := io.ReadAll(probe)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp), "HTTP/1.1 200 OK") {
		t.Fatalf("expected 200 OK decoy response after cap saturation, got %q", string(resp))
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("saturated pending pool stalled new client for %v", elapsed)
	}
}

func TestPeekTLSListenerCloseWithPendingClients(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := hynext.ServerTLSConfig("", "", "example.com")
	if err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	pl := newPeekTLSListener(raw, tlsCfg, 5*time.Second, nil).(*peekTLSListener)

	var clients []net.Conn
	for range 8 {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
	}
	defer func() {
		for _, c := range clients {
			_ = c.Close()
		}
	}()

	time.Sleep(50 * time.Millisecond)
	if err := pl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	pl.mu.Lock()
	pendingLen := pl.pending.Len()
	pl.mu.Unlock()
	if pendingLen != 0 {
		t.Fatalf("expected pending list length 0 after Close, got %d", pendingLen)
	}
}
