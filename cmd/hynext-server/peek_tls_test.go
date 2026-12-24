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
