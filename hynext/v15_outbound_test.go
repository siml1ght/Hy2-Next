package hynext

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestShareURIRoundTripAndValidation(t *testing.T) {
	orig := &ClientProfile{
		Name:         "EU-Main",
		ServerAddr:   "198.51.100.10:19443",
		PSK:          "test-psk-0123456789",
		SNI:          "cdn.example.com",
		Fingerprint:  "chrome",
		Transport:    "quic",
		UDPPortRange: "19400-19499",
		PoolSize:     4,
		Insecure:     false,
		QUICObfs:     true,
		BurstSmear:   true,
		SendHello:    true,
		Mux:          true,
		TLSDesync:    false,
	}
	uri, err := orig.FormatShareURI()
	if err != nil {
		t.Fatalf("FormatShareURI: %v", err)
	}
	got, err := ParseShareURI(uri)
	if err != nil {
		t.Fatalf("ParseShareURI(%q): %v", uri, err)
	}
	if got.ServerAddr != orig.ServerAddr || got.PSK != orig.PSK || got.SNI != orig.SNI ||
		got.Fingerprint != orig.Fingerprint || got.Transport != orig.Transport ||
		got.UDPPortRange != orig.UDPPortRange || got.PoolSize != orig.PoolSize ||
		got.Name != orig.Name || got.TLSDesync != orig.TLSDesync {
		t.Fatalf("round-trip mismatch:\n got=%+v\nwant=%+v", got, orig)
	}

	for _, bad := range []string{
		"http://psk@198.51.100.10:19443",
		"hynext://198.51.100.10:19443",
		"hynext://psk@198.51.100.10",
		"hynext://psk@198.51.100.10:19443?pool=99",
		"hynext://psk@198.51.100.10:19443?udp_range=bad",
		"hynext://psk@198.51.100.10:19443?fp=safari",
		"hynext://psk@198.51.100.10:19443?transport=ftp",
	} {
		if _, err := ParseShareURI(bad); err == nil {
			t.Fatalf("expected error for invalid URI %q", bad)
		}
	}
}

func TestOutboundDialContextEndToEnd(t *testing.T) {
	psk := []byte("outbound-dialer-e2e-psk-999")
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		_, _ = c.Write(append([]byte("OUT:"), buf[:n]...))
	}()

	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:              psk,
		HandshakeTimeout: 2 * time.Second,
		IOTimeout:        2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(srvLn) }()

	var d Dialer
	out, err := NewOutbound(SOCKS5ClientConfig{
		ServerAddr:       srvLn.Addr().String(),
		PSK:              psk,
		HandshakeTimeout: 2 * time.Second,
		IOTimeout:        2 * time.Second,
		Mux:              true,
		PoolSize:         1,
		SendHello:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	d = out
	defer d.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("Outbound.DialContext: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 32)
	n, err := conn.Read(resp)
	if err != nil || string(resp[:n]) != "OUT:ping" {
		t.Fatalf("expected OUT:ping, got %q err=%v", string(resp[:n]), err)
	}
}
