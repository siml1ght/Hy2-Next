package hynext

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestV251_URIStrictValidationAndOverflow(t *testing.T) {
	badURIs := []string{
		"hynext://psk-0123456789@example.org:19443?mux=of",
		"hynext://psk-0123456789@example.org:19443?mux=%zz",
		"hynext://psk-0123456789@example.org:19443?mux=1&mux=0",
		"hynext://psk-0123456789@example.org:19443?obfs_v2=treu",
		"hynext://psk-0123456789@example.org:19443?mimic_hop=offf",
		"hynext://psk-0123456789@example.org:19443?max_rate=147573952589677",
	}
	for _, raw := range badURIs {
		if _, err := ParseShareURI(raw); err == nil {
			t.Errorf("expected error for invalid URI %q", raw)
		}
	}

	p := &ClientProfile{
		ServerAddr:  "example.org:19443",
		PSK:         "psk-0123456789abcdef",
		QUICObfs:    true,
		QUICObfsPSK: " ab ",
		MaxRateMbps: 180,
	}
	uri, err := p.FormatShareURI()
	if err != nil {
		t.Fatalf("FormatShareURI: %v", err)
	}
	got, err := ParseShareURI(uri)
	if err != nil {
		t.Fatalf("ParseShareURI: %v", err)
	}
	if got.QUICObfsPSK != " ab " {
		t.Fatalf("expected obfs_psk whitespace preserved %q, got %q", " ab ", got.QUICObfsPSK)
	}

	if uint64(math.MaxUint64/125_000) == 0 {
		t.Fatal("invalid maxAllowedRateMbps")
	}
	p.MaxRateMbps = int(maxAllowedRateMbps)
	if err := p.Validate(); err != nil {
		t.Fatalf("expected maxAllowedRateMbps valid, got %v", err)
	}
}

func TestV251_ReverseDecoyRejectsHTTPSchemeBypass(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	var gotTCP atomic.Bool
	go func() {
		c, aerr := echoLn.Accept()
		if aerr != nil {
			return
		}
		gotTCP.Store(true)
		_ = c.Close()
	}()

	h := NewReverseDecoyHandler("https://" + echoLn.Addr().String())
	c1, c2 := net.Pipe()
	defer c1.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h(c2)
		_ = c2.Close()
	}()
	_, _ = c1.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	var buf [256]byte
	_ = c1.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	n, _ := c1.Read(buf[:])
	<-done
	if gotTCP.Load() {
		t.Fatal("expected https:// decoy upstream to NOT connect over plaintext TCP")
	}
	if !strings.Contains(string(buf[:n]), "HTTP/1.1 200") {
		t.Fatalf("expected default HTTP decoy fallback, got %q", string(buf[:n]))
	}
}

func TestV251_ResetSessionsDiscardsInFlightPoolDial(t *testing.T) {
	psk := []byte("v251-reset-gen-psk-0123456789")
	dialStarted := make(chan struct{})
	allowDial := make(chan struct{})

	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr:       "127.0.0.1:1",
		PSK:              psk,
		Mux:              true,
		PoolSize:         1,
		SendHello:        false,
		HandshakeTimeout: 2 * time.Second,
		IOTimeout:        2 * time.Second,
		DialRemoteContext: func(ctx context.Context, _ string) (net.Conn, error) {
			select {
			case <-dialStarted:
			default:
				close(dialStarted)
			}
			<-allowDial
			return nil, errors.New("stale dial failed")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, gerr := cli.getOrCreateMuxContext(ctx)
		done <- gerr
	}()

	<-dialStarted
	cli.ResetSessions()
	cli.muxMu.Lock()
	gen := cli.poolGen
	cli.muxMu.Unlock()
	if gen != 1 {
		t.Fatalf("expected poolGen=1 after ResetSessions, got %d", gen)
	}
	cancel()
	close(allowDial)
	err = <-done
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled after reset+cancel, got %v", err)
	}
}

func TestV251_OutboundCloseKillsNonMuxTCPStream(t *testing.T) {
	psk := []byte("v251-nonmux-close-psk-0123456789")
	targetAddr, stopTarget := startTCPEchoTarget(t)
	defer stopTarget()

	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:              psk,
		HandshakeTimeout: 3 * time.Second,
		IOTimeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()

	out, err := NewOutbound(SOCKS5ClientConfig{
		ServerAddr:       ln.Addr().String(),
		PSK:              psk,
		Mux:              false,
		SendHello:        true,
		HandshakeTimeout: 3 * time.Second,
		IOTimeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := out.DialContext(context.Background(), "tcp", targetAddr)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var buf [4]byte
	if _, err := conn.Read(buf[:]); err != nil || string(buf[:]) != "ping" {
		t.Fatalf("echo before close: %q err=%v", buf[:], err)
	}

	_ = out.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := conn.Write([]byte("after")); err == nil {
		var tmp [5]byte
		if _, rerr := conn.Read(tmp[:]); rerr == nil {
			t.Fatal("expected non-mux TCP stream to close after Outbound.Close()")
		}
	}
}

func TestV251_UTLSResumptionFallbackOnHRRP384(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hrr-p384.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"hrr-p384.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	srvTLS := &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP384},
		NextProtos:       []string{"h2", "http/1.1"},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if tc.Handshake() != nil {
					return
				}
				_, _ = tc.Write([]byte{0x42})
				var b [1]byte
				_, _ = tc.Read(b[:])
			}(c)
		}
	}()

	for i := 0; i < 4; i++ {
		c, derr := DialUTLS13(ln.Addr().String(), "hrr-p384.test", true, "chrome", 3*time.Second)
		if derr != nil {
			t.Fatalf("dial %d against P-384-only HRR server failed: %v", i, derr)
		}
		var ack [1]byte
		_, _ = c.Read(ack[:])
		_ = c.Close()
	}
}
