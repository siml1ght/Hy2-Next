package hynext

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestObfsModeAutoSimultaneousRawAndSTUN(t *testing.T) {
	psk := []byte("v20-auto-obfs-psk")
	targetAddr, stopTarget := startTCPEchoTarget(t)
	defer stopTarget()

	prevMode := defaultObfsMode.Load()
	defer defaultObfsMode.Store(prevMode)
	if err := SetDefaultObfsMode(ObfsModeAuto); err != nil {
		t.Fatal(err)
	}

	qTLS, err := ServerQUICTLSConfig("", "", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	qLn, err := ListenQUICWithObfs("127.0.0.1:0", qTLS, psk)
	if err != nil {
		t.Fatal(err)
	}
	defer qLn.Close()
	if qLn.obfs.Mode() != ObfsModeAuto {
		t.Fatalf("expected server obfs mode auto, got %q", qLn.obfs.Mode())
	}

	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:              psk,
		HandshakeTimeout: 3 * time.Second,
		IOTimeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeQUIC(qLn) }()

	// Send random garbage probes to verify auto mode still drops invalid UDP.
	probeConn, err := net.Dial("udp", qLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = probeConn.Write([]byte("not-a-valid-hynext-packet"))
	_, _ = probeConn.Write(bytes.Repeat([]byte{0x21, 0x12, 0xA4, 0x42}, 10))
	_ = probeConn.Close()

	for _, mode := range []ObfsMode{ObfsModeRaw, ObfsModeSTUN} {
		t.Run(string(mode), func(t *testing.T) {
			out, err := NewOutbound(SOCKS5ClientConfig{
				ServerAddr:       qLn.Addr().String(),
				PSK:              psk,
				HandshakeTimeout: 3 * time.Second,
				IOTimeout:        5 * time.Second,
				Mux:              true,
				PoolSize:         1,
				SendHello:        true,
				DialRemoteContext: func(ctx context.Context, addr string) (net.Conn, error) {
					return DialQUICWithOptions(ctx, QUICDialOptions{
						Addr:       addr,
						ServerName: "localhost",
						Insecure:   true,
						ObfsPSK:    psk,
						ObfsMode:   mode,
						Timeout:    3 * time.Second,
					})
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := out.DialContext(ctx, "tcp", targetAddr)
			if err != nil {
				t.Fatalf("DialContext (%s): %v", mode, err)
			}
			defer conn.Close()

			want := []byte("echo-auto-" + string(mode))
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := conn.Write(want); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("echo mismatch: got %q want %q", got, want)
			}
		})
	}

	if qLn.DroppedProbes() == 0 {
		t.Fatal("expected auto mode to drop malformed UDP probes")
	}
}

func TestObfsModeAutoPeerSwitchesRawToSTUN(t *testing.T) {
	psk := []byte("switch-mode-psk")
	a, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	server := NewObfsPacketConn(a, psk)
	server.SetMode(ObfsModeAuto)
	client := NewObfsPacketConn(b, psk)

	recvBuf := make([]byte, 2048)

	// First exchange in raw mode.
	client.SetMode(ObfsModeRaw)
	if _, err := client.WriteTo([]byte("hello-raw"), a.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	n, from, err := server.ReadFrom(recvBuf)
	if err != nil || string(recvBuf[:n]) != "hello-raw" {
		t.Fatalf("server raw read: %q %v", recvBuf[:n], err)
	}
	if m, _ := server.peerModeAndSeq(from); m == obfsModeSTUNInt {
		t.Fatal("expected peer to be tracked as raw")
	}
	if _, err := server.WriteTo([]byte("reply-raw"), from); err != nil {
		t.Fatal(err)
	}
	n, _, err = client.ReadFrom(recvBuf)
	if err != nil || string(recvBuf[:n]) != "reply-raw" {
		t.Fatalf("client raw read: %q %v", recvBuf[:n], err)
	}

	// Switch same peer to STUN mode and verify server adapts replies.
	client.SetMode(ObfsModeSTUN)
	if _, err := client.WriteTo([]byte("hello-stun"), a.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	n, from, err = server.ReadFrom(recvBuf)
	if err != nil || string(recvBuf[:n]) != "hello-stun" {
		t.Fatalf("server stun read: %q %v", recvBuf[:n], err)
	}
	if m, _ := server.peerModeAndSeq(from); m != obfsModeSTUNInt {
		t.Fatal("expected peer to switch to stun")
	}
	if _, err := server.WriteTo([]byte("reply-stun"), from); err != nil {
		t.Fatal(err)
	}
	n, _, err = client.ReadFrom(recvBuf)
	if err != nil || string(recvBuf[:n]) != "reply-stun" {
		t.Fatalf("client stun read: %q %v", recvBuf[:n], err)
	}
}

func TestBuiltinMimicProfilesAndHopper(t *testing.T) {
	profiles := BuiltinMimicProfiles()
	if len(profiles) != 3 {
		t.Fatalf("expected 3 builtin mimic profiles, got %d", len(profiles))
	}
	for _, key := range []string{"https_stream", "http3_cdn", "webrtc_media"} {
		p, err := BuiltinMimicProfile(key)
		if err != nil {
			t.Fatalf("BuiltinMimicProfile(%q): %v", key, err)
		}
		if err := p.Validate(); err != nil {
			t.Fatalf("Validate(%q): %v", key, err)
		}
	}
	if _, err := BuiltinMimicProfile("nonexistent"); err == nil {
		t.Fatal("expected error for unknown builtin mimic profile")
	}
}

func TestShareURIV20Fields(t *testing.T) {
	orig := &ClientProfile{
		Name:         "EU-STUN",
		ServerAddr:   "198.51.100.10:19443",
		PSK:          "test-psk-0123456789",
		SNI:          "assets.example.com",
		Fingerprint:  "auto",
		Transport:    "auto",
		PoolSize:     2,
		QUICObfs:     true,
		QUICObfsMode: "stun",
		MaxRateMbps:  120,
		BurstSmear:   true,
		SendHello:    true,
		Mux:          true,
		TLSDesync:    true,
		MimicHop:     false,
	}
	uri, err := orig.FormatShareURI()
	if err != nil {
		t.Fatalf("FormatShareURI: %v", err)
	}
	got, err := ParseShareURI(uri)
	if err != nil {
		t.Fatalf("ParseShareURI(%q): %v", uri, err)
	}
	if got.QUICObfsMode != "stun" || got.MaxRateMbps != 120 || got.MimicHop != false {
		t.Fatalf("v20 URI round-trip mismatch: got mode=%q max_rate=%d mimic_hop=%v", got.QUICObfsMode, got.MaxRateMbps, got.MimicHop)
	}
	for _, bad := range []string{
		"hynext://psk@198.51.100.10:19443?obfs_mode=auto",
		"hynext://psk@198.51.100.10:19443?obfs_mode=bogus",
		"hynext://psk@198.51.100.10:19443?max_rate=0",
	} {
		if _, err := ParseShareURI(bad); err == nil {
			t.Fatalf("expected error for invalid URI %q", bad)
		}
	}
}
