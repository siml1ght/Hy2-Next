package hynext

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPAssetTransportRoundTrip(t *testing.T) {
	srv := NewHTTPAssetServer("/assets/chunk-", func(rwc io.ReadWriteCloser) {
		defer rwc.Close()
		buf := make([]byte, 128)
		n, err := rwc.Read(buf)
		if err != nil {
			return
		}
		_, _ = rwc.Write(append([]byte("ASSET:"), buf[:n]...))
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := DialHTTPAsset(ctx, HTTPAssetConfig{BaseURL: ts.URL, Client: ts.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	want := []byte("hello-fallback")
	if _, err := conn.Write(want); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 64)
	n, err := conn.Read(got)
	if err != nil || !bytes.Equal(got[:n], append([]byte("ASSET:"), want...)) {
		t.Fatalf("unexpected HTTP asset echo: %q err=%v", got[:n], err)
	}
}

func TestServerTLSConfigWithH2(t *testing.T) {
	cfg, err := ServerTLSConfigWithH2("", "", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.NextProtos) != 2 || cfg.NextProtos[0] != "h2" || cfg.NextProtos[1] != "http/1.1" {
		t.Fatalf("unexpected NextProtos: %v", cfg.NextProtos)
	}
}
