package hynext

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHTTPAssetSequencedOutOfOrderAndWindow(t *testing.T) {
	received := make(chan string, 1)
	srv := NewHTTPAssetServer("/assets/chunk-", func(rwc io.ReadWriteCloser) {
		defer rwc.Close()
		var buf bytes.Buffer
		tmp := make([]byte, 64)
		for buf.Len() < 9 { // "AAABBBCCC"
			n, err := rwc.Read(tmp)
			if err != nil {
				return
			}
			buf.Write(tmp[:n])
		}
		received <- buf.String()
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	base := ts.URL + "/assets/chunk-seqtest123456.bin"
	post := func(seq string, body string) int {
		t.Helper()
		resp, err := ts.Client().Post(base+"?s="+seq, "application/octet-stream", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// New session cannot start at out-of-window seq 50.
	if code := post("50", "BAD"); code != http.StatusConflict {
		t.Fatalf("new session out-of-window seq 50 status = %d, want 409", code)
	}
	// Send out of order: 2, 1, duplicate 1, then gap overflow (50), then 0.
	if code := post("2", "CCC"); code != http.StatusNoContent {
		t.Fatalf("seq 2 status = %d, want 204", code)
	}
	if code := post("1", "BBB"); code != http.StatusNoContent {
		t.Fatalf("seq 1 status = %d, want 204", code)
	}
	if code := post("1", "XXX"); code != http.StatusNoContent {
		t.Fatalf("dup seq 1 status = %d, want 204", code)
	}
	if code := post("50", "BAD"); code != http.StatusConflict {
		t.Fatalf("out-of-window seq 50 status = %d, want 409", code)
	}
	if code := post("0", "AAA"); code != http.StatusNoContent {
		t.Fatalf("seq 0 status = %d, want 204", code)
	}
	// Stale replay of seq 0 must be ignored idempotently.
	if code := post("0", "ZZZ"); code != http.StatusNoContent {
		t.Fatalf("stale seq 0 status = %d, want 204", code)
	}

	select {
	case got := <-received:
		if got != "AAABBBCCC" {
			t.Fatalf("reassembled = %q, want %q", got, "AAABBBCCC")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reassembled upload")
	}
}

func TestHTTPAssetStreamDownlinkAndUploadWindow(t *testing.T) {
	srv := NewHTTPAssetServer("/assets/chunk-", func(rwc io.ReadWriteCloser) {
		defer rwc.Close()
		buf := make([]byte, 256)
		for {
			n, err := rwc.Read(buf)
			if err != nil {
				return
			}
			if _, err := rwc.Write(buf[:n]); err != nil {
				return
			}
		}
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// P1 #11: Dial context canceled immediately after return must NOT kill live conn.
	dialCtx, dialCancel := context.WithCancel(context.Background())
	conn, err := DialHTTPAsset(dialCtx, HTTPAssetConfig{
		BaseURL:        ts.URL,
		Client:         ts.Client(),
		UploadWindow:   4,
		StreamDownlink: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	dialCancel()
	defer conn.Close()

	var want bytes.Buffer
	for i := 0; i < 16; i++ {
		msg := fmt.Sprintf("msg-%02d|", i)
		want.WriteString(msg)
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}

	got := make([]byte, want.Len())
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read full stream: %v", err)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("stream mismatch: got %q want %q", got, want.Bytes())
	}
}

func TestHTTPAssetStreamDeadlineDoesNotKillConn(t *testing.T) {
	srv := NewHTTPAssetServer("/assets/chunk-", func(rwc io.ReadWriteCloser) {
		defer rwc.Close()
		buf := make([]byte, 64)
		n, err := rwc.Read(buf)
		if err != nil {
			return
		}
		time.Sleep(120 * time.Millisecond)
		_, _ = rwc.Write(buf[:n])
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	conn, err := DialHTTPAsset(context.Background(), HTTPAssetConfig{
		BaseURL:        ts.URL,
		Client:         ts.Client(),
		UploadWindow:   2,
		StreamDownlink: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("after-dl")); err != nil {
		t.Fatal(err)
	}
	// Trigger a short read deadline BEFORE the server replies.
	_ = conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	buf := make([]byte, 32)
	_, err = conn.Read(buf)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
	}
	// Clear deadline and verify the underlying streaming GET is still alive!
	_ = conn.SetReadDeadline(time.Time{})
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "after-dl" {
		t.Fatalf("stream died after read deadline: %q err=%v", buf[:n], err)
	}
}

func TestHTTPAssetPerSessionAndTrustedProxyIP(t *testing.T) {
	srv := NewHTTPAssetServer("/assets/chunk-", func(rwc io.ReadWriteCloser) {
		defer rwc.Close()
		buf := make([]byte, 64)
		_, _ = rwc.Read(buf)
		time.Sleep(300 * time.Millisecond)
	})
	srv.SetLimits(16, 4, 3)
	if err := srv.SetTrustedProxies([]string{"127.0.0.1/32"}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Seed a session via POST.
	sessURL := ts.URL + "/assets/chunk-limittest1234.bin"
	req, _ := http.NewRequest(http.MethodPost, sessURL, strings.NewReader("hi"))
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("seed POST status = %d, want 204", resp.StatusCode)
	}

	// Verify XFF right-to-left parsing ignores untrusted spoof prefix.
	rTest, _ := http.NewRequest(http.MethodGet, sessURL, nil)
	rTest.RemoteAddr = "127.0.0.1:45678"
	rTest.Header.Set("X-Forwarded-For", "203.0.113.99, 198.51.100.7, 127.0.0.1")
	_, _, _, _, trusted := srv.limits()
	if got := clientIPKey(rTest, trusted); got != "198.51.100.7" {
		t.Fatalf("clientIPKey = %q, want %q", got, "198.51.100.7")
	}

	// Hold 2 streaming GETs open on the session (maxPerSessionG=2); 3rd GET must return 429.
	started := make(chan struct{}, 2)
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			greq, _ := http.NewRequestWithContext(ctx, http.MethodGet, sessURL+"?m=1", nil)
			greq.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", idx+10))
			r, err := ts.Client().Do(greq)
			started <- struct{}{}
			if err == nil {
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()
			}
		}(i)
	}
	<-started
	<-started

	resp3, err := ts.Client().Get(sessURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("third concurrent GET on same session = %d, want 429", resp3.StatusCode)
	}
	cancel()
	wg.Wait()
}

func TestHTTPAssetConcurrentReadNoByteLoss(t *testing.T) {
	srv := NewHTTPAssetServer("/assets/chunk-", func(rwc io.ReadWriteCloser) {
		defer rwc.Close()
		buf := make([]byte, 32)
		if _, err := rwc.Read(buf); err != nil {
			return
		}
		_, _ = rwc.Write([]byte("ABCDEFGH"))
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	conn, err := DialHTTPAsset(context.Background(), HTTPAssetConfig{
		BaseURL:        ts.URL,
		Client:         ts.Client(),
		StreamDownlink: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("go")); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var got []byte
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := make([]byte, 1)
			for {
				n, err := conn.Read(b)
				if n > 0 {
					mu.Lock()
					got = append(got, b[0])
					done := len(got) >= 8
					mu.Unlock()
					if done {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	if string(got) != "ABCDEFGH" {
		t.Fatalf("concurrent Read lost/reordered bytes: got %q want %q", string(got), "ABCDEFGH")
	}
}

func TestHTTPAssetInFlightReadDeadlineInterrupt(t *testing.T) {
	srv := NewHTTPAssetServer("/assets/chunk-", func(rwc io.ReadWriteCloser) {
		defer rwc.Close()
		buf := make([]byte, 32)
		_, _ = rwc.Read(buf)
		time.Sleep(2 * time.Second)
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	conn, err := DialHTTPAsset(context.Background(), HTTPAssetConfig{
		BaseURL: ts.URL,
		Client:  ts.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("start")); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 32)
		_, err := conn.Read(buf)
		errCh <- err
	}()

	time.Sleep(30 * time.Millisecond)
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))

	select {
	case err := <-errCh:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("in-flight GET took too long to interrupt: %v", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight GET was not interrupted by SetReadDeadline")
	}
}

func TestHTTPAssetURIRoundTrip(t *testing.T) {
	orig := &ClientProfile{
		Name:       "cdn-http",
		ServerAddr: "example.com:443",
		PSK:        "test-psk-0123456789",
		Transport:  "http",
		HTTPURL:    "https://assets.example.com",
		HTTPPrefix: "/static/v2-",
		HTTPToken:  "tok123",
		HTTPStream: false,
		HTTPWindow: 8,
		QUICObfs:   true,
		BurstSmear: true,
		SendHello:  true,
		Mux:        true,
		TLSDesync:  true,
	}
	uri, err := orig.FormatShareURI()
	if err != nil {
		t.Fatalf("FormatShareURI: %v", err)
	}
	parsed, err := ParseShareURI(uri)
	if err != nil {
		t.Fatalf("ParseShareURI: %v", err)
	}
	if parsed.Transport != "http" || parsed.HTTPURL != orig.HTTPURL ||
		parsed.HTTPPrefix != orig.HTTPPrefix || parsed.HTTPToken != orig.HTTPToken ||
		parsed.HTTPStream != false || parsed.HTTPWindow != 8 {
		t.Fatalf("URI round-trip mismatch: %+v", parsed)
	}
	if _, err := ParseShareURI("hynext://psk@example.com:443?transport=http"); err == nil {
		t.Fatal("expected error for transport=http without http_url")
	}
	if _, err := ParseShareURI("hynext://psk@example.com:443?transport=http&http_url=https://a.example&http_window=99"); err == nil {
		t.Fatal("expected error for http_window out of range")
	}
}

func TestHTTPAssetPollBodyAfterHeaders(t *testing.T) {
	for _, proto := range []int{1, 2} {
		t.Run(fmt.Sprintf("HTTP%d", proto), func(t *testing.T) {
			ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if r.ProtoMajor != proto {
					t.Errorf("unexpected protocol: %s", r.Proto)
				}
				w.Header().Set("Content-Length", "4")
				if err := http.NewResponseController(w).Flush(); err != nil {
					t.Error(err)
					return
				}
				// Client.Do returns before the response body becomes available.
				time.Sleep(40 * time.Millisecond)
				_, _ = io.WriteString(w, "ABCD")
			}))
			ts.EnableHTTP2 = proto == 2
			ts.StartTLS()
			defer ts.Close()
			conn, err := DialHTTPAsset(context.Background(), HTTPAssetConfig{BaseURL: ts.URL, Client: ts.Client()})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Write([]byte("setup")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4)
			if n, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ABCD" {
				t.Fatalf("want ABCD, got %q: %v", buf[:n], err)
			}
		})
	}
}

func TestHTTPAssetConcurrentWriteDeadline(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Query().Get("s") == "1" {
			_, _ = io.Copy(io.Discard, r.Body)
			close(entered)
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()
	conn, err := DialHTTPAsset(context.Background(), HTTPAssetConfig{BaseURL: ts.URL, Client: ts.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	defer close(release)
	if _, err := conn.Write([]byte("setup")); err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	write := func() {
		_, err := conn.Write([]byte("data"))
		results <- err
	}
	go write()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first synchronous POST did not start")
	}
	go write()
	select {
	case err := <-results:
		t.Fatalf("a write completed while the first POST was blocked: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	_ = conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	for range 2 {
		select {
		case err := <-results:
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("want os.ErrDeadlineExceeded, got %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("pending Write missed its deadline")
		}
	}
}
