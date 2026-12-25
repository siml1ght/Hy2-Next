package hynext

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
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

func TestHTTPAssetServerRejectsGETFloodAndHandlesClosedSessionWithoutSpin(t *testing.T) {
	srv := NewHTTPAssetServer("/assets/chunk-", func(rwc io.ReadWriteCloser) {
		_ = rwc.Close()
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. GET-only requests for unknown sessions must return 404 and allocate 0 sessions.
	for range 5 {
		resp, err := ts.Client().Get(ts.URL + "/assets/chunk-deadbeef1234.bin")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 Not Found for unknown GET session, got %d", resp.StatusCode)
		}
	}
	// Verify NewHTTPAssetConnServer hands a net.Conn directly to the handler.
	gotNetConn := make(chan bool, 1)
	connSrv := NewHTTPAssetConnServer("/assets/chunk-", func(c net.Conn) {
		gotNetConn <- (c != nil)
		_ = c.Close()
	})
	tsConn := httptest.NewServer(connSrv)
	defer tsConn.Close()
	if resp, err := tsConn.Client().Post(tsConn.URL+"/assets/chunk-conncheck123.bin", "application/octet-stream", strings.NewReader("a")); err != nil {
		t.Fatal(err)
	} else {
		_ = resp.Body.Close()
	}
	select {
	case ok := <-gotNetConn:
		if !ok {
			t.Fatal("expected non-nil net.Conn")
		}
	case <-time.After(time.Second):
		t.Fatal("NewHTTPAssetConnServer did not invoke net.Conn handler")
	}
	srv.mu.Lock()
	count := len(srv.sess)
	srv.mu.Unlock()
	if count != 0 {
		t.Fatalf("expected 0 sessions created by GET flood, got %d", count)
	}

	// 2. Closed server handler returns io.EOF cleanly without spinning on 204.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := DialHTTPAsset(ctx, HTTPAssetConfig{BaseURL: ts.URL + "/", Client: ts.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("trigger")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	_, err = conn.Read(buf)
	if err != io.EOF {
		t.Fatalf("expected io.EOF when server handler closes immediately, got %v", err)
	}

	// 3. Verify net.Conn read deadline works.
	srvSlow := NewHTTPAssetServer("/assets/chunk-", func(rwc io.ReadWriteCloser) {
		defer rwc.Close()
		time.Sleep(time.Second)
	})
	tsSlow := httptest.NewServer(srvSlow)
	defer tsSlow.Close()
	c2, err := DialHTTPAsset(ctx, HTTPAssetConfig{BaseURL: tsSlow.URL, Client: tsSlow.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_, _ = c2.Write([]byte("x"))
	_ = c2.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
	_, err = c2.Read(buf)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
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

func TestRetiredMuxSessionClosesWhenIdleAfterGracePeriod(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("retire-grace-psk"), cn, sn)
	ac, err := NewAEADFrameConn(c1, DefaultMimicProfile(), keys, false, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ms := prepareMuxClientSession(ac)
	// Simulate one active stream keeping the retired tunnel occupied.
	ms.streams[1] = newMuxStream(1)

	ms.retireAfter(40 * time.Millisecond)
	time.Sleep(80 * time.Millisecond)
	if ms.isClosed() {
		t.Fatal("retired session with active stream must not close while active")
	}
	// Once the last stream drains, the grace timer (or stream cleanup) closes it.
	ms.mu.Lock()
	delete(ms.streams, 1)
	ms.mu.Unlock()
	ms.retireAfter(40 * time.Millisecond)
	select {
	case <-ms.doneCh:
	case <-time.After(time.Second):
		t.Fatal("expected idle retired session to close")
	}
}

func TestDefaultRetireDoesNotKillActiveStream(t *testing.T) {
	if defaultRetireGrace != 0 {
		t.Fatalf("expected defaultRetireGrace=0, got %v", defaultRetireGrace)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("retire-keep-alive-psk"), cn, sn)
	ac, err := NewAEADFrameConn(c1, DefaultMimicProfile(), keys, false, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ms := prepareMuxClientSession(ac)
	ms.streams[1] = newMuxStream(1)
	ms.retire()
	time.Sleep(50 * time.Millisecond)
	if ms.isClosed() {
		t.Fatal("default retire() must not kill session while active streams exist")
	}
	ms.close()
}

func TestParseShareURIDoesNotLeakPSK(t *testing.T) {
	const secret = "SUPER_SECRET_PSK_12345"
	_, err := ParseShareURI("hynext://" + secret + "@host:badport\x00")
	if err == nil {
		t.Fatal("expected parse error for malformed URI")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked PSK: %v", err)
	}
}

func TestReadFrameWithTimeoutExpiresQuickly(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("timeout-psk"), cn, sn)
	ac, err := NewAEADFrameConn(c1, DefaultMimicProfile(), keys, false, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, _, _, err = ac.readFrameWithTimeout(60 * time.Millisecond)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("expected fast negotiation timeout, took %v", elapsed)
	}
}

func TestIdleFINAfterPriorActivity(t *testing.T) {
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	var cn, sn [NonceSize]byte
	cKeys := DeriveSessionKeys([]byte("idle-fin-activity-psk"), cn, sn)
	sKeys := *cKeys

	cAC, err := NewAEADFrameConn(cSide, DefaultMimicProfile(), cKeys, false, 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	sAC, err := NewAEADFrameConn(sSide, DefaultMimicProfile(), &sKeys, true, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	gotCh := make(chan byte, 4)
	go func() {
		defer close(gotCh)
		for {
			ft, _, _, rerr := sAC.ReadFrame()
			if rerr != nil {
				return
			}
			gotCh <- ft
		}
	}()

	app, local := net.Pipe()
	defer app.Close()
	defer local.Close()

	st := newMuxStream(1)
	done := make(chan error, 1)
	go func() {
		_, _, rerr := st.relay(cAC, local, 150*time.Millisecond)
		done <- rerr
	}()

	// Activity before going idle: previously triggered sender StreamReset.
	if _, err := app.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}

	// Wait for idle expiry frame(s) from client.
	var sawClose, sawReset bool
	timeout := time.After(2 * time.Second)
loop:
	for {
		select {
		case ft, ok := <-gotCh:
			if !ok {
				break loop
			}
			switch ft {
			case FrameTypeStreamClose:
				sawClose = true
				break loop
			case FrameTypeStreamReset:
				sawReset = true
				break loop
			}
		case <-timeout:
			break loop
		}
	}
	st.finish()
	_ = <-done

	if sawReset {
		t.Fatal("idle expiry after prior activity must NOT send StreamReset")
	}
	if !sawClose {
		t.Fatal("expected graceful FrameTypeStreamClose on idle expiry after activity")
	}
}

type instantTimeoutConn struct {
	net.Conn
	reads int
}

type fakeQUICIdleTimeoutErr struct{}

func (fakeQUICIdleTimeoutErr) Error() string   { return "timeout: no recent network activity" }
func (fakeQUICIdleTimeoutErr) Timeout() bool   { return true }
func (fakeQUICIdleTimeoutErr) Temporary() bool { return true }

func (c *instantTimeoutConn) Read([]byte) (int, error) {
	c.reads++
	return 0, fakeQUICIdleTimeoutErr{}
}
func (c *instantTimeoutConn) SetReadDeadline(time.Time) error { return nil }
func (c *instantTimeoutConn) Close() error                    { return nil }

func TestReadActiveFrameNeverSpinsOnQUICIdleTimeout(t *testing.T) {
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("nospin-psk"), cn, sn)
	ic := &instantTimeoutConn{}
	ac, err := NewAEADFrameConn(ic, DefaultMimicProfile(), keys, true, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ac.lastDataWrite.Store(time.Now().UnixNano())
	start := time.Now()
	_, _, _, err = ac.readActiveFrame()
	if err == nil {
		t.Fatal("expected error from dead QUIC idle timeout conn")
	}
	if ic.reads != 1 || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("readActiveFrame spun: reads=%d elapsed=%v", ic.reads, time.Since(start))
	}
}
