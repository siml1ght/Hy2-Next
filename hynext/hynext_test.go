package hynext

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func startTestServer(t *testing.T, cfg ServerConfig) (string, func()) {
	t.Helper()
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func TestEchoSizes(t *testing.T) {
	psk := []byte("super-secret-hynext-psk-v01-test")
	profile, err := LoadMimicProfile("testdata/http3_cdn.mimic.json")
	if err != nil {
		t.Fatalf("LoadMimicProfile: %v", err)
	}

	addr, stop := startTestServer(t, ServerConfig{
		PSK:     psk,
		Profile: profile,
	})
	defer stop()

	sizes := []int{1 * 1024, 6 * 1024, 16 * 1024, 32 * 1024, 64 * 1024}
	for _, sz := range sizes {
		payload := make([]byte, sz)
		if _, err := io.ReadFull(rand.Reader, payload); err != nil {
			t.Fatalf("rand %d: %v", sz, err)
		}
		wantSum := sha256.Sum256(payload)

		got, sentStats, recvStats, err := Echo(addr, ClientConfig{
			PSK:              psk,
			Profile:          profile,
			HandshakeTimeout: 3 * time.Second,
			IOTimeout:        3 * time.Second,
		}, payload)
		if err != nil {
			t.Fatalf("Echo(%d): %v", sz, err)
		}
		gotSum := sha256.Sum256(got)
		if gotSum != wantSum {
			t.Fatalf("Echo(%d): sha256 mismatch (got %d bytes)", sz, len(got))
		}
		for _, fs := range append(sentStats.FrameSizes, recvStats.FrameSizes...) {
			if fs < profile.Padding.MinFrame || fs > profile.Padding.MaxFrame {
				t.Fatalf("Echo(%d): frame size %d outside [%d, %d]", sz, fs, profile.Padding.MinFrame, profile.Padding.MaxFrame)
			}
		}
	}
}

func TestHandshakeAdversarialFallbackToDecoy(t *testing.T) {
	psk := []byte("correct-psk-for-decoy-tests-123456")
	wrongPSK := []byte("wrong-psk-for-decoy-tests-654321")
	now := time.Unix(1798000000, 0)

	var decoyHits atomic.Int64
	var decoyMu sync.Mutex
	var captured []string

	addr, stop := startTestServer(t, ServerConfig{
		PSK: psk,
		Now: func() time.Time { return now },
		DecoyHandler: func(conn net.Conn) {
			decoyHits.Add(1)
			_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
			buf, _ := io.ReadAll(conn)
			decoyMu.Lock()
			captured = append(captured, string(buf))
			decoyMu.Unlock()
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
		},
	})
	defer stop()

	// 1. Plain HTTP GET request must reach decoy intact (exact replay).
	httpReq := "GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte(httpReq))
	_ = c.(*net.TCPConn).CloseWrite()
	resp, _ := io.ReadAll(c)
	_ = c.Close()
	assertDecoyClean(t, "http-get", resp)

	// 2. Truncated handshake (5 bytes).
	c, err = net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x05})
	_ = c.(*net.TCPConn).CloseWrite()
	resp, _ = io.ReadAll(c)
	_ = c.Close()
	assertDecoyClean(t, "truncated-5", resp)

	// 3. Wrong PSK.
	badEnv, _, err := BuildClientEnvelope(wrongPSK, now)
	if err != nil {
		t.Fatal(err)
	}
	resp = sendRawAndCloseWrite(t, addr, badEnv[:])
	assertDecoyClean(t, "wrong-psk", resp)

	// 4. Expired timestamp (-10 min) and future timestamp (+10 min).
	oldEnv, _, err := BuildClientEnvelope(psk, now.Add(-10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	assertDecoyClean(t, "expired-ts", sendRawAndCloseWrite(t, addr, oldEnv[:]))

	futureEnv, _, err := BuildClientEnvelope(psk, now.Add(10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	assertDecoyClean(t, "future-ts", sendRawAndCloseWrite(t, addr, futureEnv[:]))

	// 5. Replay attack: first attempt succeeds, second goes to decoy.
	validEnv, _, err := BuildClientEnvelope(psk, now)
	if err != nil {
		t.Fatal(err)
	}
	c, err = net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write(validEnv[:])
	var ack [ServerAckSize]byte
	if _, err := io.ReadFull(c, ack[:]); err != nil {
		_ = c.Close()
		t.Fatalf("first valid envelope should succeed: %v", err)
	}
	_ = c.Close()

	// Replay the exact same envelope.
	assertDecoyClean(t, "replay", sendRawAndCloseWrite(t, addr, validEnv[:]))

	// 6. Wait briefly for server goroutines to finish recording.
	time.Sleep(100 * time.Millisecond)
	if decoyHits.Load() != 6 {
		t.Fatalf("expected 6 decoy hits, got %d", decoyHits.Load())
	}
	decoyMu.Lock()
	foundHTTP := false
	for _, s := range captured {
		if s == httpReq {
			foundHTTP = true
			break
		}
	}
	decoyMu.Unlock()
	if !foundHTTP {
		t.Fatalf("decoy did not receive exact replayed HTTP GET request")
	}
}

func sendRawAndCloseWrite(t *testing.T, addr string, data []byte) []byte {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(data); err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	resp, _ := io.ReadAll(c)
	return resp
}

func assertDecoyClean(t *testing.T, label string, resp []byte) {
	t.Helper()
	s := string(resp)
	if !strings.HasPrefix(s, "HTTP/1.1 200 OK") {
		t.Fatalf("%s: expected decoy 200 OK, got %q", label, s)
	}
	for _, forbidden := range []string{"401", "407", "502", "hynext", "proxy"} {
		if strings.Contains(strings.ToLower(s), forbidden) {
			t.Fatalf("%s: decoy leaked %q in %q", label, forbidden, s)
		}
	}
}

func TestReplayCacheInvalidFloodAndConcurrency(t *testing.T) {
	psk := []byte("cache-test-psk-0001")
	now := time.Unix(1798000000, 0)
	cache := NewReplayCache(128, time.Minute)

	// Invalid-tag flood must NOT pollute the replay cache.
	for i := 0; i < 200; i++ {
		c1, c2 := net.Pipe()
		go func() {
			defer c1.Close()
			var garbage [ClientEnvelopeSize]byte
			garbage[0] = byte(i)
			_, _ = c1.Write(garbage[:])
		}()
		ok, _, _ := ServerHandshake(c2, psk, cache, DefaultMaxClockSkew, time.Second, func() time.Time { return now })
		_ = c2.Close()
		if ok {
			t.Fatalf("garbage handshake %d unexpectedly succeeded", i)
		}
	}
	if cache.Len() != 0 {
		t.Fatalf("replay cache polluted by invalid handshakes: len=%d", cache.Len())
	}

	// Concurrent checks for the same nonce: exactly one wins.
	var nonce [NonceSize]byte
	nonce[0] = 0xAA
	var wins atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if cache.CheckAndRecord(nonce, now) {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected exactly 1 winner for concurrent replay, got %d", wins.Load())
	}
}

func TestBadServerAckRejected(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		env := make([]byte, ClientEnvelopeSize+maxHandshakePad)
		_, _ = c2.Read(env)
		var fakeAck [ServerAckSize]byte
		_, _ = c2.Write(fakeAck[:])
	}()

	err := ClientHandshake(c1, []byte("psk-123"), time.Second, nil)
	if !errors.Is(err, ErrBadServerAck) {
		t.Fatalf("expected ErrBadServerAck, got %v", err)
	}
}

func TestCutAndFreezeAfter6And16KB(t *testing.T) {
	psk := []byte("cut-freeze-psk-99999")
	profile := DefaultMimicProfile()

	addr, stop := startTestServer(t, ServerConfig{
		PSK:       psk,
		Profile:   profile,
		IOTimeout: 250 * time.Millisecond,
	})
	defer stop()

	payload := make([]byte, 32*1024)
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		t.Fatal(err)
	}

	for _, cutAt := range []int{6 * 1024, 16 * 1024} {
		// Hard cut (close connection after cutAt bytes forwarded).
		proxyAddr, closeProxy := startCutProxy(t, addr, cutAt, false)
		_, _, _, err := Echo(proxyAddr, ClientConfig{
			PSK:              psk,
			Profile:          profile,
			HandshakeTimeout: 500 * time.Millisecond,
			IOTimeout:        250 * time.Millisecond,
		}, payload)
		closeProxy()
		if err == nil {
			t.Fatalf("hard cut at %d bytes unexpectedly succeeded", cutAt)
		}

		// Silent freeze (stop forwarding without closing TCP after cutAt bytes).
		start := time.Now()
		freezeAddr, closeFreeze := startCutProxy(t, addr, cutAt, true)
		_, _, _, err = Echo(freezeAddr, ClientConfig{
			PSK:              psk,
			Profile:          profile,
			HandshakeTimeout: 500 * time.Millisecond,
			IOTimeout:        250 * time.Millisecond,
		}, payload)
		elapsed := time.Since(start)
		closeFreeze()
		if err == nil {
			t.Fatalf("silent freeze at %d bytes unexpectedly succeeded", cutAt)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("silent freeze at %d bytes hung too long: %v", cutAt, elapsed)
		}
	}
}

func startCutProxy(t *testing.T, target string, maxClientBytes int, freeze bool) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stopCh := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		up, err := net.DialTimeout("tcp", target, time.Second)
		if err != nil {
			return
		}
		defer up.Close()

		go func() { _, _ = io.Copy(c, up) }()
		var buf [1024]byte
		forwarded := 0
		for forwarded < maxClientBytes {
			n, err := c.Read(buf[:])
			if n > 0 {
				allowed := maxClientBytes - forwarded
				if n > allowed {
					n = allowed
				}
				_, _ = up.Write(buf[:n])
				forwarded += n
			}
			if err != nil {
				return
			}
		}
		if freeze {
			<-stopCh
		}
	}()
	return ln.Addr().String(), func() {
		close(stopCh)
		_ = ln.Close()
		wg.Wait()
	}
}

func TestMimicJSONAdversarial(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"garbage", []byte("not json at all {{{")},
		{"truncated", []byte(`{"version":1,"name":"x"`)},
		{"unknown-field", []byte(`{"version":1,"name":"x","mode":"http3-cdn","max_payload":1000,"extra":123,"padding":{"min_frame":64,"max_frame":1024,"target_buckets":[{"size":128,"weight":1}],"filler_mode":"structured"},"timing":{"min_iat_ms":0,"max_iat_ms":10}}`)},
		{"trailing-garbage", []byte(`{"version":1,"name":"x","mode":"http3-cdn","max_payload":1000,"padding":{"min_frame":64,"max_frame":1024,"target_buckets":[{"size":128,"weight":1}],"filler_mode":"structured"},"timing":{"min_iat_ms":0,"max_iat_ms":10}} GARBAGE`)},
		{"oversized", bytes.Repeat([]byte(" "), MaxMimicJSONBytes+1)},
		{"bad-version", []byte(`{"version":2,"name":"x","mode":"http3-cdn","max_payload":1000,"padding":{"min_frame":64,"max_frame":1024,"target_buckets":[{"size":128,"weight":1}],"filler_mode":"structured"},"timing":{"min_iat_ms":0,"max_iat_ms":10}}`)},
		{"bad-mode", []byte(`{"version":1,"name":"x","mode":"wireguard","max_payload":1000,"padding":{"min_frame":64,"max_frame":1024,"target_buckets":[{"size":128,"weight":1}],"filler_mode":"structured"},"timing":{"min_iat_ms":0,"max_iat_ms":10}}`)},
		{"min-gt-max", []byte(`{"version":1,"name":"x","mode":"http3-cdn","max_payload":1000,"padding":{"min_frame":1024,"max_frame":64,"target_buckets":[{"size":128,"weight":1}],"filler_mode":"structured"},"timing":{"min_iat_ms":0,"max_iat_ms":10}}`)},
		{"zero-weight", []byte(`{"version":1,"name":"x","mode":"http3-cdn","max_payload":1000,"padding":{"min_frame":64,"max_frame":1024,"target_buckets":[{"size":128,"weight":0}],"filler_mode":"structured"},"timing":{"min_iat_ms":0,"max_iat_ms":10}}`)},
		{"bucket-oob", []byte(`{"version":1,"name":"x","mode":"http3-cdn","max_payload":1000,"padding":{"min_frame":64,"max_frame":512,"target_buckets":[{"size":1024,"weight":1}],"filler_mode":"structured"},"timing":{"min_iat_ms":0,"max_iat_ms":10}}`)},
		{"bad-filler", []byte(`{"version":1,"name":"x","mode":"http3-cdn","max_payload":1000,"padding":{"min_frame":64,"max_frame":512,"target_buckets":[{"size":128,"weight":1}],"filler_mode":"magic"},"timing":{"min_iat_ms":0,"max_iat_ms":10}}`)},
		{"bad-iat", []byte(`{"version":1,"name":"x","mode":"http3-cdn","max_payload":1000,"padding":{"min_frame":64,"max_frame":512,"target_buckets":[{"size":128,"weight":1}],"filler_mode":"structured"},"timing":{"min_iat_ms":20,"max_iat_ms":10}}`)},
	}

	for _, tc := range cases {
		if _, err := ParseMimicProfile(tc.raw); err == nil {
			t.Errorf("case %s: expected error, got nil", tc.name)
		}
	}
}

func TestEntropyAndLengthDistribution(t *testing.T) {
	structured := DefaultMimicProfile()
	structured.Padding.FillerMode = FillerModeStructured

	randomProf := DefaultMimicProfile()
	randomProf.Padding.FillerMode = FillerModeRandom

	bufStruct := make([]byte, 32*1024)
	bufRand := make([]byte, 32*1024)
	if err := structured.FillPadding(bufStruct); err != nil {
		t.Fatal(err)
	}
	if err := randomProf.FillPadding(bufRand); err != nil {
		t.Fatal(err)
	}

	eStruct := ShannonEntropy(bufStruct)
	eRand := ShannonEntropy(bufRand)
	t.Logf("entropy structured=%.3f bits/byte, random=%.3f bits/byte", eStruct, eRand)
	if eStruct >= 5.5 {
		t.Fatalf("structured entropy too high: %.3f (want < 5.5)", eStruct)
	}
	if eRand <= 7.5 {
		t.Fatalf("random entropy too low: %.3f (want > 7.5)", eRand)
	}
	if eRand-eStruct < 2.0 {
		t.Fatalf("insufficient entropy separation: rand=%.3f struct=%.3f", eRand, eStruct)
	}

	hits := map[int]int{}
	for i := 0; i < 2000; i++ {
		sz := structured.PickFrameSize()
		if sz < structured.Padding.MinFrame || sz > structured.Padding.MaxFrame {
			t.Fatalf("PickFrameSize returned %d outside bounds", sz)
		}
		hits[sz]++
	}
	for _, b := range structured.Padding.TargetBuckets {
		if hits[b.Size] == 0 {
			t.Fatalf("bucket size %d was never selected", b.Size)
		}
	}
}

func TestCorruptedFramesAndInvalidProfileNoPanic(t *testing.T) {
	// Zero-value or nil profile must not panic in PickFrameSize.
	var nilProf *MimicProfile
	if sz := nilProf.PickFrameSize(); sz <= 0 {
		t.Fatalf("nil profile PickFrameSize returned %d", sz)
	}
	emptyProf := &MimicProfile{}
	if sz := emptyProf.PickFrameSize(); sz <= 0 {
		t.Fatalf("empty profile PickFrameSize returned %d", sz)
	}

	cases := []struct {
		name    string
		wire    []byte
		wantErr error
	}{
		{"truncated-len-1byte", []byte{0x01}, ErrTruncatedFrame},
		{"frame-len-too-small", []byte{0x00, 0x02}, ErrInvalidFrame},
		{"truncated-body", []byte{0x00, 0x10, 0x01, 0x00, 0x04, 'a', 'b'}, ErrTruncatedFrame},
		{"payload-exceeds-body", []byte{0x00, 0x05, 0x01, 0x00, 0x10, 'a', 'b'}, ErrInvalidFrame},
		{"unknown-frame-type", []byte{0x00, 0x04, 0xFF, 0x00, 0x00, 0x00}, ErrInvalidFrame},
	}
	for _, tc := range cases {
		c1, c2 := net.Pipe()
		go func(b []byte) {
			_, _ = c1.Write(b)
			_ = c1.Close()
		}(tc.wire)
		fc := NewFrameConn(c2, DefaultMimicProfile(), 500*time.Millisecond)
		_, _, _, err := fc.ReadFrame()
		_ = c2.Close()
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: got err=%v, want %v", tc.name, err, tc.wantErr)
		}
	}
}
