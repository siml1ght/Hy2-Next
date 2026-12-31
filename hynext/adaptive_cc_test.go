package hynext

import (
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
)

func TestAdaptiveHumanCCLossTolerantAndWave(t *testing.T) {
	cc := NewAdaptiveHumanCC(0, 0)
	initialCwnd := cc.GetCongestionWindow()
	initialRate := cc.SendRateBps()

	// Single isolated loss must NOT halve cwnd like NewReno (we back off gently ~10%).
	cc.OnLoss(1200)
	afterLossCwnd := cc.GetCongestionWindow()
	if afterLossCwnd < congestion.ByteCount(float64(initialCwnd)*0.80) {
		t.Fatalf("loss backoff too aggressive: before=%d after=%d", initialCwnd, afterLossCwnd)
	}
	if !cc.InRecovery() {
		t.Fatalf("expected InRecovery() after OnLoss")
	}

	// Verify pacing delay is positive and bounded.
	d := cc.PacingDelay(1200)
	if d <= 0 || d > 50*time.Millisecond {
		t.Fatalf("unexpected pacing delay %v (initialRate=%d)", d, initialRate)
	}

	// Compile-time check that AdaptiveHumanCC satisfies both interfaces.
	var _ CongestionController = cc
	var _ congestion.CongestionControl = cc
}

func TestAdaptiveHumanCCDefaultCeilingAndBurst(t *testing.T) {
	SetDefaultMaxRateMbps(0)
	if got := DefaultMaxRateMbps(); got != 2000 {
		t.Fatalf("DefaultMaxRateMbps() = %d, want 2000", got)
	}
	cc := NewAdaptiveHumanCC(500*bytesPerMbps, 0)
	if cc.maxRateBps != 2000*bytesPerMbps {
		t.Fatalf("maxRateBps = %d, want %d", cc.maxRateBps, 2000*bytesPerMbps)
	}
	cc.mu.Lock()
	burst := cc.maxBurstLocked()
	cc.mu.Unlock()
	minWanted := float64(500*bytesPerMbps)*(2*congestion.MinPacingDelay).Seconds() + float64(cc.maxDatagramSize)
	maxWanted := float64(cc.maxDatagramSize * delayMaxBurstPackets)
	if burst < minWanted || burst > maxWanted {
		t.Fatalf("maxBurstLocked() = %.0f, want in [%.0f, %.0f]", burst, minWanted, maxWanted)
	}
}

func TestAdaptiveHumanCCAutoScalesBeyond500Mbps(t *testing.T) {
	SetDefaultMaxRateMbps(0)
	cc := NewAdaptiveHumanCC(0, 0)
	now := cc.windowStart
	// Simulate 30 clean 260 ms windows where the link delivers everything we pace.
	for i := 0; i < 30; i++ {
		now = now.Add(260 * time.Millisecond)
		cc.mu.Lock()
		deliver := uint64(float64(cc.targetRateBps) * 0.27)
		cc.ackedBytes += deliver
		cc.recomputeRateLocked(20*time.Millisecond, now)
		cc.mu.Unlock()
	}
	if got := cc.SendRateBps() / bytesPerMbps; got < 600 {
		t.Fatalf("expected adaptive ramp past 500 Mbps on clean link, got %d Mbps", got)
	}
	if got := cc.BtlBwBps() / bytesPerMbps; got < 500 {
		t.Fatalf("expected btlBw >= 500 Mbps, got %d Mbps", got)
	}
	// Now simulate queueing delay spike (20 ms -> 40 ms): rate must back off cleanly.
	before := cc.targetRateBps
	now = now.Add(260 * time.Millisecond)
	cc.mu.Lock()
	cc.ackedBytes += uint64(float64(cc.targetRateBps) * 0.20)
	cc.recomputeRateLocked(40*time.Millisecond, now)
	after := cc.targetRateBps
	cc.mu.Unlock()
	if after >= before {
		t.Fatalf("expected backoff on queue delay spike: before=%d after=%d", before, after)
	}
}

func TestMultiQUICPoolDistributesAcrossTunnels(t *testing.T) {
	psk := []byte("multipool-psk-000111222333")
	profile := DefaultMimicProfile()

	targetAddr, stopTarget := startTCPEchoTarget(t)
	defer stopTarget()

	qTLSCfg, err := ServerQUICTLSConfig("", "", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewProxyServer(ProxyServerConfig{
		PSK:       psk,
		Profile:   profile,
		IOTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	qLn, err := ListenQUICWithObfs("127.0.0.1:0", qTLSCfg, psk)
	if err != nil {
		t.Fatal(err)
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.ServeQUIC(qLn)
	}()
	defer func() {
		_ = qLn.Close()
		<-srvDone
	}()

	var dialCount atomic.Int64
	cli, err := NewSOCKS5Client(SOCKS5ClientConfig{
		ServerAddr: qLn.Addr().String(),
		PSK:        psk,
		Profile:    profile,
		IOTimeout:  5 * time.Second,
		Mux:        true,
		PoolSize:   3,
		DialRemote: func(addr string, timeout time.Duration) (net.Conn, error) {
			dialCount.Add(1)
			return DialQUICWithObfs(addr, "example.com", true, psk, timeout)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cliDone := make(chan struct{})
	go func() {
		defer close(cliDone)
		_ = cli.Serve(socksLn)
	}()
	defer func() {
		_ = socksLn.Close()
		cli.Close()
		<-cliDone
	}()

	host, portStr, _ := net.SplitHostPort(targetAddr)
	port, _ := strconv.Atoi(portStr)

	const numStreams = 6
	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)
	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := make([]byte, 16*1024)
			if _, err := io.ReadFull(rand.Reader, payload); err != nil {
				errCh <- err
				return
			}
			want := sha256.Sum256(payload)
			conn := socks5Dial(t, socksLn.Addr().String(), host, uint16(port), false)
			defer conn.Close()
			wErr := make(chan error, 1)
			go func() {
				_, e := conn.Write(payload)
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				wErr <- e
			}()
			got, rerr := io.ReadAll(conn)
			if rerr != nil {
				errCh <- rerr
				return
			}
			if e := <-wErr; e != nil {
				errCh <- e
				return
			}
			if sha256.Sum256(got) != want {
				t.Errorf("pool stream %d sha256 mismatch", idx)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("pool stream error: %v", e)
	}
	if dialCount.Load() != 3 {
		t.Fatalf("expected 3 parallel QUIC tunnels for PoolSize=3, got %d", dialCount.Load())
	}
	// A successful dial alone doesn't prove any of the six payloads used it.
	cli.muxMu.Lock()
	pool := append([]*MuxClientSession(nil), cli.muxPool...)
	cli.muxMu.Unlock()
	for i, sess := range pool {
		if sess == nil || sess.isClosed() {
			t.Fatalf("tunnel %d is unavailable", i)
		}
		sess.ac.writeMu.Lock()
		sent := sess.ac.sendBytes
		sess.ac.writeMu.Unlock()
		if sent < 16*1024 {
			t.Fatalf("tunnel %d sent only %d plaintext bytes", i, sent)
		}
	}
}
