package hynext

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
)

const (
	quicALPN = "h3"

	// Tuned for high-BDP gigabit routes between Russia and European VPSes.
	quicInitStreamRecvWin = 4 * 1024 * 1024
	quicMaxStreamRecvWin  = 16 * 1024 * 1024
	quicInitConnRecvWin   = 8 * 1024 * 1024
	quicMaxConnRecvWin    = 32 * 1024 * 1024

	// DoS protection bounds for unauthenticated QUIC listeners.
	defaultQUICMaxConns          = 128
	defaultQUICMaxStreamsPerConn = 256

	// Default cooldown after a failed primary (QUIC) dial in auto failover mode.
	DefaultFailoverCooldown = 30 * time.Second
	// Default short probe timeout for QUIC inside auto failover mode.
	DefaultQUICProbeTimeout = 3 * time.Second
)

var defaultQUICMaxIdleNanos atomic.Int64

// SetDefaultQUICMaxIdleTimeout configures the QUIC MaxIdleTimeout from the
// active -io-timeout (floored at 60s so short tests stay healthy).
func SetDefaultQUICMaxIdleTimeout(d time.Duration) {
	if d < 60*time.Second {
		d = 60 * time.Second
	}
	defaultQUICMaxIdleNanos.Store(int64(d))
}

func getDefaultQUICMaxIdleTimeout() time.Duration {
	if v := defaultQUICMaxIdleNanos.Load(); v > 0 {
		return time.Duration(v)
	}
	return 10 * time.Minute
}

func defaultQUICConfig(keepAlive time.Duration) *quic.Config {
	// Disable quic-go's fixed-period PING metronome (keepAlive == 0) so only
	// MuxClientSession's jittered keepaliveLoop keeps the tunnel alive.
	// DisablePathMTUDiscovery keeps UDP packets safely under PPPoE/mobile MTUs
	// and leaves room for ObfsPacketConn v2 random trailing padding (no 1458B spike).
	return &quic.Config{
		Allow0RTT:                      false,
		EnableDatagrams:                true,
		DisablePathMTUDiscovery:        true,
		MaxIdleTimeout:                 getDefaultQUICMaxIdleTimeout(),
		KeepAlivePeriod:                keepAlive,
		MaxIncomingStreams:             defaultQUICMaxStreamsPerConn,
		InitialStreamReceiveWindow:     quicInitStreamRecvWin,
		MaxStreamReceiveWindow:         quicMaxStreamRecvWin,
		InitialConnectionReceiveWindow: quicInitConnRecvWin,
		MaxConnectionReceiveWindow:     quicMaxConnRecvWin,
	}
}

// ServerQUICTLSConfig returns a TLS 1.3 server config suitable for QUIC (ALPN h3).
func ServerQUICTLSConfig(certFile, keyFile, selfSignedCN string) (*tls.Config, error) {
	cfg, err := ServerTLSConfig(certFile, keyFile, selfSignedCN)
	if err != nil {
		return nil, err
	}
	cfg.NextProtos = []string{quicALPN}
	return cfg, nil
}

// ClientQUICTLSConfig returns a TLS 1.3 client config suitable for QUIC (ALPN h3)
// with LRU session resumption cache.
func ClientQUICTLSConfig(serverName string, insecure bool) *tls.Config {
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: insecure,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{quicALPN},
		ClientSessionCache: defaultTLSClientSessionCache,
	}
}

// quicStreamConn adapts a *quic.Stream and owning *quic.Conn into net.Conn.
type quicStreamConn struct {
	cc       *AdaptiveHumanCC
	stream   *quic.Stream
	conn     *quic.Conn
	closeAll bool
	onClose  func()
	once     sync.Once
	writeMu  sync.Mutex
	closed   atomic.Bool
}

func (q *quicStreamConn) Read(p []byte) (int, error) { return q.stream.Read(p) }
func (q *quicStreamConn) Write(p []byte) (int, error) {
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	if q.closed.Load() {
		return 0, net.ErrClosed
	}
	return q.stream.Write(p)
}
func (q *quicStreamConn) LocalAddr() net.Addr                { return q.conn.LocalAddr() }
func (q *quicStreamConn) RemoteAddr() net.Addr               { return q.conn.RemoteAddr() }
func (q *quicStreamConn) SetDeadline(t time.Time) error      { return q.stream.SetDeadline(t) }
func (q *quicStreamConn) SetReadDeadline(t time.Time) error  { return q.stream.SetReadDeadline(t) }
func (q *quicStreamConn) SetWriteDeadline(t time.Time) error { return q.stream.SetWriteDeadline(t) }
func (q *quicStreamConn) SendDatagram(p []byte) error         { return q.conn.SendDatagram(p) }
func (q *quicStreamConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return q.conn.ReceiveDatagram(ctx)
}

func (q *quicStreamConn) Close() error {
	var err error
	q.once.Do(func() {
		q.closed.Store(true)
		q.stream.CancelRead(0)
		// quic-go forbids Close concurrent with Write. Interrupt a blocked
		// writer with CancelWrite; otherwise let queued data precede the FIN.
		if q.writeMu.TryLock() {
			err = q.stream.Close()
			q.writeMu.Unlock()
		} else {
			q.stream.CancelWrite(0)
		}
		if q.closeAll {
			// Give queued stream FIN / FrameTypeClose a brief window to flush
			// before closing both the QUIC connection and underlying transport.
			conn := q.conn
			onClose := q.onClose
			go func() {
				time.Sleep(20 * time.Millisecond)
				_ = conn.CloseWithError(0, "")
				if onClose != nil {
					onClose()
				}
			}()
		} else if q.onClose != nil {
			q.onClose()
		}
	})
	return err
}

// QUICListener wraps *quic.Listener so Close also releases any owned
// quic.Transport and UDP PacketConn (preventing socket leaks on restart).
type QUICListener struct {
	*quic.Listener
	obfs    *ObfsPacketConn
	onClose func()
	once    sync.Once
}

// DroppedProbes returns the count of malformed/probe UDP packets silently dropped.
func (l *QUICListener) DroppedProbes() uint64 {
	if l == nil || l.obfs == nil {
		return 0
	}
	return l.obfs.DroppedProbes()
}

// Close closes the QUIC listener and any underlying obfuscated UDP transport.
func (l *QUICListener) Close() error {
	var err error
	l.once.Do(func() {
		err = l.Listener.Close()
		if l.onClose != nil {
			l.onClose()
		}
	})
	return err
}

// ListenQUIC starts a QUIC listener on the given UDP address.
func ListenQUIC(addr string, tlsCfg *tls.Config) (*QUICListener, error) {
	return ListenQUICWithObfs(addr, tlsCfg, nil)
}

// quic-go cannot tune a wrapped PacketConn via syscall.Conn. Request buffers
// on the socket itself; the OS may clamp them to its per-socket maxima.
func bufferedQUICSocket(addr string) (net.PacketConn, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	if udpConn, ok := pc.(*net.UDPConn); ok {
		const size = 4 << 20
		if err := udpConn.SetReadBuffer(size); err != nil {
			log.Printf("hynext: QUIC receive buffer: %v", err)
		}
		if err := udpConn.SetWriteBuffer(size); err != nil {
			log.Printf("hynext: QUIC send buffer: %v", err)
		}
		checkQUICBuffers(udpConn, size)
	}
	return pc, nil
}

// ListenQUICWithObfs starts a QUIC listener, optionally wrapping the UDP socket
// with ObfsPacketConn when obfsPSK is non-empty.
func ListenQUICWithObfs(addr string, tlsCfg *tls.Config, obfsPSK []byte) (*QUICListener, error) {
	obfs := len(obfsPSK) > 0
	qCfg := defaultQUICConfig(0)
	if !obfs {
		ln, err := quic.ListenAddr(addr, tlsCfg, qCfg)
		if err != nil {
			return nil, err
		}
		return &QUICListener{Listener: ln}, nil
	}
	pc, err := bufferedQUICSocket(addr)
	if err != nil {
		return nil, err
	}
	obfsConn := NewObfsPacketConn(pc, obfsPSK)
	obfsConn.SetQUICFilter(true)
	tr := &quic.Transport{
		Conn:                             obfsConn,
		DisableVersionNegotiationPackets: true,
	}
	ln, err := tr.Listen(tlsCfg, qCfg)
	if err != nil {
		_ = tr.Close()
		_ = pc.Close()
		return nil, err
	}
	return &QUICListener{
		Listener: ln,
		obfs:     obfsConn,
		onClose: func() {
			_ = tr.Close()
			_ = pc.Close()
		},
	}, nil
}

// defaultQUICDecoyHandler opens an HTTP/3 SETTINGS control stream (RFC 9114 §6.2.1)
// when running over a real *quic.Conn and responds with minimal HEADERS+DATA frames
// (RFC 9114 / RFC 9204 static table) instead of leaking HTTP/1.1 text over ALPN h3.
func defaultQUICDecoyHandler(conn net.Conn) {
	if qsc, ok := conn.(*quicStreamConn); ok && qsc.conn != nil {
		go func(qc *quic.Conn) {
			ctx, cancel := context.WithTimeout(qc.Context(), 2*time.Second)
			defer cancel()
			ctrl, err := qc.OpenUniStreamSync(ctx)
			if err != nil {
				return
			}
			// Stream type 0x00 (control) + SETTINGS frame (0x04) of length 0x00.
			_, _ = ctrl.Write([]byte{0x00, 0x04, 0x00})
		}(qsc.conn)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var sink [1024]byte
	_, _ = conn.Read(sink[:])
	// HEADERS frame (0x01): RequiredInsertCount=0, Base=0, :status: 200 (static idx 25 => 0xd9).
	headersPayload := []byte{0x00, 0x00, 0xd9}
	body := []byte("<!doctype html><html></html>")
	frame := make([]byte, 0, 2+len(headersPayload)+2+len(body))
	frame = append(frame, 0x01, byte(len(headersPayload)))
	frame = append(frame, headersPayload...)
	frame = append(frame, 0x00, byte(len(body)))
	frame = append(frame, body...)
	_, _ = conn.Write(frame)
}

// ServeQUIC accepts QUIC connections and streams with bounded DoS limits,
// handing each stream to HandleConn (using an HTTP/3-safe decoy handler).
// Uses a local WaitGroup and closes active QUIC connections cleanly on shutdown.
func (s *ProxyServer) ServeQUIC(ln *QUICListener) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var activeConns atomic.Int64
	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			cancel()
			return s.waitShutdown(&wg, err)
		}
		if activeConns.Add(1) > defaultQUICMaxConns {
			activeConns.Add(-1)
			_ = conn.CloseWithError(0, "")
			continue
		}
		s.stats.quicConns.Add(1)
		conn.SetCongestionControl(NewAdaptiveHumanCC(0, 0))

		wg.Add(1)
		go func(qc *quic.Conn) {
			defer wg.Done()
			defer activeConns.Add(-1)
			stop := context.AfterFunc(ctx, func() { _ = qc.CloseWithError(0, "server shutdown") })
			defer stop()
			defer qc.CloseWithError(0, "")
			var activeStreams atomic.Int64
			var streamWG sync.WaitGroup
			defer streamWG.Wait()
			for {
				st, err := qc.AcceptStream(qc.Context())
				if err != nil {
					return
				}
				if activeStreams.Add(1) > defaultQUICMaxStreamsPerConn || !tryReserve(s.ingress) {
					activeStreams.Add(-1)
					st.CancelRead(0)
					_ = st.Close()
					continue
				}
				streamWG.Add(1)
				go func(stream *quic.Stream) {
					defer streamWG.Done()
					defer activeStreams.Add(-1)
					defer func() { <-s.ingress }()
					s.handleConnWithDecoy(ctx, &quicStreamConn{stream: stream, conn: qc}, defaultQUICDecoyHandler)
				}(st)
			}
		}(conn)
	}
}

// DialQUIC dials a UDP/QUIC server, opens one bidirectional stream, and returns it as net.Conn.
func DialQUIC(addr, serverName string, insecure bool, timeout time.Duration) (net.Conn, error) {
	return DialQUICWithObfs(addr, serverName, insecure, nil, timeout)
}

// DialQUICWithObfs dials a UDP/QUIC server, optionally wrapping the UDP socket
// with ObfsPacketConn when obfsPSK is non-empty.
func DialQUICWithObfs(addr, serverName string, insecure bool, obfsPSK []byte, timeout time.Duration) (net.Conn, error) {
	return DialQUICWithObfsContext(context.Background(), addr, serverName, insecure, obfsPSK, timeout)
}

// DialQUICWithObfsContext is DialQUICWithObfs honoring parent context cancellation.
func DialQUICWithObfsContext(parent context.Context, addr, serverName string, insecure bool, obfsPSK []byte, timeout time.Duration) (net.Conn, error) {
	return DialQUICWithPortHopContext(parent, addr, serverName, insecure, obfsPSK, PortRange{}, timeout)
}

// QUICDialOptions configures a client QUIC dial with optional caller-owned
// PacketConn (for Android VpnService socket protection), per-instance obfs
// mode, port hopping, rate cap, and idle timeout.
type QUICDialOptions struct {
	Addr           string
	RemoteAddr     *net.UDPAddr
	PacketConn     net.PacketConn
	ServerName     string
	Insecure       bool
	ObfsPSK        []byte
	ObfsMode       ObfsMode
	ObfsLegacyV2   bool
	PortRange      PortRange
	MaxRateMbps    uint64
	MaxIdleTimeout time.Duration
	Timeout        time.Duration
}

// DialQUICWithOptions dials a UDP/QUIC server using opts. When opts.PacketConn
// is non-nil, DialQUICWithOptions takes ownership of it and closes it on error
// or when the returned connection closes.
func DialQUICWithOptions(parent context.Context, opts QUICDialOptions) (net.Conn, error) {
	if parent == nil {
		parent = context.Background()
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	obfs := len(opts.ObfsPSK) > 0
	if obfs && opts.ObfsMode != "" && opts.ObfsMode != ObfsModeRaw && opts.ObfsMode != ObfsModeSTUN && opts.ObfsMode != ObfsModeDTLS {
		if opts.PacketConn != nil {
			_ = opts.PacketConn.Close()
		}
		return nil, fmt.Errorf("hynext: unsupported client obfs mode %q (use raw, stun, or dtls)", opts.ObfsMode)
	}

	tlsCfg := ClientQUICTLSConfig(opts.ServerName, opts.Insecure)
	qCfg := defaultQUICConfig(0)
	qCfg.HandshakeIdleTimeout = timeout
	if opts.MaxIdleTimeout > 0 {
		idle := opts.MaxIdleTimeout
		if idle < 60*time.Second {
			idle = 60 * time.Second
		}
		qCfg.MaxIdleTimeout = idle
	}

	var conn *quic.Conn
	var onClose func()
	var err error

	if opts.PacketConn != nil {
		basePC := opts.PacketConn
		udpAddr := opts.RemoteAddr
		if udpAddr == nil {
			udpAddr, err = net.ResolveUDPAddr("udp", opts.Addr)
			if err != nil {
				_ = basePC.Close()
				return nil, fmt.Errorf("hynext: resolve udp %s: %w", opts.Addr, err)
			}
		}
		var wirePC net.PacketConn = basePC
		if obfs {
			obfsConn := NewObfsPacketConn(basePC, opts.ObfsPSK)
			if opts.ObfsMode != "" {
				obfsConn.SetMode(opts.ObfsMode)
			}
			if opts.ObfsLegacyV2 {
				obfsConn.SetLegacyV2(true)
			}
			if opts.PortRange.Start >= 1 && opts.PortRange.End <= 65535 && opts.PortRange.Start < opts.PortRange.End {
				obfsConn.SetPortHop(opts.PortRange, 15*time.Second, 40*time.Second)
			}
			if obfsConn.Mode() == ObfsModeDTLS && !opts.ObfsLegacyV2 {
				if herr := obfsConn.PerformDTLSHandshake(ctx, udpAddr); herr != nil {
					_ = basePC.Close()
					return nil, fmt.Errorf("hynext: dtls preamble: %w", herr)
				}
			}
			wirePC = obfsConn
		}
		tr := &quic.Transport{Conn: wirePC}
		conn, err = tr.Dial(ctx, udpAddr, tlsCfg, qCfg)
		if err != nil {
			_ = tr.Close()
			_ = basePC.Close()
		} else {
			onClose = func() {
				_ = tr.Close()
				_ = basePC.Close()
			}
		}
	} else if !obfs {
		conn, err = quic.DialAddr(ctx, opts.Addr, tlsCfg, qCfg)
	} else {
		udpAddr, rerr := net.ResolveUDPAddr("udp", opts.Addr)
		if rerr != nil {
			return nil, fmt.Errorf("hynext: resolve udp %s: %w", opts.Addr, rerr)
		}
		pc, perr := bufferedQUICSocket(":0")
		if perr != nil {
			return nil, fmt.Errorf("hynext: listen udp client: %w", perr)
		}
		obfsConn := NewObfsPacketConn(pc, opts.ObfsPSK)
		if opts.ObfsMode != "" {
			obfsConn.SetMode(opts.ObfsMode)
		}
		if opts.ObfsLegacyV2 {
			obfsConn.SetLegacyV2(true)
		}
		if opts.PortRange.Start >= 1 && opts.PortRange.End <= 65535 && opts.PortRange.Start < opts.PortRange.End {
			obfsConn.SetPortHop(opts.PortRange, 15*time.Second, 40*time.Second)
		}
		if obfsConn.Mode() == ObfsModeDTLS && !opts.ObfsLegacyV2 {
			if herr := obfsConn.PerformDTLSHandshake(ctx, udpAddr); herr != nil {
				_ = pc.Close()
				return nil, fmt.Errorf("hynext: dtls preamble: %w", herr)
			}
		}
		tr := &quic.Transport{Conn: obfsConn}
		conn, err = tr.Dial(ctx, udpAddr, tlsCfg, qCfg)
		if err != nil {
			_ = tr.Close()
			_ = pc.Close()
		} else {
			onClose = func() {
				_ = tr.Close()
				_ = pc.Close()
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("hynext: quic dial %s: %w", opts.Addr, err)
	}
	var maxRateBps uint64
	if opts.MaxRateMbps > 0 {
		maxRateBps = mbpsToBytesPerSec(opts.MaxRateMbps)
	}
	cc := NewAdaptiveHumanCC(0, maxRateBps)
	conn.SetCongestionControl(cc)
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(0, "")
		if onClose != nil {
			onClose()
		}
		return nil, fmt.Errorf("hynext: quic open stream: %w", err)
	}
	return &quicStreamConn{stream: stream, conn: conn, cc: cc, closeAll: true, onClose: onClose}, nil
}

// DialQUICWithPortHopContext is DialQUICWithObfsContext with optional transparent
// in-session UDP destination port hopping across portRange (15–40s jitter).
func DialQUICWithPortHopContext(parent context.Context, addr, serverName string, insecure bool, obfsPSK []byte, portRange PortRange, timeout time.Duration) (net.Conn, error) {
	return DialQUICWithOptions(parent, QUICDialOptions{
		Addr:       addr,
		ServerName: serverName,
		Insecure:   insecure,
		ObfsPSK:    obfsPSK,
		PortRange:  portRange,
		Timeout:    timeout,
	})
}

// FailoverDialer tries primary (e.g. QUIC) with a short probe timeout,
// falling back to secondary (e.g. TCP/TLS 1.3) and caching failure for Cooldown.
type FailoverDialer struct {
	mu                  sync.Mutex
	cooldownUntil       time.Time
	failStreak          int
	failEpoch           uint64
	PrimaryName         string
	PrimaryTimeout      time.Duration
	PrimaryDial         func(addr string, timeout time.Duration) (net.Conn, error)
	PrimaryDialContext  func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error)
	FallbackName        string
	FallbackDial        func(addr string, timeout time.Duration) (net.Conn, error)
	FallbackDialContext func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error)
	Cooldown            time.Duration
	OnSelect            func(selected string, fallbackErr error)
	Now                 func() time.Time
}

// ResetCooldown clears failover cooldown state (e.g. after an OS network switch).
func (f *FailoverDialer) ResetCooldown() {
	f.mu.Lock()
	f.cooldownUntil = time.Time{}
	f.failStreak = 0
	f.failEpoch++
	f.mu.Unlock()
}

// Dial attempts the primary transport unless it is in cooldown, then falls back.
func (f *FailoverDialer) Dial(addr string, timeout time.Duration) (net.Conn, error) {
	return f.DialContext(context.Background(), addr, timeout)
}

func (f *FailoverDialer) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// primaryState snapshots the cooldown and its failure epoch together.
func (f *FailoverDialer) primaryState() (time.Duration, uint64) {
	now := f.now()
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cooldownUntil.Sub(now), f.failEpoch
}

// ReadyToReprobe reports whether a primary attempt is currently allowed.
func (f *FailoverDialer) ReadyToReprobe() bool {
	delay, _ := f.primaryState()
	return delay <= 0 && (f.PrimaryDialContext != nil || f.PrimaryDial != nil)
}

func (f *FailoverDialer) primaryTimeout(timeout time.Duration) time.Duration {
	if f.PrimaryTimeout > 0 && (timeout <= 0 || f.PrimaryTimeout < timeout) {
		return f.PrimaryTimeout
	}
	return timeout
}

func (f *FailoverDialer) dialPrimary(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	if f.PrimaryDialContext != nil {
		return f.PrimaryDialContext(ctx, addr, timeout)
	}
	return f.PrimaryDial(addr, timeout)
}

// A mux probe reports success only after the session handshake also succeeded.
func (f *FailoverDialer) recordPrimary(epoch uint64, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		f.failStreak = 0
		f.failEpoch++
		f.cooldownUntil = time.Time{}
		return
	}
	if f.failEpoch != epoch {
		return // Another result already accounted for this wave of failures.
	}
	f.failEpoch++
	f.failStreak++
	cd := f.Cooldown
	if cd <= 0 {
		cd = DefaultFailoverCooldown
	}
	if f.failStreak == 1 {
		cd = min(cd, 10*time.Second)
	}
	f.cooldownUntil = f.now().Add(cd)
}

// DialContext is Dial honoring ctx cancellation on both primary and fallback dials.
func (f *FailoverDialer) DialContext(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	selected := func(name string, err error) {
		// Per-dial metadata survives a DialRemoteContext closure without wrapping
		// net.Conn (which would hide TLS binding and QUIC datagram methods).
		if dst, ok := ctx.Value(muxDialKey{}).(*atomic.Pointer[muxTransport]); ok {
			dst.Store(&muxTransport{kind: name, dialer: f, addr: addr, timeout: timeout})
		}
		if f.OnSelect != nil {
			f.OnSelect(name, err)
		}
	}
	callFallback := func() (net.Conn, error) {
		if f.FallbackDialContext != nil {
			return f.FallbackDialContext(ctx, addr, timeout)
		}
		return f.FallbackDial(addr, timeout)
	}
	hasPrimary := f.PrimaryDialContext != nil || f.PrimaryDial != nil
	hasFallback := f.FallbackDialContext != nil || f.FallbackDial != nil

	delay, epoch := f.primaryState()
	if delay <= 0 && hasPrimary {
		conn, err := f.dialPrimary(ctx, addr, f.primaryTimeout(timeout))
		if err == nil {
			f.recordPrimary(epoch, nil)
			selected(f.PrimaryName, nil)
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		f.recordPrimary(epoch, err)

		if !hasFallback {
			return nil, err
		}
		fbConn, fbErr := callFallback()
		if fbErr != nil {
			return nil, fmt.Errorf("hynext: %s failed (%v); %s failed (%w)", f.PrimaryName, err, f.FallbackName, fbErr)
		}
		selected(f.FallbackName, err)
		return fbConn, nil
	}

	if !hasFallback {
		return nil, fmt.Errorf("hynext: %s in cooldown and no fallback configured", f.PrimaryName)
	}
	fbConn, fbErr := callFallback()
	if fbErr != nil {
		return nil, fbErr
	}
	selected(f.FallbackName, nil)
	return fbConn, nil
}

// DialWithFailover tries primaryDial first and falls back to fallbackDial on error.
func DialWithFailover(
	addr string,
	timeout time.Duration,
	primaryName string,
	primaryDial func(addr string, timeout time.Duration) (net.Conn, error),
	fallbackName string,
	fallbackDial func(addr string, timeout time.Duration) (net.Conn, error),
	onSelect func(selected string, fallbackErr error),
) (net.Conn, error) {
	fd := &FailoverDialer{
		PrimaryName:    primaryName,
		PrimaryTimeout: timeout,
		PrimaryDial:    primaryDial,
		FallbackName:   fallbackName,
		FallbackDial:   fallbackDial,
		OnSelect:       onSelect,
	}
	return fd.Dial(addr, timeout)
}
