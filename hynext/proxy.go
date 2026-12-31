package hynext

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// defaultTCPMaxConns bounds concurrent unauthenticated TCP connections on ProxyServer.
	defaultTCPMaxConns     = 128
	defaultMaxTargets      = 512
	defaultMaxDials        = 256
	defaultQueueBytes      = 64 << 20
	defaultShutdownTimeout = 2 * time.Second
)

// ErrPrivateTarget is returned when BlockPrivateTargets rejects a private,
// loopback, link-local, or reserved destination IP.
var ErrPrivateTarget = errors.New("hynext: target resolves to private or reserved IP")

var (
	specialPrefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	specialPrefixZero       = netip.MustParsePrefix("0.0.0.0/8")
	specialPrefixIETFProto  = netip.MustParsePrefix("192.0.0.0/24")
	specialPrefixTestNet1   = netip.MustParsePrefix("192.0.2.0/24")
	specialPrefixBench      = netip.MustParsePrefix("198.18.0.0/15")
	specialPrefixTestNet2   = netip.MustParsePrefix("198.51.100.0/24")
	specialPrefixTestNet3   = netip.MustParsePrefix("203.0.113.0/24")
	specialPrefixReserved   = netip.MustParsePrefix("240.0.0.0/4")
	specialAddrBroadcast    = netip.MustParseAddr("255.255.255.255")
	specialPrefixNAT64WK    = netip.MustParsePrefix("64:ff9b::/96")
	specialPrefixNAT64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	specialPrefixV4Compat   = netip.MustParsePrefix("::/96")
	specialPrefixSIIT       = netip.MustParsePrefix("::ffff:0:0:0/96")
	specialPrefixSiteLocal  = netip.MustParsePrefix("fec0::/10")
	specialPrefix6to4       = netip.MustParsePrefix("2002::/16")
	specialPrefixTeredo     = netip.MustParsePrefix("2001::/32")
	specialPrefixDiscard6   = netip.MustParsePrefix("100::/64")
	specialPrefixDoc6       = netip.MustParsePrefix("2001:db8::/32")
)

func isPrivateOrSpecialIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsUnspecified() {
		return true
	}
	if addr.Is4() {
		return addr == specialAddrBroadcast ||
			specialPrefixZero.Contains(addr) ||
			specialPrefixCGNAT.Contains(addr) ||
			specialPrefixIETFProto.Contains(addr) ||
			specialPrefixTestNet1.Contains(addr) ||
			specialPrefixBench.Contains(addr) ||
			specialPrefixTestNet2.Contains(addr) ||
			specialPrefixTestNet3.Contains(addr) ||
			specialPrefixReserved.Contains(addr)
	}
	return specialPrefixNAT64WK.Contains(addr) ||
		specialPrefixNAT64Local.Contains(addr) ||
		specialPrefixV4Compat.Contains(addr) ||
		specialPrefixSIIT.Contains(addr) ||
		specialPrefixSiteLocal.Contains(addr) ||
		specialPrefix6to4.Contains(addr) ||
		specialPrefixTeredo.Contains(addr) ||
		specialPrefixDiscard6.Contains(addr) ||
		specialPrefixDoc6.Contains(addr)
}

// resolvePublicTarget resolves target once and returns a pinned IP:port literal
// only if EVERY returned address is globally routable (prevents DNS rebinding TOCTOU).
func resolvePublicTarget(ctx context.Context, target string) (string, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return "", ErrInvalidTarget
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", ErrInvalidTarget
	}
	if ap, err := netip.ParseAddr(host); err == nil {
		if isPrivateOrSpecialIP(ap) {
			return "", ErrPrivateTarget
		}
		return net.JoinHostPort(ap.Unmap().String(), strconv.Itoa(port)), nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", ErrInvalidTarget
	}
	var chosen netip.Addr
	for _, candidate := range ips {
		addr, ok := netip.AddrFromSlice(candidate.IP)
		if !ok || candidate.Zone != "" || isPrivateOrSpecialIP(addr) {
			return "", ErrPrivateTarget
		}
		addr = addr.Unmap()
		if !chosen.IsValid() || (chosen.Is6() && addr.Is4()) {
			chosen = addr
		}
	}
	return net.JoinHostPort(chosen.String(), strconv.Itoa(port)), nil
}

func validateTarget(target string) error {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return ErrInvalidTarget
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return ErrInvalidTarget
	}
	return nil
}

// ProxyServerConfig configures the HyNext v0.2 AES-256-GCM proxy server.
type ProxyServerConfig struct {
	PSK              []byte
	Users            *UserStore
	Profile          *MimicProfile
	HopProfiles      []*MimicProfile
	HopDuration      time.Duration
	HopBytes            uint64
	BurstSmear          bool
	BlockPrivateTargets bool
	MaxClockSkew        time.Duration
	HandshakeTimeout time.Duration
	IOTimeout        time.Duration
	DialTimeout      time.Duration
	ShutdownTimeout  time.Duration
	MaxTargets       int
	MaxPendingDials  int
	MaxQueueBytes    int64
	ReplayCache      *ReplayCache
	DecoyHandler     func(conn net.Conn)
	Dial             func(network, address string, timeout time.Duration) (net.Conn, error)
	// DialContext takes precedence over Dial and must honor context cancellation.
	DialContext func(context.Context, string, string) (net.Conn, error)
	Now         func() time.Time
}

// ProxyServer authenticates via Zero-Signature Handshake (with decoy fallback),
// upgrades to AES-256-GCM mimic framing, and proxies real TCP streams.
type ProxyServer struct {
	cfg          ProxyServerConfig
	cache        *ReplayCache
	targets      chan struct{}
	dials        chan struct{}
	ingress      chan struct{}
	queue        queueBudget
	stats        proxyStats
	probeCountFn atomic.Pointer[func() uint64]
}

// SetQUICProbeCounter attaches a callback returning dropped malformed UDP probes.
func (s *ProxyServer) SetQUICProbeCounter(fn func() uint64) {
	if fn == nil {
		s.probeCountFn.Store(nil)
		return
	}
	s.probeCountFn.Store(&fn)
}

// Stats returns a race-free snapshot of runtime connection and stream counters.
func (s *ProxyServer) Stats() StatsSnapshot {
	var dropped uint64
	if p := s.probeCountFn.Load(); p != nil && *p != nil {
		dropped = (*p)()
	}
	return s.stats.snapshot(dropped)
}

// NewProxyServer constructs a HyNext v0.2 proxy server.
func NewProxyServer(cfg ProxyServerConfig) (*ProxyServer, error) {
	if len(cfg.PSK) == 0 && (cfg.Users == nil || cfg.Users.Count() == 0) {
		return nil, errors.New("hynext: empty server PSK")
	}
	if cfg.Profile == nil {
		cfg.Profile = DefaultMimicProfile()
	} else if err := cfg.Profile.Validate(); err != nil {
		return nil, err
	}
	if len(cfg.HopProfiles) > 0 {
		for _, hp := range cfg.HopProfiles {
			if hp == nil {
				return nil, errors.New("hynext: hop profile must not be nil")
			}
			if err := hp.Validate(); err != nil {
				return nil, err
			}
		}
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 3 * time.Second
	}
	if cfg.IOTimeout <= 0 {
		cfg.IOTimeout = 10 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	if cfg.DecoyHandler == nil {
		cfg.DecoyHandler = defaultDecoyHandler
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = defaultShutdownTimeout
	}
	if cfg.MaxTargets <= 0 {
		cfg.MaxTargets = defaultMaxTargets
	}
	if cfg.MaxPendingDials <= 0 {
		cfg.MaxPendingDials = defaultMaxDials
	}
	if cfg.MaxQueueBytes <= 0 {
		cfg.MaxQueueBytes = defaultQueueBytes
	}
	cache, err := serverReplayCache(cfg.ReplayCache, cfg.MaxClockSkew)
	if err != nil {
		return nil, err
	}
	return &ProxyServer{
		cfg: cfg, cache: cache,
		targets: make(chan struct{}, cfg.MaxTargets),
		dials:   make(chan struct{}, cfg.MaxPendingDials),
		ingress: make(chan struct{}, defaultMaxTargets),
		queue:   queueBudget{limit: cfg.MaxQueueBytes},
	}, nil
}

func tryReserve(slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *ProxyServer) reserveTarget() bool { return tryReserve(s.targets) }
func (s *ProxyServer) releaseTarget()      { <-s.targets }

// ActiveTargets returns the number of currently occupied server target slots.
func (s *ProxyServer) ActiveTargets() int { return len(s.targets) }

func (s *ProxyServer) dialTarget(parent context.Context, target string) (net.Conn, error) {
	if !tryReserve(s.dials) {
		return nil, errors.New("hynext: pending dial limit reached")
	}
	defer func() { <-s.dials }()
	ctx, cancel := context.WithTimeout(parent, s.cfg.DialTimeout)
	defer cancel()
	if s.cfg.BlockPrivateTargets {
		pinned, err := resolvePublicTarget(ctx, target)
		if err != nil {
			return nil, err
		}
		target = pinned
	}
	if s.cfg.DialContext != nil {
		return s.cfg.DialContext(ctx, "tcp", target)
	}
	if s.cfg.Dial != nil {
		return s.cfg.Dial("tcp", target, s.cfg.DialTimeout)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", target)
}

// A custom dialer or handler might not honor cancellation. Never wait forever.
func (s *ProxyServer) waitShutdown(wg *sync.WaitGroup, cause error) error {
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
		return cause
	case <-time.After(s.cfg.ShutdownTimeout):
		return fmt.Errorf("hynext: handlers still active after %s: %w", s.cfg.ShutdownTimeout, context.DeadlineExceeded)
	}
}

// Serve accepts incoming connections until ln is closed.
// Uses a local WaitGroup so concurrent Serve and ServeQUIC shutdowns never race.
func (s *ProxyServer) Serve(ln net.Listener) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var activeConns atomic.Int64
	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			cancel()
			return s.waitShutdown(&wg, err)
		}
		if activeConns.Add(1) > defaultTCPMaxConns || !tryReserve(s.ingress) {
			activeConns.Add(-1)
			_ = conn.Close()
			continue
		}
		s.stats.tcpConns.Add(1)
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer activeConns.Add(-1)
			defer func() { <-s.ingress }()
			s.handleConnWithDecoy(ctx, c, s.cfg.DecoyHandler)
		}(conn)
	}
}

// HandleConn processes a single TCP/TLS proxy client connection.
func (s *ProxyServer) HandleConn(conn net.Conn) {
	if !tryReserve(s.ingress) {
		_ = conn.Close()
		return
	}
	defer func() { <-s.ingress }()
	s.handleConnWithDecoy(context.Background(), conn, s.cfg.DecoyHandler)
}

func (s *ProxyServer) handleConnWithDecoy(ctx context.Context, conn net.Conn, fallbackDecoy func(net.Conn)) {
	defer conn.Close()
	s.stats.acceptedConns.Add(1)
	s.stats.activeConns.Add(1)
	defer s.stats.activeConns.Add(-1)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var ok bool
	var nextConn net.Conn
	var keys *SessionKeys
	if s.cfg.Users != nil && s.cfg.Users.Count() > 0 {
		ok, nextConn, keys, _, _ = ServerHandshakeMulti(
			conn,
			s.cfg.Users,
			s.cache,
			s.cfg.MaxClockSkew,
			s.cfg.HandshakeTimeout,
			s.cfg.Now,
		)
	} else {
		ok, nextConn, keys, _ = ServerHandshakeSession(
			conn,
			s.cfg.PSK,
			s.cache,
			s.cfg.MaxClockSkew,
			s.cfg.HandshakeTimeout,
			s.cfg.Now,
		)
	}
	if ctx.Err() != nil {
		return
	}
	if !ok {
		s.stats.authDecoy.Add(1)
		if fallbackDecoy != nil {
			fallbackDecoy(nextConn)
		} else {
			s.cfg.DecoyHandler(nextConn)
		}
		if nextConn != nil && nextConn != conn {
			_ = nextConn.Close()
		}
		return
	}
	if nextConn != nil && nextConn != conn {
		defer nextConn.Close()
	}
	s.stats.authOK.Add(1)

	ac, err := NewAEADFrameConn(nextConn, s.cfg.Profile, keys, true, s.cfg.IOTimeout)
	if err != nil {
		return
	}
	attachHopper(ac, s.cfg.HopProfiles, s.cfg.HopDuration, s.cfg.HopBytes)
	ft, payload, _, err := ac.readFrameWithTimeout(s.cfg.HandshakeTimeout)
	if err != nil {
		return
	}
	// Optional encrypted version/capability negotiation (v1.2+ clients).
	// Legacy v1.1 clients skip Hello and send StreamOpen/Connect directly.
	var negCaps uint32
	if ft == FrameTypeHello {
		ver, caps, herr := DecodeHello(payload)
		if herr != nil {
			return
		}
		if ver > ProtocolVersion {
			ver = ProtocolVersion
		}
		negCaps = caps & DefaultCaps
		if err := ac.WriteControlFrame(FrameTypeHello, EncodeHello(ver, negCaps)); err != nil {
			return
		}
		if negCaps&CapTLSBind != 0 {
			if err := applyMandatoryTLSBinding(ac, nextConn); err != nil {
				return
			}
		}
		ft, payload, _, err = ac.ReadFrame()
		if err != nil {
			return
		}
	}
	if ft == FrameTypeStreamOpen {
		s.serveMuxSessionWithCaps(ctx, ac, payload, negCaps)
		return
	}
	if ft != FrameTypeConnect {
		return
	}
	ac.SetAdaptive(true)
	target := string(payload)
	if target == udpAssocTarget {
		if !s.reserveTarget() {
			_ = ac.WriteClose()
			return
		}
		defer s.releaseTarget()
		if err := ac.WriteControlFrame(FrameTypeConnectOK, nil); err != nil {
			return
		}
		pipeA, pipeB := net.Pipe()
		defer pipeA.Close()
		defer pipeB.Close()
		var udpWG sync.WaitGroup
		udpWG.Add(1)
		go func() {
			defer udpWG.Done()
			s.serveUDPAssoc(ctx, pipeB, s.cfg.IOTimeout)
		}()
		relayBidirectional(pipeA, ac, s.cfg.IOTimeout)
		_ = pipeA.Close()
		_ = pipeB.Close()
		udpWG.Wait()
		return
	}
	if err := validateTarget(target); err != nil {
		_ = ac.WriteClose()
		return
	}

	if !s.reserveTarget() {
		_ = ac.WriteClose()
		return
	}
	defer s.releaseTarget()
	upstream, err := s.dialTarget(ctx, target)
	if err != nil {
		_ = ac.WriteClose()
		return
	}
	defer upstream.Close()
	stopUpstream := context.AfterFunc(ctx, func() { _ = upstream.Close() })
	defer stopUpstream()

	if err := ac.WriteControlFrame(FrameTypeConnectOK, nil); err != nil {
		return
	}
	relayBidirectional(upstream, ac, s.cfg.IOTimeout)
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// relayBidirectional pumps real TCP data between plain TCP conn and AEADFrameConn.
// Activity in either direction keeps the stream alive during long unidirectional transfers.
func relayBidirectional(tcpConn net.Conn, ac *AEADFrameConn, ioTimeout time.Duration) {
	var wg sync.WaitGroup
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	wg.Add(2)

	// TCP -> AEADFrameConn
	go func() {
		defer wg.Done()
		buf := make([]byte, AdaptiveBulkMaxPayload)
		for {
			_ = tcpConn.SetReadDeadline(time.Now().Add(ioTimeout))
			n, err := tcpConn.Read(buf)
			if n > 0 {
				lastActivity.Store(time.Now().UnixNano())
				if _, werr := ac.WriteData(buf[:n]); werr != nil {
					_ = ac.Close()
					abortConn(tcpConn)
					return
				}
			}
			if err != nil {
				if isTimeoutErr(err) && time.Since(time.Unix(0, lastActivity.Load())) < ioTimeout {
					continue
				}
				if !errors.Is(err, io.EOF) || ac.WriteClose() != nil {
					_ = ac.Close()
					abortConn(tcpConn)
				}
				return
			}
		}
	}()

	// AEADFrameConn -> TCP
	go func() {
		defer wg.Done()
		for {
			ft, payload, _, err := ac.readActiveFrame()
			if err != nil {
				abortConn(tcpConn)
				_ = ac.Close()
				return
			}
			switch ft {
			case FrameTypeData:
				if len(payload) > 0 {
					lastActivity.Store(time.Now().UnixNano())
					_ = tcpConn.SetWriteDeadline(time.Now().Add(ioTimeout))
					if n, werr := tcpConn.Write(payload); werr != nil || n != len(payload) {
						abortConn(tcpConn)
						_ = ac.Close()
						return
					}
					lastActivity.Store(time.Now().UnixNano())
				}
			case FrameTypePad:
				// Once the local sender finishes there is no TCP read deadline
				// left to expire an idle connection receiving only padding.
				if time.Since(time.Unix(0, lastActivity.Load())) >= ioTimeout {
					abortConn(tcpConn)
					_ = ac.Close()
					return
				}
				continue
			case FrameTypeRekey:
				continue
			case FrameTypeClose:
				if tc, ok := tcpConn.(interface{ CloseWrite() error }); ok {
					if err := tc.CloseWrite(); err != nil {
						abortConn(tcpConn)
						_ = ac.Close()
					}
				} else {
					_ = tcpConn.Close()
				}
				return
			default:
				abortConn(tcpConn)
				_ = ac.Close()
				return
			}
		}
	}()

	wg.Wait()
}

// SOCKS5ClientConfig configures the local SOCKS5 listener forwarding via HyNext.
type SOCKS5ClientConfig struct {
	ServerAddr       string
	PSK              []byte
	Profile          *MimicProfile
	HopProfiles      []*MimicProfile
	HopDuration      time.Duration
	HopBytes         uint64
	BurstSmear       bool
	SendHello        bool
	HandshakeTimeout time.Duration
	IOTimeout        time.Duration
	// Mux multiplexes multiple SOCKS5 streams over persistent tunnel(s).
	Mux bool
	// PoolSize sets the number of parallel mux tunnels (round-robin). Defaults to 1.
	PoolSize int
	// ProbeEchoAddr enables degradation failover with a caller-provided TCP
	// echo target, reached through the proxy. Empty keeps Wave A behavior.
	ProbeEchoAddr string
	// DialRemote optionally overrides dialing ServerAddr (e.g. to wrap in TLS 1.3).
	DialRemote func(addr string, timeout time.Duration) (net.Conn, error)
	// DialRemoteContext takes precedence and is canceled by Close.
	// Forward ctx to FailoverDialer.DialContext with primary "quic" and
	// fallback "tcp" to enable background QUIC recovery in the mux pool.
	DialRemoteContext func(context.Context, string) (net.Conn, error)
	Now               func() time.Time
}

// SOCKS5Client listens locally as a SOCKS5 server and tunnels CONNECT requests
// over an encrypted HyNext AES-256-GCM connection.
type SOCKS5Client struct {
	cfg         SOCKS5ClientConfig
	ctx         context.Context
	cancel      context.CancelFunc
	handlers    chan struct{}
	queue       queueBudget
	closed      atomic.Bool
	muxMu       sync.Mutex
	muxPool     []*MuxClientSession
	retired     map[*MuxClientSession]struct{}
	retryAfter  time.Time
	slotDialing []bool
	slotCond    *sync.Cond
	poolGen     uint64
	supervisor  TransportSupervisor
	poolNext    atomic.Uint64
	probeTimer  *time.Timer // protected by muxMu, as are probeCancel and probeDone
	probeCancel context.CancelFunc
	probeDone   chan struct{}
}

// NewSOCKS5Client constructs a local SOCKS5 client.
func NewSOCKS5Client(cfg SOCKS5ClientConfig) (*SOCKS5Client, error) {
	if cfg.ProbeEchoAddr != "" && validateTarget(cfg.ProbeEchoAddr) != nil {
		return nil, errors.New("hynext: invalid probe echo host:port")
	}
	if cfg.ServerAddr == "" {
		return nil, errors.New("hynext: empty server address")
	}
	if len(cfg.PSK) == 0 {
		return nil, errors.New("hynext: empty client PSK")
	}
	if cfg.Profile == nil {
		cfg.Profile = DefaultMimicProfile()
	} else if err := cfg.Profile.Validate(); err != nil {
		return nil, err
	}
	if len(cfg.HopProfiles) > 0 {
		for _, hp := range cfg.HopProfiles {
			if hp == nil {
				return nil, errors.New("hynext: hop profile must not be nil")
			}
			if err := hp.Validate(); err != nil {
				return nil, err
			}
		}
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 3 * time.Second
	}
	if cfg.IOTimeout <= 0 {
		cfg.IOTimeout = 10 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &SOCKS5Client{
		cfg: cfg, ctx: ctx, cancel: cancel,
		handlers: make(chan struct{}, defaultMaxTargets),
		queue:    queueBudget{limit: defaultQueueBytes},
		retired:  make(map[*MuxClientSession]struct{}),
	}, nil
}

func (c *SOCKS5Client) dialRemote() (net.Conn, error) {
	return c.dialRemoteContext(c.ctx)
}

func (c *SOCKS5Client) dialRemoteContext(parent context.Context) (net.Conn, error) {
	if parent == nil {
		parent = c.ctx
	}
	ctx, cancel := context.WithTimeout(parent, c.cfg.HandshakeTimeout)
	defer cancel()
	stopOwner := context.AfterFunc(c.ctx, cancel)
	defer stopOwner()
	if c.cfg.DialRemoteContext != nil {
		return c.cfg.DialRemoteContext(ctx, c.cfg.ServerAddr)
	}
	if c.cfg.DialRemote != nil {
		return c.cfg.DialRemote(c.cfg.ServerAddr, c.cfg.HandshakeTimeout)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", c.cfg.ServerAddr)
}

func negotiateClientHello(ac *AEADFrameConn, remote net.Conn, hsTimeout time.Duration) (uint16, uint32, error) {
	if err := ac.WriteControlFrame(FrameTypeHello, EncodeHello(ProtocolVersion, DefaultCaps)); err != nil {
		return 0, 0, err
	}
	ft, payload, _, err := ac.readFrameWithTimeout(hsTimeout)
	if err != nil || ft != FrameTypeHello {
		return 0, 0, ErrHandshakeFailed
	}
	v, caps, herr := DecodeHello(payload)
	if herr != nil {
		return 0, 0, herr
	}
	if caps&CapTLSBind != 0 {
		if err := applyMandatoryTLSBinding(ac, remote); err != nil {
			return 0, 0, err
		}
	}
	return v, caps, nil
}

// Serve accepts local SOCKS5 connections until ln is closed.
func (c *SOCKS5Client) Serve(ln net.Listener) error {
	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			wg.Wait()
			return err
		}
		if c.closed.Load() || !tryReserve(c.handlers) {
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func(lc net.Conn) {
			defer wg.Done()
			defer func() { <-c.handlers }()
			c.HandleConn(lc)
		}(conn)
	}
}

// HandleConn handles a single local SOCKS5 connection (RFC 1928 NO AUTH + CONNECT).
func (c *SOCKS5Client) HandleConn(local net.Conn) {
	defer local.Close()
	stopLocal := context.AfterFunc(c.ctx, func() { abortConn(local) })
	defer stopLocal()
	_ = local.SetDeadline(time.Now().Add(c.cfg.HandshakeTimeout))

	cmd, target, err := socks5Accept(local)
	if err != nil {
		log.Printf("hynext-client: socks5Accept failed: %v", err)
		return
	}
	// Extend local deadline so QUIC probe + TCP failover can finish before replying.
	_ = local.SetDeadline(time.Now().Add(2*c.cfg.HandshakeTimeout + c.cfg.IOTimeout))
	if cmd == 0x03 {
		c.handleUDPAssociate(local, target)
		return
	}

	if c.cfg.Mux {
		for range 2 {
			sess, dialErr := c.getOrCreateMux()
			if dialErr != nil {
				err = dialErr
				break
			}
			var replied bool
			replied, err = sess.relay(local, target, c.cfg.IOTimeout, func() error {
				_ = local.SetWriteDeadline(time.Now().Add(c.cfg.IOTimeout))
				_, werr := local.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				return werr
			})
			if replied {
				// Never inject a second SOCKS reply into application data.
				return
			}
			if !errors.Is(err, ErrMuxClosed) {
				break
			}
		}
		log.Printf("hynext-client: mux connect failed: %v", err)
		_, _ = local.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	remote, err := c.dialRemote()
	if err != nil {
		log.Printf("hynext-client: dial %s for %s failed: %v", c.cfg.ServerAddr, target, err)
		_, _ = local.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	stopRemote := context.AfterFunc(c.ctx, func() { _ = remote.Close() })
	defer stopRemote()

	keys, err := ClientHandshakeSession(remote, c.cfg.PSK, c.cfg.HandshakeTimeout, c.cfg.Now)
	if err != nil {
		log.Printf("hynext-client: handshake %s for %s failed: %v", c.cfg.ServerAddr, target, err)
		_, _ = local.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	ac, err := NewAEADFrameConn(remote, c.cfg.Profile, keys, false, c.cfg.IOTimeout)
	if err != nil {
		log.Printf("hynext-client: aead init for %s failed: %v", target, err)
		_, _ = local.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	attachHopper(ac, c.cfg.HopProfiles, c.cfg.HopDuration, c.cfg.HopBytes)
	ac.SetAdaptive(true)
	if c.cfg.SendHello {
		if _, _, herr := negotiateClientHello(ac, remote, c.cfg.HandshakeTimeout); herr != nil {
			log.Printf("hynext-client: hello %s for %s failed: %v", c.cfg.ServerAddr, target, herr)
			_, _ = local.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
	}
	if err := ac.WriteControlFrame(FrameTypeConnect, []byte(target)); err != nil {
		log.Printf("hynext-client: send CONNECT %s failed: %v", target, err)
		_, _ = local.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	ft, _, _, err := ac.readFrameWithTimeout(c.cfg.HandshakeTimeout)
	if err != nil || ft != FrameTypeConnectOK {
		log.Printf("hynext-client: CONNECT %s rejected/failed: ft=0x%02x err=%v", target, ft, err)
		_, _ = local.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	// Reply SOCKS5 success (0.0.0.0:0).
	_ = local.SetWriteDeadline(time.Now().Add(c.cfg.IOTimeout))
	if _, err := local.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = ac.WriteClose()
		return
	}
	relayBidirectional(local, ac, c.cfg.IOTimeout)
}

func (c *SOCKS5Client) handleUDPAssociate(local net.Conn, requestedAddr string) {
	bindIP := "127.0.0.1"
	if ta, ok := local.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil && !ta.IP.IsUnspecified() {
		bindIP = ta.IP.String()
	}
	localUDP, err := net.ListenPacket("udp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		_, _ = local.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer localUDP.Close()

	udpAddr, ok := localUDP.LocalAddr().(*net.UDPAddr)
	if !ok {
		_, _ = local.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var allowedIP net.IP
	if host, _, err := net.SplitHostPort(requestedAddr); err == nil {
		allowedIP = net.ParseIP(host)
	}
	if allowedIP == nil || allowedIP.IsUnspecified() {
		if ta, ok := local.RemoteAddr().(*net.TCPAddr); ok {
			allowedIP = ta.IP
		}
	}

	reply := buildSOCKS5BindReply(udpAddr)

	var pipeA, pipeB net.Conn
	var clientWG sync.WaitGroup
	var started atomic.Bool

	// onReady runs ONLY once the remote server accepts the udp-assoc stream,
	// so we never send a false SOCKS5 success before the server is ready.
	onReady := func() error {
		_ = local.SetDeadline(time.Time{})
		_ = local.SetWriteDeadline(time.Now().Add(c.cfg.IOTimeout))
		if _, err := local.Write(reply); err != nil {
			return err
		}
		started.Store(true)
		clientWG.Add(1)
		go func() {
			defer clientWG.Done()
			runClientUDPAssoc(c.ctx, local, localUDP, pipeB, allowedIP, c.cfg.IOTimeout)
		}()
		return nil
	}

	var relayErr error
	if c.cfg.Mux {
		for range 2 {
			sess, dialErr := c.getOrCreateMux()
			if dialErr != nil {
				relayErr = dialErr
				break
			}
			pipeA, pipeB = net.Pipe()
			var replied bool
			replied, relayErr = sess.relayWithDG(pipeA, udpAssocTarget, c.cfg.IOTimeout, func(streamID uint32, dg *datagramMux, dgRing *udpRingQueue, touch func()) error {
				_ = local.SetDeadline(time.Time{})
				_ = local.SetWriteDeadline(time.Now().Add(c.cfg.IOTimeout))
				if _, err := local.Write(reply); err != nil {
					return err
				}
				started.Store(true)
				clientWG.Add(1)
				go func() {
					defer clientWG.Done()
					runClientUDPAssocWithDG(c.ctx, local, localUDP, pipeB, allowedIP, c.cfg.IOTimeout, dg, streamID, dgRing, touch)
				}()
				return nil
			})
			_ = pipeA.Close()
			_ = pipeB.Close()
			if replied {
				break
			}
			if !errors.Is(relayErr, ErrMuxClosed) {
				break
			}
		}
	} else {
		remote, dialErr := c.dialRemote()
		if dialErr != nil {
			relayErr = dialErr
		} else {
			defer remote.Close()
			stopRemote := context.AfterFunc(c.ctx, func() { _ = remote.Close() })
			defer stopRemote()
			keys, hsErr := ClientHandshakeSession(remote, c.cfg.PSK, c.cfg.HandshakeTimeout, c.cfg.Now)
			if hsErr != nil {
				relayErr = hsErr
			} else {
				ac, aeadErr := NewAEADFrameConn(remote, c.cfg.Profile, keys, false, c.cfg.IOTimeout)
				if aeadErr != nil {
					relayErr = aeadErr
				} else {
					attachHopper(ac, c.cfg.HopProfiles, c.cfg.HopDuration, c.cfg.HopBytes)
					ac.SetAdaptive(true)
					if c.cfg.SendHello {
						if _, _, herr := negotiateClientHello(ac, remote, c.cfg.HandshakeTimeout); herr != nil {
							relayErr = herr
						}
					}
					if relayErr != nil {
					} else if werr := ac.WriteControlFrame(FrameTypeConnect, []byte(udpAssocTarget)); werr != nil {
						relayErr = werr
					} else if ft, _, _, rerr := ac.readFrameWithTimeout(c.cfg.HandshakeTimeout); rerr != nil || ft != FrameTypeConnectOK {
						relayErr = errors.New("hynext: UDP ASSOCIATE rejected")
					} else {
						pipeA, pipeB = net.Pipe()
						if err := onReady(); err != nil {
							relayErr = err
							_ = ac.WriteClose()
						} else {
							relayBidirectional(pipeA, ac, c.cfg.IOTimeout)
						}
						_ = pipeA.Close()
						_ = pipeB.Close()
					}
				}
			}
		}
	}

	if !started.Load() {
		_, _ = local.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		if relayErr != nil {
			log.Printf("hynext-client: udp associate failed: %v", relayErr)
		}
		return
	}
	clientWG.Wait()
	if relayErr != nil {
		log.Printf("hynext-client: udp associate ended: %v", relayErr)
	}
}

func socks5Accept(conn net.Conn) (byte, string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, "", err
	}
	if hdr[0] != 0x05 {
		return 0, "", errors.New("hynext: unsupported SOCKS version")
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return 0, "", err
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return 0, "", errors.New("hynext: SOCKS5 NO AUTH not offered")
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return 0, "", err
	}

	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return 0, "", err
	}
	cmd := req[1]
	if req[0] != 0x05 || (cmd != 0x01 && cmd != 0x03) {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		// Drain the unread address bytes briefly so Windows TCP does not send RST
		// and discard our SOCKS5 error reply before the client reads it.
		var drain [64]byte
		_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, _ = conn.Read(drain[:])
		return 0, "", fmt.Errorf("hynext: unsupported SOCKS5 cmd 0x%02x", cmd)
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return 0, "", err
		}
		host = net.IP(ip[:]).String()
	case 0x03: // Domain
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return 0, "", err
		}
		domain := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(conn, domain); err != nil {
			return 0, "", err
		}
		host = string(domain)
	case 0x04: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return 0, "", err
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return 0, "", fmt.Errorf("hynext: unsupported SOCKS5 atyp 0x%02x", req[3])
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return 0, "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if cmd == 0x01 {
		if err := validateTarget(target); err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return 0, "", err
		}
	}
	return cmd, target, nil
}
