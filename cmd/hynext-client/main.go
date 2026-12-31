package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/siml1ght/Hy2-Next/hynext"
)

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:1088", "Local SOCKS5 TCP address to listen on")
	uriFlag := flag.String("uri", "", "Optional hynext:// share URI (overrides matching CLI flags)")
	serverAddr := flag.String("server", "", "Remote hynext-server address (host:port)")
	transport := flag.String("transport", "auto", "Transport mode: auto (QUIC -> TCP failover), quic, tcp, or http")
	httpURL := flag.String("http-url", "", "Base URL for HTTP asset transport (e.g. https://assets.example.com)")
	httpPrefix := flag.String("http-prefix", "/assets/chunk-", "URL path prefix for HTTP asset transport")
	httpTokenFlag := flag.String("http-token", "", "Shared auth cookie token for HTTP asset transport (or HYNEXT_HTTP_TOKEN env var)")
	httpStream := flag.Bool("http-stream", true, "Use persistent framed GET ?m=1 streaming for HTTP asset transport")
	httpWindow := flag.Int("http-window", 4, "Sliding upload window for HTTP asset transport (0..16)")
	quicObfs := flag.Bool("quic-obfs", true, "Obfuscate UDP/QUIC packets with AES-256-CTR")
	quicObfsPSKFlag := flag.String("quic-obfs-psk", "", "Optional shared PSK for QUIC UDP obfs (defaults to PSK)")
	quicObfsMode := flag.String("quic-obfs-mode", "raw", "UDP obfs framing mode: raw, stun, or dtls (must match server)")
	quicObfsV2 := flag.Bool("quic-obfs-v2", false, "Use legacy unauthenticated v2 UDP obfs framing for older servers")
	quicBurstShaping := flag.Bool("quic-burst-shaping", false, "Enable RegulaTor-inspired micro-burst pacing on UDP/QUIC obfuscated writes")
	maxRateMbps := flag.Uint64("max-rate-mbps", 0, "AdaptiveHumanCC safety ceiling in Mbps (0 = adaptive, 2000 Mbps runaway guard)")
	pskFlag := flag.String("psk", "", "Pre-shared key (or set HYNEXT_PSK env var)")
	mimicPath := flag.String("mimic", "", "Optional path to .mimic JSON profile")
	mimicHop := flag.String("mimic-hop", "", "Optional comma-separated .mimic JSON profiles for live ProfileHopper rotation")
	hopDuration := flag.Duration("hop-duration", hynext.DefaultHopDuration, "Time interval before rotating mimic profile")
	hopBytes := flag.Uint64("hop-bytes", hynext.DefaultHopBytes, "Bytes sent before rotating mimic profile")
	burstSmear := flag.Bool("burst-smear", true, "Split and jitter first 3 KB of each Mux stream against TLS-in-TLS classifiers")
	sendHello := flag.Bool("hello", true, "Send encrypted FrameTypeHello capability negotiation (set false for legacy v1.1 servers)")
	udpPortRange := flag.String("udp-port-range", "", "Optional UDP port range for QUIC port hopping (e.g. 19400-19499)")
	useTLS := flag.Bool("tls", true, "Wrap TCP transport in TLS 1.3 (recommended against DPI)")
	useMux := flag.Bool("mux", true, "Multiplex SOCKS5 streams over persistent tunnel(s)")
	poolSize := flag.Int("pool", 2, "Number of parallel mux tunnels (EWMA throughput preference, round-robin on ties, 1..8)")
	probeEcho := flag.String("probe-echo", "", "Enable degradation failover in auto mux mode; own TCP echo target host:port reached through the proxy (32 KiB per probe)")
	tlsSNI := flag.String("tls-sni", "example.com", "TLS ServerName (SNI) to send in ClientHello")
	tlsFP := flag.String("tls-fp", "auto", "TLS ClientHello fingerprint: auto (OS-matched), chrome, firefox, or go")
	tlsDesync := flag.Bool("tls-desync", true, "Split initial TLS ClientHello across TCP writes against DPI")
	tlsInsecure := flag.Bool("tls-insecure", false, "Skip TLS certificate verification (self-signed testing only)")
	hsTimeout := flag.Duration("handshake-timeout", 5*time.Second, "Handshake timeout")
	ioTimeout := flag.Duration("io-timeout", 10*time.Minute, "Read/write IO timeout")
	flag.Parse()

	if *uriFlag != "" {
		prof, err := hynext.ParseShareURI(*uriFlag)
		if err != nil {
			log.Fatalf("hynext-client: %v", err)
		}
		*serverAddr = prof.ServerAddr
		*pskFlag = prof.PSK
		*tlsSNI = prof.SNI
		*tlsFP = prof.Fingerprint
		*transport = prof.Transport
		*udpPortRange = prof.UDPPortRange
		*poolSize = prof.PoolSize
		*tlsInsecure = prof.Insecure
		*quicObfs = prof.QUICObfs
		if prof.QUICObfsPSK != "" {
			*quicObfsPSKFlag = prof.QUICObfsPSK
		}
		if prof.QUICObfsMode != "" {
			*quicObfsMode = prof.QUICObfsMode
		}
		*quicObfsV2 = prof.QUICObfsV2
		if prof.MaxRateMbps > 0 {
			*maxRateMbps = uint64(prof.MaxRateMbps)
		}
		*burstSmear = prof.BurstSmear
		*sendHello = prof.SendHello
		*useMux = prof.Mux
		*tlsDesync = prof.TLSDesync
		*mimicHop = resolveClientMimicHop(*mimicHop, prof)
		if prof.HTTPURL != "" {
			*httpURL = prof.HTTPURL
		}
		if prof.HTTPPrefix != "" {
			*httpPrefix = prof.HTTPPrefix
		}
		if prof.HTTPToken != "" {
			*httpTokenFlag = prof.HTTPToken
		}
		*httpStream = prof.HTTPStream
		*httpWindow = prof.HTTPWindow
	}

	mode := strings.ToLower(strings.TrimSpace(*quicObfsMode))
	if mode == "" {
		mode = string(hynext.ObfsModeRaw)
	}
	if mode != string(hynext.ObfsModeRaw) && mode != string(hynext.ObfsModeSTUN) && mode != string(hynext.ObfsModeDTLS) {
		log.Fatalf("hynext-client: unsupported -quic-obfs-mode %q (use raw, stun, or dtls)", *quicObfsMode)
	}
	if err := hynext.SetDefaultObfsMode(hynext.ObfsMode(mode)); err != nil {
		log.Fatalf("hynext-client: %v", err)
	}
	hynext.SetDefaultObfsBurstShaping(*quicBurstShaping)
	if *maxRateMbps > ^uint64(0)/125_000 {
		log.Fatalf("hynext-client: -max-rate-mbps %d overflows uint64 bytes/s", *maxRateMbps)
	}
	hynext.SetDefaultMaxRateMbps(*maxRateMbps)
	hynext.SetDefaultQUICMaxIdleTimeout(*ioTimeout)

	if *serverAddr == "" && strings.ToLower(strings.TrimSpace(*transport)) != "http" {
		log.Fatal("hynext-client: -server host:port is required")
	}
	psk := *pskFlag
	if psk == "" {
		psk = os.Getenv("HYNEXT_PSK")
	}
	if psk == "" {
		log.Fatal("hynext-client: PSK is required (-psk or HYNEXT_PSK)")
	}
	if len(psk) < 16 {
		log.Printf("hynext-client: WARNING: PSK is shorter than 16 bytes (%d B); use at least 32 random bytes", len(psk))
	}

	var profile *hynext.MimicProfile
	if *mimicPath != "" {
		p, err := hynext.LoadMimicProfile(*mimicPath)
		if err != nil {
			log.Fatalf("hynext-client: load mimic profile: %v", err)
		}
		profile = p
	} else {
		profile = hynext.DefaultMimicProfile()
	}

	var desync hynext.PacketDesync
	if *tlsDesync {
		if strings.EqualFold(strings.TrimSpace(*tlsFP), "go") {
			log.Printf("hynext-client: disabling -tls-desync because -tls-fp=go uses stdlib TLS")
		} else {
			desync = hynext.NewClientHelloSplitter()
		}
	}
	tcpDial := func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		if *useTLS {
			return hynext.DialUTLS13WithDesyncContext(ctx, addr, *tlsSNI, *tlsInsecure, *tlsFP, desync, timeout)
		}
		d := &net.Dialer{Timeout: timeout}
		return d.DialContext(ctx, "tcp", addr)
	}
	var obfsPSK []byte
	if *quicObfs {
		rawObfsPSK := *quicObfsPSKFlag
		if rawObfsPSK == "" {
			rawObfsPSK = os.Getenv("HYNEXT_QUIC_OBFS_PSK")
		}
		if rawObfsPSK == "" {
			rawObfsPSK = psk
		}
		obfsPSK = []byte(rawObfsPSK)
	}
	var portRange hynext.PortRange
	hasPortRange := false
	if *udpPortRange != "" {
		pr, err := hynext.ParsePortRange(*udpPortRange)
		if err != nil {
			log.Fatalf("hynext-client: %v", err)
		}
		portRange = pr
		hasPortRange = true
	}
	quicDial := func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		target := addr
		var pr hynext.PortRange
		if hasPortRange {
			target = portRange.PickAddr(addr)
			pr = portRange
		}
		return hynext.DialQUICWithOptions(ctx, hynext.QUICDialOptions{
			Addr:         target,
			ServerName:   *tlsSNI,
			Insecure:     *tlsInsecure,
			ObfsPSK:      obfsPSK,
			ObfsMode:     hynext.ObfsMode(mode),
			ObfsLegacyV2: *quicObfsV2,
			PortRange:    pr,
			Timeout:      timeout,
		})
	}

	var dialRemoteCtx func(ctx context.Context, addr string) (net.Conn, error)
	switch strings.ToLower(strings.TrimSpace(*transport)) {
	case "quic":
		dialRemoteCtx = func(ctx context.Context, addr string) (net.Conn, error) {
			c, err := quicDial(ctx, addr, *hsTimeout)
			if err == nil {
				log.Printf("hynext-client: connected via quic (obfs=%v)", *quicObfs)
			}
			return c, err
		}
	case "tcp":
		dialRemoteCtx = func(ctx context.Context, addr string) (net.Conn, error) {
			c, err := tcpDial(ctx, addr, *hsTimeout)
			if err == nil {
				log.Printf("hynext-client: connected via tcp (fp=%s)", *tlsFP)
			}
			return c, err
		}
	case "http":
		if strings.TrimSpace(*httpURL) == "" {
			log.Fatal("hynext-client: -http-url is required when -transport=http")
		}
		httpTok := *httpTokenFlag
		if httpTok == "" {
			httpTok = os.Getenv("HYNEXT_HTTP_TOKEN")
		}
		if *serverAddr == "" {
			*serverAddr = "http-asset:443"
		}
		dialRemoteCtx = func(ctx context.Context, _ string) (net.Conn, error) {
			c, err := hynext.DialHTTPAsset(ctx, hynext.HTTPAssetConfig{
				BaseURL:        *httpURL,
				Prefix:         *httpPrefix,
				AuthToken:      httpTok,
				StreamDownlink: *httpStream,
				UploadWindow:   *httpWindow,
			})
			if err == nil {
				log.Printf("hynext-client: connected via http asset (%s, stream=%v, win=%d)", *httpURL, *httpStream, *httpWindow)
			}
			return c, err
		}
	case "auto", "":
		fd := &hynext.FailoverDialer{
			PrimaryName:         "quic",
			PrimaryTimeout:      hynext.DefaultQUICProbeTimeout,
			PrimaryDialContext:  quicDial,
			FallbackName:        "tcp",
			FallbackDialContext: tcpDial,
			Cooldown:            hynext.DefaultFailoverCooldown,
			OnSelect: func(selected string, fbErr error) {
				if fbErr != nil {
					log.Printf("hynext-client: quic failed (%v), fell back to %s", fbErr, selected)
				} else {
					log.Printf("hynext-client: connected via %s", selected)
				}
			},
		}
		dialRemoteCtx = func(ctx context.Context, addr string) (net.Conn, error) {
			return fd.DialContext(ctx, addr, *hsTimeout)
		}
	default:
		log.Fatalf("hynext-client: invalid -transport %q (use auto, quic, or tcp)", *transport)
	}

	if *poolSize < 1 {
		*poolSize = 1
	} else if *poolSize > 8 {
		*poolSize = 8
	}

	var hopProfiles []*hynext.MimicProfile
	if *mimicHop != "" {
		if *mimicHop == "builtin" {
			hopProfiles = hynext.BuiltinMimicProfiles()
		} else {
			hp, err := hynext.LoadMimicProfilesCSV(*mimicHop)
			if err != nil {
				log.Fatalf("hynext-client: load mimic-hop profiles: %v", err)
			}
			hopProfiles = hp
		}
		if *mimicPath == "" && len(hopProfiles) > 0 {
			profile = hopProfiles[0]
		}
	}

	cli, err := hynext.NewSOCKS5Client(hynext.SOCKS5ClientConfig{
		ServerAddr:       *serverAddr,
		PSK:              []byte(psk),
		Profile:          profile,
		HopProfiles:      hopProfiles,
		HopDuration:      *hopDuration,
		HopBytes:         *hopBytes,
		BurstSmear:       *burstSmear,
		SendHello:        *sendHello,
		HandshakeTimeout: *hsTimeout,
		IOTimeout:        *ioTimeout,
		Mux:               *useMux,
		PoolSize:          *poolSize,
		ProbeEchoAddr:    *probeEcho,
		DialRemoteContext: dialRemoteCtx,
	})
	if err != nil {
		log.Fatalf("hynext-client: init: %v", err)
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("hynext-client: listen %s: %v", *listenAddr, err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Println("hynext-client: shutting down")
		_ = ln.Close()
		cli.Close()
	}()

	log.Printf("hynext-client SOCKS5 listening on %s -> %s (transport=%s, mux=%v, pool=%d, fp=%s, sni=%s, profile=%s, hop=%d, smear=%v, udp_range=%q)",
		ln.Addr().String(), *serverAddr, *transport, *useMux, *poolSize, *tlsFP, *tlsSNI, profile.Name, len(hopProfiles), *burstSmear, *udpPortRange)

	if err := cli.Serve(ln); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Fatalf("hynext-client: serve: %v", err)
	}
}

func resolveClientMimicHop(cliMimicHop string, prof *hynext.ClientProfile) string {
	if prof == nil || !prof.MimicHopSet {
		return cliMimicHop
	}
	if !prof.MimicHop {
		return ""
	}
	if cliMimicHop != "" {
		return cliMimicHop
	}
	return "builtin"
}
