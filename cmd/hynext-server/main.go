package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/siml1ght/Hy2-Next/hynext"
)

func main() {
	listenAddr := flag.String("listen", ":19443", "TCP address to listen on")
	quicListen := flag.String("quic-listen", "", "Optional UDP address for QUIC (defaults to -listen when -quic=true)")
	enableQUIC := flag.Bool("quic", true, "Also listen on UDP/QUIC (second transport)")
	quicObfs := flag.Bool("quic-obfs", true, "Obfuscate UDP/QUIC packets with AES-256-CTR")
	quicObfsPSKFlag := flag.String("quic-obfs-psk", "", "Shared PSK for QUIC UDP obfs (required for multi-user -users-file when -quic-obfs=true)")
	quicObfsMode := flag.String("quic-obfs-mode", "auto", "UDP obfs framing mode: auto (accepts raw + stun + dtls), raw, stun, or dtls")
	quicObfsStrictV3 := flag.Bool("quic-obfs-strict-v3", false, "Reject unauthenticated legacy v2 UDP obfs packets in auto mode (v0.24+ clients only)")
	quicBurstShaping := flag.Bool("quic-burst-shaping", false, "Enable RegulaTor-inspired micro-burst pacing on UDP/QUIC obfuscated writes")
	blockPrivate := flag.Bool("block-private-targets", false, "Reject TCP/UDP proxy targets resolving to loopback, private, link-local, or reserved IPs (SSRF protection)")
	maxRateMbps := flag.Uint64("max-rate-mbps", 0, "AdaptiveHumanCC safety ceiling in Mbps (0 = adaptive, 2000 Mbps runaway guard)")
	pskFlag := flag.String("psk", "", "Pre-shared key (or set HYNEXT_PSK env var)")
	usersFile := flag.String("users-file", "", "Optional JSON file mapping userID -> PSK for multi-user auth")
	mimicPath := flag.String("mimic", "", "Optional path to .mimic JSON profile")
	mimicHop := flag.String("mimic-hop", "", "Optional comma-separated .mimic JSON profiles for live ProfileHopper rotation")
	hopDuration := flag.Duration("hop-duration", hynext.DefaultHopDuration, "Time interval before rotating mimic profile")
	hopBytes := flag.Uint64("hop-bytes", hynext.DefaultHopBytes, "Bytes sent before rotating mimic profile")
	burstSmear := flag.Bool("burst-smear", true, "Split and jitter first 3 KB of each Mux stream against TLS-in-TLS classifiers")
	decoyUpstream := flag.String("decoy-upstream", "", "Optional local HTTP decoy upstream (e.g. 127.0.0.1:8080) for unauthenticated probes")
	useTLS := flag.Bool("tls", true, "Wrap TCP transport in TLS 1.3 (recommended against DPI)")
	tlsCert := flag.String("tls-cert", "", "Optional path to TLS certificate PEM")
	tlsKey := flag.String("tls-key", "", "Optional path to TLS private key PEM")
	tlsCN := flag.String("tls-cn", "example.com", "CommonName for auto-generated self-signed TLS cert")
	hsTimeout := flag.Duration("handshake-timeout", 5*time.Second, "Handshake timeout")
	ioTimeout := flag.Duration("io-timeout", 10*time.Minute, "Read/write IO timeout")
	dialTimeout := flag.Duration("dial-timeout", 10*time.Second, "Upstream dial timeout")
	statsInterval := flag.Duration("stats-interval", 60*time.Second, "Periodic server stats log interval (0 disables)")
	httpListen := flag.String("http-listen", "", "Optional internal HTTP address for HTTP asset transport behind Caddy/reverse proxy (e.g. 127.0.0.1:18443)")
	httpPrefix := flag.String("http-prefix", "/assets/chunk-", "URL path prefix for HTTP asset transport")
	httpTokenFlag := flag.String("http-token", "", "Shared auth cookie token for HTTP asset transport (or HYNEXT_HTTP_TOKEN env var; required with -http-listen)")
	httpTrustedProxies := flag.String("http-trusted-proxies", "127.0.0.1/32,::1/128", "Comma-separated trusted proxy CIDRs for X-Forwarded-For")
	flag.Parse()

	normalizedObfsMode := strings.ToLower(strings.TrimSpace(*quicObfsMode))
	if err := hynext.SetDefaultObfsMode(hynext.ObfsMode(normalizedObfsMode)); err != nil {
		log.Fatalf("hynext-server: %v", err)
	}
	hynext.SetDefaultObfsStrictV3(*quicObfsStrictV3)
	hynext.SetDefaultObfsBurstShaping(*quicBurstShaping)
	if *maxRateMbps > ^uint64(0)/125_000 {
		log.Fatalf("hynext-server: -max-rate-mbps %d overflows uint64 bytes/s", *maxRateMbps)
	}
	hynext.SetDefaultMaxRateMbps(*maxRateMbps)
	hynext.SetDefaultQUICMaxIdleTimeout(*ioTimeout)

	var users *hynext.UserStore
	if *usersFile != "" {
		u, err := hynext.LoadUsersFile(*usersFile)
		if err != nil {
			log.Fatalf("hynext-server: load users file: %v", err)
		}
		users = u
	}
	psk := *pskFlag
	if psk == "" {
		psk = os.Getenv("HYNEXT_PSK")
	}
	if psk == "" && users == nil {
		log.Fatal("hynext-server: PSK or -users-file is required (-psk, HYNEXT_PSK, or -users-file)")
	}
	if psk != "" && len(psk) < 16 {
		log.Printf("hynext-server: WARNING: PSK is shorter than 16 bytes (%d B); use at least 32 random bytes", len(psk))
	}
	if psk != "" && users != nil {
		if err := users.Set("default", []byte(psk)); err != nil {
			log.Fatalf("hynext-server: add default user: %v", err)
		}
	}

	var profile *hynext.MimicProfile
	if *mimicPath != "" {
		p, err := hynext.LoadMimicProfile(*mimicPath)
		if err != nil {
			log.Fatalf("hynext-server: load mimic profile: %v", err)
		}
		profile = p
	} else {
		profile = hynext.DefaultMimicProfile()
	}

	var hopProfiles []*hynext.MimicProfile
	if *mimicHop != "" {
		if *mimicHop == "builtin" {
			hopProfiles = hynext.BuiltinMimicProfiles()
		} else {
			hp, err := hynext.LoadMimicProfilesCSV(*mimicHop)
			if err != nil {
				log.Fatalf("hynext-server: load mimic-hop profiles: %v", err)
			}
			hopProfiles = hp
		}
		if *mimicPath == "" && len(hopProfiles) > 0 {
			profile = hopProfiles[0]
		}
	}

	var decoyFn func(net.Conn)
	if *decoyUpstream != "" {
		decoyFn = hynext.NewReverseDecoyHandler(*decoyUpstream)
	}

	srv, err := hynext.NewProxyServer(hynext.ProxyServerConfig{
		PSK:              []byte(psk),
		Users:            users,
		Profile:          profile,
		HopProfiles:      hopProfiles,
		HopDuration:      *hopDuration,
		HopBytes:         *hopBytes,
		BurstSmear:          *burstSmear,
		BlockPrivateTargets: *blockPrivate,
		DecoyHandler:        decoyFn,
		HandshakeTimeout: *hsTimeout,
		IOTimeout:        *ioTimeout,
		DialTimeout:      *dialTimeout,
	})
	if err != nil {
		log.Fatalf("hynext-server: init: %v", err)
	}

	rawLn, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("hynext-server: listen %s: %v", *listenAddr, err)
	}

	ln := rawLn
	if *useTLS {
		tlsCfg, err := hynext.ServerTLSConfigWithH2(*tlsCert, *tlsKey, *tlsCN)
		if err != nil {
			_ = rawLn.Close()
			log.Fatalf("hynext-server: TLS config: %v", err)
		}
		ln = newPeekTLSListener(rawLn, tlsCfg, *hsTimeout, decoyFn)
	}

	var qLn *hynext.QUICListener
	if *enableQUIC {
		qAddr := *quicListen
		if qAddr == "" {
			qAddr = *listenAddr
		}
		qTLSCfg, err := hynext.ServerQUICTLSConfig(*tlsCert, *tlsKey, *tlsCN)
		if err != nil {
			_ = ln.Close()
			log.Fatalf("hynext-server: QUIC TLS config: %v", err)
		}
		var obfsPSK []byte
		if *quicObfs {
			rawObfsPSK := *quicObfsPSKFlag
			if rawObfsPSK == "" {
				rawObfsPSK = os.Getenv("HYNEXT_QUIC_OBFS_PSK")
			}
			if rawObfsPSK == "" {
				if users != nil {
					_ = ln.Close()
					log.Fatal("hynext-server: -quic-obfs-psk (or HYNEXT_QUIC_OBFS_PSK) is required with -users-file when -quic=true and -quic-obfs=true (refusing silent plain QUIC)")
				}
				rawObfsPSK = psk
			}
			obfsPSK = []byte(rawObfsPSK)
		}
		qLn, err = hynext.ListenQUICWithObfs(qAddr, qTLSCfg, obfsPSK)
		if err != nil {
			_ = ln.Close()
			log.Fatalf("hynext-server: listen QUIC %s: %v", qAddr, err)
		}
		srv.SetQUICProbeCounter(qLn.DroppedProbes)
	}

	if users != nil && *usersFile != "" {
		startReloadWatcher(*usersFile, []byte(psk), users)
	}

	stopStats := make(chan struct{})
	if *statsInterval > 0 {
		go func() {
			ticker := time.NewTicker(*statsInterval)
			defer ticker.Stop()
			var prev hynext.StatsSnapshot
			for {
				select {
				case <-stopStats:
					return
				case <-ticker.C:
					cur := srv.Stats()
					if cur == prev {
						continue
					}
					prev = cur
					log.Printf("hynext-server: stats accepted=%d active=%d tcp=%d quic=%d auth_ok=%d auth_decoy=%d streams=%d udp=%d dropped_probes=%d",
						cur.AcceptedConns, cur.ActiveConns, cur.TCPConns, cur.QUICConns,
						cur.AuthOK, cur.AuthDecoy, cur.StreamsOpened, cur.UDPAssocs, cur.DroppedUDPProbes)
				}
			}
		}()
	}

	var httpSrv *http.Server
	var stopHTTPSweeper func()
	if *httpListen != "" {
		httpTok := *httpTokenFlag
		if httpTok == "" {
			httpTok = os.Getenv("HYNEXT_HTTP_TOKEN")
		}
		if httpTok == "" {
			_ = ln.Close()
			if qLn != nil {
				_ = qLn.Close()
			}
			log.Fatal("hynext-server: -http-token (or HYNEXT_HTTP_TOKEN) is required with -http-listen")
		}
		assetSrv := hynext.NewHTTPAssetConnServer(*httpPrefix, srv.HandleConn)
		assetSrv.SetAuthToken(httpTok)
		if tp := strings.TrimSpace(*httpTrustedProxies); tp != "" {
			parts := strings.Split(tp, ",")
			if err := assetSrv.SetTrustedProxies(parts); err != nil {
				_ = ln.Close()
				if qLn != nil {
					_ = qLn.Close()
				}
				log.Fatalf("hynext-server: %v", err)
			}
		}
		stopHTTPSweeper = assetSrv.StartSweeper(30 * time.Second)
		httpSrv = &http.Server{
			Addr:              *httpListen,
			Handler:           assetSrv,
			ReadHeaderTimeout: 10 * time.Second,
		}
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		close(stopStats)
		log.Println("hynext-server: shutting down")
		if stopHTTPSweeper != nil {
			stopHTTPSweeper()
		}
		if httpSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = httpSrv.Shutdown(ctx)
			cancel()
		}
		_ = ln.Close()
		if qLn != nil {
			_ = qLn.Close()
		}
	}()

	userCount := 1
	if users != nil {
		userCount = users.Count()
	}
	log.Printf("hynext-server listening TCP=%s (tls=%v) QUIC=%v (obfs=%v, obfs_mode=%s, strict_v3=%v, profile=%s, mode=%s, hop=%d, smear=%v, block_private=%v, users=%d, decoy=%q, http=%q)",
		rawLn.Addr().String(), *useTLS, *enableQUIC, *quicObfs, normalizedObfsMode, *quicObfsStrictV3, profile.Name, profile.Mode, len(hopProfiles), *burstSmear, *blockPrivate, userCount, *decoyUpstream, *httpListen)

	var wg sync.WaitGroup
	if httpSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("hynext-server: HTTP asset serve error: %v", err)
			}
		}()
	}
	if qLn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.ServeQUIC(qLn); err != nil && !errors.Is(err, quic.ErrServerClosed) {
				log.Printf("hynext-server: QUIC serve error: %v", err)
			}
		}()
	}

	if err := srv.Serve(ln); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Fatalf("hynext-server: serve: %v", err)
	}
	wg.Wait()
}
