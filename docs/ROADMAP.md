# Hy2-Next Roadmap

Current baseline: **`v0.16.0` (beta)**.

## Done (`v0.1` -> `v0.16.0`)

- **Transport & Framing:** QUIC (UDP) primary with automatic TLS 1.3 TCP failover, strictly TLS 1.3 + AES-256-GCM (no ChaCha20), `uTLS` `auto` (`JA4 <-> JA4T`), randomized `ClientHelloSplitter`, `ProfileHopper` (`.mimic.json` with IAT timing and `pad_overhead_pct` budget), `Burst Smearing`.
- **Stealth & Active-Probe Defense:** Variable-length zero-signature handshake (`178-538 B <-> 150-470 B`), `ObfsPacketConn v2` (hardware AES-256-CTR + 16 B IV + random `0..64 B` UDP padding), `DisablePathMTUDiscovery` (zero `>1420 B` UDP packets), stateless non-QUIC probe drop, instant HTTP decoy response, randomized control/PAD frame sizes, fixed 10 s QUIC ping disabled, in-session UDP port hopping (`15-40 s`) + `Session Churn`.
- **Reliability & Security:** Live RFC 9221 `QUIC DATAGRAM` for UDP (with drop-oldest ring and stream fallback for oversized packets), `TLS Exporter Binding` (RFC 8446 §7.5), in-session AES-256-GCM rekeying (`FrameTypeRekey`), 64-packet sliding anti-replay window, `AdaptiveHumanCC` (`~150 Mbps`, `<2%` variance), structured lifecycle/stats logs (`StatsSnapshot`).
- **Integration & Repo Hygiene:** `hynext://` share URI + `-uri` flag, `Outbound` (`DialContext` TCP + `ListenPacket` UDP), MIT `LICENSE`, GitHub Actions CI (`go vet`, `go test -race`, Linux/Windows/arm64 builds).

---

## Planned

### `v0.16.1` — Idle Lifecycle & Mobile Field Test
- Increase default `-io-timeout` from `2m` to `10m` on client and server so idle HTTP/2, push, and gateway connections stop churning every 2 minutes.
- Send graceful `FrameTypeStreamClose` (FIN) instead of hard `RST` (`s.reset`) on idle expiration in `st.relay` to eliminate `forcibly closed by the remote host` noise in NekoBox.
- Field-test `v0.16.x` on cellular (LTE/5G) networks and capture a `tshark` / `wireshark-mcp` audit confirming zero fragmentation and clean failover.

### `v0.17.0` — Deeper Anti-DPI & Operational Tuning
- Support serving primary QUIC/UDP on standard port **`443`** so high-entropy UDP blends with normal HTTP/3 traffic.
- Add optional **pseudo-header obfuscation mode** in `ObfsPacketConn` (STUN / DTLS / RTP-like leading bytes) as a defense against heuristics targeting pure white-noise UDP from byte 0.
- Expose `AdaptiveHumanCC` max rate ceiling as a CLI flag (instead of hardcoded `180 Mbps`) for per-VPS tuning without rebuilding.
- Add `SIGHUP` hot-reload for `.mimic.json` profiles and `users.json` without dropping active tunnels.

### `v0.18.0` — TCP-Fallback Parity & Extreme-Network Backup
- Optional external TLS termination behind Caddy / reverse proxy for TCP-fallback so `JA4S`, ALPN (`h2`), and `NewSessionTicket` match a standard web server byte-for-byte.
- Optional **3rd HTTP/asset-like transport** (short ordinary GET/POST requests to the decoy site, without `x-padding` signatures) as a fallback when direct long-lived QUIC and TCP connections are throttled.

### `v0.19.0` — Ecosystem & Pre-Release
- Native **`sing-box` outbound** integration built on `hynext://`, `Outbound.DialContext`, and `Outbound.ListenPacket`, enabling direct use inside NekoBox/NekoRay without the local `127.0.0.1:1088` SOCKS5 bridge.
- Refresh `README.md` and `docs/HYNEXT_SPEC.md` to match the final wire format and benchmarks.
- Final secret/history audit and switch `siml1ght/Hy2-Next` from Private to Public.

### `v1.0.0` — Stable Release
- Wire-format freeze with versioned compatibility guarantees.
- Optional panel integration (e.g. `2s-ui`) on top of `UserStore` and `StatsSnapshot`.
