# Hy2-Next (HyNext)

Custom anti-DPI proxy protocol written in Go, designed for low-fingerprint TLS 1.3 + obfuscated QUIC transport, resilient multiplexing, and live traffic-shape rotation.

> **Status:** `v0.19.0 (beta)` — active development. `2s-ui` panel integration is planned for `v1.0.0`.

## Key Features

- **Variable-Length Zero-Signature Handshake** — HMAC-SHA256 authenticated padded envelope (`178–538 B ↔ 150–470 B`) with bounded `ReplayCache`, fast HTTP-probe fail-open, async bounded `peekTLSListener` (evicts oldest silent peek on saturation), and seamless decoy fallback (`replayConn`).
- **Dual Transport with Auto-Failover** — Obfuscated UDP/QUIC (`ObfsPacketConn v2`) with automatic failover to TCP/TLS 1.3 (`uTLS` OS-matched `auto` / `chrome` / `firefox` preserving genuine browser `ALPN ["h2","http/1.1"]` + randomized `ClientHelloSplitter`).
  - `ObfsModeRaw` (default, `v0.15+` compat): hardware `AES-256-CTR` + `16 B` random IV + `0..64 B` random trailing padding.
  - `ObfsModeSTUN` (`-quic-obfs-mode stun`): valid 20-byte RFC 5389 STUN header (random request/indication type from `{0x0001, 0x0011}`, 4-byte-aligned message length, magic cookie `0x2112A442`, random 12-byte transaction ID). **Note:** changed from legacy 8-byte header in `v0.19.0`; both sides must be `v0.19.0+` when enabling `stun` (default `raw` remains compatible with `v0.15–v0.18`).
  - `DisablePathMTUDiscovery`: keeps UDP packets under `1420 B` (safe for PPPoE/mobile MTUs).
- **AES-256-GCM Only** — Strictly TLS 1.3 (TLS 1.2 rejected post-handshake) and AES-256-GCM framing (no ChaCha20), mandatory RFC 8446 §7.5 `TLS Exporter Binding`, and padded in-session `FrameTypeRekey` (`39–263 B` body every `1 GiB`).
- **Stream Multiplexing & UDP** — Persistent Mux pool with graceful `FIN` drain on idle expiry (keeps write-half open until peer `FIN` or 2nd idle timeout), safe `Session Churn` (never kills active streams), `10m` default IO timeout, QUIC `MaxIdleTimeout` coupled to `-io-timeout` (floor `60s`), and live RFC 9221 `QUIC DATAGRAM` (`64`-packet anti-replay window + drop-oldest ring + stream fallback).
- **Traffic Shaping & Stealth**
  - `.mimic` JSON profiles with live **`ProfileHopper`** rotation (`https_stream`, `http3_cdn`, `webrtc_media`).
  - **TLS-in-TLS Burst Smearing** splitting and jittering the first `3 KB` of each new Mux stream.
  - **Jittered Keepalive** (`4–23s`), randomized control/`PAD` frame sizes, **QUIC `KeepAlivePeriod=0`**, **Auto-Evade**, and **in-session UDP Port Hopping** (`-udp-port-range`, requires `nftables` DNAT on the server).
  - **Live Reverse Decoy** (`-decoy-upstream`) and header-draining default HTTP decoy.
- **Multi-User & Operational Controls** — `UserStore` (`-users-file`) with atomic `SIGHUP` hot reload, fail-closed `-quic-obfs-psk` (`HYNEXT_QUIC_OBFS_PSK`) for multi-user QUIC obfs, `-max-rate-mbps` ceiling for `AdaptiveHumanCC`, and `hynext://` share URIs (`-uri`).
- **Outbound API (`sing-box`-compatible Dialer surface; native `sing-box` core adapter planned for `v1.0.0`)** — `hynext.Outbound` implements `DialContext(ctx, network, address)` and `ListenPacket(ctx, network, address)` (unconnected; lifetime decoupled from setup `ctx`, non-deadlocking `WriteTo`/`Close`, and `Hello`/TLS binding in non-mux mode).
- **Experimental HTTP Asset Transport** — `hynext/http_transport.go` provides a hardened library-level `net.Conn` transport (POST-only session creation, cap/TTL eviction, optional Cookie auth token, `410 Gone` EOF, jittered `204` backoff). It is **experimental** and not yet wired as a `-transport http` CLI flag.

## Layout

```text
hynext/              Core protocol package & test suite
cmd/hynext-server/   Standalone Linux/Windows server CLI (incl. async peekTLSListener)
cmd/hynext-client/   Standalone SOCKS5 client CLI
docs/HYNEXT_SPEC.md  Protocol specification
docs/ROADMAP.md      Release roadmap
docs/CADDY_TCP_FALLBACK.md  caddy-l4 external TLS termination guide
```

## Quick Start

### Server
```bash
go build -o hynext-server ./cmd/hynext-server
HYNEXT_PSK="your-strong-psk" ./hynext-server \
  -listen :19443 -quic=true -quic-obfs=true -tls=true \
  -quic-obfs-mode raw -max-rate-mbps 180 \
  -tls-cert /path/to/fullchain.pem -tls-key /path/to/privkey.pem \
  -mimic ./hynext/testdata/https_stream.mimic.json \
  -mimic-hop ./hynext/testdata/https_stream.mimic.json,./hynext/testdata/http3_cdn.mimic.json,./hynext/testdata/webrtc_media.mimic.json \
  -decoy-upstream 127.0.0.1:18080
```

For multi-user mode (`-users-file`), pass a shared `-quic-obfs-psk` (or `HYNEXT_QUIC_OBFS_PSK`) when `-quic=true -quic-obfs=true`; the server fails closed if omitted.

For **UDP port hopping** (`-udp-port-range 19400-19499`), configure `nftables` DNAT on the VPS to redirect the range to the server's UDP listen port (the server itself listens on a single UDP port):
```bash
nft add rule ip nat prerouting udp dport 19400-19499 redirect to :19443
```

### Client (SOCKS5)
```bash
go build -o hynext-client ./cmd/hynext-client
HYNEXT_PSK="your-strong-psk" ./hynext-client \
  -listen 127.0.0.1:1088 -server your-server:19443 \
  -transport auto -quic-obfs-mode raw \
  -tls=true -tls-desync=true -tls-fp auto -tls-sni your.domain \
  -mux=true -pool 2 \
  -mimic ./hynext/testdata/https_stream.mimic.json \
  -mimic-hop ./hynext/testdata/https_stream.mimic.json,./hynext/testdata/http3_cdn.mimic.json,./hynext/testdata/webrtc_media.mimic.json
```
*(Add `-udp-port-range 19400-19499` only after configuring the `nftables` redirect above. Note: `-tls-fp go` automatically disables `-tls-desync` with a warning.)*

> **Share URI security warning:** `hynext://<psk>@host:port?...` embeds your user `PSK` (and optional `obfs_psk=...` query parameter) in plaintext. Treat share URIs like passwords and never commit or post them publicly.

## Verification

```bash
go vet ./...
go test -race -count=1 ./hynext/... ./cmd/...
```
