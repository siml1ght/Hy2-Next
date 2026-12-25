# Hy2-Next (HyNext)

Custom anti-DPI proxy protocol written in Go, designed for low-fingerprint TLS 1.3 + obfuscated QUIC transport, resilient multiplexing, and live traffic-shape rotation.

> **Status:** `v0.21.0` — active development. Prebuilt Linux server, Windows client, Desktop `sing-box-hynext` core, and Android (`NekoBox HyNext`) APK binaries are published on [GitHub Releases](https://github.com/siml1ght/Hy2-Next/releases/latest).

## Quick Install

### Linux VPS (Server — install & upgrade)
```bash
curl -fsSL https://raw.githubusercontent.com/siml1ght/Hy2-Next/main/scripts/install-server.sh | sudo bash
```
With your own domain/TLS certificate and a unique random UDP port-hopping range (automatically generated when `--port-range auto`):
```bash
curl -fsSL https://raw.githubusercontent.com/siml1ght/Hy2-Next/main/scripts/install-server.sh | sudo bash -s -- \
  --domain your.domain \
  --tls-cert /path/to/fullchain.pem \
  --tls-key /path/to/privkey.pem \
  --port-range auto
```
> **Note:** On fresh installs, `install-server.sh` picks a unique random high listen port (`20000-54999`) and a unique random UDP port-hopping range (`120-260` ports wide via `nftables`) so deployments do not share a static fingerprintable port range. Pass `--listen :PORT` or `--port-range START-END` / `none` to override.

Re-running the command upgrades the existing installation atomically with automatic rollback on failure while preserving `server.env`, listen port, and systemd flags. Pass `--uninstall` to remove the service and `/opt/hynext`.

### Windows (Client — install & update)
```powershell
irm https://raw.githubusercontent.com/siml1ght/Hy2-Next/main/scripts/install-client.ps1 | iex
```
This verifies SHA-256 against `SHA256SUMS.txt`, installs `hynext-client-current.exe` to `%LOCALAPPDATA%\HyNext`, and places `update-hynext.ps1` beside it for one-command updates.

For GUI clients (**v2rayN**, **Throne**, **NekoBox Desktop**, or standalone TUN + Clash API dashboard), download `sing-box-hynext-*-windows-amd64.exe` from Releases — see [docs/SING_BOX_DESKTOP.md](docs/SING_BOX_DESKTOP.md).

### Android (`NekoBox HyNext`)
Download `NekoBox-HyNext-*-arm64.apk` from [Releases](https://github.com/siml1ght/Hy2-Next/releases/latest) and install it. From `v0.20.1+`, you can update directly inside the app via **About → Check update** (downloads the APK, verifies SHA-256, and opens the Android installer).

## Key Features

- **Variable-Length Zero-Signature Handshake** — HMAC-SHA256 authenticated padded envelope (`178–538 B ↔ 150–470 B`) with bounded `ReplayCache`, fast HTTP-probe fail-open, async bounded `peekTLSListener` (evicts oldest silent peek on saturation), and seamless decoy fallback (`replayConn`).
- **Dual Transport with Auto-Failover** — Obfuscated UDP/QUIC (`ObfsPacketConn v2`) with automatic failover to TCP/TLS 1.3 (`uTLS` OS-matched `auto` / `chrome` / `firefox` preserving genuine browser `ALPN ["h2","http/1.1"]` + randomized `ClientHelloSplitter`).
  - `ObfsModeAuto` (server default since `v0.20.0`): accepts both `raw` and 20-byte RFC 5389 `stun` simultaneously on the same UDP port and replies in each peer's authenticated mode.
  - `ObfsModeRaw` (`v0.15+` compat): hardware `AES-256-CTR` + `16 B` random IV + `0..64 B` random trailing padding.
  - `ObfsModeSTUN` (`-quic-obfs-mode stun`): valid 20-byte RFC 5389 STUN header (random request/indication type from `{0x0001, 0x0011}`, 4-byte-aligned message length, magic cookie `0x2112A442`, random 12-byte transaction ID). Both sides must be `v0.19.0+` when enabling `stun`.
  - `DisablePathMTUDiscovery`: keeps UDP packets under `1420 B` (safe for PPPoE/mobile MTUs).
- **AES-256-GCM Only & Session Resumption** — Strictly TLS 1.3 (TLS 1.2 rejected post-handshake) with server `h2,http/1.1` ALPN parity, LRU **TLS 1.3 Session Resumption** (`ClientSessionCache`), AES-256-GCM framing (no ChaCha20), mandatory RFC 8446 §7.5 `TLS Exporter Binding`, padded in-session `FrameTypeRekey` (`39–263 B` body every `1 GiB`), and synchronized **`DatagramAEAD` rekey** (`CapDatagramRekey`) with a 1-epoch grace window.
- **Stream Multiplexing & UDP** — Persistent Mux pool with graceful `FIN` drain on idle expiry (keeps write-half open until peer `FIN` or 2nd idle timeout), safe `Session Churn` (never kills active streams), `10m` default IO timeout, QUIC `MaxIdleTimeout` coupled to `-io-timeout` (floor `60s`), and live RFC 9221 `QUIC DATAGRAM` (`64`-packet anti-replay window + drop-oldest ring + stream fallback).
- **Traffic Shaping & Stealth**
  - Embedded built-in `.mimic` JSON profiles (`https_stream`, `http3_cdn`, `webrtc_media`) with live **`ProfileHopper`** rotation (`-mimic-hop builtin`).
  - **TLS-in-TLS Burst Smearing** splitting and jittering the first `3 KB` of each new Mux stream.
  - **Jittered Keepalive** (`4–23s`), randomized control/`PAD` frame sizes, **QUIC `KeepAlivePeriod=0`**, **Auto-Evade**, and **in-session UDP Port Hopping** (`-udp-port-range`, requires `nftables` redirect on the server).
  - **Live Reverse Decoy** (`-decoy-upstream`) and header-draining default HTTP decoy.
- **Multi-User & Operational Controls** — `UserStore` (`-users-file`) with atomic `SIGHUP` hot reload, fail-closed `-quic-obfs-psk` (`HYNEXT_QUIC_OBFS_PSK`) for multi-user QUIC obfs, `-max-rate-mbps` ceiling for `AdaptiveHumanCC`, and extended `hynext://` share URIs (`obfs_mode`, `max_rate`, `mimic_hop`).
- **Outbound API (`sing-box`-compatible Dialer surface)** — `hynext.Outbound` implements `DialContext(ctx, network, address)` and `ListenPacket(ctx, network, address)` (unconnected; lifetime decoupled from setup `ctx`, non-deadlocking `WriteTo`/`Close`, and `Hello`/TLS binding in non-mux mode).
- **Experimental HTTP Asset Transport** — `hynext/http_transport.go` provides a hardened library-level `net.Conn` transport (POST-only session creation, cap/TTL eviction, optional Cookie auth token, `410 Gone` EOF, jittered `204` backoff). It is **experimental** and not yet wired as a `-transport http` CLI flag.

## Layout

```text
hynext/                       Core protocol package & test suite
cmd/hynext-server/            Standalone Linux/Windows server CLI (incl. async peekTLSListener)
cmd/hynext-client/            Standalone SOCKS5 client CLI
scripts/install-server.sh     One-line Linux VPS installer/upgrader
scripts/install-client.ps1    One-line Windows client installer
scripts/update-client.ps1     Windows HTTPS updater with SHA-256 verification
scripts/sync-compat.ps1       Maintainer sync helper for sing-box/quic-go v0.52.0 compat
scripts/release-all.ps1       Maintainer unified release pipeline (see release.local.psd1.example)
docs/HYNEXT_SPEC.md           Protocol specification
docs/ROADMAP.md               Release roadmap
docs/CADDY_TCP_FALLBACK.md    caddy-l4 external TLS termination guide
```

## Manual Build

### Server
```bash
go build -o hynext-server ./cmd/hynext-server
HYNEXT_PSK="your-strong-psk" ./hynext-server \
  -listen :<PORT> -quic=true -quic-obfs=true -tls=true \
  -quic-obfs-mode auto -max-rate-mbps 180 \
  -tls-cert /path/to/fullchain.pem -tls-key /path/to/privkey.pem \
  -mimic-hop builtin \
  -decoy-upstream 127.0.0.1:18080
```

For multi-user mode (`-users-file`), pass a shared `-quic-obfs-psk` (or `HYNEXT_QUIC_OBFS_PSK`) when `-quic=true -quic-obfs=true`; the server fails closed if omitted.

For **UDP port hopping**, pick your own unique high range (`<START>-<END>`) instead of reusing a well-known range, and configure `nftables` redirect on the VPS to forward it to the server's UDP listen port:
```bash
nft add rule ip nat prerouting udp dport <START>-<END> redirect to :<PORT>
```

### Client (SOCKS5)
```bash
go build -o hynext-client ./cmd/hynext-client
HYNEXT_PSK="your-strong-psk" ./hynext-client \
  -listen 127.0.0.1:1088 -server your-server:<PORT> \
  -transport auto -quic-obfs-mode stun \
  -tls=true -tls-desync=true -tls-fp auto -tls-sni your.domain \
  -mux=true -pool 2 -mimic-hop builtin
```
*(Add `-udp-port-range <START>-<END>` only after configuring the `nftables` redirect above. Note: `-tls-fp go` automatically disables `-tls-desync` with a warning.)*

> **Share URI security warning:** `hynext://<psk>@host:port?...` embeds your user `PSK` (and optional `obfs_psk=...` query parameter) in plaintext. Treat share URIs like passwords and never commit or post them publicly.

## Verification

```bash
go vet ./...
go test -race -count=1 ./hynext/... ./cmd/...
```
