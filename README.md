# Hy2-Next (HyNext)

Custom anti-DPI proxy protocol written in Go, designed for low-fingerprint TLS 1.3 + obfuscated QUIC transport, resilient multiplexing, and live traffic-shape rotation.

> **Status:** `v1.2.1` — active development. `2s-ui` panel integration is planned as a separate downstream consumer.

## Key Features

- **Zero-Signature Handshake** — HMAC-SHA256 authenticated `56B/48B` handshake with bounded `ReplayCache` and seamless decoy fallback (`replayConn`).
- **Dual Transport with Auto-Failover** — Obfuscated UDP/QUIC (`ObfsPacketConn`, salted SHA-256 scramble) with automatic failover to TCP/TLS 1.3 (`uTLS` Chrome/Firefox fingerprint + `ClientHelloSplitter`).
- **AES-256-GCM Only** — Strictly TLS 1.3 (TLS 1.2 rejected) and AES-256-GCM framing (no ChaCha20).
- **Stream Multiplexing & UDP** — Persistent Mux pool with separate `STREAM_CLOSE` (FIN drain) and `STREAM_RESET` (`0x0a`), `SOCKS5 UDP ASSOCIATE` (`cmd 0x03`), `2m` default IO timeout, and hard resource caps.
- **Traffic Shaping & Stealth**
  - `.mimic` JSON profiles with live **`ProfileHopper`** rotation (`https_stream`, `http3_cdn`, `webrtc_media`).
  - **Bulk Shape Rotation** varying sustained bulk frame sizes per active profile.
  - **TLS-in-TLS Burst Smearing** splitting and jittering the first `2 KB` of each new Mux stream.
  - **Jittered Keepalive** (`4–23s`), **Session Churn** (`3–8m` graceful drain), **Auto-Evade**, and **UDP Port Hopping** (`-udp-port-range`).
  - **Live Reverse Decoy** (`-decoy-upstream`) proxying unauthenticated probes to a real HTTP site (e.g. Caddy).
- **Multi-User & Versioning** — `UserStore` (`-users-file`) and encrypted inner `FrameTypeHello` (`0x0b`) capability negotiation (backward compatible with v1.1 clients).
- **AdaptiveHumanCC** — RFC 9002 §7.3.2 loss-recovery epoch guard and token-bucket burst pacer for `sagernet/quic-go`.

## Layout

```text
hynext/              Core protocol package & test suite (46 tests)
cmd/hynext-server/   Standalone Linux/Windows server CLI
cmd/hynext-client/   Standalone SOCKS5 client CLI
docs/HYNEXT_SPEC.md  Protocol specification
```

## Quick Start

### Server
```bash
go build -o hynext-server ./cmd/hynext-server
HYNEXT_PSK="your-strong-psk" ./hynext-server \
  -listen :19443 -quic=true -quic-obfs=true -tls=true \
  -tls-cert /path/to/fullchain.pem -tls-key /path/to/privkey.pem \
  -mimic ./hynext/testdata/https_stream.mimic.json \
  -mimic-hop ./hynext/testdata/https_stream.mimic.json,./hynext/testdata/http3_cdn.mimic.json,./hynext/testdata/webrtc_media.mimic.json \
  -decoy-upstream 127.0.0.1:18080
```

### Client (SOCKS5)
```bash
go build -o hynext-client ./cmd/hynext-client
HYNEXT_PSK="your-strong-psk" ./hynext-client \
  -listen 127.0.0.1:1088 -server your-server:19443 \
  -transport auto -udp-port-range 19400-19499 \
  -tls=true -tls-desync=true -tls-fp chrome -tls-sni your.domain \
  -mux=true -pool 2 \
  -mimic ./hynext/testdata/https_stream.mimic.json \
  -mimic-hop ./hynext/testdata/https_stream.mimic.json,./hynext/testdata/http3_cdn.mimic.json,./hynext/testdata/webrtc_media.mimic.json
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./hynext/...
```
