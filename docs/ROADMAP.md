# Hy2-Next Roadmap

Current baseline: **`v0.19.0 (beta)`**.

## Done (`v0.1` -> `v0.19.0`)

- **Transport & Framing (`v0.1` -> `v0.16.0`):** QUIC (UDP) primary with automatic TLS 1.3 TCP failover, strictly TLS 1.3 + AES-256-GCM (no ChaCha20), `uTLS` `auto` (`JA4 <-> JA4T`), randomized `ClientHelloSplitter`, `ProfileHopper` (`.mimic.json`), `Burst Smearing`.
- **Stealth & Active-Probe Defense (`v0.14.2` -> `v0.16.0`):** Variable-length zero-signature handshake (`178-538 B <-> 150-470 B`), `ObfsPacketConn v2` (AES-256-CTR + `16 B` IV + `0..64 B` random UDP padding), `DisablePathMTUDiscovery` (zero `>1420 B` UDP packets), stateless non-QUIC probe drop, instant HTTP decoy response, randomized control/`PAD` sizes, fixed 10 s QUIC ping disabled, in-session UDP port hopping (`15-40 s`, requires server `nftables` DNAT) + `Session Churn`.
- **Reliability & Operational Controls (`v0.16.1` -> `v0.18.8`):**
  - Default `-io-timeout 10m` with graceful `FIN` drain (local write-half stays open until peer `FIN` or 2nd idle timeout; sender never sends `RST` on timeout).
  - Safe `Session Churn` (`defaultRetireGrace = 0` — never kills active streams; `retireAfter` timer only closes idle sessions).
  - `HandshakeTimeout` on `Hello`, `ConnectOK`, and first frame negotiation; race-free `readFrameWithTimeout`.
  - Fail-closed `-quic-obfs-psk` (`HYNEXT_QUIC_OBFS_PSK`) for multi-user QUIC obfs + `obfs_psk` in `hynext://` URI + redacted URI parse errors.
  - Async bounded `peekTLSListener` (evicts oldest silent pending peek on saturation, separate `decoySem` and `tlsQueueSem`, clean `pending.Remove` + `doneCh` shutdown) and `close_notify` on `tls.Conn`.
  - Header-draining `defaultDecoyHandler`.
  - QUIC `MaxIdleTimeout` coupled to `-io-timeout` (floor `60s`), `20ms` delayed `CloseWithError` + `onClose` flush.
  - `-max-rate-mbps` CLI ceiling for `AdaptiveHumanCC`, atomic `SIGHUP` `users.json` reload, padded `FrameTypeRekey` (`39-263 B` body).
- **Pre-Release Hardening (`v0.19.0`):**
  - Valid 20-byte RFC 5389 `STUN` mode (random type, 4-byte-aligned length, magic cookie, 12-byte random transaction ID) and lock-free `atomic.Pointer[net.UDPAddr]` canonical address in `ObfsPacketConn`.
  - `sing-box`-compatible `Outbound`: `ListenPacket(ctx, network, address)` with lifetime decoupled from setup `ctx`, atomic `WriteTo`/`Close`, and `Hello`/TLS binding in non-mux `DialContext`.
  - Hardened experimental `HTTPAsset` `net.Conn` transport (POST-only session creation, session cap + TTL eviction, optional Cookie auth token, `410 Gone` EOF, jittered `204` backoff, per-request deadlines).
  - Preserved genuine browser `ALPN ["h2","http/1.1"]` in `uTLS`, graceful `-tls-desync` disable when `-tls-fp go`.
  - Refreshed `README.md`, `docs/HYNEXT_SPEC.md`, `docs/ROADMAP.md`, and corrected `docs/CADDY_TCP_FALLBACK.md` to `caddy-l4`.

---

## Remaining / `v1.0.0`

- Wire the experimental `HTTPAsset` transport as a `-transport http` CLI flag (and optional CDN fallback).
- Support serving primary QUIC/UDP on standard port **`443`** and document/automate optional server-side UDP range handling without manual `nftables`.
- Rotate `DatagramAEAD` keys on `FrameTypeRekey` epoch changes.
- Implement `min_iat_ms`/`max_iat_ms` write pacing (or remove unused fields from `.mimic.json`).
- Native `sing-box` core adapter package for direct NekoBox/NekoRay integration without the `127.0.0.1:1088` SOCKS5 bridge.
- Final secret/history audit, wire-format freeze, switch `siml1ght/Hy2-Next` from Private to Public, and optional `2s-ui` panel integration.
