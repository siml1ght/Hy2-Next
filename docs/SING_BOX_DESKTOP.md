# Using Hy2-Next with Desktop `sing-box` GUI Clients

Every release publishes a Windows `sing-box` build with native `hynext` outbound support:

- **`sing-box-hynext-vX.Y.Z-windows-amd64.exe`** (built from `sing-box 1.12.19` with `with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_dhcp,with_acme`).

Download the latest binary from [GitHub Releases](https://github.com/siml1ght/Hy2-Next/releases/latest) and verify its checksum with `SHA256SUMS.txt`.

## Outbound JSON Example

```json
{
  "type": "hynext",
  "tag": "hynext-out",
  "server": "YOUR_SERVER_IP_OR_DOMAIN",
  "server_port": 12345,
  "psk": "YOUR_HYNEXT_PSK",
  "transport": "auto",
  "quic_obfs": true,
  "quic_obfs_mode": "stun",
  "udp_port_range": "",
  "pool": 2,
  "tls": true,
  "sni": "your.domain",
  "fingerprint": "auto",
  "tls_desync": true,
  "insecure": false,
  "burst_smear": true,
  "hello": true,
  "mux": true,
  "mimic_hop": true,
  "max_rate_mbps": 180
}
```

- Set `udp_port_range` (e.g. `"34100-34280"`) **only** if your VPS redirects that UDP range to `server_port` via `nftables`.
- Set `"insecure": true` **only** when using a self-signed certificate.

## Option 1: Standalone TUN + Clash API Web Dashboard

Save the following as `sing-box-hynext.json`, validate it, and run from an elevated PowerShell:

```powershell
.\sing-box-hynext-current.exe check -c .\sing-box-hynext.json
.\sing-box-hynext-current.exe run   -c .\sing-box-hynext.json
```

Minimal config template:

```json
{
  "log": { "level": "info", "timestamp": true },
  "dns": {
    "servers": [
      { "tag": "remote", "address": "https://1.1.1.1/dns-query", "detour": "hynext-out" },
      { "tag": "local",  "address": "local", "detour": "direct" }
    ],
    "rules": [
      { "outbound": "any", "server": "local" }
    ]
  },
  "inbounds": [
    {
      "type": "mixed",
      "tag": "mixed-in",
      "listen": "127.0.0.1",
      "listen_port": 1088
    }
  ],
  "outbounds": [
    {
      "type": "hynext",
      "tag": "hynext-out",
      "server": "YOUR_SERVER_IP",
      "server_port": 12345,
      "psk": "YOUR_HYNEXT_PSK",
      "transport": "auto",
      "quic_obfs": true,
      "quic_obfs_mode": "stun",
      "sni": "your.domain",
      "fingerprint": "auto",
      "tls_desync": true,
      "mux": true,
      "mimic_hop": true
    },
    { "type": "direct", "tag": "direct" }
  ],
  "route": {
    "auto_detect_interface": true,
    "final": "hynext-out"
  },
  "experimental": {
    "clash_api": {
      "external_controller": "127.0.0.1:9090"
    }
  }
}
```

## Option 2: Throne / NekoBox Desktop (Extra Core)

1. Open your profile → **Add profile → Extra Core**.
2. Core path: `sing-box-hynext-current.exe`.
3. Arguments: `run -c "%config%"`.
4. Paste the JSON config above (using a `mixed` inbound on `127.0.0.1:%mapping_port%` or `127.0.0.1:1088`).

## Option 3: v2rayN (Custom `sing-box` Core)

1. Replace v2rayN's `bin\sing_box\sing-box.exe` with `sing-box-hynext-current.exe`.
2. Add a **Custom Config** server pointing to your `sing-box-hynext.json`.
