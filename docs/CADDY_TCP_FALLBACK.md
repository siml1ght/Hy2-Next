# External TLS Termination with Caddy (TCP Fallback)

For maximum `JA4S` / `ALPN (h2)` / `NewSessionTicket` parity with a standard web
server on TCP fallback, terminate TLS 1.3 at Layer 4 and forward the decrypted
raw TCP stream to a local `hynext-server -tls=false` listener.

> **Important:** Caddy's standard HTTP `reverse_proxy` **cannot** proxy raw
> binary HyNext connections (`DialUTLS13` sends the binary zero-signature
> handshake immediately after TLS, not an HTTP request, so Caddy HTTP returns
> `400 Bad Request`). Use **`caddy-l4`** for raw HyNext TCP fallback.

## Example `caddy-l4` JSON Configuration (Raw HyNext TCP Fallback)

```json
{
  "apps": {
    "layer4": {
      "servers": {
        "hynext_tcp": {
          "listen": [":443"],
          "routes": [
            {
              "match": [{ "tls": { "sni": ["assets.example.com"] } }],
              "handle": [
                { "handler": "tls" },
                { "handler": "proxy", "upstreams": [{ "dial": ["127.0.0.1:19444"] }] }
              ]
            }
          ]
        }
      }
    }
  }
}
```

Run the backend with `-tls=false -listen 127.0.0.1:19444` (never expose `-tls=false`
on a public interface).

## Experimental HTTP Asset Transport Only

A standard Caddy HTTP `reverse_proxy` applies **only** to the experimental
library-level `HTTPAssetServer` (`hynext/http_transport.go`), which is not yet
wired as a `-transport http` CLI flag:

```caddyfile
assets.example.com {
    reverse_proxy /assets/chunk-*.bin 127.0.0.1:19445
    file_server {
        root /var/www/decoy
    }
}
```

## Notes

- Keep QUIC/UDP directly on `hynext-server` (`-quic=true -quic-obfs=true`) so
  `ObfsPacketConn v2`, in-session port hopping, and `QUIC DATAGRAM` remain active.
- When running `hynext-server` on UDP `:443`, ensure no other process (such as
  Caddy HTTP/3) binds `udp:443` on the same IP (`protocols h1 h2` in Caddy global
  options disables Caddy's `udp:443` listener).
