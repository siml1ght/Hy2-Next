# External TLS Termination with Caddy (TCP Fallback)

For maximum `JA4S` / `ALPN (h2)` / `NewSessionTicket` parity with a standard web
server on TCP fallback, terminate TLS 1.3 on Caddy and forward raw HTTP/HTTPS
requests to a local `hynext-server -tls=false` listener.

## Example Caddyfile

```caddyfile
assets.example.com {
    reverse_proxy /assets/chunk-*.bin 127.0.0.1:19444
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
