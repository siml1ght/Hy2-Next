package main

import (
	"crypto/tls"
	"net"
	"time"

	"github.com/siml1ght/Hy2-Next/hynext"
)

type peekPrefixConn struct {
	net.Conn
	prefix []byte
}

func (c *peekPrefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// peekTLSListener inspects the first byte of each accepted TCP connection.
// TLS ClientHello (0x16) is handed to tls.Server and returned to ProxyServer;
// plain HTTP or other non-TLS probes are routed straight to the HTTP decoy
// instead of failing inside tls.Listener without a response.
type peekTLSListener struct {
	net.Listener
	tlsCfg    *tls.Config
	hsTimeout time.Duration
	decoyFn   func(net.Conn)
}

func newPeekTLSListener(ln net.Listener, tlsCfg *tls.Config, hsTimeout time.Duration, decoyFn func(net.Conn)) net.Listener {
	if hsTimeout <= 0 {
		hsTimeout = 5 * time.Second
	}
	if decoyFn == nil {
		decoyFn = hynext.DefaultDecoyHandler
	}
	return &peekTLSListener{
		Listener:  ln,
		tlsCfg:    tlsCfg,
		hsTimeout: hsTimeout,
		decoyFn:   decoyFn,
	}
}

func (l *peekTLSListener) Accept() (net.Conn, error) {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		var first [1]byte
		_ = raw.SetReadDeadline(time.Now().Add(l.hsTimeout))
		n, rerr := raw.Read(first[:])
		_ = raw.SetReadDeadline(time.Time{})
		if n == 0 || rerr != nil {
			_ = raw.Close()
			continue
		}
		pc := &peekPrefixConn{Conn: raw, prefix: first[:n]}
		if first[0] != 0x16 {
			// Plain HTTP or non-TLS probe: serve decoy directly and continue accepting.
			go func(c net.Conn) {
				defer c.Close()
				l.decoyFn(c)
			}(pc)
			continue
		}
		return tls.Server(pc, l.tlsCfg), nil
	}
}
