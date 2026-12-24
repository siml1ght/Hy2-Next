package main

import (
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/siml1ght/Hy2-Next/hynext"
)

const defaultMaxPendingPeeks = 128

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

// peekTLSListener inspects the first byte of each accepted TCP connection
// asynchronously in a bounded worker pool so a silent/slowloris client never
// stalls Accept(). TLS ClientHello (0x16) is wrapped in tls.Server and queued
// for ProxyServer; plain HTTP/non-TLS probes go straight to the decoy handler
// within the same concurrency bound.
type peekTLSListener struct {
	net.Listener
	tlsCfg    *tls.Config
	hsTimeout time.Duration
	decoyFn   func(net.Conn)

	sem     chan struct{}
	outCh   chan net.Conn
	errCh   chan error
	doneCh  chan struct{}
	once    sync.Once
}

func newPeekTLSListener(ln net.Listener, tlsCfg *tls.Config, hsTimeout time.Duration, decoyFn func(net.Conn)) net.Listener {
	if hsTimeout <= 0 {
		hsTimeout = 5 * time.Second
	}
	if decoyFn == nil {
		decoyFn = hynext.DefaultDecoyHandler
	}
	l := &peekTLSListener{
		Listener:  ln,
		tlsCfg:    tlsCfg,
		hsTimeout: hsTimeout,
		decoyFn:   decoyFn,
		sem:       make(chan struct{}, defaultMaxPendingPeeks),
		outCh:     make(chan net.Conn, 64),
		errCh:     make(chan error, 1),
		doneCh:    make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func (l *peekTLSListener) acceptLoop() {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			select {
			case l.errCh <- err:
			default:
			}
			return
		}
		select {
		case l.sem <- struct{}{}:
			go l.handleRaw(raw)
		default:
			// Concurrency cap reached: drop immediately without stalling Accept().
			_ = raw.Close()
		}
	}
}

func (l *peekTLSListener) handleRaw(raw net.Conn) {
	defer func() { <-l.sem }()

	var first [1]byte
	_ = raw.SetReadDeadline(time.Now().Add(l.hsTimeout))
	n, _ := raw.Read(first[:])
	_ = raw.SetReadDeadline(time.Time{})
	if n == 0 {
		_ = raw.Close()
		return
	}
	pc := &peekPrefixConn{Conn: raw, prefix: first[:n]}
	if first[0] != 0x16 {
		defer pc.Close()
		l.decoyFn(pc)
		return
	}
	tlsConn := tls.Server(pc, l.tlsCfg)
	select {
	case l.outCh <- tlsConn:
	case <-l.doneCh:
		_ = tlsConn.Close()
	}
}

func (l *peekTLSListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.outCh:
		return c, nil
	case err := <-l.errCh:
		return nil, err
	case <-l.doneCh:
		return nil, net.ErrClosed
	}
}

func (l *peekTLSListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.doneCh)
		err = l.Listener.Close()
	})
	return err
}
