package main

import (
	"container/list"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/siml1ght/Hy2-Next/hynext"
)

const (
	defaultMaxPendingPeeks = 256
	defaultMaxActiveDecoys = 64
	defaultPeekReadTimeout = 1 * time.Second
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

// peekTLSListener inspects the first byte of each accepted TCP connection
// asynchronously. When the pending peek cap is reached, the oldest silent
// pending socket is evicted instead of dropping new TLS connections.
type peekTLSListener struct {
	net.Listener
	tlsCfg      *tls.Config
	peekTimeout time.Duration
	decoyFn     func(net.Conn)

	decoySem    chan struct{}
	tlsQueueSem chan struct{}
	outCh       chan net.Conn
	mu          sync.Mutex
	closed      bool
	pending     *list.List
	fatalErr    error
	doneCh      chan struct{}
	once        sync.Once
}

func newPeekTLSListener(ln net.Listener, tlsCfg *tls.Config, hsTimeout time.Duration, decoyFn func(net.Conn)) net.Listener {
	peekTimeout := defaultPeekReadTimeout
	if hsTimeout > 0 && hsTimeout < peekTimeout {
		peekTimeout = hsTimeout
	}
	if decoyFn == nil {
		decoyFn = hynext.DefaultDecoyHandler
	}
	l := &peekTLSListener{
		Listener:    ln,
		tlsCfg:      tlsCfg,
		peekTimeout: peekTimeout,
		decoyFn:     decoyFn,
		decoySem:    make(chan struct{}, defaultMaxActiveDecoys),
		tlsQueueSem: make(chan struct{}, defaultMaxPendingPeeks),
		outCh:       make(chan net.Conn, 64),
		pending:     list.New(),
		doneCh:      make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func (l *peekTLSListener) trackPending(raw net.Conn) *list.Element {
	var evicted net.Conn
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		_ = raw.Close()
		return nil
	}
	if l.pending.Len() >= defaultMaxPendingPeeks {
		if front := l.pending.Front(); front != nil {
			evicted = front.Value.(net.Conn)
			l.pending.Remove(front)
		}
	}
	elem := l.pending.PushBack(raw)
	l.mu.Unlock()
	if evicted != nil {
		_ = evicted.Close()
	}
	return elem
}

func (l *peekTLSListener) untrackPending(elem *list.Element) {
	if elem == nil {
		return
	}
	l.mu.Lock()
	l.pending.Remove(elem)
	l.mu.Unlock()
}

func (l *peekTLSListener) acceptLoop() {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			select {
			case <-l.doneCh:
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			l.mu.Lock()
			l.fatalErr = err
			l.mu.Unlock()
			l.Close()
			return
		}
		elem := l.trackPending(raw)
		if elem == nil {
			continue
		}
		go l.handleRaw(raw, elem)
	}
}

func (l *peekTLSListener) handleRaw(raw net.Conn, elem *list.Element) {
	var first [1]byte
	_ = raw.SetReadDeadline(time.Now().Add(l.peekTimeout))
	n, _ := raw.Read(first[:])
	_ = raw.SetReadDeadline(time.Time{})
	l.untrackPending(elem)

	if n == 0 {
		_ = raw.Close()
		return
	}
	pc := &peekPrefixConn{Conn: raw, prefix: first[:n]}
	if first[0] != 0x16 {
		select {
		case <-l.doneCh:
			_ = pc.Close()
			return
		default:
		}
		select {
		case l.decoySem <- struct{}{}:
			defer func() {
				<-l.decoySem
				_ = pc.Close()
			}()
			l.decoyFn(pc)
		default:
			_ = pc.Close()
		}
		return
	}
	select {
	case l.tlsQueueSem <- struct{}{}:
		defer func() { <-l.tlsQueueSem }()
	default:
		_ = pc.Close()
		return
	}
	tlsConn := tls.Server(pc, l.tlsCfg)
	qTimer := time.NewTimer(l.peekTimeout)
	defer qTimer.Stop()
	select {
	case l.outCh <- tlsConn:
	case <-qTimer.C:
		_ = tlsConn.Close()
	case <-l.doneCh:
		_ = tlsConn.Close()
	}
}

func (l *peekTLSListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.outCh:
		return c, nil
	case <-l.doneCh:
		l.mu.Lock()
		err := l.fatalErr
		l.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	}
}

func (l *peekTLSListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.doneCh)
		err = l.Listener.Close()
		l.mu.Lock()
		l.closed = true
		var toClose []net.Conn
		for front := l.pending.Front(); front != nil; front = l.pending.Front() {
			toClose = append(toClose, front.Value.(net.Conn))
			l.pending.Remove(front)
		}
		l.mu.Unlock()
		for _, c := range toClose {
			_ = c.Close()
		}
		for {
			select {
			case c := <-l.outCh:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return err
}
