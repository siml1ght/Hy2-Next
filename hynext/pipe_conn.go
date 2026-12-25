package hynext

import (
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const defaultPipeBufSize = 64 * 1024

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

type pipeHalf struct {
	mu          sync.Mutex
	rCond       *sync.Cond
	wCond       *sync.Cond
	buf         []byte
	cap         int
	writeClosed bool
	readClosed  bool
	rDeadline   time.Time
	wDeadline   time.Time
	rTimer      *time.Timer
	wTimer      *time.Timer
}

func newPipeHalf(capacity int) *pipeHalf {
	if capacity <= 0 {
		capacity = defaultPipeBufSize
	}
	h := &pipeHalf{cap: capacity}
	h.rCond = sync.NewCond(&h.mu)
	h.wCond = sync.NewCond(&h.mu)
	return h
}

func (h *pipeHalf) read(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for len(h.buf) == 0 {
		if h.readClosed {
			return 0, net.ErrClosed
		}
		if h.writeClosed {
			return 0, io.EOF
		}
		if !h.rDeadline.IsZero() && !time.Now().Before(h.rDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		h.rCond.Wait()
	}
	n := copy(p, h.buf)
	if n == len(h.buf) {
		h.buf = h.buf[:0]
	} else {
		rem := copy(h.buf, h.buf[n:])
		h.buf = h.buf[:rem]
	}
	h.wCond.Broadcast()
	return n, nil
}

func (h *pipeHalf) write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	written := 0
	for written < len(p) {
		if h.writeClosed || h.readClosed {
			return written, io.ErrClosedPipe
		}
		if !h.wDeadline.IsZero() && !time.Now().Before(h.wDeadline) {
			return written, os.ErrDeadlineExceeded
		}
		avail := h.cap - len(h.buf)
		if avail <= 0 {
			h.wCond.Wait()
			continue
		}
		chunk := len(p) - written
		if chunk > avail {
			chunk = avail
		}
		h.buf = append(h.buf, p[written:written+chunk]...)
		written += chunk
		h.rCond.Broadcast()
	}
	return written, nil
}

func (h *pipeHalf) closeWrite() {
	h.mu.Lock()
	if !h.writeClosed {
		h.writeClosed = true
		if h.wTimer != nil {
			h.wTimer.Stop()
			h.wTimer = nil
		}
		h.rCond.Broadcast()
		h.wCond.Broadcast()
	}
	h.mu.Unlock()
}

func (h *pipeHalf) closeRead() {
	h.mu.Lock()
	if !h.readClosed {
		h.readClosed = true
		if h.rTimer != nil {
			h.rTimer.Stop()
			h.rTimer = nil
		}
		h.rCond.Broadcast()
		h.wCond.Broadcast()
	}
	h.mu.Unlock()
}

func (h *pipeHalf) closeBoth() {
	h.mu.Lock()
	h.readClosed = true
	h.writeClosed = true
	if h.rTimer != nil {
		h.rTimer.Stop()
		h.rTimer = nil
	}
	if h.wTimer != nil {
		h.wTimer.Stop()
		h.wTimer = nil
	}
	h.rCond.Broadcast()
	h.wCond.Broadcast()
	h.mu.Unlock()
}

func (h *pipeHalf) setReadDeadline(t time.Time) {
	h.mu.Lock()
	h.rDeadline = t
	if h.rTimer != nil {
		h.rTimer.Stop()
		h.rTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			h.rCond.Broadcast()
		} else {
			h.rTimer = time.AfterFunc(d, func() {
				h.mu.Lock()
				h.rCond.Broadcast()
				h.mu.Unlock()
			})
		}
	}
	h.rCond.Broadcast()
	h.mu.Unlock()
}

func (h *pipeHalf) setWriteDeadline(t time.Time) {
	h.mu.Lock()
	h.wDeadline = t
	if h.wTimer != nil {
		h.wTimer.Stop()
		h.wTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			h.wCond.Broadcast()
		} else {
			h.wTimer = time.AfterFunc(d, func() {
				h.mu.Lock()
				h.wCond.Broadcast()
				h.mu.Unlock()
			})
		}
	}
	h.wCond.Broadcast()
	h.mu.Unlock()
}

// halfCloseConn is an in-memory net.Conn that supports independent CloseWrite
// and CloseRead semantics and live deadline wakeups (unlike net.Pipe).
type halfCloseConn struct {
	in  *pipeHalf
	out *pipeHalf
}

func halfClosePipe() (*halfCloseConn, *halfCloseConn) {
	a2b := newPipeHalf(defaultPipeBufSize)
	b2a := newPipeHalf(defaultPipeBufSize)
	return &halfCloseConn{in: b2a, out: a2b}, &halfCloseConn{in: a2b, out: b2a}
}

func (c *halfCloseConn) Read(p []byte) (int, error)  { return c.in.read(p) }
func (c *halfCloseConn) Write(p []byte) (int, error) { return c.out.write(p) }
func (c *halfCloseConn) CloseWrite() error           { c.out.closeWrite(); return nil }
func (c *halfCloseConn) CloseRead() error            { c.in.closeRead(); return nil }
func (c *halfCloseConn) Close() error {
	c.in.closeRead()
	c.out.closeWrite()
	return nil
}
func (c *halfCloseConn) LocalAddr() net.Addr  { return pipeAddr{} }
func (c *halfCloseConn) RemoteAddr() net.Addr { return pipeAddr{} }
func (c *halfCloseConn) SetDeadline(t time.Time) error {
	c.in.setReadDeadline(t)
	c.out.setWriteDeadline(t)
	return nil
}
func (c *halfCloseConn) SetReadDeadline(t time.Time) error  { c.in.setReadDeadline(t); return nil }
func (c *halfCloseConn) SetWriteDeadline(t time.Time) error { c.out.setWriteDeadline(t); return nil }
