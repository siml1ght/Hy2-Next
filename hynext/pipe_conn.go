package hynext

import (
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const (
	defaultPipeBufSize = 64 * 1024
	initialPipeBufSize = 4 * 1024
)

type abortableConn interface {
	Abort(err error) error
}

type writeProgressConn interface {
	LastWriteProgress() time.Time
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// pipeHalf is a bounded, lazily allocated, growable O(1) ring buffer with
// independent read/write shutdown, abort errors, and reusable deadline timers.
type pipeHalf struct {
	mu                sync.Mutex
	rCond             *sync.Cond
	wCond             *sync.Cond
	buf               []byte
	maxCap            int
	head              int
	count             int
	writeClosed       bool
	readClosed        bool
	writeAbortErr     error
	readAbortErr      error
	lastWriteProgress time.Time
	rDeadline         time.Time
	wDeadline         time.Time
	rTimer            *time.Timer
	wTimer            *time.Timer
}

func newPipeHalf(capacity int) *pipeHalf {
	if capacity <= 0 {
		capacity = defaultPipeBufSize
	}
	h := &pipeHalf{maxCap: capacity}
	h.rCond = sync.NewCond(&h.mu)
	h.wCond = sync.NewCond(&h.mu)
	return h
}

func (h *pipeHalf) read(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	// Explicit CloseRead immediately prevents reading even buffered bytes (P2-3).
	if h.readClosed {
		return 0, net.ErrClosed
	}
	// Expired ReadDeadline must be respected even when buffered data exists (Wave 1.2 P1-3).
	if !h.rDeadline.IsZero() && !time.Now().Before(h.rDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	for h.count == 0 {
		if h.readClosed {
			return 0, net.ErrClosed
		}
		if h.writeClosed {
			if h.writeAbortErr != nil {
				return 0, h.writeAbortErr
			}
			return 0, io.EOF
		}
		if !h.rDeadline.IsZero() && !time.Now().Before(h.rDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		h.rCond.Wait()
	}
	if h.readClosed {
		return 0, net.ErrClosed
	}
	if !h.rDeadline.IsZero() && !time.Now().Before(h.rDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	capLen := len(h.buf)
	toRead := len(p)
	if toRead > h.count {
		toRead = h.count
	}
	first := capLen - h.head
	if first > toRead {
		first = toRead
	}
	copy(p[:first], h.buf[h.head:h.head+first])
	if first < toRead {
		copy(p[first:toRead], h.buf[:toRead-first])
	}
	h.head = (h.head + toRead) % capLen
	h.count -= toRead
	h.wCond.Broadcast()
	return toRead, nil
}

func (h *pipeHalf) write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.writeClosed {
		return 0, io.ErrClosedPipe
	}
	if h.readClosed {
		if h.readAbortErr != nil {
			return 0, h.readAbortErr
		}
		return 0, io.ErrClosedPipe
	}
	if !h.wDeadline.IsZero() && !time.Now().Before(h.wDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	written := 0
	for written < len(p) {
		if h.writeClosed {
			return written, io.ErrClosedPipe
		}
		if h.readClosed {
			if h.readAbortErr != nil {
				return written, h.readAbortErr
			}
			return written, io.ErrClosedPipe
		}
		if !h.wDeadline.IsZero() && !time.Now().Before(h.wDeadline) {
			return written, os.ErrDeadlineExceeded
		}
		if len(h.buf) == 0 {
			initCap := initialPipeBufSize
			for initCap < len(p) && initCap < h.maxCap {
				initCap *= 2
			}
			if initCap > h.maxCap {
				initCap = h.maxCap
			}
			h.buf = make([]byte, initCap)
		}
		avail := len(h.buf) - h.count
		if avail <= 0 {
			if len(h.buf) < h.maxCap {
				newCap := len(h.buf) * 2
				if newCap > h.maxCap {
					newCap = h.maxCap
				}
				newBuf := make([]byte, newCap)
				first := len(h.buf) - h.head
				if first > h.count {
					first = h.count
				}
				copy(newBuf[:first], h.buf[h.head:h.head+first])
				if first < h.count {
					copy(newBuf[first:h.count], h.buf[:h.count-first])
				}
				h.buf = newBuf
				h.head = 0
				avail = newCap - h.count
			} else {
				h.wCond.Wait()
				continue
			}
		}
		capLen := len(h.buf)
		chunk := len(p) - written
		if chunk > avail {
			chunk = avail
		}
		tail := (h.head + h.count) % capLen
		first := capLen - tail
		if first > chunk {
			first = chunk
		}
		copy(h.buf[tail:tail+first], p[written:written+first])
		if first < chunk {
			copy(h.buf[:chunk-first], p[written+first:written+chunk])
		}
		h.count += chunk
		written += chunk
		h.lastWriteProgress = time.Now()
		h.rCond.Broadcast()
	}
	return written, nil
}

func (h *pipeHalf) abortWrite(err error) {
	h.mu.Lock()
	if !h.writeClosed {
		h.writeClosed = true
		if err == nil {
			err = ErrStreamReset
		}
		h.writeAbortErr = err
		if h.wTimer != nil {
			h.wTimer.Stop()
		}
		if h.rTimer != nil {
			h.rTimer.Stop()
		}
		h.rCond.Broadcast()
		h.wCond.Broadcast()
	}
	h.mu.Unlock()
}

func (h *pipeHalf) abortRead(err error) {
	h.mu.Lock()
	if !h.readClosed {
		h.readClosed = true
		if err == nil {
			err = ErrStreamReset
		}
		h.readAbortErr = err
		if h.rTimer != nil {
			h.rTimer.Stop()
		}
		if h.wTimer != nil {
			h.wTimer.Stop()
		}
		h.rCond.Broadcast()
		h.wCond.Broadcast()
	}
	h.mu.Unlock()
}

func (h *pipeHalf) lastWriteTime() time.Time {
	h.mu.Lock()
	t := h.lastWriteProgress
	h.mu.Unlock()
	return t
}

func (h *pipeHalf) closeWrite() {
	h.mu.Lock()
	if !h.writeClosed {
		h.writeClosed = true
		if h.wTimer != nil {
			h.wTimer.Stop()
		}
		if h.rTimer != nil {
			h.rTimer.Stop()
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
		}
		if h.wTimer != nil {
			h.wTimer.Stop()
		}
		h.rCond.Broadcast()
		h.wCond.Broadcast()
	}
	h.mu.Unlock()
}

func (h *pipeHalf) setReadDeadline(t time.Time) {
	h.mu.Lock()
	h.rDeadline = t
	if h.rTimer != nil {
		h.rTimer.Stop()
	}
	if !t.IsZero() && !h.readClosed {
		d := time.Until(t)
		if d > 0 {
			if h.rTimer == nil {
				h.rTimer = time.AfterFunc(d, func() {
					h.mu.Lock()
					h.rCond.Broadcast()
					h.mu.Unlock()
				})
			} else {
				h.rTimer.Reset(d)
			}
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
	}
	if !t.IsZero() && !h.writeClosed && !h.readClosed {
		d := time.Until(t)
		if d > 0 {
			if h.wTimer == nil {
				h.wTimer = time.AfterFunc(d, func() {
					h.mu.Lock()
					h.wCond.Broadcast()
					h.mu.Unlock()
				})
			} else {
				h.wTimer.Reset(d)
			}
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
func (c *halfCloseConn) Abort(err error) error {
	c.in.abortRead(err)
	c.out.abortWrite(err)
	return nil
}
func (c *halfCloseConn) LastWriteProgress() time.Time { return c.out.lastWriteTime() }
func (c *halfCloseConn) LocalAddr() net.Addr  { return pipeAddr{} }
func (c *halfCloseConn) RemoteAddr() net.Addr { return pipeAddr{} }
func (c *halfCloseConn) SetDeadline(t time.Time) error {
	c.in.setReadDeadline(t)
	c.out.setWriteDeadline(t)
	return nil
}
func (c *halfCloseConn) SetReadDeadline(t time.Time) error  { c.in.setReadDeadline(t); return nil }
func (c *halfCloseConn) SetWriteDeadline(t time.Time) error { c.out.setWriteDeadline(t); return nil }
