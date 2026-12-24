package hynext

import (
	"io"
	"net"
	"sync"
	"time"
)

const (
	defaultDesyncDelay = 2 * time.Millisecond
)

// ClientHelloSplitter implements PacketDesync in userspace by splitting the
// initial outbound TLS ClientHello record into multiple TCP writes so naive
// single-packet DPI/SNI parsers cannot inspect it in one contiguous segment.
type ClientHelloSplitter struct {
	SplitOffset int
	ChunkDelay  time.Duration
}

// NewClientHelloSplitter creates a splitter with sensible defaults.
func NewClientHelloSplitter() *ClientHelloSplitter {
	return &ClientHelloSplitter{
		SplitOffset: 5, // splits right after TLS record header; adds mid-payload split below
		ChunkDelay:  defaultDesyncDelay,
	}
}

func (s *ClientHelloSplitter) Name() string {
	return "tls-clienthello-split"
}

// TransformOutbound splits packet into 2–3 chunks when packet looks like a TLS
// handshake record (content type 0x16, version 0x03 0x01/0x03) and is long enough.
func (s *ClientHelloSplitter) TransformOutbound(packet []byte) ([][]byte, error) {
	if len(packet) < 32 || packet[0] != 0x16 || packet[1] != 0x03 {
		return [][]byte{packet}, nil
	}
	first := s.SplitOffset
	if first <= 0 || first >= len(packet)-1 {
		first = 5
	}
	mid := len(packet) / 2
	if mid <= first || mid >= len(packet)-1 {
		return [][]byte{packet[:first], packet[first:]}, nil
	}
	return [][]byte{packet[:first], packet[first:mid], packet[mid:]}, nil
}

// desyncConn wraps a net.Conn and applies PacketDesync strictly to the very first
// outbound Write call; all subsequent writes pass directly to the underlying conn.
type desyncConn struct {
	net.Conn
	mu     sync.Mutex
	done   bool
	desync PacketDesync
	delay  time.Duration
}

// WrapDesyncConn wraps conn so its first Write is transformed by d.
func WrapDesyncConn(conn net.Conn, d PacketDesync, delay time.Duration) net.Conn {
	if d == nil {
		return conn
	}
	return &desyncConn{
		Conn:   conn,
		desync: d,
		delay:  delay,
	}
}

func (c *desyncConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return c.Conn.Write(p)
	}
	c.done = true
	d := c.desync
	delay := c.delay

	chunks, err := d.TransformOutbound(p)
	if err != nil || len(chunks) <= 1 {
		return c.Conn.Write(p)
	}

	written := 0
	for i, ch := range chunks {
		n, werr := c.Conn.Write(ch)
		written += n
		if werr != nil {
			return written, werr
		}
		if n != len(ch) {
			return written, io.ErrShortWrite
		}
		if i < len(chunks)-1 && delay > 0 {
			time.Sleep(delay)
		}
	}
	return written, nil
}
