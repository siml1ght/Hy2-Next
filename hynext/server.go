package hynext

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"time"
)

// ServerConfig configures the v0.1 HyNext prototype server.
type ServerConfig struct {
	PSK              []byte
	Profile          *MimicProfile
	MaxClockSkew     time.Duration
	HandshakeTimeout time.Duration
	IOTimeout        time.Duration
	MaxPayloadBytes  int
	ReplayCache      *ReplayCache
	// DecoyHandler receives every unauthenticated, malformed, expired, or replayed connection.
	// Its conn replays any already-peeked handshake bytes transparently.
	DecoyHandler func(conn net.Conn)
	Now          func() time.Time
}

// Server accepts connections, performs Zero-Signature Handshake with decoy fallback,
// and echoes mimic-framed payloads back to authenticated clients.
type Server struct {
	cfg   ServerConfig
	cache *ReplayCache
	wg    sync.WaitGroup
}

// NewServer constructs a HyNext v0.1 server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if len(cfg.PSK) == 0 {
		return nil, errors.New("hynext: empty server PSK")
	}
	if cfg.Profile == nil {
		cfg.Profile = DefaultMimicProfile()
	} else if err := cfg.Profile.Validate(); err != nil {
		return nil, err
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 3 * time.Second
	}
	if cfg.IOTimeout <= 0 {
		cfg.IOTimeout = 3 * time.Second
	}
	if cfg.MaxPayloadBytes <= 0 {
		cfg.MaxPayloadBytes = 4 * 1024 * 1024
	}
	if cfg.DecoyHandler == nil {
		cfg.DecoyHandler = defaultDecoyHandler
	}
	cache, err := serverReplayCache(cfg.ReplayCache, cfg.MaxClockSkew)
	if err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, cache: cache}, nil
}

// Serve accepts connections from ln until ln is closed.
func (s *Server) Serve(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.wg.Wait()
			return err
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.HandleConn(c)
		}(conn)
	}
}

// HandleConn processes a single connection with decoy fallback on any auth failure.
func (s *Server) HandleConn(conn net.Conn) {
	defer conn.Close()
	ok, nextConn, _ := ServerHandshake(
		conn,
		s.cfg.PSK,
		s.cache,
		s.cfg.MaxClockSkew,
		s.cfg.HandshakeTimeout,
		s.cfg.Now,
	)
	if !ok {
		s.cfg.DecoyHandler(nextConn)
		return
	}

	fc := NewFrameConn(nextConn, s.cfg.Profile, s.cfg.IOTimeout)
	data, _, err := fc.ReadAllData(s.cfg.MaxPayloadBytes)
	if err != nil {
		return
	}
	if _, err := fc.WriteData(data); err != nil {
		return
	}
	_ = fc.WriteClose()
}

// defaultDecoyHandler answers with a minimal, neutral HTTP 200 OK without any
// Server header or proxy/auth leak (never 401/407/502).
// DefaultDecoyHandler responds to plain HTTP probes with a benign 200 OK page.
func DefaultDecoyHandler(conn net.Conn) { defaultDecoyHandler(conn) }

func defaultDecoyHandler(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var sink [1024]byte
	total := 0
	for total < len(sink) {
		n, err := conn.Read(sink[total:])
		total += n
		if err != nil || bytes.Contains(sink[:total], []byte("\r\n\r\n")) {
			break
		}
	}
	_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 28\r\nConnection: close\r\n\r\n<!doctype html><html></html>"))
}

// ClientConfig configures the v0.1 HyNext prototype client.
type ClientConfig struct {
	PSK              []byte
	Profile          *MimicProfile
	HandshakeTimeout time.Duration
	IOTimeout        time.Duration
	MaxResponseBytes int
	Now              func() time.Time
}

// Echo dials addr (using net.Dialer), authenticates with Zero-Signature Handshake,
// sends payload in mimic-framed chunks, and returns the echoed response and stats.
func Echo(addr string, cfg ClientConfig, payload []byte) ([]byte, FrameStats, FrameStats, error) {
	if cfg.Profile == nil {
		cfg.Profile = DefaultMimicProfile()
	} else if err := cfg.Profile.Validate(); err != nil {
		return nil, FrameStats{}, FrameStats{}, err
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 3 * time.Second
	}
	if cfg.IOTimeout <= 0 {
		cfg.IOTimeout = 3 * time.Second
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = 4 * 1024 * 1024
	}
	conn, err := net.DialTimeout("tcp", addr, cfg.HandshakeTimeout)
	if err != nil {
		return nil, FrameStats{}, FrameStats{}, err
	}
	defer conn.Close()

	return EchoConn(conn, cfg, payload)
}

// EchoConn runs the client protocol exchange over an existing net.Conn.
func EchoConn(conn net.Conn, cfg ClientConfig, payload []byte) ([]byte, FrameStats, FrameStats, error) {
	if err := ClientHandshake(conn, cfg.PSK, cfg.HandshakeTimeout, cfg.Now); err != nil {
		return nil, FrameStats{}, FrameStats{}, err
	}
	fc := NewFrameConn(conn, cfg.Profile, cfg.IOTimeout)
	sentStats, err := fc.WriteData(payload)
	if err != nil {
		return nil, sentStats, FrameStats{}, err
	}
	if err := fc.WriteClose(); err != nil {
		return nil, sentStats, FrameStats{}, err
	}
	resp, recvStats, err := fc.ReadAllData(cfg.MaxResponseBytes)
	return resp, sentStats, recvStats, err
}
