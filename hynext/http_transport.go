package hynext

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultHTTPAssetPrefix = "/assets/chunk-"
	httpAssetMaxChunk      = 64 * 1024
	maxHTTPAssetSessions   = 128
	httpAssetSessionTTL    = 2 * time.Minute
	httpAssetPollTimeout   = 15 * time.Second
)

// HTTPAssetConfig configures the optional experimental 3rd HTTP/asset-like
// fallback transport. Traffic uses ordinary GET/POST requests to static-looking
// asset URLs with application/octet-stream bodies and no custom x-padding headers.
type HTTPAssetConfig struct {
	BaseURL   string // e.g. "https://assets.example.com"
	Prefix    string // defaults to "/assets/chunk-"
	Client    *http.Client
	AuthToken string // optional shared token sent as Cookie: sid_tok=<token>
}

type httpAssetSession struct {
	id         string
	toServer   chan []byte
	toClient   chan []byte
	done       chan struct{}
	closeOnce  sync.Once
	lastActive time.Time
}

func newHTTPAssetSession(id string) *httpAssetSession {
	return &httpAssetSession{
		id:         id,
		toServer:   make(chan []byte, 128),
		toClient:   make(chan []byte, 128),
		done:       make(chan struct{}),
		lastActive: time.Now(),
	}
}

func (s *httpAssetSession) close() {
	s.closeOnce.Do(func() {
		close(s.done)
	})
}

// HTTPAssetServer terminates experimental HTTP/asset-like fallback sessions and
// passes each logical session into a user-supplied handler (as a net.Conn).
type HTTPAssetServer struct {
	prefix      string
	maxSessions int
	ttl         time.Duration
	authToken   string
	mu          sync.Mutex
	sess        map[string]*httpAssetSession
	handler     func(io.ReadWriteCloser)
}

// NewHTTPAssetConnServer creates an HTTPAssetServer accepting a net.Conn
// handler directly (e.g. ProxyServer.HandleConn) without a type assertion.
func NewHTTPAssetConnServer(prefix string, handler func(net.Conn)) *HTTPAssetServer {
	var wrapped func(io.ReadWriteCloser)
	if handler != nil {
		wrapped = func(rwc io.ReadWriteCloser) {
			handler(rwc.(net.Conn))
		}
	}
	return NewHTTPAssetServer(prefix, wrapped)
}

// NewHTTPAssetServer creates an HTTPAssetServer serving under prefix with
// bounded session count and idle TTL eviction.
func NewHTTPAssetServer(prefix string, handler func(io.ReadWriteCloser)) *HTTPAssetServer {
	if prefix == "" {
		prefix = defaultHTTPAssetPrefix
	}
	return &HTTPAssetServer{
		prefix:      prefix,
		maxSessions: maxHTTPAssetSessions,
		ttl:         httpAssetSessionTTL,
		sess:        make(map[string]*httpAssetSession),
		handler:     handler,
	}
}

// SetAuthToken enables optional constant-time Cookie auth token verification.
func (s *HTTPAssetServer) SetAuthToken(token string) {
	s.mu.Lock()
	s.authToken = token
	s.mu.Unlock()
}

func (s *HTTPAssetServer) checkAuth(r *http.Request) bool {
	s.mu.Lock()
	tok := s.authToken
	s.mu.Unlock()
	if tok == "" {
		return true
	}
	c, err := r.Cookie("sid_tok")
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(tok)) == 1
}

func (s *HTTPAssetServer) sessionID(path string) (string, bool) {
	if len(path) <= len(s.prefix)+4 {
		return "", false
	}
	if path[:len(s.prefix)] != s.prefix || path[len(path)-4:] != ".bin" {
		return "", false
	}
	id := path[len(s.prefix) : len(path)-4]
	if len(id) < 8 || len(id) > 64 {
		return "", false
	}
	return id, true
}

func (s *HTTPAssetServer) evictExpiredLocked(now time.Time) {
	if s.ttl <= 0 {
		return
	}
	for id, sess := range s.sess {
		if now.Sub(sess.lastActive) > s.ttl {
			sess.close()
			delete(s.sess, id)
		}
	}
}

// StartSweeper starts a background goroutine that periodically evicts expired
// idle sessions even when no new HTTP requests arrive. Call the returned stop
// function to terminate it cleanly.
func (s *HTTPAssetServer) StartSweeper(interval time.Duration) (stop func()) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	stopCh := make(chan struct{})
	var once sync.Once
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case now := <-ticker.C:
				s.mu.Lock()
				s.evictExpiredLocked(now)
				s.mu.Unlock()
			}
		}
	}()
	return func() {
		once.Do(func() { close(stopCh) })
	}
}

func (s *HTTPAssetServer) get(id string) *httpAssetSession {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpiredLocked(now)
	existing, ok := s.sess[id]
	if !ok {
		return nil
	}
	existing.lastActive = now
	return existing
}

func (s *HTTPAssetServer) getOrCreate(id string) *httpAssetSession {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpiredLocked(now)
	if existing, ok := s.sess[id]; ok {
		existing.lastActive = now
		return existing
	}
	if s.maxSessions > 0 && len(s.sess) >= s.maxSessions {
		return nil
	}
	sess := newHTTPAssetSession(id)
	s.sess[id] = sess
	if s.handler != nil {
		go func() {
			defer sess.close()
			s.handler(&chanRWC{in: sess.toServer, out: sess.toClient, done: sess.done, onClose: sess.close})
		}()
	}
	return sess
}

// ServeHTTP handles ordinary GET (downlink poll) and POST (uplink chunk) asset
// requests without custom VPN headers or x-padding signatures. Only POST may
// allocate a new session, preventing GET-only probe floods.
func (s *HTTPAssetServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := s.sessionID(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if !s.checkAuth(r) {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodPost:
		data, err := io.ReadAll(io.LimitReader(r.Body, httpAssetMaxChunk+1))
		if err != nil || len(data) > httpAssetMaxChunk {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		sess := s.getOrCreate(id)
		if sess == nil {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		if len(data) > 0 {
			select {
			case <-sess.done:
				w.WriteHeader(http.StatusGone)
				return
			default:
			}
			select {
			case sess.toServer <- data:
			case <-sess.done:
				w.WriteHeader(http.StatusGone)
				return
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		sess := s.get(id)
		if sess == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		timer := time.NewTimer(httpAssetPollTimeout)
		defer timer.Stop()
		select {
		case chunk := <-sess.toClient:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(chunk)
		case <-sess.done:
			// Drain buffered response chunks one at a time; delete and return
			// 410 Gone only after the downlink buffer is completely empty.
			select {
			case chunk := <-sess.toClient:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(chunk)
			default:
				s.mu.Lock()
				delete(s.sess, id)
				s.mu.Unlock()
				w.WriteHeader(http.StatusGone)
			}
		case <-r.Context().Done():
			return
		case <-timer.C:
			w.WriteHeader(http.StatusNoContent)
		}
	case http.MethodDelete:
		sess := s.get(id)
		if sess != nil {
			sess.close()
			s.mu.Lock()
			delete(s.sess, id)
			s.mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// DialHTTPAsset opens a full-duplex net.Conn session over ordinary HTTP
// GET/POST asset requests.
func DialHTTPAsset(ctx context.Context, cfg HTTPAssetConfig) (net.Conn, error) {
	if cfg.BaseURL == "" {
		return nil, errors.New("hynext: empty HTTPAsset BaseURL")
	}
	base := strings.TrimRight(cfg.BaseURL, "/")
	prefix := cfg.Prefix
	if prefix == "" {
		prefix = defaultHTTPAssetPrefix
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: 25 * time.Second}
	}
	var idBytes [12]byte
	if _, err := io.ReadFull(rand.Reader, idBytes[:]); err != nil {
		return nil, err
	}
	endpoint := fmt.Sprintf("%s%s%s.bin", base, prefix, hex.EncodeToString(idBytes[:]))

	dctx, cancel := context.WithCancel(ctx)
	return &httpAssetClient{
		ctx:       dctx,
		cancel:    cancel,
		client:    client,
		endpoint:  endpoint,
		authToken: cfg.AuthToken,
	}, nil
}

type httpAssetClient struct {
	ctx       context.Context
	cancel    context.CancelFunc
	client    *http.Client
	endpoint  string
	authToken string

	mu        sync.Mutex
	unread    []byte
	closed    bool
	rDeadline time.Time
	wDeadline time.Time
}

func (c *httpAssetClient) attachAuth(req *http.Request) {
	if c.authToken != "" {
		req.AddCookie(&http.Cookie{Name: "sid_tok", Value: c.authToken})
	}
}

func (c *httpAssetClient) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.unread) > 0 {
		n := copy(p, c.unread)
		c.unread = c.unread[n:]
		c.mu.Unlock()
		return n, nil
	}
	closed := c.closed
	dl := c.rDeadline
	c.mu.Unlock()
	if closed {
		return 0, io.EOF
	}
	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}

	backoff := 25 * time.Millisecond
	for {
		rctx := c.ctx
		var rcancel context.CancelFunc
		if !dl.IsZero() {
			rctx, rcancel = context.WithDeadline(c.ctx, dl)
		}
		req, err := http.NewRequestWithContext(rctx, http.MethodGet, c.endpoint, nil)
		if err != nil {
			if rcancel != nil {
				rcancel()
			}
			return 0, err
		}
		c.attachAuth(req)
		resp, err := c.client.Do(req)
		if err != nil {
			if rcancel != nil {
				rcancel()
			}
			if !dl.IsZero() && errors.Is(err, context.DeadlineExceeded) {
				return 0, os.ErrDeadlineExceeded
			}
			return 0, err
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, httpAssetMaxChunk+1))
		_ = resp.Body.Close()
		if rcancel != nil {
			rcancel()
		}
		if rerr != nil {
			return 0, rerr
		}
		if len(body) > httpAssetMaxChunk {
			return 0, errors.New("hynext: http asset chunk exceeds maximum size")
		}
		if resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound {
			return 0, io.EOF
		}
		if resp.StatusCode == http.StatusNoContent || (resp.StatusCode == http.StatusOK && len(body) == 0) {
			if c.ctx.Err() != nil {
				return 0, io.EOF
			}
			wait := backoff
			if backoff < 200*time.Millisecond {
				backoff = min(backoff*2, 200*time.Millisecond)
			}
			t := time.NewTimer(wait)
			if !dl.IsZero() {
				rem := time.Until(dl)
				if rem <= 0 {
					t.Stop()
					return 0, os.ErrDeadlineExceeded
				}
				if rem < wait {
					t.Reset(rem)
				}
			}
			select {
			case <-t.C:
				if !dl.IsZero() && !time.Now().Before(dl) {
					return 0, os.ErrDeadlineExceeded
				}
				continue
			case <-c.ctx.Done():
				t.Stop()
				return 0, io.EOF
			}
		}
		if resp.StatusCode != http.StatusOK {
			return 0, fmt.Errorf("hynext: http asset read status %d", resp.StatusCode)
		}
		backoff = 25 * time.Millisecond
		n := copy(p, body)
		if n < len(body) {
			c.mu.Lock()
			c.unread = append(c.unread[:0], body[n:]...)
			c.mu.Unlock()
		}
		return n, nil
	}
}

func (c *httpAssetClient) Write(p []byte) (int, error) {
	c.mu.Lock()
	dl := c.wDeadline
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}
	total := 0
	for len(p) > 0 {
		wctx := c.ctx
		var wcancel context.CancelFunc
		if !dl.IsZero() {
			wctx, wcancel = context.WithDeadline(c.ctx, dl)
		}
		chunkLen := min(len(p), httpAssetMaxChunk)
		req, err := http.NewRequestWithContext(wctx, http.MethodPost, c.endpoint, bytes.NewReader(p[:chunkLen]))
		if err != nil {
			if wcancel != nil {
				wcancel()
			}
			return total, err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		c.attachAuth(req)
		resp, err := c.client.Do(req)
		if wcancel != nil {
			wcancel()
		}
		if err != nil {
			if !dl.IsZero() && errors.Is(err, context.DeadlineExceeded) {
				return total, os.ErrDeadlineExceeded
			}
			return total, err
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusGone {
			return total, io.ErrClosedPipe
		}
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
			return total, fmt.Errorf("hynext: http asset write status %d", resp.StatusCode)
		}
		total += chunkLen
		p = p[chunkLen:]
	}
	return total, nil
}

func (c *httpAssetClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	c.cancel()
	dctx, dcancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer dcancel()
	req, err := http.NewRequestWithContext(dctx, http.MethodDelete, c.endpoint, nil)
	if err == nil {
		c.attachAuth(req)
		resp, derr := c.client.Do(req)
		if derr == nil {
			_ = resp.Body.Close()
		}
	}
	return nil
}

func (c *httpAssetClient) LocalAddr() net.Addr  { return dummyAddr("http-asset-local") }
func (c *httpAssetClient) RemoteAddr() net.Addr { return dummyAddr(c.endpoint) }

func (c *httpAssetClient) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.rDeadline = t
	c.wDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *httpAssetClient) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *httpAssetClient) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wDeadline = t
	c.mu.Unlock()
	return nil
}

type dummyAddr string

func (a dummyAddr) Network() string { return "http-asset" }
func (a dummyAddr) String() string  { return string(a) }

type chanRWC struct {
	in        <-chan []byte
	out       chan<- []byte
	done      <-chan struct{}
	onClose   func()
	mu        sync.Mutex
	unread    []byte
	rDeadline time.Time
	wDeadline time.Time
}

func (r *chanRWC) Read(p []byte) (int, error) {
	r.mu.Lock()
	if len(r.unread) > 0 {
		n := copy(p, r.unread)
		r.unread = r.unread[n:]
		r.mu.Unlock()
		return n, nil
	}
	dl := r.rDeadline
	r.mu.Unlock()

	var timerC <-chan time.Time
	if !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(rem)
		defer t.Stop()
		timerC = t.C
	}
	select {
	case chunk := <-r.in:
		n := copy(p, chunk)
		if n < len(chunk) {
			r.mu.Lock()
			r.unread = chunk[n:]
			r.mu.Unlock()
		}
		return n, nil
	case <-timerC:
		return 0, os.ErrDeadlineExceeded
	case <-r.done:
		return 0, io.EOF
	}
}

func (r *chanRWC) Write(p []byte) (int, error) {
	r.mu.Lock()
	dl := r.wDeadline
	r.mu.Unlock()

	var timerC <-chan time.Time
	if !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(rem)
		defer t.Stop()
		timerC = t.C
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	select {
	case r.out <- cp:
		return len(p), nil
	case <-timerC:
		return 0, os.ErrDeadlineExceeded
	case <-r.done:
		return 0, io.ErrClosedPipe
	}
}

func (r *chanRWC) Close() error {
	if r.onClose != nil {
		r.onClose()
	}
	return nil
}

func (r *chanRWC) LocalAddr() net.Addr  { return dummyAddr("http-asset-srv") }
func (r *chanRWC) RemoteAddr() net.Addr { return dummyAddr("http-asset-cli") }

func (r *chanRWC) SetDeadline(t time.Time) error {
	r.mu.Lock()
	r.rDeadline = t
	r.wDeadline = t
	r.mu.Unlock()
	return nil
}

func (r *chanRWC) SetReadDeadline(t time.Time) error {
	r.mu.Lock()
	r.rDeadline = t
	r.mu.Unlock()
	return nil
}

func (r *chanRWC) SetWriteDeadline(t time.Time) error {
	r.mu.Lock()
	r.wDeadline = t
	r.mu.Unlock()
	return nil
}
