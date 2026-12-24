package hynext

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	defaultHTTPAssetPrefix = "/assets/chunk-"
	httpAssetMaxChunk      = 64 * 1024
)

// HTTPAssetConfig configures the optional 3rd HTTP/asset-like fallback transport.
// Traffic uses ordinary GET/POST requests to static-looking asset URLs with
// application/octet-stream bodies and no custom x-padding headers.
type HTTPAssetConfig struct {
	BaseURL string // e.g. "https://assets.example.com"
	Prefix  string // defaults to "/assets/chunk-"
	Client  *http.Client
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

// HTTPAssetServer terminates HTTP/asset-like fallback sessions and passes each
// logical session into a user-supplied handler (e.g. ProxyServer.HandleConn).
type HTTPAssetServer struct {
	prefix  string
	mu      sync.Mutex
	sess    map[string]*httpAssetSession
	handler func(io.ReadWriteCloser)
}

// NewHTTPAssetServer creates an HTTPAssetServer serving under prefix.
func NewHTTPAssetServer(prefix string, handler func(io.ReadWriteCloser)) *HTTPAssetServer {
	if prefix == "" {
		prefix = defaultHTTPAssetPrefix
	}
	return &HTTPAssetServer{
		prefix:  prefix,
		sess:    make(map[string]*httpAssetSession),
		handler: handler,
	}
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

func (s *HTTPAssetServer) getOrCreate(id string) *httpAssetSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.sess[id]; ok {
		existing.lastActive = time.Now()
		return existing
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
// requests without custom VPN headers or x-padding signatures.
func (s *HTTPAssetServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := s.sessionID(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	sess := s.getOrCreate(id)
	switch r.Method {
	case http.MethodPost:
		data, err := io.ReadAll(io.LimitReader(r.Body, httpAssetMaxChunk+1))
		if err != nil || len(data) > httpAssetMaxChunk {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if len(data) > 0 {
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
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		select {
		case chunk := <-sess.toClient:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(chunk)
		case <-sess.done:
			// Always drain any already-buffered response chunk before signaling EOF.
			select {
			case chunk := <-sess.toClient:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(chunk)
			default:
				s.mu.Lock()
				delete(s.sess, id)
				s.mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
			}
		case <-r.Context().Done():
			return
		case <-time.After(15 * time.Second):
			w.WriteHeader(http.StatusNoContent)
		}
	case http.MethodDelete:
		sess.close()
		s.mu.Lock()
		delete(s.sess, id)
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// DialHTTPAsset opens a full-duplex session over ordinary HTTP GET/POST asset requests.
func DialHTTPAsset(ctx context.Context, cfg HTTPAssetConfig) (io.ReadWriteCloser, error) {
	if cfg.BaseURL == "" {
		return nil, errors.New("hynext: empty HTTPAsset BaseURL")
	}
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
	endpoint := fmt.Sprintf("%s%s%s.bin", cfg.BaseURL, prefix, hex.EncodeToString(idBytes[:]))

	dctx, cancel := context.WithCancel(ctx)
	c := &httpAssetClient{
		ctx:      dctx,
		cancel:   cancel,
		client:   client,
		endpoint: endpoint,
	}
	return c, nil
}

type httpAssetClient struct {
	ctx      context.Context
	cancel   context.CancelFunc
	client   *http.Client
	endpoint string

	mu     sync.Mutex
	unread []byte
	closed bool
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
	c.mu.Unlock()
	if closed {
		return 0, io.EOF
	}
	for {
		req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, c.endpoint, nil)
		if err != nil {
			return 0, err
		}
		resp, err := c.client.Do(req)
		if err != nil {
			return 0, err
		}
		body, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rerr != nil {
			return 0, rerr
		}
		if resp.StatusCode == http.StatusNoContent {
			if c.ctx.Err() != nil {
				return 0, io.EOF
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return 0, fmt.Errorf("hynext: http asset read status %d", resp.StatusCode)
		}
		if len(body) == 0 {
			continue
		}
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
	total := 0
	for len(p) > 0 {
		chunkLen := min(len(p), httpAssetMaxChunk)
		req, err := http.NewRequestWithContext(c.ctx, http.MethodPost, c.endpoint, bytes.NewReader(p[:chunkLen]))
		if err != nil {
			return total, err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := c.client.Do(req)
		if err != nil {
			return total, err
		}
		_ = resp.Body.Close()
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
	req, err := http.NewRequest(http.MethodDelete, c.endpoint, nil)
	if err == nil {
		resp, derr := c.client.Do(req)
		if derr == nil {
			_ = resp.Body.Close()
		}
	}
	return nil
}

type chanRWC struct {
	in      <-chan []byte
	out     chan<- []byte
	done    <-chan struct{}
	onClose func()
	unread  []byte
}

func (r *chanRWC) Read(p []byte) (int, error) {
	if len(r.unread) > 0 {
		n := copy(p, r.unread)
		r.unread = r.unread[n:]
		return n, nil
	}
	select {
	case chunk := <-r.in:
		n := copy(p, chunk)
		if n < len(chunk) {
			r.unread = chunk[n:]
		}
		return n, nil
	case <-r.done:
		return 0, io.EOF
	}
}

func (r *chanRWC) Write(p []byte) (int, error) {
	cp := make([]byte, len(p))
	copy(cp, p)
	select {
	case r.out <- cp:
		return len(p), nil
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
