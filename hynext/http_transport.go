package hynext

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultHTTPAssetPrefix    = "/assets/chunk-"
	httpAssetMaxChunk         = 64 * 1024
	httpAssetChanDepth        = 32 // bounded per-direction queue depth (<= 2 MiB of 64 KiB chunks)
	maxHTTPAssetSessions      = 128
	defaultHTTPAssetPerSess   = 16
	defaultHTTPAssetPerSessG  = 2
	defaultHTTPAssetPerIP     = 32
	httpAssetUploadWindow     = 16
	httpAssetMaxUploadWindow  = 16
	httpAssetSessionTTL       = 2 * time.Minute
	httpAssetPollTimeout      = 15 * time.Second
	httpAssetPostTimeout      = 20 * time.Second
	httpAssetDeliverTimeout   = 10 * time.Second
	httpAssetWriteTimeout     = 10 * time.Second
	httpAssetCloseDrainTime   = 3 * time.Second
	httpAssetStreamHeaderSize = 4
)

var (
	errOutOfWindow    = errors.New("hynext: upload sequence outside window")
	errTruncatedFrame = errors.New("hynext: http asset stream frame truncated")
)

// HTTPAssetConfig configures the optional experimental 3rd HTTP/asset-like
// fallback transport. Traffic uses ordinary GET/POST requests to static-looking
// asset URLs with application/octet-stream bodies and no custom x-padding headers.
type HTTPAssetConfig struct {
	BaseURL        string // e.g. "https://assets.example.com"
	Prefix         string // defaults to "/assets/chunk-"
	Client         *http.Client
	AuthToken      string // optional shared token sent as Cookie: sid_tok=<token>
	UploadWindow   int    // >0 enables pipelined sequenced POST uploads up to this window (capped at 16)
	StreamDownlink bool   // true uses persistent framed GET ?m=1 streaming instead of per-chunk long-polling
}

type httpAssetSession struct {
	id         string
	toServer   chan []byte
	toClient   chan []byte
	done       chan struct{}
	closeOnce  sync.Once
	lastActive atomic.Int64
	inFlightP  atomic.Int64 // POST slots
	inFlightG  atomic.Int64 // GET slots

	// Sequenced upload reorder state (inspired by EZTunnel xhttp_carrier).
	// deliverMu is held across acceptSequenced + delivery to guarantee strict
	// FIFO ordering into toServer.
	deliverMu sync.Mutex
	nextSeq   uint64
	pending   map[uint64][]byte
}

func newHTTPAssetSession(id string) *httpAssetSession {
	s := &httpAssetSession{
		id:       id,
		toServer: make(chan []byte, httpAssetChanDepth),
		toClient: make(chan []byte, httpAssetChanDepth),
		done:     make(chan struct{}),
		pending:  make(map[uint64][]byte),
	}
	s.touch(time.Now())
	return s
}

func (s *httpAssetSession) touch(now time.Time) {
	s.lastActive.Store(now.UnixNano())
}

func (s *httpAssetSession) lastActiveTime() time.Time {
	return time.Unix(0, s.lastActive.Load())
}

func (s *httpAssetSession) close() {
	s.closeOnce.Do(func() {
		close(s.done)
	})
}

func tryAcquireSlot(counter *atomic.Int64, limit int) bool {
	if limit <= 0 {
		return true
	}
	for {
		cur := counter.Load()
		if int(cur) >= limit {
			return false
		}
		if counter.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func releaseSlot(counter *atomic.Int64, limit int) {
	if limit <= 0 {
		return
	}
	counter.Add(-1)
}

// acceptSequencedLocked MUST be called while holding s.deliverMu.
// It returns any contiguous ready prefix starting from nextSeq, whether this
// request should deliver, and an error if seq is outside the reorder window.
func (s *httpAssetSession) acceptSequencedLocked(seq uint64, data []byte, maxWindow int) ([][]byte, bool, error) {
	if maxWindow <= 0 {
		maxWindow = httpAssetUploadWindow
	}
	if seq < s.nextSeq {
		return nil, false, nil // idempotent duplicate/replay
	}
	if seq-s.nextSeq >= uint64(maxWindow) {
		return nil, false, errOutOfWindow
	}
	if seq == s.nextSeq {
		ready := [][]byte{data}
		s.nextSeq++
		for {
			next, ok := s.pending[s.nextSeq]
			if !ok {
				break
			}
			delete(s.pending, s.nextSeq)
			ready = append(ready, next)
			s.nextSeq++
		}
		return ready, true, nil
	}
	if _, exists := s.pending[seq]; exists {
		return nil, false, nil // already buffered
	}
	if len(s.pending) >= maxWindow {
		return nil, false, errOutOfWindow
	}
	s.pending[seq] = data
	return nil, true, nil
}

// HTTPAssetServer terminates experimental HTTP/asset-like fallback sessions and
// passes each logical session into a user-supplied handler (as a net.Conn).
type HTTPAssetServer struct {
	prefix          string
	maxSessions     int
	maxPerSession   int
	maxPerSessionG  int
	maxPerIP        int
	uploadWindow    int
	ttl             time.Duration
	authToken       string
	trustedProxies  []netip.Prefix

	mu       sync.Mutex
	sess     map[string]*httpAssetSession
	ipCounts map[string]int
	handler  func(io.ReadWriteCloser)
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
// bounded session count, per-session/per-IP request limits, and idle TTL eviction.
func NewHTTPAssetServer(prefix string, handler func(io.ReadWriteCloser)) *HTTPAssetServer {
	if prefix == "" {
		prefix = defaultHTTPAssetPrefix
	}
	return &HTTPAssetServer{
		prefix:         prefix,
		maxSessions:    maxHTTPAssetSessions,
		maxPerSession:  defaultHTTPAssetPerSess,
		maxPerSessionG: defaultHTTPAssetPerSessG,
		maxPerIP:       defaultHTTPAssetPerIP,
		uploadWindow:   httpAssetUploadWindow,
		ttl:            httpAssetSessionTTL,
		sess:           make(map[string]*httpAssetSession),
		ipCounts:       make(map[string]int),
		handler:        handler,
	}
}

// SetAuthToken enables optional constant-time Cookie auth token verification.
func (s *HTTPAssetServer) SetAuthToken(token string) {
	s.mu.Lock()
	s.authToken = token
	s.mu.Unlock()
}

// SetLimits configures admission control bounds (non-positive values leave a
// limit unchanged).
func (s *HTTPAssetServer) SetLimits(maxSessions, maxPerSession, maxPerIP int) {
	s.mu.Lock()
	if maxSessions > 0 {
		s.maxSessions = maxSessions
	}
	if maxPerSession > 0 {
		s.maxPerSession = maxPerSession
	}
	if maxPerIP > 0 {
		s.maxPerIP = maxPerIP
	}
	s.mu.Unlock()
}

// SetTrustedProxies configures CIDR prefixes allowed to supply client IP via
// X-Forwarded-For (parsed right-to-left, normalized via Unmap).
func (s *HTTPAssetServer) SetTrustedProxies(cidrs []string) error {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return fmt.Errorf("hynext: invalid trusted proxy CIDR %q: %w", raw, err)
		}
		prefixes = append(prefixes, p)
	}
	s.mu.Lock()
	s.trustedProxies = prefixes
	s.mu.Unlock()
	return nil
}

func (s *HTTPAssetServer) limits() (maxPerSession, maxPerSessionG, maxPerIP, uploadWindow int, trusted []netip.Prefix) {
	s.mu.Lock()
	maxPerSession = s.maxPerSession
	maxPerSessionG = s.maxPerSessionG
	maxPerIP = s.maxPerIP
	uploadWindow = s.uploadWindow
	trusted = s.trustedProxies
	s.mu.Unlock()
	if maxPerSessionG <= 0 {
		maxPerSessionG = defaultHTTPAssetPerSessG
	}
	if uploadWindow <= 0 {
		uploadWindow = httpAssetUploadWindow
	}
	return maxPerSession, maxPerSessionG, maxPerIP, uploadWindow, trusted
}

func parseNormalizedIP(raw string) (netip.Addr, bool) {
	raw = strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isTrustedProxy(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func clientIPKey(r *http.Request, trusted []netip.Prefix) string {
	remoteAddr, ok := parseNormalizedIP(r.RemoteAddr)
	if !ok {
		return r.RemoteAddr
	}
	if len(trusted) > 0 && isTrustedProxy(remoteAddr, trusted) {
		xff := r.Header.Get("X-Forwarded-For")
		if xff != "" {
			parts := strings.Split(xff, ",")
			// Walk right-to-left skipping trusted proxy hops.
			for i := len(parts) - 1; i >= 0; i-- {
				candidate, ok := parseNormalizedIP(parts[i])
				if !ok {
					break
				}
				if !isTrustedProxy(candidate, trusted) {
					return candidate.String()
				}
			}
		}
	}
	return remoteAddr.String()
}

func (s *HTTPAssetServer) acquireIP(r *http.Request, maxPerIP int, trusted []netip.Prefix) (string, bool) {
	if maxPerIP <= 0 || r.RemoteAddr == "" {
		return "", true
	}
	ip := clientIPKey(r, trusted)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ipCounts[ip] >= maxPerIP {
		return "", false
	}
	s.ipCounts[ip]++
	return ip, true
}

func (s *HTTPAssetServer) releaseIP(ip string) {
	if ip == "" {
		return
	}
	s.mu.Lock()
	if n := s.ipCounts[ip]; n <= 1 {
		delete(s.ipCounts, ip)
	} else {
		s.ipCounts[ip] = n - 1
	}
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
		if now.Sub(sess.lastActiveTime()) > s.ttl {
			sess.close()
			delete(s.sess, id)
		}
	}
}

func (s *HTTPAssetServer) deleteIfSame(id string, sess *httpAssetSession) {
	s.mu.Lock()
	if s.sess[id] == sess {
		delete(s.sess, id)
	}
	s.mu.Unlock()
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
	return existing
}

func (s *HTTPAssetServer) getOrCreateWithInit(id string, initial []byte, hasSeq bool, seq uint64, uploadWindow int) (*httpAssetSession, bool, error) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpiredLocked(now)
	if existing, ok := s.sess[id]; ok {
		return existing, false, nil
	}
	if hasSeq && seq >= uint64(uploadWindow) {
		return nil, false, errOutOfWindow
	}
	if s.maxSessions > 0 && len(s.sess) >= s.maxSessions {
		return nil, false, nil
	}
	sess := newHTTPAssetSession(id)
	if hasSeq {
		if seq == 0 {
			sess.nextSeq = 1
			if len(initial) > 0 {
				sess.toServer <- initial
			}
		} else {
			sess.pending[seq] = initial
		}
	} else if len(initial) > 0 {
		sess.toServer <- initial
	}
	sess.touch(now)
	s.sess[id] = sess
	if s.handler != nil {
		go func() {
			defer sess.close()
			s.handler(&chanRWC{in: sess.toServer, out: sess.toClient, done: sess.done, onClose: sess.close})
		}()
	}
	return sess, true, nil
}

func parseUploadSeq(r *http.Request) (uint64, bool, error) {
	raw := r.URL.Query().Get("s")
	if raw == "" {
		return 0, false, nil
	}
	seq, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, false, err
	}
	return seq, true, nil
}

func writeStreamFrame(w http.ResponseWriter, flusher http.Flusher, payload []byte) error {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(httpAssetWriteTimeout))
	var hdr [httpAssetStreamHeaderSize]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	if err := rc.Flush(); err != nil {
		return err
	}
	_ = rc.SetWriteDeadline(time.Time{})
	return nil
}

func (s *HTTPAssetServer) deliverChunksLocked(ctx context.Context, sess *httpAssetSession, chunks [][]byte) int {
	timer := time.NewTimer(httpAssetDeliverTimeout)
	defer timer.Stop()
	for _, data := range chunks {
		if len(data) == 0 {
			continue
		}
		select {
		case <-sess.done:
			return http.StatusGone
		default:
		}
		select {
		case sess.toServer <- data:
		case <-sess.done:
			return http.StatusGone
		case <-ctx.Done():
			// An acknowledged chunk or contiguous ready prefix cannot be
			// replayed cleanly; fail the session to prevent silent corruption.
			sess.close()
			return 0
		case <-timer.C:
			sess.close()
			return http.StatusGatewayTimeout
		}
	}
	return http.StatusNoContent
}

func (s *HTTPAssetServer) serveStreamGET(w http.ResponseWriter, r *http.Request, id string, sess *httpAssetSession) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusNotImplemented)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(httpAssetWriteTimeout))
	if err := rc.Flush(); err != nil {
		return
	}
	_ = rc.SetWriteDeadline(time.Time{})

	timer := time.NewTimer(httpAssetPollTimeout)
	defer timer.Stop()
	resetTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(httpAssetPollTimeout)
	}

	for {
		select {
		case chunk := <-sess.toClient:
			sess.touch(time.Now())
			if err := writeStreamFrame(w, flusher, chunk); err != nil {
				return
			}
			resetTimer()
		case <-sess.done:
			// Drain all buffered chunks before closing stream.
			for {
				select {
				case chunk := <-sess.toClient:
					if err := writeStreamFrame(w, flusher, chunk); err != nil {
						return
					}
				default:
					s.deleteIfSame(id, sess)
					return
				}
			}
		case <-r.Context().Done():
			return
		case <-timer.C:
			// Zero-length keepalive frame so proxies do not drop idle streams.
			if err := writeStreamFrame(w, flusher, nil); err != nil {
				return
			}
			sess.touch(time.Now())
			timer.Reset(httpAssetPollTimeout)
		}
	}
}

func (s *HTTPAssetServer) servePollGET(w http.ResponseWriter, r *http.Request, id string, sess *httpAssetSession) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	timer := time.NewTimer(httpAssetPollTimeout)
	defer timer.Stop()
	select {
	case chunk := <-sess.toClient:
		sess.touch(time.Now())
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
			s.deleteIfSame(id, sess)
			w.WriteHeader(http.StatusGone)
		}
	case <-r.Context().Done():
		return
	case <-timer.C:
		w.WriteHeader(http.StatusNoContent)
	}
}

// ServeHTTP handles ordinary GET (downlink poll or streaming GET ?m=1) and POST
// (optional sequenced uplink ?s=<seq>) asset requests without custom VPN headers
// or x-padding signatures. Only POST may allocate a new session, preventing
// GET-only probe floods.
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
	maxPerSession, maxPerSessionG, maxPerIP, uploadWindow, trusted := s.limits()
	ipKey, ipOK := s.acquireIP(r, maxPerIP, trusted)
	if !ipOK {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	defer s.releaseIP(ipKey)

	switch r.Method {
	case http.MethodPost:
		seq, hasSeq, err := parseUploadSeq(r)
		if err != nil {
			http.Error(w, "bad sequence", http.StatusBadRequest)
			return
		}
		if existing := s.get(id); existing != nil {
			if !tryAcquireSlot(&existing.inFlightP, maxPerSession) {
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			defer releaseSlot(&existing.inFlightP, maxPerSession)
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, httpAssetMaxChunk+1))
		if err != nil || len(data) > httpAssetMaxChunk {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		sess, created, err := s.getOrCreateWithInit(id, data, hasSeq, seq, uploadWindow)
		if err != nil {
			http.Error(w, "sequence window exceeded", http.StatusConflict)
			return
		}
		if sess == nil {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		if created {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		sess.touch(time.Now())

		sess.deliverMu.Lock()
		var ready [][]byte
		if hasSeq {
			var shouldDeliver bool
			ready, shouldDeliver, err = sess.acceptSequencedLocked(seq, data, uploadWindow)
			if err != nil {
				sess.deliverMu.Unlock()
				http.Error(w, "sequence window exceeded", http.StatusConflict)
				return
			}
			if !shouldDeliver {
				sess.deliverMu.Unlock()
				w.WriteHeader(http.StatusNoContent)
				return
			}
		} else if len(data) > 0 {
			ready = [][]byte{data}
		}
		if len(ready) == 0 {
			sess.deliverMu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		status := s.deliverChunksLocked(r.Context(), sess, ready)
		sess.deliverMu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
		}
	case http.MethodGet:
		sess := s.get(id)
		if sess == nil {
			http.NotFound(w, r)
			return
		}
		if !tryAcquireSlot(&sess.inFlightG, maxPerSessionG) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		defer releaseSlot(&sess.inFlightG, maxPerSessionG)
		sess.touch(time.Now())
		if r.URL.Query().Get("m") == "1" {
			s.serveStreamGET(w, r, id, sess)
			return
		}
		s.servePollGET(w, r, id, sess)
	case http.MethodDelete:
		sess := s.get(id)
		if sess != nil {
			sess.close()
			s.deleteIfSame(id, sess)
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// DialHTTPAsset opens a full-duplex net.Conn session over ordinary HTTP
// GET/POST asset requests.
// Note: ctx bounds dial setup only; the returned net.Conn lives until Close()
// or fatal transport error, so callers like SOCKS5Client.dialRemoteContext can
// safely cancel their dial context upon return.
func DialHTTPAsset(ctx context.Context, cfg HTTPAssetConfig) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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
		timeout := 25 * time.Second
		if cfg.StreamDownlink {
			timeout = 0 // streaming GET uses lifecycle ctx; POSTs use httpAssetPostTimeout
		}
		client = &http.Client{Timeout: timeout}
	}
	var idBytes [12]byte
	if _, err := io.ReadFull(rand.Reader, idBytes[:]); err != nil {
		return nil, err
	}
	endpoint := fmt.Sprintf("%s%s%s.bin", base, prefix, hex.EncodeToString(idBytes[:]))

	win := cfg.UploadWindow
	if win > httpAssetMaxUploadWindow {
		win = httpAssetMaxUploadWindow
	}

	dctx, cancel := context.WithCancel(context.Background())
	c := &httpAssetClient{
		ctx:            dctx,
		cancel:         cancel,
		client:         client,
		endpoint:       endpoint,
		authToken:      cfg.AuthToken,
		streamDownlink: cfg.StreamDownlink,
		uploadWindow:   win,
		readyCh:        make(chan struct{}),
		acked:          make(map[uint64]bool),
		writeWake:      make(chan struct{}, 1),
		readWake:       make(chan struct{}, 1),
		downCh:         make(chan []byte, httpAssetChanDepth),
		downDone:       make(chan struct{}),
	}
	return c, nil
}

type httpAssetClient struct {
	ctx            context.Context
	cancel         context.CancelFunc
	client         *http.Client
	endpoint       string
	authToken      string
	streamDownlink bool
	uploadWindow   int

	readyOnce sync.Once
	readyCh   chan struct{}

	uploadWG sync.WaitGroup

	// Streaming downlink reader (single goroutine, prevents torn frames &
	// isolates read deadlines from the HTTP GET lifecycle).
	streamStartOnce sync.Once
	downCh          chan []byte
	downDone        chan struct{}
	downErr         atomic.Value // error

	readMu  sync.Mutex // serializes client Read() and unread buffer
	writeMu sync.Mutex // one synchronous POST owns the write deadline at a time

	mu                sync.Mutex
	unread            []byte
	closed            bool
	fatalErr          error
	rDeadline         time.Time
	wDeadline         time.Time
	activeReadCancel  context.CancelFunc
	readTimer         *time.Timer
	readTimedOut      bool
	activeWriteCancel context.CancelFunc
	writeTimer        *time.Timer
	writeTimedOut     bool
	nextSeq           uint64
	unackedBase       uint64
	acked             map[uint64]bool
	writeWake         chan struct{}
	readWake          chan struct{}
}

func (c *httpAssetClient) attachAuth(req *http.Request) {
	if c.authToken != "" {
		req.AddCookie(&http.Cookie{Name: "sid_tok", Value: c.authToken})
	}
}

func (c *httpAssetClient) signalReady() {
	c.readyOnce.Do(func() {
		close(c.readyCh)
	})
}

func (c *httpAssetClient) notifyWrite() {
	select {
	case c.writeWake <- struct{}{}:
	default:
	}
}

func (c *httpAssetClient) notifyRead() {
	select {
	case c.readWake <- struct{}{}:
	default:
	}
}

func (c *httpAssetClient) fail(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	if c.fatalErr == nil {
		c.fatalErr = err
	}
	c.mu.Unlock()
	c.cancel()
	c.notifyWrite()
	c.notifyRead()
}

func (c *httpAssetClient) getFatalErr() error {
	c.mu.Lock()
	err := c.fatalErr
	c.mu.Unlock()
	return err
}

func (c *httpAssetClient) markAcked(seq uint64) {
	c.mu.Lock()
	if seq >= c.unackedBase {
		if seq == c.unackedBase {
			c.unackedBase++
			for c.acked[c.unackedBase] {
				delete(c.acked, c.unackedBase)
				c.unackedBase++
			}
		} else {
			c.acked[seq] = true
		}
	}
	c.mu.Unlock()
	c.notifyWrite()
}

func (c *httpAssetClient) startStreamReader() {
	c.streamStartOnce.Do(func() {
		go c.streamReaderLoop()
	})
}

func (c *httpAssetClient) streamReaderLoop() {
	defer close(c.downDone)
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, c.endpoint+"?m=1", nil)
	if err != nil {
		c.downErr.Store(err)
		return
	}
	c.attachAuth(req)
	resp, err := c.client.Do(req)
	if err != nil {
		if c.ctx.Err() != nil {
			return
		}
		c.downErr.Store(err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound {
		return
	}
	if resp.StatusCode != http.StatusOK {
		c.downErr.Store(fmt.Errorf("hynext: http asset stream status %d", resp.StatusCode))
		return
	}

	var hdr [httpAssetStreamHeaderSize]byte
	for {
		if _, err := io.ReadFull(resp.Body, hdr[:]); err != nil {
			if c.ctx.Err() != nil || errors.Is(err, io.EOF) {
				return
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				c.downErr.Store(errTruncatedFrame)
				return
			}
			c.downErr.Store(err)
			return
		}
		frameLen := binary.BigEndian.Uint32(hdr[:])
		if frameLen == 0 {
			continue // keepalive frame
		}
		if frameLen > httpAssetMaxChunk {
			c.downErr.Store(errors.New("hynext: http asset stream frame exceeds maximum size"))
			return
		}
		body := make([]byte, frameLen)
		if _, err := io.ReadFull(resp.Body, body); err != nil {
			if c.ctx.Err() != nil {
				return
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				c.downErr.Store(errTruncatedFrame)
				return
			}
			c.downErr.Store(err)
			return
		}
		select {
		case c.downCh <- body:
		case <-c.ctx.Done():
			return
		}
	}
}

func (c *httpAssetClient) waitReady(dl time.Time) error {
	for {
		select {
		case <-c.readyCh:
			return nil
		default:
		}
		var dlTimer *time.Timer
		var dlC <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return os.ErrDeadlineExceeded
			}
			dlTimer = time.NewTimer(rem)
			dlC = dlTimer.C
		}
		select {
		case <-c.readyCh:
			if dlTimer != nil {
				dlTimer.Stop()
			}
			return nil
		case <-c.readWake:
			if dlTimer != nil {
				dlTimer.Stop()
			}
			c.mu.Lock()
			dl = c.rDeadline
			ferr := c.fatalErr
			c.mu.Unlock()
			if ferr != nil {
				return ferr
			}
		case <-dlC:
			return os.ErrDeadlineExceeded
		case <-c.ctx.Done():
			if dlTimer != nil {
				dlTimer.Stop()
			}
			if ferr := c.getFatalErr(); ferr != nil {
				return ferr
			}
			return io.EOF
		}
	}
}

func (c *httpAssetClient) readStream(p []byte, dl time.Time) (int, error) {
	c.startStreamReader()
	for {
		var dlTimer *time.Timer
		var dlC <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			dlTimer = time.NewTimer(rem)
			dlC = dlTimer.C
		}
		select {
		case body := <-c.downCh:
			if dlTimer != nil {
				dlTimer.Stop()
			}
			n := copy(p, body)
			if n < len(body) {
				c.mu.Lock()
				c.unread = append(c.unread[:0], body[n:]...)
				c.mu.Unlock()
			}
			return n, nil
		case <-c.downDone:
			if dlTimer != nil {
				dlTimer.Stop()
			}
			// Drain any already-received complete frame first.
			select {
			case body := <-c.downCh:
				n := copy(p, body)
				if n < len(body) {
					c.mu.Lock()
					c.unread = append(c.unread[:0], body[n:]...)
					c.mu.Unlock()
				}
				return n, nil
			default:
			}
			if ferr := c.getFatalErr(); ferr != nil {
				return 0, ferr
			}
			if v := c.downErr.Load(); v != nil {
				return 0, v.(error)
			}
			return 0, io.EOF
		case <-c.readWake:
			if dlTimer != nil {
				dlTimer.Stop()
			}
			c.mu.Lock()
			dl = c.rDeadline
			ferr := c.fatalErr
			c.mu.Unlock()
			if ferr != nil {
				return 0, ferr
			}
		case <-dlC:
			return 0, os.ErrDeadlineExceeded
		case <-c.ctx.Done():
			if dlTimer != nil {
				dlTimer.Stop()
			}
			if ferr := c.getFatalErr(); ferr != nil {
				return 0, ferr
			}
			return 0, io.EOF
		}
	}
}

func (c *httpAssetClient) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	c.mu.Lock()
	if len(c.unread) > 0 {
		n := copy(p, c.unread)
		c.unread = c.unread[n:]
		c.mu.Unlock()
		return n, nil
	}
	closed := c.closed
	dl := c.rDeadline
	ferr := c.fatalErr
	c.mu.Unlock()
	if ferr != nil {
		return 0, ferr
	}
	if closed {
		return 0, io.EOF
	}
	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}
	// Ensure first POST created the server session before sending first GET.
	if err := c.waitReady(dl); err != nil {
		return 0, err
	}
	if c.streamDownlink {
		return c.readStream(p, dl)
	}

	backoff := 25 * time.Millisecond
	for {
		rctx, rcancel := context.WithCancel(c.ctx)
		c.mu.Lock()
		c.readTimedOut = false
		c.activeReadCancel = rcancel
		c.armReadTimerLocked()
		c.mu.Unlock()

		req, err := http.NewRequestWithContext(rctx, http.MethodGet, c.endpoint, nil)
		if err != nil {
			c.clearActiveRead(rcancel)
			return 0, err
		}
		c.attachAuth(req)
		resp, err := c.client.Do(req)
		// Do returns at the headers. Keep the request and its deadline active
		// until the entire poll response has been read and closed.
		var body []byte
		if err == nil {
			body, err = io.ReadAll(io.LimitReader(resp.Body, httpAssetMaxChunk+1))
			_ = resp.Body.Close()
		}
		timedOut := c.clearActiveRead(rcancel)
		if err != nil {
			if timedOut || (!dl.IsZero() && errors.Is(err, context.DeadlineExceeded)) {
				return 0, os.ErrDeadlineExceeded
			}
			if ferr := c.getFatalErr(); ferr != nil {
				return 0, ferr
			}
			if c.ctx.Err() != nil {
				return 0, io.EOF
			}
			return 0, err
		}
		if len(body) > httpAssetMaxChunk {
			return 0, errors.New("hynext: http asset chunk exceeds maximum size")
		}
		if resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound {
			return 0, io.EOF
		}
		if resp.StatusCode == http.StatusNoContent || (resp.StatusCode == http.StatusOK && len(body) == 0) {
			if ferr := c.getFatalErr(); ferr != nil {
				return 0, ferr
			}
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
			case <-c.readWake:
				t.Stop()
				c.mu.Lock()
				dl = c.rDeadline
				c.mu.Unlock()
				continue
			case <-c.ctx.Done():
				t.Stop()
				if ferr := c.getFatalErr(); ferr != nil {
					return 0, ferr
				}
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

func (c *httpAssetClient) postChunk(parent context.Context, seq uint64, payload []byte) error {
	pctx, pcancel := context.WithTimeout(parent, httpAssetPostTimeout)
	defer pcancel()
	target := fmt.Sprintf("%s?s=%d", c.endpoint, seq)
	req, err := http.NewRequestWithContext(pctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	c.attachAuth(req)
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusGone {
		return io.ErrClosedPipe
	}
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("hynext: http asset write status %d", resp.StatusCode)
	}
	return nil
}

func (c *httpAssetClient) Write(p []byte) (int, error) {
	// Serialize callers, leaving upload workers free to run in parallel.
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.mu.Lock()
	dl := c.wDeadline
	closed := c.closed
	ferr := c.fatalErr
	c.mu.Unlock()
	if ferr != nil {
		return 0, ferr
	}
	if closed {
		return 0, net.ErrClosed
	}
	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}
	total := 0
	for len(p) > 0 {
		chunkLen := min(len(p), httpAssetMaxChunk)

		// First chunk (seq == 0) MUST run synchronously so the server session
		// exists before any GET or pipelined POST starts.
		c.mu.Lock()
		isFirst := c.nextSeq == 0
		useAsync := c.uploadWindow > 0 && !isFirst
		c.mu.Unlock()

		if useAsync {
			var seq uint64
			for {
				c.mu.Lock()
				if c.fatalErr != nil {
					err := c.fatalErr
					c.mu.Unlock()
					return total, err
				}
				if c.closed {
					c.mu.Unlock()
					return total, net.ErrClosed
				}
				if c.nextSeq-c.unackedBase < uint64(c.uploadWindow) {
					seq = c.nextSeq
					c.nextSeq++
					c.uploadWG.Add(1)
					c.mu.Unlock()
					break
				}
				dl = c.wDeadline
				c.mu.Unlock()

				var dlTimer *time.Timer
				var dlC <-chan time.Time
				if !dl.IsZero() {
					rem := time.Until(dl)
					if rem <= 0 {
						return total, os.ErrDeadlineExceeded
					}
					dlTimer = time.NewTimer(rem)
					dlC = dlTimer.C
				}
				select {
				case <-c.writeWake:
					if dlTimer != nil {
						dlTimer.Stop()
					}
				case <-dlC:
					return total, os.ErrDeadlineExceeded
				case <-c.ctx.Done():
					if dlTimer != nil {
						dlTimer.Stop()
					}
					if ferr := c.getFatalErr(); ferr != nil {
						return total, ferr
					}
					return total, net.ErrClosed
				}
			}

			cp := make([]byte, chunkLen)
			copy(cp, p[:chunkLen])
			go func(seq uint64, body []byte) {
				defer c.uploadWG.Done()
				if err := c.postChunk(c.ctx, seq, body); err != nil {
					c.fail(err)
					return
				}
				c.markAcked(seq)
			}(seq, cp)
			total += chunkLen
			p = p[chunkLen:]
			continue
		}

		c.mu.Lock()
		if c.fatalErr != nil {
			err := c.fatalErr
			c.mu.Unlock()
			return total, err
		}
		if c.closed {
			c.mu.Unlock()
			return total, net.ErrClosed
		}
		seq := c.nextSeq
		c.nextSeq++
		c.uploadWG.Add(1)
		c.mu.Unlock()

		wctx, wcancel := context.WithCancel(c.ctx)
		c.mu.Lock()
		c.writeTimedOut = false
		c.activeWriteCancel = wcancel
		c.armWriteTimerLocked()
		c.mu.Unlock()

		err := c.postChunk(wctx, seq, p[:chunkLen])
		timedOut := c.clearActiveWrite(wcancel)
		if err != nil {
			if timedOut || (!dl.IsZero() && errors.Is(err, context.DeadlineExceeded)) {
				err = os.ErrDeadlineExceeded
			}
			c.fail(err)
			c.uploadWG.Done()
			return total, err
		}
		c.markAcked(seq)
		if seq == 0 {
			c.signalReady()
		}
		c.uploadWG.Done()
		total += chunkLen
		p = p[chunkLen:]
	}
	return total, nil
}

func (c *httpAssetClient) Close() error {
	c.mu.Lock()
	if c.closed {
		err := c.fatalErr
		c.mu.Unlock()
		return err
	}
	c.closed = true
	c.mu.Unlock()

	// Give in-flight uploads a bounded window to complete before canceling.
	uploadsDone := make(chan struct{})
	go func() {
		c.uploadWG.Wait()
		close(uploadsDone)
	}()
	timer := time.NewTimer(httpAssetCloseDrainTime)
	select {
	case <-uploadsDone:
		timer.Stop()
	case <-timer.C:
		c.cancel()
		<-uploadsDone
	}
	c.cancel()
	c.signalReady()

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
	return c.getFatalErr()
}

func (c *httpAssetClient) LocalAddr() net.Addr  { return dummyAddr("http-asset-local") }
func (c *httpAssetClient) RemoteAddr() net.Addr { return dummyAddr(c.endpoint) }

func (c *httpAssetClient) armReadTimerLocked() {
	if c.readTimer != nil {
		c.readTimer.Stop()
		c.readTimer = nil
	}
	if c.activeReadCancel == nil || c.rDeadline.IsZero() {
		return
	}
	rem := time.Until(c.rDeadline)
	cancel := c.activeReadCancel
	if rem <= 0 {
		c.readTimedOut = true
		cancel()
		return
	}
	c.readTimer = time.AfterFunc(rem, func() {
		c.mu.Lock()
		if c.activeReadCancel != nil && !c.rDeadline.IsZero() && !time.Now().Before(c.rDeadline) {
			c.readTimedOut = true
			fn := c.activeReadCancel
			c.mu.Unlock()
			fn()
			return
		}
		c.mu.Unlock()
	})
}

func (c *httpAssetClient) clearActiveRead(cancel context.CancelFunc) bool {
	cancel()
	c.mu.Lock()
	timedOut := c.readTimedOut
	c.readTimedOut = false
	c.activeReadCancel = nil
	if c.readTimer != nil {
		c.readTimer.Stop()
		c.readTimer = nil
	}
	c.mu.Unlock()
	return timedOut
}

func (c *httpAssetClient) armWriteTimerLocked() {
	if c.writeTimer != nil {
		c.writeTimer.Stop()
		c.writeTimer = nil
	}
	if c.activeWriteCancel == nil || c.wDeadline.IsZero() {
		return
	}
	rem := time.Until(c.wDeadline)
	cancel := c.activeWriteCancel
	if rem <= 0 {
		c.writeTimedOut = true
		cancel()
		return
	}
	c.writeTimer = time.AfterFunc(rem, func() {
		c.mu.Lock()
		if c.activeWriteCancel != nil && !c.wDeadline.IsZero() && !time.Now().Before(c.wDeadline) {
			c.writeTimedOut = true
			fn := c.activeWriteCancel
			c.mu.Unlock()
			fn()
			return
		}
		c.mu.Unlock()
	})
}

func (c *httpAssetClient) clearActiveWrite(cancel context.CancelFunc) bool {
	cancel()
	c.mu.Lock()
	timedOut := c.writeTimedOut
	c.writeTimedOut = false
	c.activeWriteCancel = nil
	if c.writeTimer != nil {
		c.writeTimer.Stop()
		c.writeTimer = nil
	}
	c.mu.Unlock()
	return timedOut
}

func (c *httpAssetClient) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.rDeadline = t
	c.wDeadline = t
	c.armReadTimerLocked()
	c.armWriteTimerLocked()
	c.mu.Unlock()
	c.notifyRead()
	c.notifyWrite()
	return nil
}

func (c *httpAssetClient) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rDeadline = t
	c.armReadTimerLocked()
	c.mu.Unlock()
	c.notifyRead()
	return nil
}

func (c *httpAssetClient) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wDeadline = t
	c.armWriteTimerLocked()
	c.mu.Unlock()
	c.notifyWrite()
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

	total := 0
	for len(p) > 0 {
		var t *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return total, os.ErrDeadlineExceeded
			}
			t = time.NewTimer(rem)
			timerC = t.C
		}
		chunkLen := min(len(p), httpAssetMaxChunk)
		cp := make([]byte, chunkLen)
		copy(cp, p[:chunkLen])
		select {
		case r.out <- cp:
			if t != nil {
				t.Stop()
			}
			total += chunkLen
			p = p[chunkLen:]
		case <-timerC:
			return total, os.ErrDeadlineExceeded
		case <-r.done:
			if t != nil {
				t.Stop()
			}
			return total, io.ErrClosedPipe
		}
	}
	return total, nil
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
