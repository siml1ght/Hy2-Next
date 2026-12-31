package hynext

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	streamIDSize            = 4
	streamQueueDepth        = 256
	muxKeepAlive            = 10 * time.Second
	maxMuxStreamsPerSession = 256
	maxStreamQueueBytes     = 1 << 20

	// Health-aware pool thresholds: recycle a tunnel if a sustained bulk
	// transfer (>= 512 KB) falls below 250 KB/s.
	slowBulkMinBytes int64 = 512 * 1024
	slowBulkMinBps   int64 = 250 * 1024

	// Do not forcibly kill retired (churned/unhealthy) tunnels that still carry
	// live streams (WebSocket, Discord, RDP/Jump, SSE). They already close as
	// soon as the last active stream finishes (or immediately if empty).
	// Bound how long a half-closed mux stream waits for the silent peer half
	// before releasing its upstream socket FD and server target slot.
	defaultRetireGrace time.Duration = 0
)

var (
	defaultHalfCloseGrace          = 60 * time.Second
	defaultCloseWriteDrainTimeout  = 10 * time.Second
	defaultCloseWriteDrainMaxTotal = 120 * time.Second
)

func abortConn(c net.Conn) {
	if ac, ok := c.(abortableConn); ok {
		_ = ac.Abort(ErrStreamReset)
		return
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

var (
	ErrMuxClosed   = errors.New("hynext: mux session closed")
	ErrStreamReset = errors.New("hynext: mux stream closed or rejected")
)

func encodeStreamFrame(streamID uint32, data []byte) []byte {
	buf := make([]byte, streamIDSize+len(data))
	binary.BigEndian.PutUint32(buf[0:4], streamID)
	copy(buf[4:], data)
	return buf
}

func decodeStreamFrame(payload []byte) (uint32, []byte, error) {
	if len(payload) < streamIDSize {
		return 0, nil, ErrInvalidFrame
	}
	return binary.BigEndian.Uint32(payload[0:4]), payload[4:], nil
}

// muxStream represents one logical TCP stream over a shared AEADFrameConn.
type muxStream struct {
	metrics      *streamMetrics
	id           uint32
	isUDP        bool
	recvCh       chan []byte
	readyCh      chan bool
	readySet     atomic.Bool
	established  atomic.Bool
	aborted      atomic.Bool
	idleExpired  atomic.Bool
	peerFin      atomic.Bool
	localFinSent atomic.Bool
	writingLocal atomic.Bool
	activity     atomic.Int64
	burstSmear   bool
	sentBytes    uint64
	sentPadBytes uint64

	deadlineMu         sync.Mutex
	closeStartedAt     time.Time
	peerFinAt          time.Time
	halfCloseGrace     time.Duration
	closeWriteDrain    time.Duration
	closeWriteDrainMax time.Duration
	localWriteInFlight bool

	mu            sync.Mutex
	fin           bool // peer has finished sending; queued bytes still belong to the reader
	local         net.Conn
	transportGone atomic.Bool
	queued        int
	budget        *queueBudget
	cancelDial    context.CancelFunc
}

func (s *muxStream) armReadDeadline(timeout time.Duration) bool {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	if s.transportGone.Load() || s.aborted.Load() || s.idleExpired.Load() {
		return true
	}
	readTimeout := timeout
	if s.peerFin.Load() {
		if s.isUDP {
			return true
		}
		if s.halfCloseGrace > 0 && s.halfCloseGrace < readTimeout {
			readTimeout = s.halfCloseGrace
		}
	}
	if s.local != nil {
		_ = s.local.SetReadDeadline(time.Now().Add(readTimeout))
	}
	return false
}

func (s *muxStream) isClosingDrain() bool {
	return s.idleExpired.Load() || s.peerFin.Load()
}

func (s *muxStream) armWriteDeadline(timeout time.Duration, sentClosed bool) (hardDL time.Time, stall time.Duration) {
	s.mu.Lock()
	peerDone := s.fin
	s.mu.Unlock()

	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	now := time.Now()
	dl := now.Add(timeout)
	if sentClosed && s.halfCloseGrace > 0 {
		capDL := now.Add(s.halfCloseGrace)
		if capDL.Before(dl) {
			dl = capDL
		}
	}
	if s.idleExpired.Load() || s.peerFin.Load() || peerDone {
		if s.closeStartedAt.IsZero() {
			s.closeStartedAt = now
		}
		if s.closeWriteDrainMax > 0 {
			hardDL = s.closeStartedAt.Add(s.closeWriteDrainMax)
			if hardDL.Before(dl) {
				dl = hardDL
			}
		}
		if s.closeWriteDrain > 0 {
			stall = s.closeWriteDrain
			capDL := now.Add(s.closeWriteDrain)
			if capDL.Before(dl) {
				dl = capDL
			}
		}
	}
	s.localWriteInFlight = true
	if s.local != nil {
		_ = s.local.SetWriteDeadline(dl)
	}
	return hardDL, stall
}

func (s *muxStream) endLocalWrite() {
	s.deadlineMu.Lock()
	s.localWriteInFlight = false
	s.deadlineMu.Unlock()
}

func (s *muxStream) shortenWriteDeadlineOnClose() {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	now := time.Now()
	if s.closeStartedAt.IsZero() {
		s.closeStartedAt = now
	}
	if s.localWriteInFlight && !s.aborted.Load() && s.local != nil && s.closeWriteDrain > 0 {
		dl := now.Add(s.closeWriteDrain)
		if s.closeWriteDrainMax > 0 {
			hardDL := s.closeStartedAt.Add(s.closeWriteDrainMax)
			if hardDL.Before(dl) {
				dl = hardDL
			}
		}
		_ = s.local.SetWriteDeadline(dl)
	}
}

func (s *muxStream) signalIdleExpired() {
	s.deadlineMu.Lock()
	s.idleExpired.Store(true)
	now := time.Now()
	if s.closeStartedAt.IsZero() {
		s.closeStartedAt = now
	}
	if s.local != nil {
		_ = s.local.SetReadDeadline(now)
		if s.localWriteInFlight && !s.aborted.Load() && s.closeWriteDrain > 0 {
			dl := now.Add(s.closeWriteDrain)
			if s.closeWriteDrainMax > 0 {
				hardDL := s.closeStartedAt.Add(s.closeWriteDrainMax)
				if hardDL.Before(dl) {
					dl = hardDL
				}
			}
			_ = s.local.SetWriteDeadline(dl)
		}
	}
	s.deadlineMu.Unlock()
}

func (s *muxStream) onSenderDone() {
	s.deadlineMu.Lock()
	if s.localWriteInFlight && !s.aborted.Load() && s.local != nil && s.halfCloseGrace > 0 {
		dl := time.Now().Add(s.halfCloseGrace)
		if !s.closeStartedAt.IsZero() && s.closeWriteDrain > 0 {
			capDL := time.Now().Add(s.closeWriteDrain)
			if s.closeWriteDrainMax > 0 {
				hardDL := s.closeStartedAt.Add(s.closeWriteDrainMax)
				if hardDL.Before(capDL) {
					capDL = hardDL
				}
			}
			if capDL.Before(dl) {
				dl = capDL
			}
		}
		_ = s.local.SetWriteDeadline(dl)
	}
	s.deadlineMu.Unlock()
}

func (s *muxStream) onPeerFIN() {
	s.deadlineMu.Lock()
	s.peerFin.Store(true)
	now := time.Now()
	if s.peerFinAt.IsZero() {
		s.peerFinAt = now
	}
	if s.closeStartedAt.IsZero() {
		s.closeStartedAt = now
	}
	if s.local != nil && !s.aborted.Load() {
		if s.isUDP {
			_ = s.local.SetReadDeadline(now)
		} else if s.halfCloseGrace > 0 {
			_ = s.local.SetReadDeadline(now.Add(s.halfCloseGrace))
		}
		if s.localWriteInFlight && s.closeWriteDrain > 0 {
			dl := now.Add(s.closeWriteDrain)
			if s.closeWriteDrainMax > 0 {
				hardDL := s.closeStartedAt.Add(s.closeWriteDrainMax)
				if hardDL.Before(dl) {
					dl = hardDL
				}
			}
			_ = s.local.SetWriteDeadline(dl)
		}
	}
	s.deadlineMu.Unlock()
	s.finish()
}

func (s *muxStream) peerFinElapsed() time.Duration {
	s.deadlineMu.Lock()
	t := s.peerFinAt
	s.deadlineMu.Unlock()
	if t.IsZero() {
		return s.idle()
	}
	return time.Since(t)
}

func (s *muxStream) sendLocalFIN(ac *AEADFrameConn) bool {
	if !s.localFinSent.CompareAndSwap(false, true) {
		return true
	}
	if err := ac.WriteControlFrame(FrameTypeStreamClose, encodeStreamFrame(s.id, nil)); err != nil {
		s.transportClosed()
		return false
	}
	return true
}

func (s *muxStream) touch() {
	s.activity.Store(time.Now().UnixNano())
}

func (s *muxStream) idle() time.Duration {
	last := s.activity.Load()
	if last == 0 {
		return 0
	}
	return time.Since(time.Unix(0, last))
}

type queueBudget struct {
	used  atomic.Int64
	limit int64
}

func newMuxStream(id uint32) *muxStream {
	return &muxStream{
		id:      id,
		recvCh:  make(chan []byte, streamQueueDepth),
		readyCh: make(chan bool, 1),
	}
}

func (s *muxStream) signalReady(ok bool) {
	if s.readySet.CompareAndSwap(false, true) {
		s.readyCh <- ok
	}
}

func (s *muxStream) finish() {
	s.mu.Lock()
	newlyFinished := false
	if !s.fin {
		s.fin = true
		close(s.recvCh)
		s.signalReady(false)
		newlyFinished = true
	}
	s.mu.Unlock()
	if newlyFinished {
		s.shortenWriteDeadlineOnClose()
	}
}

func (s *muxStream) abort() bool {
	if !s.aborted.CompareAndSwap(false, true) {
		return false
	}
	if s.cancelDial != nil {
		s.cancelDial()
	}
	s.deadlineMu.Lock()
	conn := s.local
	s.deadlineMu.Unlock()
	if conn != nil {
		abortConn(conn)
	}
	s.finish()
	return true
}

// Losing the tunnel cannot invalidate bytes followed by an authenticated FIN.
// Stop reading new local data, but leave the write half available for draining.
func (s *muxStream) transportClosed() {
	s.transportGone.Store(true)
	s.mu.Lock()
	fin := s.fin
	s.mu.Unlock()
	if !fin {
		s.abort()
	} else {
		s.deadlineMu.Lock()
		if s.local != nil {
			_ = s.local.SetReadDeadline(time.Now())
		}
		s.deadlineMu.Unlock()
	}
}

func (s *muxStream) reset(ac *AEADFrameConn) {
	if s.abort() {
		_ = ac.WriteControlFrame(FrameTypeStreamReset, encodeStreamFrame(s.id, nil))
	}
}

// The single frame reader must never wait for a slow consumer. ReadFrame
// returns owned payloads, so the queue can retain the data slice directly.
func enqueueStreamData(st *muxStream, data []byte) bool {
	st.mu.Lock()
	if st.aborted.Load() {
		st.mu.Unlock()
		return false
	}
	if !st.fin && st.queued+len(data) <= maxStreamQueueBytes && len(st.recvCh) < cap(st.recvCh) {
		if st.budget == nil || st.budget.used.Add(int64(len(data))) <= st.budget.limit {
			st.queued += len(data)
			if st.metrics != nil {
				st.metrics.enqueue(len(data))
			}
			st.recvCh <- data
			st.mu.Unlock()
			return true
		}
		st.budget.used.Add(-int64(len(data)))
	}
	st.mu.Unlock()
	st.abort()
	return false
}

func (s *muxStream) releaseBytes(n int) {
	s.mu.Lock()
	if n < 0 {
		n = s.queued
	}
	s.queued -= n
	if s.metrics != nil {
		s.metrics.queued.Add(-int64(n))
	}
	if s.budget != nil {
		s.budget.used.Add(-int64(n))
	}
	s.mu.Unlock()
}

func (s *muxStream) receive(ac *AEADFrameConn, ft byte, data []byte) {
	switch ft {
	case FrameTypeStreamOK:
		s.signalReady(true)
	case FrameTypeStreamData:
		if !s.aborted.Load() && !enqueueStreamData(s, data) {
			_ = ac.WriteControlFrame(FrameTypeStreamReset, encodeStreamFrame(s.id, nil))
		}
	case FrameTypeStreamClose:
		s.onPeerFIN()
	case FrameTypeStreamReset:
		s.abort()
	}
}

// relay is shared by both ends. Closing recvCh drains exactly the frames
// preceding FIN. An explicit reset interrupts even a blocked local Write.
// Returns (receivedBytes, transferDurationFromFirstRecv, err).
func (s *muxStream) relay(ac *AEADFrameConn, local net.Conn, timeout time.Duration) (int64, time.Duration, error) {
	halfCloseGrace := defaultHalfCloseGrace
	if timeout > 0 && timeout < halfCloseGrace {
		halfCloseGrace = timeout
	}
	closeWriteDrain := defaultCloseWriteDrainTimeout
	if timeout > 0 && timeout < closeWriteDrain {
		closeWriteDrain = timeout
	}
	closeWriteDrainMax := defaultCloseWriteDrainMaxTotal
	if timeout > 0 && timeout < closeWriteDrainMax {
		closeWriteDrainMax = timeout
	}
	if closeWriteDrainMax < closeWriteDrain {
		closeWriteDrainMax = closeWriteDrain
	}
	s.deadlineMu.Lock()
	s.local = local
	s.halfCloseGrace = halfCloseGrace
	s.closeWriteDrain = closeWriteDrain
	s.closeWriteDrainMax = closeWriteDrainMax
	s.deadlineMu.Unlock()
	if s.aborted.Load() {
		abortConn(local)
		return 0, 0, ErrStreamReset
	}

	s.touch()

	sent := make(chan struct{})
	var sentFIN bool // read only after the sender closes sent
	go func() {
		defer func() {
			s.onSenderDone()
			close(sent)
		}()
		buf := make([]byte, AdaptiveBulkMaxPayload-streamIDSize)
		for {
			// Single-owner FIN invariant: sender is the ONLY goroutine that emits
			// FrameTypeStreamData or FrameTypeStreamClose. Recompute and apply
			// the read deadline under deadlineMu so activity or concurrent peer
			// FIN never resets back to full IOTimeout (Wave 1.1 P1-2).
			if s.armReadDeadline(timeout) {
				if !s.aborted.Load() && !s.transportGone.Load() && (s.idleExpired.Load() || (s.isUDP && s.peerFin.Load())) {
					sentFIN = s.sendLocalFIN(ac)
				}
				return
			}
			n, err := local.Read(buf)
			if s.transportGone.Load() || s.aborted.Load() {
				return
			}
			if n > 0 {
				s.touch()
				abortedFn := func() bool { return s.aborted.Load() || s.transportGone.Load() }
				if s.metrics != nil {
					s.metrics.txPending.Add(1)
				}
				e := writeStreamDataSmear(ac, s.id, buf[:n], s.burstSmear, &s.sentBytes, &s.sentPadBytes, abortedFn)
				if s.metrics != nil {
					if e == nil {
						s.metrics.tx.Add(uint64(n))
					}
					s.metrics.txPending.Add(-1)
				}
				if e != nil {
					if errors.Is(e, ErrStreamReset) {
						// Only this logical stream was aborted mid-smear; keep the
						// shared Mux tunnel and all other streams (e.g. Discord) alive.
						return
					}
					_ = ac.Close()
					s.transportClosed()
					return
				}
				s.touch()
			}
			if err == nil {
				if s.idleExpired.Load() {
					sentFIN = s.sendLocalFIN(ac)
					return
				}
				continue
			}
			if isTimeoutErr(err) {
				if s.idleExpired.Load() {
					sentFIN = s.sendLocalFIN(ac)
					return
				}
				if s.peerFin.Load() {
					if s.isUDP || (s.idle() >= halfCloseGrace && s.peerFinElapsed() >= halfCloseGrace) {
						sentFIN = s.sendLocalFIN(ac)
						return
					}
				}
				continue
			}
			if errors.Is(err, io.EOF) {
				sentFIN = s.sendLocalFIN(ac)
			} else if s.isUDP && s.peerFin.Load() {
				// Normal peer FIN closed our internal UDP pipe.
				sentFIN = s.sendLocalFIN(ac)
			} else {
				s.reset(ac)
			}
			return
		}
	}()

	var received int64
	var firstRecv time.Time
	var sentCh <-chan struct{} = sent
	sentClosed := false
	var sentClosedAt time.Time
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	resetTimer := func(d time.Duration) {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		if d < time.Millisecond {
			d = time.Millisecond
		}
		timer.Reset(d)
	}
drain:
	for {
		select {
		case <-sentCh:
			// Sender already exited. Always start the half-close grace window
			// from NOW (sentClosedAt), NOT from pre-FIN idle (Wave 1.1 P1-1).
			sentCh = nil
			sentClosed = true
			sentClosedAt = time.Now()
			waitWindow := halfCloseGrace
			if s.isUDP && closeWriteDrain < waitWindow {
				waitWindow = closeWriteDrain
			}
			resetTimer(waitWindow)
		case data, ok := <-s.recvCh:
			if s.aborted.Load() {
				break drain
			}
			if !ok {
				s.peerFin.Store(true)
				if s.isUDP {
					// Normal UDP association close: wake sender without marking
					// transportGone so relay returns cleanly instead of RST.
					_ = local.Close()
				} else if tc, ok := local.(interface{ CloseWrite() error }); ok {
					if err := tc.CloseWrite(); err != nil {
						s.reset(ac)
					} else if !sentClosed {
						s.deadlineMu.Lock()
						_ = local.SetReadDeadline(time.Now().Add(halfCloseGrace))
						s.deadlineMu.Unlock()
					}
				} else {
					s.transportGone.Store(true)
					_ = local.Close()
				}
				break drain
			}
			if s.metrics != nil {
				s.metrics.dequeue()
			}
			if firstRecv.IsZero() && len(data) > 0 {
				firstRecv = time.Now()
			}
			s.touch()
			if sentClosed {
				sentClosedAt = time.Now()
			}
			written := 0
			var writeErr error
			for written < len(data) {
				chunk := data[written:]
				if s.isClosingDrain() && len(chunk) > 4096 {
					chunk = chunk[:4096]
				}
				hardDL, stall := s.armWriteDeadline(timeout, sentClosed)
				n, err := local.Write(chunk)
				s.endLocalWrite()
				written += n
				received += int64(n)
				if n > 0 {
					if s.metrics != nil {
						s.metrics.rx.Add(uint64(n))
					}
					s.touch()
					if sentClosed {
						sentClosedAt = time.Now()
					}
				}
				if err == nil {
					if n == 0 {
						writeErr = io.ErrShortWrite
						break
					}
					continue
				}
				if n > 0 && isTimeoutErr(err) && !s.aborted.Load() && (hardDL.IsZero() || time.Now().Before(hardDL)) {
					madeRecentProgress := true
					if wp, ok := local.(writeProgressConn); ok && stall > 0 {
						lp := wp.LastWriteProgress()
						if lp.IsZero() || time.Since(lp) >= stall {
							madeRecentProgress = false
						}
					}
					if madeRecentProgress {
						continue
					}
				}
				writeErr = err
				break
			}
			s.releaseBytes(len(data))
			if writeErr != nil || written != len(data) {
				s.reset(ac)
				break drain
			}
		case <-timer.C:
			// Also bound the wait for a response after the local read half ended.
			// Only sender writes StreamClose (single-owner FIN); drain signals
			// idleExpired and wakes sender via deadlineMu.
			if !sentClosed {
				rem := timeout - s.idle()
				if rem > 0 {
					if s.idleExpired.Load() {
						s.signalIdleExpired()
						resetTimer(closeWriteDrain)
					} else {
						resetTimer(rem)
					}
					continue
				}
				s.signalIdleExpired()
				resetTimer(closeWriteDrain)
				continue
			}
			waitWindow := halfCloseGrace
			if s.isUDP && closeWriteDrain < waitWindow {
				waitWindow = closeWriteDrain
			}
			rem := waitWindow - time.Since(sentClosedAt)
			if rem > 0 {
				resetTimer(rem)
				continue
			}
			// If peer FIN already arrived, recvCh is closed and finite; continue
			// draining instead of breaking and silently dropping unread frames.
			if s.peerFin.Load() {
				continue
			}
			// We are abandoning the stream without receiving peer FIN; send
			// StreamReset so the peer releases its upstream FD and target slot.
			if !s.aborted.Load() {
				s.reset(ac)
			}
			break drain
		}
	}
	<-sent
	var transferDur time.Duration
	if !firstRecv.IsZero() {
		transferDur = time.Since(firstRecv)
	}
	if s.aborted.Load() {
		// The transport reader may still be handling the reset. Set linger
		// before the caller's deferred Close can send a normal TCP FIN.
		abortConn(local)
		return received, transferDur, ErrStreamReset
	}
	if s.transportGone.Load() && !sentFIN {
		// The incoming FIN allowed the drain, not a successful upload.
		return received, transferDur, ErrStreamReset
	}
	return received, transferDur, nil
}

// writeStreamData splits data according to adaptive framing and writes StreamData frames.
func writeStreamData(ac *AEADFrameConn, streamID uint32, data []byte) error {
	return writeStreamDataSmear(ac, streamID, data, false, nil, nil, nil)
}

func clampPadToBudget(prof *MimicProfile, cumData, cumPad uint64, desiredPad int) int {
	if desiredPad <= 0 {
		return 0
	}
	if prof == nil || prof.Timing.PadOverheadPct <= 0 {
		return desiredPad
	}
	maxTotalPad := (cumData * uint64(prof.Timing.PadOverheadPct)) / 100
	if cumPad >= maxTotalPad {
		return 0
	}
	avail := maxTotalPad - cumPad
	if uint64(desiredPad) > avail {
		return int(avail)
	}
	return desiredPad
}

// writeStreamDataSmear splits and lightly jitters the first burstSmearBytes of
// a new logical stream to break TLS-in-TLS burst signatures, then switches to
// full-speed adaptive bulk framing for all remaining bytes. Padding across the
// whole stream (including pre-computed targetBody) is bounded by the profile's
// cumulative PadOverheadPct budget.
func writeStreamDataSmear(ac *AEADFrameConn, streamID uint32, data []byte, smear bool, sentBytes, sentPadBytes *uint64, aborted func() bool) error {
	remaining := data
	for len(remaining) > 0 {
		if aborted != nil && aborted() {
			return ErrStreamReset
		}
		var cumData, cumPad uint64
		if sentBytes != nil {
			cumData = *sentBytes
		}
		if sentPadBytes != nil {
			cumPad = *sentPadBytes
		}
		prof := ac.currentProfile()
		smearing := smear && sentBytes != nil && cumData < burstSmearBytes

		var chunkLen int
		var needed int
		var targetBody int
		if smearing {
			capChunk := cryptoRandInt(burstSmearMinSize, burstSmearMaxSize)
			if prof != nil && prof.MaxPayload > streamIDSize && capChunk > prof.MaxPayload-streamIDSize {
				capChunk = prof.MaxPayload - streamIDSize
			}
			if capChunk < 1 {
				capChunk = 1
			}
			chunkLen = len(remaining)
			if chunkLen > capChunk {
				chunkLen = capChunk
			}
			needed = FrameHeaderSize + streamIDSize + chunkLen
			desiredPad := cryptoRandInt(16, 96)
			pad := clampPadToBudget(prof, cumData+uint64(chunkLen), cumPad, desiredPad)
			targetBody = needed + pad
		} else {
			var maxChunk int
			targetBody, maxChunk = ac.pickWriteSizing(len(remaining))
			maxPayload := maxChunk - streamIDSize
			if maxPayload < 1 {
				maxPayload = 1
			}
			chunkLen = len(remaining)
			if chunkLen > maxPayload {
				chunkLen = maxPayload
			}
			needed = FrameHeaderSize + streamIDSize + chunkLen
			if targetBody < needed {
				targetBody = needed
			}
			desiredPad := targetBody - needed
			pad := clampPadToBudget(prof, cumData+uint64(chunkLen), cumPad, desiredPad)
			targetBody = needed + pad
		}

		chunk := remaining[:chunkLen]
		remaining = remaining[chunkLen:]
		if err := ac.writeSingleStreamFrame(streamID, chunk, targetBody); err != nil {
			return err
		}
		if sentBytes != nil {
			*sentBytes += uint64(chunkLen)
		}
		if sentPadBytes != nil && targetBody > needed {
			*sentPadBytes += uint64(targetBody - needed)
		}
		if smearing && len(remaining) > 0 {
			if aborted != nil && aborted() {
				return ErrStreamReset
			}
			time.Sleep(prof.NextBurstGap())
		}
	}
	return nil
}

// ServeMuxSession runs the server-side stream multiplexer loop over ac,
// starting with the already-read first FrameTypeStreamOpen payload.
func (s *ProxyServer) ServeMuxSession(ac *AEADFrameConn, firstOpenPayload []byte) {
	s.serveMuxSessionWithCaps(context.Background(), ac, firstOpenPayload, 0)
}

func (s *ProxyServer) serveMuxSessionWithCaps(parent context.Context, ac *AEADFrameConn, firstOpenPayload []byte, negCaps uint32) {
	ctx, cancel := context.WithCancel(parent)
	ac.SetAdaptive(true)

	var dg *datagramMux
	if negCaps&CapDatagram != 0 {
		if dgConn, ok := ac.RawConn().(DatagramConn); ok {
			if dgAEAD, err := NewDatagramAEAD(ac.SessionKeysSnapshot(true), true); err == nil {
				dg = newDatagramMux(dgConn, dgAEAD)
				dg.SetFragEnabled(negCaps&CapUDPFrag != 0)
				if negCaps&CapDatagramRekey != 0 {
					ac.SetRekeyHooks(
						func(k [AES256KeySize]byte, b [GCMNonceSize]byte, ep uint32) { _ = dg.aead.RotateSend(k, b, ep) },
						func(k [AES256KeySize]byte, b [GCMNonceSize]byte, ep uint32) { _ = dg.aead.RotateRecv(k, b, ep) },
					)
				}
				go dg.run(ctx)
			}
		}
	}
	if negCaps != 0 {
		log.Printf("hynext-server: mux session caps=0x%x dg=%v", negCaps, dg != nil)
	}

	streamsMu := sync.Mutex{}
	streams := make(map[uint32]*muxStream)
	var wg sync.WaitGroup

	defer func() {
		cancel()
		if dg != nil {
			dg.close()
		}
		_ = ac.Close()
		streamsMu.Lock()
		for _, st := range streams {
			st.transportClosed()
		}
		streamsMu.Unlock()
		wg.Wait()
	}()

	handleOpen := func(payload []byte) {
		streamID, addrBytes, err := decodeStreamFrame(payload)
		if err != nil {
			return
		}
		target := string(addrBytes)
		isUDP := target == udpAssocTarget
		if !isUDP {
			if err := validateTarget(target); err != nil {
				_ = ac.WriteControlFrame(FrameTypeStreamClose, encodeStreamFrame(streamID, nil))
				return
			}
		}

		streamsMu.Lock()
		if _, exists := streams[streamID]; exists || len(streams) >= maxMuxStreamsPerSession || !s.reserveTarget() {
			streamsMu.Unlock()
			_ = ac.WriteControlFrame(FrameTypeStreamClose, encodeStreamFrame(streamID, nil))
			return
		}
		st := newMuxStream(streamID)
		st.isUDP = isUDP
		st.budget = &s.queue
		st.burstSmear = s.cfg.BurstSmear && !isUDP
		dialCtx, cancelDial := context.WithCancel(ctx)
		st.cancelDial = cancelDial
		streams[streamID] = st
		streamsMu.Unlock()

		wg.Add(1)
		go func() {
			defer wg.Done()
			releaseTarget := sync.OnceFunc(s.releaseTarget)
			defer func() {
				st.finish()
				st.releaseBytes(-1)
				streamsMu.Lock()
				delete(streams, streamID)
				streamsMu.Unlock()
				// Release target slot BEFORE any potentially blocking tunnel write
				// (Wave 1.1 P1-4, Wave 1.2 P1-1), and only send RST for established streams.
				releaseTarget()
				if st.established.Load() && !st.peerFin.Load() && !st.aborted.Load() && ctx.Err() == nil {
					st.reset(ac)
				}
			}()

			if isUDP {
				s.stats.udpAssocs.Add(1)
				cancelDial()
				if st.aborted.Load() || ctx.Err() != nil {
					return
				}
				var dgRing *udpRingQueue
				if dg != nil {
					dgRing = dg.register(streamID)
					defer dg.unregister(streamID)
				}
				pipeA, pipeB := net.Pipe()
				defer pipeA.Close()
				defer pipeB.Close()
				stop := context.AfterFunc(parent, func() { st.abort() })
				defer stop()
				if err := ac.WriteControlFrame(FrameTypeStreamOK, encodeStreamFrame(streamID, nil)); err != nil {
					return
				}
				st.established.Store(true)
				var udpWG sync.WaitGroup
				udpWG.Add(1)
				go func() {
					defer udpWG.Done()
					s.serveUDPAssocWithDG(ctx, pipeB, s.cfg.IOTimeout, dg, streamID, dgRing, st.touch)
				}()
				_, _, _ = st.relay(ac, pipeA, s.cfg.IOTimeout)
				_ = pipeA.Close()
				_ = pipeB.Close()
				udpWG.Wait()
				return
			}

			s.stats.streamsOpened.Add(1)
			upstream, err := s.dialTarget(dialCtx, target)
			cancelDial()
			if err != nil {
				// Release quota before potentially blocking StreamClose write (Wave 1.2 P1-1).
				releaseTarget()
				if !st.aborted.Load() {
					_ = ac.WriteControlFrame(FrameTypeStreamClose, encodeStreamFrame(streamID, nil))
				}
				return
			}
			defer upstream.Close()
			if st.aborted.Load() || ctx.Err() != nil {
				return
			}
			stop := context.AfterFunc(parent, func() { st.abort() })
			defer stop()

			if err := ac.WriteControlFrame(FrameTypeStreamOK, encodeStreamFrame(streamID, nil)); err != nil {
				return
			}
			st.established.Store(true)
			_, _, _ = st.relay(ac, upstream, s.cfg.IOTimeout)
		}()
	}

	handleOpen(firstOpenPayload)

	for {
		ft, payload, _, err := ac.readActiveFrame()
		if err != nil {
			return
		}
		switch ft {
		case FrameTypeStreamOpen:
			handleOpen(payload)
		case FrameTypeStreamData, FrameTypeStreamClose, FrameTypeStreamReset:
			streamID, data, err := decodeStreamFrame(payload)
			if err != nil {
				return
			}
			streamsMu.Lock()
			st, ok := streams[streamID]
			streamsMu.Unlock()
			if ok {
				st.receive(ac, ft, data)
			}
		case FrameTypePad, FrameTypeRekey:
			if ft == FrameTypePad && ac.WriteControlFrame(FrameTypePad, nil) != nil {
				return
			}
		case FrameTypeClose:
			return
		default:
			return
		}
	}
}

type muxDialKey struct{}

// Immutable after dialing. Only a failover selection supplies a dialer.
type muxTransport struct {
	kind    string
	dialer  *FailoverDialer
	addr    string
	timeout time.Duration
}

// MuxClientSession multiplexes many local SOCKS5 streams over a single AEADFrameConn.
type MuxClientSession struct {
	ac         *AEADFrameConn
	nextID     atomic.Uint32
	mu         sync.Mutex
	streams    map[uint32]*muxStream
	closed     atomic.Bool
	unhealthy  atomic.Bool
	draining   atomic.Bool
	slowStreak atomic.Int32
	ewmaBps    atomic.Int64
	lastUsed   atomic.Int64
	churnAt           time.Time
	burstSmear        bool
	negotiatedVersion uint16
	negotiatedCaps    uint32
	dg                *datagramMux
	dgCtx             context.Context
	dgCancel          context.CancelFunc
	doneCh            chan struct{}
	onClosed          func()
	budget            *queueBudget
	transport         muxTransport
	monitor           sessionMonitor
}

func (m *MuxClientSession) recordThroughput(bytes int64, dur time.Duration) {
	if bytes < slowBulkMinBytes || dur <= 0 {
		return
	}
	sample := int64(float64(bytes) / dur.Seconds())
	prev := m.ewmaBps.Load()
	var next int64
	if prev == 0 {
		next = sample
	} else {
		next = (prev*3 + sample) / 4
	}
	m.ewmaBps.Store(next)
	// Auto-Evade: immediately rotate only on a severe shaper collapse on a
	// sustained transfer (>= 1 MB dropping from >= 2 MB/s to < 150 KB/s), so
	// ordinary slow websites never tear down a healthy QUIC tunnel.
	if bytes >= 1_000_000 && prev >= 2_000_000 && sample < 150_000 {
		m.unhealthy.Store(true)
		log.Printf("hynext-client: auto-evade triggered bytes=%d dur=%s bps=%d prev_bps=%d", bytes, dur.Round(time.Millisecond), sample, prev)
		return
	}
	if next < slowBulkMinBps {
		// Require 2 consecutive slow bulk transfers before marking unhealthy so
		// one slow origin server does not tear down a fast healthy tunnel.
		if m.slowStreak.Add(1) >= 2 {
			m.unhealthy.Store(true)
			log.Printf("hynext-client: mux marked unhealthy (slow streak) bytes=%d dur=%s bps=%d ewma_bps=%d", bytes, dur.Round(time.Millisecond), sample, next)
		}
	} else {
		m.slowStreak.Store(0)
		m.unhealthy.Store(false)
	}
}

func (m *MuxClientSession) isHealthy() bool {
	if m.isClosed() || m.unhealthy.Load() || m.draining.Load() {
		return false
	}
	if !m.churnAt.IsZero() && time.Now().After(m.churnAt) {
		return false
	}
	return true
}

// retire marks the session draining so no new streams are assigned to it,
// closing it immediately if idle or once the last active stream finishes.
func (m *MuxClientSession) retire() {
	m.retireAfter(defaultRetireGrace)
}

func (m *MuxClientSession) retireAfter(grace time.Duration) {
	m.draining.Store(true)
	m.mu.Lock()
	empty := len(m.streams) == 0
	m.mu.Unlock()
	if empty {
		m.close()
		return
	}
	if grace <= 0 {
		return
	}
	go func() {
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-m.doneCh:
		case <-timer.C:
			m.mu.Lock()
			stillEmpty := len(m.streams) == 0
			m.mu.Unlock()
			if stillEmpty {
				m.close()
			}
		}
	}()
}

func newMuxClientSession(ac *AEADFrameConn, onClosed func()) *MuxClientSession {
	ms := prepareMuxClientSession(ac)
	ms.onClosed = onClosed
	ms.start()
	return ms
}

func prepareMuxClientSession(ac *AEADFrameConn) *MuxClientSession {
	ac.SetAdaptive(true)
	return &MuxClientSession{
		ac:      ac,
		streams: make(map[uint32]*muxStream),
		churnAt: nextSessionChurnDeadline(time.Now()),
		doneCh:  make(chan struct{}),
	}
}

func (ms *MuxClientSession) start() {
	go ms.readLoop()
	go ms.keepaliveLoop()
	if ms.dg != nil && ms.dgCtx != nil {
		go ms.dg.run(ms.dgCtx)
	}
}

func (m *MuxClientSession) keepaliveLoop() {
	maxCap := max(time.Millisecond, m.ac.timeout/3)
	for {
		interval := m.ac.currentProfile().NextKeepaliveInterval(maxCap)
		timer := time.NewTimer(interval)
		select {
		case <-m.doneCh:
			timer.Stop()
			return
		case <-timer.C:
			if m.isClosed() {
				return
			}
			if time.Since(time.Unix(0, m.ac.lastDataWrite.Load())) < interval {
				continue
			}
			if err := m.ac.WriteControlFrame(FrameTypePad, nil); err != nil {
				m.close()
				return
			}
		}
	}
}

func (m *MuxClientSession) isClosed() bool {
	return m.closed.Load()
}

func (m *MuxClientSession) close() {
	if !m.closed.CompareAndSwap(false, true) {
		return
	}
	close(m.doneCh)
	if m.dgCancel != nil {
		m.dgCancel()
	}
	if m.dg != nil {
		m.dg.close()
	}
	_ = m.ac.Close()
	m.mu.Lock()
	remaining := len(m.streams)
	for id, st := range m.streams {
		st.transportClosed()
		delete(m.streams, id)
	}
	m.mu.Unlock()
	if remaining > 0 || m.unhealthy.Load() {
		log.Printf("hynext-client: mux closed active_streams=%d unhealthy=%v draining=%v dg=%v ewma_bps=%d",
			remaining, m.unhealthy.Load(), m.draining.Load(), m.dg != nil, m.ewmaBps.Load())
	}
	if m.onClosed != nil {
		m.onClosed()
	}
}

func (m *MuxClientSession) readLoop() {
	defer m.close()
	for {
		ft, payload, _, err := m.ac.readActiveFrame()
		if err != nil {
			return
		}
		switch ft {
		case FrameTypeStreamOK, FrameTypeStreamData, FrameTypeStreamClose, FrameTypeStreamReset:
			streamID, data, err := decodeStreamFrame(payload)
			if err != nil {
				return
			}
			m.mu.Lock()
			st, ok := m.streams[streamID]
			m.mu.Unlock()
			if ok {
				st.receive(m.ac, ft, data)
			}
		case FrameTypePad, FrameTypeRekey:
			continue
		case FrameTypeClose:
			return
		default:
			return
		}
	}
}

// Relay opens a logical stream for target and relays it bidirectionally with local.
func (m *MuxClientSession) Relay(local net.Conn, target string, ioTimeout time.Duration) error {
	return m.RelayContext(context.Background(), local, target, ioTimeout)
}

// RelayContext opens a logical stream for target, honoring ctx while waiting for
// StreamOK, then relays bidirectionally with local independent of ctx.
func (m *MuxClientSession) RelayContext(ctx context.Context, local net.Conn, target string, ioTimeout time.Duration) error {
	_, err := m.relayContext(ctx, local, target, ioTimeout, func() error {
		_ = local.SetWriteDeadline(time.Now().Add(ioTimeout))
		_, err := local.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return err
	})
	return err
}

// The first return value records whether onReady was already invoked.
func (m *MuxClientSession) relay(local net.Conn, target string, ioTimeout time.Duration, onReady func() error) (bool, error) {
	return m.relayContext(context.Background(), local, target, ioTimeout, onReady)
}

func (m *MuxClientSession) relayContext(openCtx context.Context, local net.Conn, target string, ioTimeout time.Duration, onReady func() error) (bool, error) {
	if onReady == nil {
		return m.relayWithDGContext(openCtx, local, target, ioTimeout, nil)
	}
	return m.relayWithDGContext(openCtx, local, target, ioTimeout, func(_ uint32, _ *datagramMux, _ *udpRingQueue, _ func()) error {
		return onReady()
	})
}

func (m *MuxClientSession) relayWithDG(local net.Conn, target string, ioTimeout time.Duration, onReady func(streamID uint32, dg *datagramMux, dgRing *udpRingQueue, touch func()) error) (bool, error) {
	return m.relayWithDGContext(context.Background(), local, target, ioTimeout, onReady)
}

func (m *MuxClientSession) relayWithDGContext(openCtx context.Context, local net.Conn, target string, ioTimeout time.Duration, onReady func(streamID uint32, dg *datagramMux, dgRing *udpRingQueue, touch func()) error) (bool, error) {
	if openCtx != nil && openCtx.Err() != nil {
		return false, openCtx.Err()
	}
	streamID := m.nextID.Add(1)
	st := newMuxStream(streamID)
	st.isUDP = (target == udpAssocTarget)
	st.budget = m.budget
	st.burstSmear = m.burstSmear && !st.isUDP
	if !st.isUDP {
		st.metrics = &streamMetrics{sessionCounters: &m.monitor.sessionCounters}
	}

	var dg *datagramMux
	var dgRing *udpRingQueue
	if target == udpAssocTarget && m.dg != nil {
		dg = m.dg
		dgRing = dg.register(streamID)
		defer dg.unregister(streamID)
	}

	m.mu.Lock()
	if m.isClosed() || m.draining.Load() {
		m.mu.Unlock()
		return false, ErrMuxClosed
	}
	if len(m.streams) >= maxMuxStreamsPerSession || m.streams[streamID] != nil {
		m.mu.Unlock()
		return false, ErrStreamReset
	}
	m.streams[streamID] = st
	m.monitor.active.Add(1)
	m.mu.Unlock()

	defer func() {
		if st.established.Load() && !st.peerFin.Load() && !st.aborted.Load() && !m.isClosed() {
			st.reset(m.ac)
		}
		st.finish()
		st.releaseBytes(-1)
		m.monitor.active.Add(-1)
		m.mu.Lock()
		delete(m.streams, streamID)
		shouldClose := m.draining.Load() && len(m.streams) == 0
		m.mu.Unlock()
		if shouldClose {
			m.close()
		}
	}()

	if err := m.ac.WriteControlFrame(FrameTypeStreamOpen, encodeStreamFrame(streamID, []byte(target))); err != nil {
		m.close()
		return false, errors.Join(ErrMuxClosed, err)
	}

	var openDone <-chan struct{}
	if openCtx != nil {
		openDone = openCtx.Done()
	}
	timer := time.NewTimer(ioTimeout)
	defer timer.Stop()
	select {
	case ok := <-st.readyCh:
		if !ok {
			if m.isClosed() {
				return false, ErrMuxClosed
			}
			return false, ErrStreamReset
		}
		st.established.Store(true)
		m.monitor.opens.Add(1)
	case <-openDone:
		st.reset(m.ac)
		return false, openCtx.Err()
	case <-timer.C:
		m.monitor.timeouts.Add(1)
		st.reset(m.ac)
		return false, ErrStreamReset
	}

	// Invoke caller's ready hook (e.g. write SOCKS5 success reply) once the
	// remote stream is accepted.
	if onReady != nil {
		if err := onReady(streamID, dg, dgRing, st.touch); err != nil {
			st.reset(m.ac)
			return true, err
		}
	}

	received, transferDur, err := st.relay(m.ac, local, ioTimeout)
	if err == nil && transferDur > 0 {
		m.recordThroughput(received, transferDur)
	}
	return onReady != nil, err
}

// Close cancels active relays and closes both assigned and retiring tunnels.
// The caller owns the listening socket passed to Serve.
func (c *SOCKS5Client) Close() {
	c.muxMu.Lock()
	c.closed.Store(true)
	c.poolGen++
	c.cancel()
	c.stopProbeLocked()
	probeDone := c.probeDone
	pool := make([]*MuxClientSession, len(c.muxPool))
	copy(pool, c.muxPool)
	for s := range c.retired {
		pool = append(pool, s)
		delete(c.retired, s)
	}
	for i := range c.muxPool {
		c.muxPool[i] = nil
	}
	if c.slotCond != nil {
		c.slotCond.Broadcast()
	}
	c.muxMu.Unlock()
	for _, s := range pool {
		if s != nil {
			s.close()
		}
	}
	if probeDone != nil {
		<-probeDone
	}
}

// ResetSessions immediately closes active and retired mux sessions (e.g. after
// an OS network switch) without shutting down the SOCKS5Client itself.
func (c *SOCKS5Client) ResetSessions() {
	c.muxMu.Lock()
	c.poolGen++
	c.stopProbeLocked()
	pool := make([]*MuxClientSession, 0, len(c.muxPool)+len(c.retired))
	for i, s := range c.muxPool {
		if s != nil {
			pool = append(pool, s)
			c.muxPool[i] = nil
		}
	}
	for s := range c.retired {
		pool = append(pool, s)
		delete(c.retired, s)
	}
	c.retryAfter = time.Time{}
	c.supervisor.retryAt = time.Time{}
	if c.slotCond != nil {
		c.slotCond.Broadcast()
	}
	c.muxMu.Unlock()
	for _, s := range pool {
		if s != nil {
			s.close()
		}
	}
}

// bestMuxLocked breaks equal throughput ties round-robin.
func (c *SOCKS5Client) bestMuxLocked() *MuxClientSession {
	size := len(c.muxPool)
	start := int((c.poolNext.Add(1) - 1) % uint64(size))
	var best *MuxClientSession
	var bestBps int64
	for offset := range size {
		s := c.muxPool[(start+offset)%size]
		if s != nil && s.isHealthy() {
			if rate := s.ewmaBps.Load(); best == nil || rate > bestBps {
				best, bestBps = s, rate
			}
		}
	}
	if best != nil {
		best.lastUsed.Store(time.Now().UnixNano())
	}
	return best
}

// getOrCreateMux uses non-blocking health-aware selection:
//   - Never holds muxMu during network dial/handshake so healthy slots keep serving.
//   - Uses per-slot slotDialing + slotCond to prevent cold-start dial storms.
//   - Gracefully drains unhealthy slots without killing in-flight streams.
func (c *SOCKS5Client) getOrCreateMux() (*MuxClientSession, error) {
	return c.getOrCreateMuxContext(c.ctx)
}

func (c *SOCKS5Client) getOrCreateMuxContext(ctx context.Context) (*MuxClientSession, error) {
	if ctx == nil {
		ctx = c.ctx
	}
	if c.closed.Load() {
		return nil, ErrMuxClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	poolSize := c.cfg.PoolSize
	if poolSize <= 0 {
		poolSize = 1
	}

	c.muxMu.Lock()
	if c.slotCond == nil {
		c.slotCond = sync.NewCond(&c.muxMu)
	}
	if len(c.muxPool) != poolSize {
		newPool := make([]*MuxClientSession, poolSize)
		copy(newPool, c.muxPool)
		c.muxPool = newPool
		c.slotDialing = make([]bool, poolSize)
	}

	for {
		if c.closed.Load() {
			c.muxMu.Unlock()
			return nil, ErrMuxClosed
		}
		if err := ctx.Err(); err != nil {
			c.muxMu.Unlock()
			return nil, err
		}
		// 1. Find an empty/closed/unhealthy slot not currently being dialed.
		slot := -1
		allDialing := true
		for i := 0; i < poolSize; i++ {
			if c.slotDialing[i] {
				continue
			}
			allDialing = false
			s := c.muxPool[i]
			if s == nil || !s.isHealthy() {
				slot = i
				break
			}
		}

		// 2. If no free slot needs dialing, check for any healthy slot right away.
		if slot == -1 || time.Now().Before(c.retryAfter) {
			if chosen := c.bestMuxLocked(); chosen != nil {
				c.maybeProbeLocked()
				c.muxMu.Unlock()
				return chosen, nil
			}
		}
		if slot == -1 {
			// All slots are currently dialing on a cold start; wait for one to finish or ctx cancel.
			if allDialing {
				stopWait := context.AfterFunc(ctx, func() {
					c.muxMu.Lock()
					c.slotCond.Broadcast()
					c.muxMu.Unlock()
				})
				if ctx.Err() == nil && !c.closed.Load() {
					c.slotCond.Wait()
				}
				stopWait()
			}
			continue
		}

		// Claim this slot for dialing and release muxMu before network I/O!
		gen := c.poolGen
		c.slotDialing[slot] = true
		stale := c.muxPool[slot]
		c.muxPool[slot] = nil
		if stale != nil && !stale.isClosed() {
			c.retired[stale] = struct{}{}
		}
		c.muxMu.Unlock()

		if stale != nil {
			stale.retire()
		}

		sess, err := c.dialMuxSlotContext(ctx)

		c.muxMu.Lock()
		if slot < len(c.slotDialing) {
			c.slotDialing[slot] = false
		}
		if c.closed.Load() {
			c.slotCond.Broadcast()
			c.muxMu.Unlock()
			if sess != nil {
				sess.close()
			}
			return nil, ErrMuxClosed
		}
		if c.poolGen != gen {
			// ResetSessions() ran while dialing; discard stale session instead of publishing it.
			c.slotCond.Broadcast()
			if sess != nil {
				c.muxMu.Unlock()
				sess.close()
				if cerr := ctx.Err(); cerr != nil {
					return nil, cerr
				}
				c.muxMu.Lock()
				continue
			}
			if cerr := ctx.Err(); cerr != nil {
				c.muxMu.Unlock()
				return nil, cerr
			}
			continue
		}
		if err == nil {
			c.publishMuxLocked(slot, sess)
			c.maybeProbeLocked()
		} else if healthy := c.bestMuxLocked(); healthy != nil {
			c.retryAfter = time.Now().Add(time.Second)
			sess, err = healthy, nil
		}
		c.slotCond.Broadcast()
		c.muxMu.Unlock()
		return sess, err
	}
}

func (c *SOCKS5Client) publishMuxLocked(slot int, sess *MuxClientSession) {
	sess.onClosed = func() {
		c.muxMu.Lock()
		delete(c.retired, sess)
		if c.muxPool[slot] == sess {
			c.muxPool[slot] = nil
		}
		c.slotCond.Broadcast()
		c.muxMu.Unlock()
	}
	sess.budget = &c.queue
	c.monitorLocked(sess)
	c.muxPool[slot] = sess
	sess.start()
}

func (c *SOCKS5Client) stopProbeLocked() {
	if c.probeTimer != nil {
		c.probeTimer.Stop()
		c.probeTimer = nil
	}
	if c.probeCancel != nil {
		c.probeCancel()
	}
}

// Arm one timer even if no more streams arrive. A lookup can also observe
// an early ResetCooldown and start the probe before the timer fires.
func (c *SOCKS5Client) maybeProbeLocked() {
	if c.closed.Load() || c.probeDone != nil {
		return
	}
	slot := -1
	for i, s := range c.muxPool {
		if s == nil || !s.isHealthy() || c.slotDialing[i] {
			if c.cfg.ProbeEchoAddr != "" {
				continue
			}
			return
		}
		tr := s.transport
		if slot < 0 && tr.kind == "tcp" && tr.dialer != nil && tr.dialer.PrimaryName == "quic" {
			slot = i
		}
	}
	if slot < 0 {
		return
	}
	old := c.muxPool[slot]
	f := old.transport.dialer
	delay, epoch := f.primaryState()
	if delay > 0 {
		if c.probeTimer == nil {
			var timer *time.Timer
			timer = time.AfterFunc(delay, func() {
				c.muxMu.Lock()
				defer c.muxMu.Unlock()
				if c.probeTimer == timer {
					c.probeTimer = nil
					c.maybeProbeLocked()
				}
			})
			c.probeTimer = timer
		}
		return
	}
	if f.PrimaryDialContext == nil && f.PrimaryDial == nil {
		return
	}
	timeout := f.primaryTimeout(old.transport.timeout)
	if timeout <= 0 {
		timeout = DefaultQUICProbeTimeout
	}
	timeout = min(timeout, c.cfg.HandshakeTimeout)
	c.launchProbeLocked(slot, old, epoch, timeout)
}

func (c *SOCKS5Client) probeMux(ctx context.Context, slot int, old *MuxClientSession, gen, epoch uint64, timeout time.Duration) {
	tr := old.transport
	f := tr.dialer
	fallback := tr.kind == "quic"
	var remote net.Conn
	var err error
	if fallback {
		tr.kind = f.FallbackName
		if f.FallbackDialContext != nil {
			remote, err = f.FallbackDialContext(ctx, tr.addr, timeout)
		} else {
			remote, err = f.FallbackDial(tr.addr, timeout)
		}
	} else {
		tr.kind = f.PrimaryName
		remote, err = f.dialPrimary(ctx, tr.addr, timeout)
	}
	var sess *MuxClientSession
	stage := StageConnect
	if err == nil {
		sess, err = c.handshakeMux(ctx, remote)
		if err == nil {
			stage = StageHandshake
			if c.cfg.ProbeEchoAddr != "" {
				stage, err = verifyEcho(ctx, sess, c.cfg.ProbeEchoAddr)
			}
		}
	}

	c.muxMu.Lock()
	// A probe deadline counts as a failure. Close and ResetSessions both
	// advance poolGen, so a canceled generation cannot affect the new pool.
	current := gen == c.poolGen && c.muxPool[slot] == old
	if err == nil {
		err = ctx.Err()
	}
	if current && !fallback {
		f.recordPrimary(epoch, err)
	}
	swap := current && err == nil && old.isHealthy()
	if current && fallback {
		swap = swap && old.monitor.snapshot.Health == Degraded
		c.supervisor.retryAt = time.Now().Add(10*time.Second)
		if swap {
			f.recordPrimary(epoch, errDegraded)
		}
	}
	if current {
		report := &old.monitor.snapshot
		if swap {
			report = &sess.monitor.snapshot
		}
		report.ProbeStage, report.ProbeFailed = stage, err != nil
		report.ProbeTransport, report.ProbeAt = tr.kind, time.Now()
	}
	if swap {
		c.supervisor.state = SupervisorSwitching
		sess.transport = tr
		old.draining.Store(true)
		c.retired[old] = struct{}{}
		c.publishMuxLocked(slot, sess)
	}
	c.muxMu.Unlock()

	// Closing can call onClosed, which also takes muxMu.
	if swap {
		old.retire()
	} else if sess != nil {
		sess.close()
	}
	c.muxMu.Lock()
	c.probeCancel()
	c.probeCancel = nil
	close(c.probeDone)
	c.probeDone = nil
	c.supervisor.state = SupervisorIdle
	if !swap || fallback {
		c.maybeProbeLocked()
	}
	c.muxMu.Unlock()
	if swap && f.OnSelect != nil {
		if fallback {
			f.OnSelect(tr.kind, errDegraded)
		} else {
			f.OnSelect(tr.kind, nil)
		}
	}
}

func (c *SOCKS5Client) dialMuxSlot() (*MuxClientSession, error) {
	return c.dialMuxSlotContext(c.ctx)
}

func (c *SOCKS5Client) dialMuxSlotContext(ctx context.Context) (*MuxClientSession, error) {
	var selected atomic.Pointer[muxTransport]
	remote, err := c.dialRemoteContext(context.WithValue(ctx, muxDialKey{}, &selected))
	if err != nil {
		return nil, err
	}
	sess, err := c.handshakeMux(ctx, remote)
	if err != nil {
		return nil, err
	}
	if tr := selected.Load(); tr != nil {
		sess.transport = *tr
	} else if _, ok := remote.(*quicStreamConn); ok {
		sess.transport.kind = "quic"
	} else if _, ok := remote.(*httpAssetClient); ok {
		sess.transport.kind = "http"
	} else {
		sess.transport.kind = "tcp"
	}
	return sess, nil
}

func (c *SOCKS5Client) handshakeMux(ctx context.Context, remote net.Conn) (*MuxClientSession, error) {
	connected := time.Now()
	if c.closed.Load() {
		_ = remote.Close()
		return nil, ErrMuxClosed
	}
	stop := context.AfterFunc(c.ctx, func() { _ = remote.Close() })
	defer stop()
	stopCaller := context.AfterFunc(ctx, func() { _ = remote.Close() })
	defer stopCaller()
	keys, err := ClientHandshakeSession(remote, c.cfg.PSK, c.cfg.HandshakeTimeout, c.cfg.Now)
	if err != nil {
		_ = remote.Close()
		return nil, err
	}
	ac, err := NewAEADFrameConn(remote, c.cfg.Profile, keys, false, c.cfg.IOTimeout)
	if err != nil {
		_ = remote.Close()
		return nil, err
	}
	attachHopper(ac, c.cfg.HopProfiles, c.cfg.HopDuration, c.cfg.HopBytes)
	var negVer uint16
	var negCaps uint32
	if c.cfg.SendHello {
		if err := ac.WriteControlFrame(FrameTypeHello, EncodeHello(ProtocolVersion, DefaultCaps)); err != nil {
			_ = remote.Close()
			return nil, err
		}
		ft, payload, _, err := ac.readFrameWithTimeout(c.cfg.HandshakeTimeout)
		if err != nil || ft != FrameTypeHello {
			_ = remote.Close()
			return nil, ErrHandshakeFailed
		}
		v, caps, herr := DecodeHello(payload)
		if herr != nil {
			_ = remote.Close()
			return nil, herr
		}
		negVer, negCaps = v, caps
		if negCaps&CapTLSBind != 0 {
			if err := applyMandatoryTLSBinding(ac, remote); err != nil {
				_ = remote.Close()
				return nil, err
			}
		}
	}
	sess := prepareMuxClientSession(ac)
	sess.monitor.snapshot.ConnectedAt = connected
	sess.monitor.snapshot.HandshakeAt = time.Now()
	sess.burstSmear = c.cfg.BurstSmear
	sess.negotiatedVersion = negVer
	sess.negotiatedCaps = negCaps
	if negCaps&CapDatagram != 0 {
		if dgConn, ok := remote.(DatagramConn); ok {
			if dgAEAD, err := NewDatagramAEAD(ac.SessionKeysSnapshot(false), false); err == nil {
				sess.dg = newDatagramMux(dgConn, dgAEAD)
				sess.dg.SetFragEnabled(negCaps&CapUDPFrag != 0)
				if negCaps&CapDatagramRekey != 0 {
					dgRef := sess.dg
					ac.SetRekeyHooks(
						func(k [AES256KeySize]byte, b [GCMNonceSize]byte, ep uint32) { _ = dgRef.aead.RotateSend(k, b, ep) },
						func(k [AES256KeySize]byte, b [GCMNonceSize]byte, ep uint32) { _ = dgRef.aead.RotateRecv(k, b, ep) },
					)
				}
				sess.dgCtx, sess.dgCancel = context.WithCancel(c.ctx)
			}
		}
	}
	if c.cfg.SendHello {
		log.Printf("hynext-client: mux ready ver=%d caps=0x%x tls_bind=%v dg=%v",
			negVer, negCaps, negCaps&CapTLSBind != 0 && isTLSBackedConn(remote), sess.dg != nil)
	}
	sess.lastUsed.Store(time.Now().UnixNano())
	return sess, nil
}
