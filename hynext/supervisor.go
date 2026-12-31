package hynext

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"time"
)

type Symptom uint8

const (
	NoSymptom Symptom = iota
	StreamOpenTimeout
	QueueDelayHigh
	StallAfterBytes
	LossBurst
	ExcessRTTHigh
)

type PathHealth uint8

const (
	HealthUnknown PathHealth = iota
	Healthy
	Suspect
	Degraded
)

type SupervisorState uint8

const (
	SupervisorIdle SupervisorState = iota
	SupervisorProbing
	SupervisorSwitching
	SupervisorCooldown
)

// A local consumer blocking RX is not evidence against the transport.
// Only act on sustained, fresh samples with traffic. A quiet RX stream
// alone cannot establish that its remote application owes us a response.
func classify(s SessionMetrics, timedOut bool) Symptom {
	switch {
	case timedOut:
		return StreamOpenTimeout
	case s.RX.StallDuration > 0 || s.QueueDelay >= 100*time.Millisecond:
		return QueueDelayHigh
	case s.AppLimited:
		return NoSymptom
	case s.TX.StallDuration >= 2*time.Second && s.TX.Bytes > 0:
		return StallAfterBytes
	case s.Valid&HasLoss != 0 && s.LossRatio >= .10:
		return LossBurst
	case s.Valid&HasRTT != 0 && s.ExcessRTT >= max(100*time.Millisecond, s.MinRTT):
		return ExcessRTTHigh
	}
	return NoSymptom
}

type healthTracker struct {
	lastSeq uint64
	last    time.Time
	bad     int
	state   PathHealth
}

func (p *healthTracker) observe(s SessionMetrics, now time.Time) PathHealth {
	const maxAge = 2500 * time.Millisecond
	if now.Sub(s.ObservedAt) > maxAge || s.ObservedAt.After(now) {
		p.bad, p.state = 0, HealthUnknown
		return p.state
	}
	if s.SampleSeq <= p.lastSeq {
		return p.state
	}
	if s.ObservedAt.Sub(p.last) > maxAge {
		p.bad = 0
	}
	p.lastSeq, p.last = s.SampleSeq, s.ObservedAt
	switch {
	case s.Symptom == QueueDelayHigh || (s.Symptom == NoSymptom && s.AppLimited):
		p.bad, p.state = 0, HealthUnknown
	case s.Symptom == NoSymptom:
		p.bad, p.state = 0, Healthy
	default:
		p.bad++
		p.state = Suspect
		if p.bad >= 3 {
			p.state = Degraded
		}
	}
	return p.state
}

// TransportSupervisor shares muxMu, probeDone and the cancellation lifecycle
// with the existing TCP -> QUIC recovery. It never writes CC parameters.
type TransportSupervisor struct {
	nextID  uint64
	retryAt time.Time
	state   SupervisorState
}

func (c *SOCKS5Client) monitorLocked(m *MuxClientSession) {
	c.supervisor.nextID++
	s := &m.monitor.snapshot
	s.SessionID, s.Transport = c.supervisor.nextID, m.transport.kind
	s.Stage, s.ObservedAt = StageHandshake, time.Now()
	if s.SessionID == 1 {
		go c.monitorPool()
	}
}

func (c *SOCKS5Client) monitorPool() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.muxMu.Lock()
			now := time.Now()
			for _, m := range c.muxPool {
				if m != nil {
					m.sample(now)
				}
			}
			c.probeDegradedLocked(now)
			c.muxMu.Unlock()
		}
	}
}

func (c *SOCKS5Client) probeDegradedLocked(now time.Time) {
	if c.cfg.ProbeEchoAddr == "" || c.closed.Load() || c.probeDone != nil || now.Before(c.supervisor.retryAt) {
		return
	}
	for slot, m := range c.muxPool {
		if m == nil || !m.isHealthy() || c.slotDialing[slot] || m.monitor.snapshot.Health != Degraded {
			continue
		}
		tr := m.transport
		f := tr.dialer
		if tr.kind != "quic" || f == nil || f.PrimaryName != "quic" || f.FallbackName != "tcp" ||
			(f.FallbackDialContext == nil && f.FallbackDial == nil) {
			continue
		}
		_, epoch := f.primaryState()
		c.launchProbeLocked(slot, m, epoch, c.cfg.HandshakeTimeout)
		return
	}
}

func (c *SOCKS5Client) launchProbeLocked(slot int, m *MuxClientSession, epoch uint64, timeout time.Duration) {
	c.stopProbeLocked()
	ctx, cancel := context.WithTimeout(c.ctx, timeout)
	c.probeCancel, c.probeDone = cancel, make(chan struct{})
	c.supervisor.state = SupervisorProbing
	go c.probeMux(ctx, slot, m, c.poolGen, epoch, timeout)
}

var errDegraded = errors.New("hynext: sustained QUIC degradation")

// Verify the unpublished candidate over a real logical stream, before starting
// its normal read loop. Consume the FIN so no probe bytes reach an application.
// The caller discards the entire candidate on any error or cancellation.
func verifyEcho(ctx context.Context, m *MuxClientSession, target string) (SessionStage, error) {
	ac := m.ac
	stop := context.AfterFunc(ctx, func() { _ = ac.Close() })
	defer stop()
	id := m.nextID.Add(1)
	stage := StageHandshake
	if err := ac.WriteControlFrame(FrameTypeStreamOpen, encodeStreamFrame(id, []byte(target))); err != nil {
		return stage, err
	}
	read := func(want byte) ([]byte, error) {
		for {
			ft, p, _, err := ac.ReadFrame()
			if err != nil {
				return nil, err
			}
			if ft == FrameTypePad || ft == FrameTypeRekey {
				continue
			}
			stream, data, err := decodeStreamFrame(p)
			if err != nil || stream != id || ft != want {
				return nil, ErrStreamReset
			}
			return data, nil
		}
	}
	if _, err := read(FrameTypeStreamOK); err != nil {
		return stage, err
	}
	stage = StageStreamOpen
	var block [16 * 1024]byte
	for range 2 {
		rand.Read(block[:])
		if err := writeStreamData(ac, id, block[:]); err != nil {
			return stage, err
		}
		for rest := block[:]; len(rest) > 0; {
			data, err := read(FrameTypeStreamData)
			if err != nil {
				return stage, err
			}
			if len(data) == 0 || !bytes.HasPrefix(rest, data) {
				return stage, ErrInvalidFrame
			}
			stage = StageFirstByte
			rest = rest[len(data):]
		}
	}
	stage = StageSustainedBytes
	if err := ac.WriteControlFrame(FrameTypeStreamClose, encodeStreamFrame(id, nil)); err != nil {
		return stage, err
	}
	_, err := read(FrameTypeStreamClose)
	return stage, err
}
