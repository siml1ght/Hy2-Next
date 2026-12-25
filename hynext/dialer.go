package hynext

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Dialer is the minimal transport-agnostic outbound interface used to embed
// Hy2-Next directly into sing-box, NekoBox, or custom Go clients without a
// local SOCKS5 loopback hop.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error)
	Close() error
}

// Outbound wraps a SOCKS5Client mux pool and exposes direct net.Conn tunneling
// via DialContext for embedding into external cores (e.g. sing-box outbound).
type Outbound struct {
	client *SOCKS5Client
}

// NewOutbound constructs a direct Hy2-Next Outbound from cfg.
func NewOutbound(cfg SOCKS5ClientConfig) (*Outbound, error) {
	cli, err := NewSOCKS5Client(cfg)
	if err != nil {
		return nil, err
	}
	return &Outbound{client: cli}, nil
}

// DialContext opens an encrypted Hy2-Next stream to address (host:port) without
// going through a local SOCKS5 TCP listener. Currently supports "tcp", "tcp4",
// and "tcp6".
func (o *Outbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if o == nil || o.client == nil {
		return nil, errors.New("hynext: nil outbound")
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("hynext: unsupported outbound network %q", network)
	}
	if err := validateTarget(address); err != nil {
		return nil, err
	}
	if o.client.closed.Load() {
		return nil, ErrMuxClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if o.client.cfg.Mux {
		var lastErr error
		for range 2 {
			sess, err := o.client.getOrCreateMux()
			if err != nil {
				lastErr = err
				break
			}
			appConn, relayConn := halfClosePipe()
			readyCh := make(chan error, 1)
			go func() {
				replied, rerr := sess.relayContext(ctx, relayConn, address, o.client.cfg.IOTimeout, func() error {
					if err := ctx.Err(); err != nil {
						return err
					}
					readyCh <- nil
					return nil
				})
				if !replied {
					readyCh <- rerr
				}
				if rerr != nil {
					_ = relayConn.Abort(rerr)
				} else {
					_ = relayConn.Close()
				}
			}()
			select {
			case <-ctx.Done():
				_ = appConn.Close()
				return nil, ctx.Err()
			case err := <-readyCh:
				if err == nil {
					return appConn, nil
				}
				_ = appConn.Close()
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				lastErr = err
				if !errors.Is(err, ErrMuxClosed) {
					return nil, err
				}
			}
		}
		return nil, lastErr
	}

	// Non-mux single-connection mode.
	remote, err := o.client.dialRemote()
	if err != nil {
		return nil, err
	}
	keys, err := ClientHandshakeSession(remote, o.client.cfg.PSK, o.client.cfg.HandshakeTimeout, o.client.cfg.Now)
	if err != nil {
		_ = remote.Close()
		return nil, err
	}
	ac, err := NewAEADFrameConn(remote, o.client.cfg.Profile, keys, false, o.client.cfg.IOTimeout)
	if err != nil {
		_ = remote.Close()
		return nil, err
	}
	attachHopper(ac, o.client.cfg.HopProfiles, o.client.cfg.HopDuration, o.client.cfg.HopBytes)
	ac.SetAdaptive(true)
	if o.client.cfg.SendHello {
		if err := ac.WriteControlFrame(FrameTypeHello, EncodeHello(ProtocolVersion, DefaultCaps)); err != nil {
			_ = remote.Close()
			return nil, err
		}
		hft, hpayload, _, herr := ac.readFrameWithTimeout(o.client.cfg.HandshakeTimeout)
		if herr != nil || hft != FrameTypeHello {
			_ = remote.Close()
			return nil, ErrHandshakeFailed
		}
		_, caps, derr := DecodeHello(hpayload)
		if derr != nil {
			_ = remote.Close()
			return nil, derr
		}
		if caps&CapTLSBind != 0 {
			if err := applyMandatoryTLSBinding(ac, remote); err != nil {
				_ = remote.Close()
				return nil, err
			}
		}
	}
	if err := ac.WriteControlFrame(FrameTypeConnect, []byte(address)); err != nil {
		_ = remote.Close()
		return nil, err
	}
	ft, _, _, err := ac.readFrameWithTimeout(o.client.cfg.HandshakeTimeout)
	if err != nil || ft != FrameTypeConnectOK {
		_ = remote.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrStreamReset
	}
	appConn, relayConn := halfClosePipe()
	go func() {
		defer relayConn.Close()
		defer ac.Close()
		relayBidirectional(relayConn, ac, o.client.cfg.IOTimeout)
	}()
	return appConn, nil
}

// ResetSessions immediately closes active and retired mux sessions without
// permanently closing the Outbound (used on mobile network transitions).
func (o *Outbound) ResetSessions() {
	if o == nil || o.client == nil {
		return
	}
	o.client.ResetSessions()
}

// Close shuts down the underlying mux pool and cancels all active streams.
func (o *Outbound) Close() error {
	if o == nil || o.client == nil {
		return nil
	}
	o.client.Close()
	return nil
}

// ListenPacket opens an unconnected UDP relay PacketConn multiplexed over the
// active Hy2-Next session (using unreliable RFC 9221 QUIC DATAGRAM when
// available, with ordered stream fallback for oversized packets or TCP transport).
// The address parameter is an optional hint; callers pass destination via WriteTo.
// The returned PacketConn lifetime is tied to the Outbound (not the setup ctx).
func (o *Outbound) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	if o == nil || o.client == nil {
		return nil, errors.New("hynext: nil outbound")
	}
	switch network {
	case "", "udp", "udp4", "udp6":
	default:
		return nil, fmt.Errorf("hynext: unsupported outbound packet network %q", network)
	}
	if o.client.closed.Load() {
		return nil, ErrMuxClosed
	}
	sess, err := o.client.getOrCreateMux()
	if err != nil {
		return nil, err
	}
	appConn, relayConn := net.Pipe()
	// Decouple PacketConn lifetime from the caller's short dial/setup ctx,
	// while still honoring ctx during StreamOpen negotiation (Wave 1.2 P1-2).
	if err := ctx.Err(); err != nil {
		_ = appConn.Close()
		_ = relayConn.Close()
		return nil, err
	}
	pctx, cancel := context.WithCancel(o.client.ctx)
	pc := &outboundPacketConn{
		ctx:     pctx,
		cancel:  cancel,
		stream:  appConn,
		inRing:  newUDPRingQueue(defaultUDPRingCap),
		rWakeCh: make(chan struct{}),
	}
	readyCh := make(chan error, 1)
	go func() {
		replied, rerr := sess.relayWithDGContext(ctx, relayConn, udpAssocTarget, o.client.cfg.IOTimeout, func(streamID uint32, dg *datagramMux, dgRing *udpRingQueue, touch func()) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			pc.dg = dg
			pc.streamID = streamID
			pc.touch = touch
			if dgRing != nil {
				go func() {
					for {
						frame, ok := dgRing.Pop(pctx)
						if !ok {
							return
						}
						pc.inRing.Push(frame)
					}
				}()
			}
			go func() {
				defer pc.inRing.Close()
				for {
					addr, data, _, err := readUDPFrameStrict(appConn)
					if err != nil {
						return
					}
					frame, err := encodeUDPFrame(addr, data)
					if err != nil {
						continue
					}
					pc.inRing.Push(frame)
				}
			}()
			readyCh <- nil
			return nil
		})
		if !replied {
			readyCh <- rerr
		}
		if rerr != nil {
			abortConn(relayConn)
		} else {
			_ = relayConn.Close()
		}
		_ = pc.Close()
	}()

	select {
	case <-ctx.Done():
		_ = pc.Close()
		return nil, ctx.Err()
	case err := <-readyCh:
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
		return pc, nil
	}
}

type outboundPacketConn struct {
	ctx      context.Context
	cancel   context.CancelFunc
	stream   net.Conn
	dg       *datagramMux
	streamID uint32
	touch    func()
	inRing   *udpRingQueue

	closed    atomic.Bool
	closeOnce sync.Once
	writeMu   sync.Mutex
	mu        sync.Mutex
	rWakeCh   chan struct{}
	rDeadline time.Time
	wDeadline time.Time
}

func (p *outboundPacketConn) wakeReadersLocked() {
	if p.rWakeCh != nil {
		close(p.rWakeCh)
	}
	p.rWakeCh = make(chan struct{})
}

func (p *outboundPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		if p.closed.Load() || p.ctx.Err() != nil {
			return 0, nil, net.ErrClosed
		}
		p.mu.Lock()
		dl := p.rDeadline
		if p.rWakeCh == nil {
			p.rWakeCh = make(chan struct{})
		}
		wake := p.rWakeCh
		p.mu.Unlock()

		frame, wokeByDeadline, err := p.inRing.PopWait(p.ctx, dl, wake)
		if err != nil {
			if p.closed.Load() || p.ctx.Err() != nil {
				return 0, nil, net.ErrClosed
			}
			return 0, nil, err
		}
		if wokeByDeadline {
			continue
		}
		addrStr, data, err := decodeUDPFrame(frame)
		if err != nil {
			return 0, nil, err
		}
		if p.touch != nil {
			p.touch()
		}
		ua, err := net.ResolveUDPAddr("udp", addrStr)
		if err != nil {
			return 0, nil, err
		}
		n := copy(b, data)
		return n, ua, nil
	}
}

func (p *outboundPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if p.closed.Load() || p.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	p.mu.Lock()
	dl := p.wDeadline
	p.mu.Unlock()
	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}
	frame, err := encodeUDPFrame(addr.String(), b)
	if err != nil {
		return 0, err
	}
	// datagramMux.send is strictly non-blocking (bounded drop-oldest ring).
	if p.dg != nil {
		if err := p.dg.send(p.streamID, frame); err == nil {
			if p.touch != nil {
				p.touch()
			}
			return len(b), nil
		}
	}

	p.writeMu.Lock()
	if p.closed.Load() || p.ctx.Err() != nil {
		p.writeMu.Unlock()
		return 0, net.ErrClosed
	}
	p.mu.Lock()
	dl = p.wDeadline
	p.mu.Unlock()
	if !dl.IsZero() && !time.Now().Before(dl) {
		p.writeMu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	// Do NOT overwrite stream write deadline with a stale snapshot; SetWriteDeadline
	// applies deadline updates directly under p.mu.
	partial, werr := writeFullUDPFrame(p.stream, frame)
	if werr != nil && (partial || !isTimeoutErr(werr)) {
		// Close BEFORE releasing writeMu so no concurrent WriteTo can append onto
		// a partially written / corrupted byte stream (Wave 1.1 P0-1).
		// Close() never acquires writeMu.
		_ = p.Close()
	}
	p.writeMu.Unlock()

	if werr != nil {
		return 0, werr
	}
	if p.touch != nil {
		p.touch()
	}
	return len(b), nil
}

func (p *outboundPacketConn) Close() error {
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		p.cancel()
		p.mu.Lock()
		p.wakeReadersLocked()
		p.mu.Unlock()
		p.inRing.CloseAndDrain()
		_ = p.stream.Close()
	})
	return nil
}

func (p *outboundPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (p *outboundPacketConn) SetDeadline(t time.Time) error {
	p.mu.Lock()
	p.rDeadline = t
	p.wDeadline = t
	p.wakeReadersLocked()
	_ = p.stream.SetWriteDeadline(t)
	p.mu.Unlock()
	return nil
}

func (p *outboundPacketConn) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	p.rDeadline = t
	p.wakeReadersLocked()
	p.mu.Unlock()
	return nil
}

func (p *outboundPacketConn) SetWriteDeadline(t time.Time) error {
	p.mu.Lock()
	p.wDeadline = t
	_ = p.stream.SetWriteDeadline(t)
	p.mu.Unlock()
	return nil
}
