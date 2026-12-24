package hynext

import (
	"context"
	"errors"
	"fmt"
	"net"
)

// Dialer is the minimal transport-agnostic outbound interface used to embed
// Hy2-Next directly into sing-box, NekoBox, or custom Go clients without a
// local SOCKS5 loopback hop.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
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

	if o.client.cfg.Mux {
		var lastErr error
		for range 2 {
			sess, err := o.client.getOrCreateMux()
			if err != nil {
				lastErr = err
				break
			}
			appConn, relayConn := net.Pipe()
			readyCh := make(chan error, 1)
			go func() {
				replied, rerr := sess.relay(relayConn, address, o.client.cfg.IOTimeout, func() error {
					readyCh <- nil
					return nil
				})
				if !replied {
					readyCh <- rerr
				}
				_ = relayConn.Close()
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
	if err := ac.WriteControlFrame(FrameTypeConnect, []byte(address)); err != nil {
		_ = remote.Close()
		return nil, err
	}
	ft, _, _, err := ac.ReadFrame()
	if err != nil || ft != FrameTypeConnectOK {
		_ = remote.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrStreamReset
	}
	appConn, relayConn := net.Pipe()
	go func() {
		defer relayConn.Close()
		defer ac.Close()
		relayBidirectional(relayConn, ac, o.client.cfg.IOTimeout)
	}()
	return appConn, nil
}

// Close shuts down the underlying mux pool and cancels all active streams.
func (o *Outbound) Close() error {
	if o == nil || o.client == nil {
		return nil
	}
	o.client.Close()
	return nil
}
