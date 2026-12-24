package hynext

import (
	"context"
	"net"
	"time"
)

// ProtocolHopper switches the active traffic-mimic profile or wire mode
// during a live session without tearing down inner application streams.
// Full implementation is scheduled for v0.2.
type ProtocolHopper interface {
	CurrentProfile() *MimicProfile
	ShouldHop(elapsed time.Duration, bytesSent uint64) bool
	NextProfile(ctx context.Context) (*MimicProfile, error)
}

// CongestionController replaces fixed-rate Brutal sending with an adaptive,
// human-like pacing strategy that avoids flat throughput plateaus.
// Full implementation is scheduled for v0.2.
type CongestionController interface {
	OnAck(bytes int, rtt time.Duration)
	OnLoss(bytes int)
	SendRateBps() uint64
	PacingDelay(packetSize int) time.Duration
}

// TransportMux binds multiple physical transports (e.g. UDP/QUIC and
// TCP/HTTP2) under a single logical SessionID for seamless failover.
// Full implementation is scheduled for v0.3.
type TransportMux interface {
	SessionID() [16]byte
	Attach(name string, conn net.Conn) error
	Detach(name string) error
	ActiveTransport() string
	WritePacket(p []byte) (int, error)
	ReadPacket(p []byte) (int, error)
	Close() error
}

// PacketDesync transforms initial handshake/data packets (split, disorder,
// fake injection) to confuse stateful DPI first-packet parsers.
// Full implementation is scheduled for v0.3.
type PacketDesync interface {
	Name() string
	TransformOutbound(packet []byte) ([][]byte, error)
}
