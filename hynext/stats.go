package hynext

import "sync/atomic"

// StatsSnapshot is an immutable snapshot of ProxyServer runtime counters.
type StatsSnapshot struct {
	AcceptedConns    uint64
	ActiveConns      int64
	TCPConns         uint64
	QUICConns        uint64
	AuthOK           uint64
	AuthDecoy        uint64
	StreamsOpened    uint64
	UDPAssocs        uint64
	DroppedUDPProbes uint64
}

type proxyStats struct {
	acceptedConns atomic.Uint64
	activeConns   atomic.Int64
	tcpConns      atomic.Uint64
	quicConns     atomic.Uint64
	authOK        atomic.Uint64
	authDecoy     atomic.Uint64
	streamsOpened atomic.Uint64
	udpAssocs     atomic.Uint64
}

func (s *proxyStats) snapshot(droppedProbes uint64) StatsSnapshot {
	return StatsSnapshot{
		AcceptedConns:    s.acceptedConns.Load(),
		ActiveConns:      s.activeConns.Load(),
		TCPConns:         s.tcpConns.Load(),
		QUICConns:        s.quicConns.Load(),
		AuthOK:           s.authOK.Load(),
		AuthDecoy:        s.authDecoy.Load(),
		StreamsOpened:    s.streamsOpened.Load(),
		UDPAssocs:        s.udpAssocs.Load(),
		DroppedUDPProbes: droppedProbes,
	}
}
