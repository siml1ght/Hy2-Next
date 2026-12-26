package hynext

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// burstSmearBytes is the initial byte window of each new Mux stream where
	// writes are split and slightly jittered to break TLS-in-TLS burst features.
	burstSmearBytes   = 2048
	burstSmearMinSize = 180
	burstSmearMaxSize = 420
	burstSmearMinWait = 2 * time.Millisecond
	burstSmearMaxWait = 10 * time.Millisecond

	// Jittered keepalive range (capped to ioTimeout/3 when ioTimeout is short).
	keepaliveMinInterval = 4 * time.Second
	keepaliveMaxInterval = 23 * time.Second

	// Session churn window: smoothly drain and rotate mux tunnels on a fresh 5-tuple.
	sessionChurnMin = 3 * time.Minute
	sessionChurnMax = 8 * time.Minute
)

func cryptoRandInt(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return minVal
	}
	span := uint64(maxVal - minVal + 1)
	return minVal + int(binary.BigEndian.Uint64(buf[:])%span)
}

func cryptoRandDuration(minD, maxD time.Duration) time.Duration {
	if maxD <= minD {
		return minD
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return minD
	}
	span := uint64(maxD - minD + 1)
	return minD + time.Duration(binary.BigEndian.Uint64(buf[:])%span)
}

func nextKeepaliveInterval(maxCap time.Duration) time.Duration {
	hi := keepaliveMaxInterval
	if maxCap > 0 && maxCap < hi {
		hi = maxCap
	}
	lo := keepaliveMinInterval
	if lo > hi {
		lo = hi
	}
	if lo < time.Millisecond {
		lo = time.Millisecond
	}
	if hi < lo {
		hi = lo
	}
	return cryptoRandDuration(lo, hi)
}

func nextSessionChurnDeadline(now time.Time) time.Time {
	return now.Add(cryptoRandDuration(sessionChurnMin, sessionChurnMax))
}

// PortRange represents an inclusive UDP port range [Start, End] for port hopping.
type PortRange struct {
	Start int
	End   int
}

// ParsePortRange parses "19400-19499" into a validated PortRange.
func ParsePortRange(spec string) (PortRange, error) {
	s := strings.TrimSpace(spec)
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return PortRange{}, fmt.Errorf("hynext: invalid port range %q (expected start-end)", spec)
	}
	start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
		return PortRange{}, fmt.Errorf("hynext: invalid port range %q", spec)
	}
	return PortRange{Start: start, End: end}, nil
}

// PickAddr replaces the port in addr with a random port inside r.
func (r PortRange) PickAddr(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	port := cryptoRandInt(r.Start, r.End)
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// NewReverseDecoyHandler forwards unauthenticated TCP connections (including
// already-sniffed replayConn bytes) to a local real HTTP decoy site (e.g. Caddy).
// Only plain local HTTP host:port (or http://host:port) is supported; non-HTTP
// schemes such as https:// fall back safely to defaultDecoyHandler.
func NewReverseDecoyHandler(upstreamAddr string) func(net.Conn) {
	addr := strings.TrimSpace(upstreamAddr)
	if strings.Contains(addr, "://") {
		if !strings.HasPrefix(strings.ToLower(addr), "http://") {
			return defaultDecoyHandler
		}
		addr = addr[len("http://"):]
	}
	if addr == "" {
		return defaultDecoyHandler
	}
	return func(client net.Conn) {
		defer client.Close()
		up, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			defaultDecoyHandler(client)
			return
		}
		defer up.Close()

		const (
			decoyTimeout      = 10 * time.Second
			maxDecoyCopyBytes = 4 << 20 // 4 MiB cap per direction on unauthenticated decoy
		)
		_ = client.SetDeadline(time.Now().Add(decoyTimeout))
		_ = up.SetDeadline(time.Now().Add(decoyTimeout))

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(up, io.LimitReader(client, maxDecoyCopyBytes))
			if tc, ok := up.(interface{ CloseWrite() error }); ok {
				_ = tc.CloseWrite()
			} else {
				_ = up.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(client, io.LimitReader(up, maxDecoyCopyBytes))
			// replayConn does not forward CloseWrite(); unblock the client->up
			// copier promptly once the upstream finishes its HTTP response.
			_ = client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		}()
		wg.Wait()
	}
}
