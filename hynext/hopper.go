package hynext

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultHopDuration is the default time interval before rotating mimic profiles.
	DefaultHopDuration = 2 * time.Minute
	// DefaultHopBytes is the default byte volume before rotating mimic profiles.
	DefaultHopBytes uint64 = 16 * 1024 * 1024
)

// ProfileHopper implements ProtocolHopper by rotating through a validated ring
// of .mimic profiles based on elapsed sub-session time or bytes sent.
type ProfileHopper struct {
	mu          sync.Mutex
	profiles    []*MimicProfile
	idx         int
	maxDuration time.Duration
	maxBytes    uint64
}

// NewProfileHopper creates a race-safe ProfileHopper rotating across profiles.
func NewProfileHopper(profiles []*MimicProfile, maxDuration time.Duration, maxBytes uint64) (*ProfileHopper, error) {
	if len(profiles) == 0 {
		return nil, errors.New("hynext: hopper requires at least one mimic profile")
	}
	copied := make([]*MimicProfile, len(profiles))
	for i, p := range profiles {
		if p == nil {
			return nil, errors.New("hynext: hopper profile must not be nil")
		}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		copied[i] = p
	}
	if maxDuration <= 0 {
		maxDuration = DefaultHopDuration
	}
	if maxBytes == 0 {
		maxBytes = DefaultHopBytes
	}
	return &ProfileHopper{
		profiles:    copied,
		maxDuration: maxDuration,
		maxBytes:    maxBytes,
	}, nil
}

// CurrentProfile returns the active mimic profile.
func (h *ProfileHopper) CurrentProfile() *MimicProfile {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.profiles[h.idx]
}

// ShouldHop reports whether elapsed duration or sent byte volume crossed the hop threshold.
func (h *ProfileHopper) ShouldHop(elapsed time.Duration, bytesSent uint64) bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.profiles) < 2 {
		return false
	}
	return (h.maxDuration > 0 && elapsed >= h.maxDuration) || (h.maxBytes > 0 && bytesSent >= h.maxBytes)
}

// NextProfile advances the ring to the next mimic profile and returns it.
func (h *ProfileHopper) NextProfile(ctx context.Context) (*MimicProfile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.idx = (h.idx + 1) % len(h.profiles)
	return h.profiles[h.idx], nil
}

// LoadMimicProfilesCSV loads a comma-separated list of .mimic JSON profile paths.
func LoadMimicProfilesCSV(csv string) ([]*MimicProfile, error) {
	parts := strings.Split(csv, ",")
	profiles := make([]*MimicProfile, 0, len(parts))
	for _, raw := range parts {
		path := strings.TrimSpace(raw)
		if path == "" {
			continue
		}
		p, err := LoadMimicProfile(path)
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, p)
	}
	if len(profiles) == 0 {
		return nil, errors.New("hynext: no mimic profiles specified")
	}
	return profiles, nil
}

func attachHopper(ac *AEADFrameConn, profiles []*MimicProfile, maxDuration time.Duration, maxBytes uint64) {
	if len(profiles) < 2 {
		return
	}
	h, err := NewProfileHopper(profiles, maxDuration, maxBytes)
	if err != nil {
		return
	}
	ac.SetHopper(h)
}
