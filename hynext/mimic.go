package hynext

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"strings"
)

const (
	// MimicVersion is the only schema version supported in 0.1.
	MimicVersion = 1

	// MaxMimicJSONBytes bounds input size to avoid memory exhaustion on garbage files.
	MaxMimicJSONBytes = 64 * 1024

	// FillerModeRandom fills padding with cryptographically random bytes.
	FillerModeRandom = "random"
	// FillerModeStructured fills padding with lower-entropy header-like patterns.
	FillerModeStructured = "structured"
)

var validMimicModes = map[string]bool{
	"http3-cdn":    true,
	"webrtc-media": true,
	"game-udp":     true,
	"custom":       true,
}

// MimicBucket defines a target frame body size and its selection weight.
type MimicBucket struct {
	Size   int `json:"size"`
	Weight int `json:"weight"`
}

// MimicPadding controls frame size bounds, bucket weights, and padding entropy.
type MimicPadding struct {
	MinFrame      int           `json:"min_frame"`
	MaxFrame      int           `json:"max_frame"`
	TargetBuckets []MimicBucket `json:"target_buckets"`
	FillerMode    string        `json:"filler_mode"`
}

// MimicTiming defines inter-arrival delay bounds for future pacing/shaping.
type MimicTiming struct {
	MinIATMs int `json:"min_iat_ms"`
	MaxIATMs int `json:"max_iat_ms"`
}

// MimicProfile is the parsed v1 .mimic JSON profile.
// All methods are read-only so a parsed profile can be shared safely across goroutines.
type MimicProfile struct {
	Version    int          `json:"version"`
	Name       string       `json:"name"`
	Mode       string       `json:"mode"`
	MaxPayload int          `json:"max_payload"`
	Padding    MimicPadding `json:"padding"`
	Timing     MimicTiming  `json:"timing"`
}

// ParseMimicProfile strictly decodes and validates a .mimic JSON payload.
func ParseMimicProfile(data []byte) (*MimicProfile, error) {
	if len(data) == 0 {
		return nil, errors.New("hynext: empty mimic profile")
	}
	if len(data) > MaxMimicJSONBytes {
		return nil, fmt.Errorf("hynext: mimic profile exceeds %d bytes", MaxMimicJSONBytes)
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var p MimicProfile
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("hynext: decode mimic profile: %w", err)
	}
	// Reject trailing garbage after the first JSON object.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("hynext: trailing data after mimic profile JSON")
	}

	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// LoadMimicProfile reads a .mimic JSON file with a hard size limit and validates it.
func LoadMimicProfile(path string) (*MimicProfile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	limited := io.LimitReader(f, MaxMimicJSONBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	return ParseMimicProfile(data)
}

// Validate enforces all schema invariants on p and computes cached weight totals.
func (p *MimicProfile) Validate() error {
	if p == nil {
		return errors.New("hynext: nil mimic profile")
	}
	if p.Version != MimicVersion {
		return fmt.Errorf("hynext: unsupported mimic version %d", p.Version)
	}
	name := strings.TrimSpace(p.Name)
	if name == "" || len(name) > 64 {
		return errors.New("hynext: mimic name must be 1..64 non-empty characters")
	}
	if !validMimicModes[p.Mode] {
		return fmt.Errorf("hynext: unsupported mimic mode %q", p.Mode)
	}
	if p.MaxPayload < 64 || p.MaxPayload > 16384 {
		return fmt.Errorf("hynext: max_payload %d out of range [64, 16384]", p.MaxPayload)
	}
	if p.Padding.MinFrame < 32 {
		return fmt.Errorf("hynext: min_frame %d must be >= 32", p.Padding.MinFrame)
	}
	if p.Padding.MaxFrame > 32768 {
		return fmt.Errorf("hynext: max_frame %d must be <= 32768", p.Padding.MaxFrame)
	}
	if p.Padding.MinFrame > p.Padding.MaxFrame {
		return fmt.Errorf("hynext: min_frame %d > max_frame %d", p.Padding.MinFrame, p.Padding.MaxFrame)
	}
	if p.Padding.FillerMode != FillerModeRandom && p.Padding.FillerMode != FillerModeStructured {
		return fmt.Errorf("hynext: invalid filler_mode %q", p.Padding.FillerMode)
	}
	if len(p.Padding.TargetBuckets) == 0 {
		return errors.New("hynext: target_buckets must not be empty")
	}
	totalWeight := 0
	for i, b := range p.Padding.TargetBuckets {
		if b.Size < p.Padding.MinFrame || b.Size > p.Padding.MaxFrame {
			return fmt.Errorf("hynext: bucket[%d].size %d outside [%d, %d]", i, b.Size, p.Padding.MinFrame, p.Padding.MaxFrame)
		}
		if b.Weight <= 0 {
			return fmt.Errorf("hynext: bucket[%d].weight %d must be > 0", i, b.Weight)
		}
		if totalWeight > math.MaxInt-b.Weight {
			return errors.New("hynext: target_buckets weight overflow")
		}
		totalWeight += b.Weight
	}
	if p.Timing.MinIATMs < 0 {
		return errors.New("hynext: min_iat_ms must be >= 0")
	}
	if p.Timing.MaxIATMs < p.Timing.MinIATMs || p.Timing.MaxIATMs > 5000 {
		return fmt.Errorf("hynext: max_iat_ms %d invalid (min=%d, max=5000)", p.Timing.MaxIATMs, p.Timing.MinIATMs)
	}
	return nil
}

// PickFrameSize selects a frame body size according to the configured bucket weights.
// It computes the total weight without mutating p so concurrent callers are race-free.
func (p *MimicProfile) PickFrameSize() int {
	if p == nil || len(p.Padding.TargetBuckets) == 0 {
		return DefaultMimicProfile().PickFrameSize()
	}
	totalWeight := 0
	for _, b := range p.Padding.TargetBuckets {
		if b.Size < p.Padding.MinFrame || b.Size > p.Padding.MaxFrame || b.Weight <= 0 {
			return DefaultMimicProfile().PickFrameSize()
		}
		if totalWeight > math.MaxInt-b.Weight {
			return DefaultMimicProfile().PickFrameSize()
		}
		totalWeight += b.Weight
	}
	if totalWeight <= 0 {
		return DefaultMimicProfile().PickFrameSize()
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(totalWeight)))
	if err != nil {
		return p.Padding.TargetBuckets[0].Size
	}
	acc := 0
	target := int(n.Int64())
	for _, b := range p.Padding.TargetBuckets {
		acc += b.Weight
		if target < acc {
			return b.Size
		}
	}
	return p.Padding.TargetBuckets[len(p.Padding.TargetBuckets)-1].Size
}

var structuredTemplates = [][]byte{
	[]byte("cache-control: public, max-age=3600\r\ncontent-type: application/octet-stream\r\n"),
	[]byte("accept-encoding: gzip, deflate, br\r\nconnection: keep-alive\r\n"),
	[]byte{0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00},
}

// FillPadding populates dst using either high-entropy random bytes or
// lower-entropy structured patterns resembling web/media framing.
func (p *MimicProfile) FillPadding(dst []byte) error {
	if len(dst) == 0 {
		return nil
	}
	if p.Padding.FillerMode == FillerModeRandom {
		_, err := io.ReadFull(rand.Reader, dst)
		return err
	}
	// Structured mode: copy low-entropy templates with small jitter bytes so
	// Shannon entropy stays noticeably below uniform white noise (~8.0 bits/byte).
	tpl := structuredTemplates[0]
	var seed [2]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err == nil {
		tpl = structuredTemplates[int(seed[0])%len(structuredTemplates)]
	}
	offset := int(seed[1]) % len(tpl)
	for i := range dst {
		dst[i] = tpl[(offset+i)%len(tpl)]
	}
	return nil
}

// ShannonEntropy returns the empirical entropy of data in bits per byte [0, 8].
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// DefaultMimicProfile returns a built-in structured HTTP/3-like profile.
func DefaultMimicProfile() *MimicProfile {
	p := &MimicProfile{
		Version:    MimicVersion,
		Name:       "http3-cdn-default",
		Mode:       "http3-cdn",
		MaxPayload: 1180,
		Padding: MimicPadding{
			MinFrame: 160,
			MaxFrame: 1280,
			TargetBuckets: []MimicBucket{
				{Size: 256, Weight: 20},
				{Size: 512, Weight: 25},
				{Size: 1024, Weight: 30},
				{Size: 1280, Weight: 25},
			},
			FillerMode: FillerModeStructured,
		},
		Timing: MimicTiming{
			MinIATMs: 0,
			MaxIATMs: 12,
		},
	}
	_ = p.Validate()
	return p
}
