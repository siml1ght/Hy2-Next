package hynext

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	FrameTypeData  byte = 0x01
	FrameTypePad   byte = 0x02
	FrameTypeClose byte = 0x03

	// FrameHeaderSize = FrameType(1) + PayloadLen(2) inside the length-prefixed body.
	FrameHeaderSize = 3
	// MaxWireFrameBody hard-caps decoded frame body length.
	MaxWireFrameBody = 32768
)

var (
	ErrTruncatedFrame = errors.New("hynext: truncated frame")
	ErrInvalidFrame   = errors.New("hynext: invalid frame")
	ErrStreamClosed   = errors.New("hynext: stream closed")
)

// FrameStats records observed frame sizes and aggregate bytes for tests/metrics.
type FrameStats struct {
	FrameSizes []int
	DataBytes  int
	WireBytes  int
	PadBytes   int
}

// FrameConn wraps a net.Conn with .mimic-shaped framing and strict per-op deadlines.
type FrameConn struct {
	conn    net.Conn
	profile *MimicProfile
	timeout time.Duration
}

// NewFrameConn returns a FrameConn using profile (or DefaultMimicProfile if nil).
func NewFrameConn(conn net.Conn, profile *MimicProfile, timeout time.Duration) *FrameConn {
	if profile == nil {
		profile = DefaultMimicProfile()
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &FrameConn{
		conn:    conn,
		profile: profile,
		timeout: timeout,
	}
}

// WriteData encodes data as one or more mimic-sized DATA frames.
func (fc *FrameConn) WriteData(data []byte) (FrameStats, error) {
	var stats FrameStats
	remaining := data
	for len(remaining) > 0 {
		targetBody := fc.profile.PickFrameSize()
		maxChunk := targetBody - FrameHeaderSize
		if maxChunk > fc.profile.MaxPayload {
			maxChunk = fc.profile.MaxPayload
		}
		if maxChunk < 1 {
			return stats, fmt.Errorf("hynext: bucket size %d too small for data frame", targetBody)
		}
		chunkLen := len(remaining)
		if chunkLen > maxChunk {
			chunkLen = maxChunk
		}
		chunk := remaining[:chunkLen]
		remaining = remaining[chunkLen:]

		padLen := targetBody - FrameHeaderSize - chunkLen
		wire := make([]byte, 2+targetBody)
		binary.BigEndian.PutUint16(wire[0:2], uint16(targetBody))
		wire[2] = FrameTypeData
		binary.BigEndian.PutUint16(wire[3:5], uint16(chunkLen))
		copy(wire[5:5+chunkLen], chunk)
		if padLen > 0 {
			if err := fc.profile.FillPadding(wire[5+chunkLen:]); err != nil {
				return stats, err
			}
		}

		_ = fc.conn.SetWriteDeadline(time.Now().Add(fc.timeout))
		if _, err := fc.conn.Write(wire); err != nil {
			return stats, err
		}
		stats.FrameSizes = append(stats.FrameSizes, targetBody)
		stats.DataBytes += chunkLen
		stats.PadBytes += padLen
		stats.WireBytes += len(wire)
	}
	return stats, nil
}

// WriteClose sends a CLOSE frame shaped to a valid mimic bucket.
func (fc *FrameConn) WriteClose() error {
	targetBody := fc.profile.PickFrameSize()
	padLen := targetBody - FrameHeaderSize
	wire := make([]byte, 2+targetBody)
	binary.BigEndian.PutUint16(wire[0:2], uint16(targetBody))
	wire[2] = FrameTypeClose
	binary.BigEndian.PutUint16(wire[3:5], 0)
	if padLen > 0 {
		if err := fc.profile.FillPadding(wire[5:]); err != nil {
			return err
		}
	}
	_ = fc.conn.SetWriteDeadline(time.Now().Add(fc.timeout))
	_, err := fc.conn.Write(wire)
	return err
}

// ReadFrame reads and validates a single frame body from the wire.
// It returns (frameType, payload, rawBody, err).
func (fc *FrameConn) ReadFrame() (byte, []byte, []byte, error) {
	_ = fc.conn.SetReadDeadline(time.Now().Add(fc.timeout))
	var lenBuf [2]byte
	if _, err := io.ReadFull(fc.conn, lenBuf[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, nil, ErrTruncatedFrame
		}
		return 0, nil, nil, err
	}
	bodyLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if bodyLen < FrameHeaderSize || bodyLen > MaxWireFrameBody {
		return 0, nil, nil, fmt.Errorf("%w: length %d", ErrInvalidFrame, bodyLen)
	}

	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(fc.conn, body); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, nil, ErrTruncatedFrame
		}
		return 0, nil, nil, err
	}
	frameType := body[0]
	payloadLen := int(binary.BigEndian.Uint16(body[1:3]))
	if payloadLen > bodyLen-FrameHeaderSize {
		return 0, nil, nil, fmt.Errorf("%w: payload_len %d > body %d", ErrInvalidFrame, payloadLen, bodyLen)
	}
	switch frameType {
	case FrameTypeData, FrameTypePad, FrameTypeClose:
	default:
		return 0, nil, nil, fmt.Errorf("%w: unknown type 0x%02x", ErrInvalidFrame, frameType)
	}
	payload := body[FrameHeaderSize : FrameHeaderSize+payloadLen]
	return frameType, payload, body, nil
}

// ReadAllData reads DATA frames until CLOSE, ignoring PAD frames, bounded by maxBytes.
func (fc *FrameConn) ReadAllData(maxBytes int) ([]byte, FrameStats, error) {
	var out []byte
	var stats FrameStats
	for {
		ft, payload, rawBody, err := fc.ReadFrame()
		if err != nil {
			return out, stats, err
		}
		stats.FrameSizes = append(stats.FrameSizes, len(rawBody))
		stats.WireBytes += 2 + len(rawBody)
		switch ft {
		case FrameTypeData:
			if maxBytes > 0 && len(out)+len(payload) > maxBytes {
				return out, stats, fmt.Errorf("%w: payload exceeds max %d", ErrInvalidFrame, maxBytes)
			}
			out = append(out, payload...)
			stats.DataBytes += len(payload)
			stats.PadBytes += len(rawBody) - FrameHeaderSize - len(payload)
		case FrameTypePad:
			stats.PadBytes += len(rawBody) - FrameHeaderSize
		case FrameTypeClose:
			return out, stats, nil
		}
	}
}
