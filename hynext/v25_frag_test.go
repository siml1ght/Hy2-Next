package hynext

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

type pipeDatagramPair struct {
	a2b chan []byte
	b2a chan []byte
}

type pipeDatagramEnd struct {
	tx chan []byte
	rx chan []byte
}

func (e *pipeDatagramEnd) SendDatagram(p []byte) error {
	cp := make([]byte, len(p))
	copy(cp, p)
	select {
	case e.tx <- cp:
		return nil
	default:
		return errors.New("drop")
	}
}

func (e *pipeDatagramEnd) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case p := <-e.rx:
		return p, nil
	}
}

func newPipeDatagramPair(buf int) (*pipeDatagramEnd, *pipeDatagramEnd) {
	p := &pipeDatagramPair{
		a2b: make(chan []byte, buf),
		b2a: make(chan []byte, buf),
	}
	return &pipeDatagramEnd{tx: p.a2b, rx: p.b2a}, &pipeDatagramEnd{tx: p.b2a, rx: p.a2b}
}

func TestV25_DatagramFragRoundTripDiscordVideo(t *testing.T) {
	var cn, sn [NonceSize]byte
	cn[0], sn[0] = 0x71, 0x72
	keys := DeriveSessionKeys([]byte("v25-udp-frag-test-psk"), cn, sn)
	cAEAD, err := NewDatagramAEAD(keys, false)
	if err != nil {
		t.Fatal(err)
	}
	sAEAD, err := NewDatagramAEAD(keys, true)
	if err != nil {
		t.Fatal(err)
	}

	cEnd, sEnd := newPipeDatagramPair(128)
	cMux := newDatagramMux(cEnd, cAEAD)
	sMux := newDatagramMux(sEnd, sAEAD)
	cMux.SetFragEnabled(true)
	sMux.SetFragEnabled(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go cMux.run(ctx)
	go sMux.run(ctx)
	defer cMux.close()
	defer sMux.close()

	cMux.register(7)
	sRing := sMux.register(7)

	for _, payloadSize := range []int{1200, 4500, 32000} {
		payload := bytes.Repeat([]byte{byte(payloadSize % 251)}, payloadSize)
		frame, err := encodeUDPFrame("162.159.130.233:50000", payload)
		if err != nil {
			t.Fatal(err)
		}
		if err := cMux.send(7, frame); err != nil {
			t.Fatalf("send %d B failed: %v", payloadSize, err)
		}
		rctx, rcancel := context.WithTimeout(ctx, 2*time.Second)
		got, ok := sRing.Pop(rctx)
		rcancel()
		if !ok {
			t.Fatalf("timed out waiting for reassembled %d B frame", payloadSize)
		}
		if !bytes.Equal(got, frame) {
			t.Fatalf("reassembled %d B frame mismatch: got len %d want %d", payloadSize, len(got), len(frame))
		}
	}
	sent, reasm, dropped := cMux.FragStats()
	if sent < 3 {
		t.Fatalf("expected fragmented sends >= 3, got sent=%d reasm=%d dropped=%d", sent, reasm, dropped)
	}
	_, sReasm, sDropped := sMux.FragStats()
	if sReasm != 3 || sDropped != 0 {
		t.Fatalf("expected 3 reassembled and 0 dropped on server, got reasm=%d dropped=%d", sReasm, sDropped)
	}
}

func TestV25_DatagramFragDisabledReturnsTooLarge(t *testing.T) {
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("v25-udp-frag-disabled-psk"), cn, sn)
	cAEAD, err := NewDatagramAEAD(keys, false)
	if err != nil {
		t.Fatal(err)
	}
	cEnd, _ := newPipeDatagramPair(16)
	cMux := newDatagramMux(cEnd, cAEAD)
	defer cMux.close()

	frame, err := encodeUDPFrame("162.159.130.233:50000", bytes.Repeat([]byte{0x42}, 1200))
	if err != nil {
		t.Fatal(err)
	}
	if err := cMux.send(1, frame); !errors.Is(err, ErrDatagramTooLarge) {
		t.Fatalf("expected ErrDatagramTooLarge when CapUDPFrag disabled, got %v", err)
	}
}

func TestV25_DatagramFragLossAndExpiryNoHoL(t *testing.T) {
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("v25-udp-frag-loss-psk"), cn, sn)
	sAEAD, err := NewDatagramAEAD(keys, true)
	if err != nil {
		t.Fatal(err)
	}
	_, sEnd := newPipeDatagramPair(16)
	sMux := newDatagramMux(sEnd, sAEAD)
	defer sMux.close()
	sMux.SetFragEnabled(true)
	sMux.register(1)

	makeFrag := func(msgID uint32, fragID, fragCount byte, chunk []byte) []byte {
		b := make([]byte, dgFragHdrSize+len(chunk))
		b[0], b[1] = 0, 0
		b[2], b[3], b[4], b[5] = byte(msgID>>24), byte(msgID>>16), byte(msgID>>8), byte(msgID)
		b[6] = fragID
		b[7] = fragCount
		copy(b[dgFragHdrSize:], chunk)
		return b
	}

	// Msg 1 misses frag 0 (only frag 1 arrives).
	if _, ok := sMux.handleFragment(1, makeFrag(1, 1, 2, []byte("part2"))); ok {
		t.Fatal("incomplete msg 1 must not reassemble")
	}
	// Duplicate frag 1 must be ignored without completing msg 1.
	if _, ok := sMux.handleFragment(1, makeFrag(1, 1, 2, []byte("part2"))); ok {
		t.Fatal("duplicate frag 1 must not complete msg 1")
	}
	// Msg 2 arrives complete immediately -> must succeed without waiting for msg 1.
	if _, ok := sMux.handleFragment(1, makeFrag(2, 0, 2, []byte("AAA"))); ok {
		t.Fatal("msg 2 frag 0 must wait for frag 1")
	}
	got, ok := sMux.handleFragment(1, makeFrag(2, 1, 2, []byte("BBB")))
	if !ok || string(got) != "AAABBB" {
		t.Fatalf("expected msg 2 AAABBB, got ok=%v data=%q", ok, got)
	}

	// Unregister purges incomplete msg 1 immediately.
	sMux.unregister(1)
	sMux.reasmMu.Lock()
	rem, remBytes := len(sMux.reasm), sMux.reasmBytes
	sMux.reasmMu.Unlock()
	if rem != 0 || remBytes != 0 {
		t.Fatalf("expected purged reassembly table after unregister, got entries=%d bytes=%d", rem, remBytes)
	}
}

func TestV25_DatagramFragDoSBounds(t *testing.T) {
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("v25-udp-frag-dos-psk"), cn, sn)
	sAEAD, err := NewDatagramAEAD(keys, true)
	if err != nil {
		t.Fatal(err)
	}
	_, sEnd := newPipeDatagramPair(16)
	sMux := newDatagramMux(sEnd, sAEAD)
	defer sMux.close()
	sMux.SetFragEnabled(true)
	sMux.register(1)

	chunk := bytes.Repeat([]byte{0x11}, 500)
	for i := uint32(1); i <= 300; i++ {
		b := make([]byte, dgFragHdrSize+len(chunk))
		b[2], b[3], b[4], b[5] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i)
		b[6] = 0
		b[7] = 2
		copy(b[dgFragHdrSize:], chunk)
		sMux.handleFragment(1, b)
	}
	sMux.reasmMu.Lock()
	entries, totalBytes := len(sMux.reasm), sMux.reasmBytes
	sMux.reasmMu.Unlock()
	if entries > dgMaxReasmPerMux || totalBytes > dgMaxReasmBytes {
		t.Fatalf("reassembly exceeded DoS bounds: entries=%d/%d bytes=%d/%d", entries, dgMaxReasmPerMux, totalBytes, dgMaxReasmBytes)
	}
}

func TestV252_FragDisabledDropsAndByteCapOnAppend(t *testing.T) {
	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("v252-frag-guards-psk"), cn, sn)
	sAEAD, err := NewDatagramAEAD(keys, true)
	if err != nil {
		t.Fatal(err)
	}
	_, sEnd := newPipeDatagramPair(16)
	sMux := newDatagramMux(sEnd, sAEAD)
	defer sMux.close()
	sMux.register(1)

	makeFrag := func(msgID uint32, fragID, fragCount byte, chunk []byte) []byte {
		b := make([]byte, dgFragHdrSize+len(chunk))
		b[2], b[3], b[4], b[5] = byte(msgID>>24), byte(msgID>>16), byte(msgID>>8), byte(msgID)
		b[6] = fragID
		b[7] = fragCount
		copy(b[dgFragHdrSize:], chunk)
		return b
	}

	// 1. When CapUDPFrag is NOT negotiated, incoming fragments must be rejected.
	if _, ok := sMux.handleFragment(1, makeFrag(1, 0, 2, []byte("AA"))); ok {
		t.Fatal("expected fragment rejected when fragEnabled=false")
	}
	if _, ok := sMux.handleFragment(1, makeFrag(1, 1, 2, []byte("BB"))); ok {
		t.Fatal("expected fragment rejected when fragEnabled=false")
	}

	// 2. When fragEnabled=true, appending a fragment to an EXISTING entry must never
	// exceed dgMaxReasmBytesPerStream (32 KiB).
	sMux.SetFragEnabled(true)
	bigChunk := bytes.Repeat([]byte{0x22}, 1400)
	for msgID := uint32(10); msgID < 26; msgID++ {
		sMux.handleFragment(1, makeFrag(msgID, 0, 3, bigChunk)) // 16 * 1400 = 22400 B
	}
	for msgID := uint32(10); msgID < 26; msgID++ {
		sMux.handleFragment(1, makeFrag(msgID, 1, 3, bigChunk)) // attempts 22400 + 22400 > 32768 B
	}
	sMux.reasmMu.Lock()
	totalBytes := sMux.reasmBytes
	sMux.reasmMu.Unlock()
	if totalBytes > dgMaxReasmBytesPerStream {
		t.Fatalf("per-stream reassembly byte cap exceeded: %d > %d", totalBytes, dgMaxReasmBytesPerStream)
	}

	// 3. Overflow-safe Mbps -> bytes/s conversion.
	const overflowMbps = (^uint64(0) / 125_000) + 1
	if got := mbpsToBytesPerSec(overflowMbps); got != ^uint64(0) {
		t.Fatalf("expected saturated MaxUint64 on overflow, got %d", got)
	}
}
