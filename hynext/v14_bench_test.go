package hynext

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func BenchmarkAEADFrameThroughput(b *testing.B) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("bench-psk-123456"), cn, sn)
	prof := DefaultMimicProfile()
	tx, err := NewAEADFrameConn(c1, prof, keys, false, 5*time.Second)
	if err != nil {
		b.Fatal(err)
	}
	tx.SetAdaptive(true)
	rx, err := NewAEADFrameConn(c2, prof, keys, true, 5*time.Second)
	if err != nil {
		b.Fatal(err)
	}

	payload := bytes.Repeat([]byte("A"), 15800)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			ft, _, _, err := rx.ReadFrame()
			if err != nil || ft == FrameTypeClose {
				return
			}
		}
	}()

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := tx.WriteData(payload); err != nil {
			b.Fatal(err)
		}
	}
	_ = tx.WriteClose()
	<-done
}

func BenchmarkObfsXOR1250(b *testing.B) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer pc.Close()
	o := NewObfsPacketConn(pc, []byte("bench-obfs-psk"))
	src := make([]byte, 1250)
	dst := make([]byte, 1250)
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	b.SetBytes(int64(len(src)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		o.xorStream(dst, src, salt)
	}
}
