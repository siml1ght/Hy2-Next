package hynext

import (
	"net"
	"testing"
	"time"
)

func TestMuxHalfClosedReleasesPromptly(t *testing.T) {
	origGrace := defaultHalfCloseGrace
	defaultHalfCloseGrace = 150 * time.Millisecond
	t.Cleanup(func() { defaultHalfCloseGrace = origGrace })

	cPipe, sPipe := net.Pipe()
	defer cPipe.Close()
	defer sPipe.Close()

	var cn, sn [NonceSize]byte
	keys := DeriveSessionKeys([]byte("halfclose-test"), cn, sn)
	cAC, err := NewAEADFrameConn(cPipe, DefaultMimicProfile(), keys, false, 10*time.Second)
	if err != nil {
		t.Fatalf("client AEADFrameConn: %v", err)
	}
	sAC, err := NewAEADFrameConn(sPipe, DefaultMimicProfile(), keys, true, 10*time.Second)
	if err != nil {
		t.Fatalf("server AEADFrameConn: %v", err)
	}

	// Drain peer frames so cAC.WriteControlFrame never blocks on net.Pipe.
	gotClose := make(chan struct{}, 1)
	go func() {
		for {
			ft, _, _, err := sAC.readActiveFrame()
			if err != nil {
				return
			}
			if ft == FrameTypeStreamClose {
				select {
				case gotClose <- struct{}{}:
				default:
				}
			}
		}
	}()

	// Local upstream closes immediately (EOF), simulating a remote server closing
	// while the tunnel peer never echoes FrameTypeStreamClose.
	localA, localB := net.Pipe()
	_ = localB.Close()
	defer localA.Close()

	st := newMuxStream(1)
	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		_, _, _ = st.relay(cAC, localA, 10*time.Second)
	}()

	select {
	case <-gotClose:
	case <-time.After(2 * time.Second):
		t.Fatal("expected StreamClose to be sent when local hits EOF")
	}

	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("half-closed relay took too long: %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		st.abort()
		t.Fatal("relay stayed stuck waiting for peer FIN instead of releasing after halfCloseGrace")
	}
}
