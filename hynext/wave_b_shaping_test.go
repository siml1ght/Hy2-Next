package hynext

import (
	"net"
	"testing"
	"time"
)

func TestFRONT_RayleighScheduleBoundsAndOrdering(t *testing.T) {
	cfg := FRONTConfig{
		MinWindow:  1 * time.Second,
		MaxWindow:  3 * time.Second,
		MaxPackets: 32,
		Seed:       42,
	}
	sched := NewFRONTSchedule(cfg)
	if len(sched) < 1 || len(sched) > cfg.MaxPackets {
		t.Fatalf("schedule len = %d, want [1, %d]", len(sched), cfg.MaxPackets)
	}
	for i := 1; i < len(sched); i++ {
		if sched[i] < sched[i-1] {
			t.Fatalf("schedule not sorted at %d: %v < %v", i, sched[i], sched[i-1])
		}
		if sched[i] < 0 {
			t.Fatalf("negative offset at %d: %v", i, sched[i])
		}
	}
	// Repeatability with fixed seed.
	sched2 := NewFRONTSchedule(cfg)
	if len(sched2) != len(sched) || sched2[0] != sched[0] {
		t.Fatal("fixed seed did not produce identical schedule")
	}
}

func TestBurstShaper_SmoothsMicroBurstAndDecays(t *testing.T) {
	bs := NewBurstShaper(BurstShaperConfig{
		BurstThreshold: 4,
		Window:         time.Millisecond,
		BaseGap:        200 * time.Microsecond,
		MaxGap:         1 * time.Millisecond,
		DecayFactor:    0.5,
	})
	now := time.Unix(100, 0)
	for i := 0; i < 4; i++ {
		if d := bs.NextDelay(now.Add(time.Duration(i) * 50 * time.Microsecond)); d != 0 {
			t.Fatalf("packet %d within threshold got non-zero delay %v", i, d)
		}
	}
	if bs.State() != ShaperIdle {
		t.Fatalf("expected ShaperIdle before threshold exceeded, got %v", bs.State())
	}
	// Exceed threshold inside same 1ms window.
	d1 := bs.NextDelay(now.Add(300 * time.Microsecond))
	if d1 != 200*time.Microsecond || bs.State() != ShaperSurge {
		t.Fatalf("expected surge delay 200us, got %v (state=%v)", d1, bs.State())
	}
	// Push well past MaxGap cap.
	var capped time.Duration
	for i := 0; i < 10; i++ {
		capped = bs.NextDelay(now.Add(400 * time.Microsecond))
	}
	if capped != time.Millisecond {
		t.Fatalf("expected capped delay 1ms, got %v", capped)
	}
	// New quiet window should decay smoothly toward idle.
	decayed := bs.NextDelay(now.Add(5 * time.Millisecond))
	if decayed >= capped || bs.State() != ShaperDecay {
		t.Fatalf("expected decay < 1ms, got %v (state=%v)", decayed, bs.State())
	}
	for i := 0; i < 6; i++ {
		now = now.Add(5 * time.Millisecond)
		_ = bs.NextDelay(now)
	}
	if bs.State() != ShaperIdle {
		t.Fatalf("expected return to ShaperIdle after quiet windows, got %v", bs.State())
	}
}

func TestQoSQueue_PriorityAndAntiStarvation(t *testing.T) {
	q := NewQoSQueue[string](QoSConfig{
		InteractiveMaxBytes: 256,
		InteractiveCap:      32,
		BulkCap:             32,
		AntiStarvationRatio: 3,
	})
	if !q.Enqueue("bulk-1", 1200) || !q.Enqueue("bulk-2", 1200) {
		t.Fatal("failed to enqueue bulk frames")
	}
	for _, name := range []string{"i-1", "i-2", "i-3", "i-4"} {
		if !q.Enqueue(name, 100) {
			t.Fatalf("failed to enqueue %s", name)
		}
	}
	want := []string{"i-1", "i-2", "i-3", "bulk-1", "i-4", "bulk-2"}
	for idx, w := range want {
		got, ok := q.Dequeue()
		if !ok || got != w {
			t.Fatalf("dequeue %d: got (%q, %v), want %q", idx, got, ok, w)
		}
	}
}

func TestQoSQueue_CloseUnblocks(t *testing.T) {
	q := NewQoSQueue[int](QoSConfig{})
	done := make(chan bool, 1)
	go func() {
		_, ok := q.Dequeue()
		done <- ok
	}()
	time.Sleep(20 * time.Millisecond)
	q.Close()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("expected ok=false after Close on empty queue")
		}
	case <-time.After(time.Second):
		t.Fatal("Dequeue did not unblock after Close")
	}
	if q.Enqueue(1, 64) {
		t.Fatal("expected Enqueue to fail after Close")
	}
}

func TestObfsPacketConn_BurstShapingToggle(t *testing.T) {
	pcA, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pcA.Close()
	pcB, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pcB.Close()

	obfs := NewObfsPacketConn(pcA, []byte("wave-b-burst-shaping-psk"))
	if obfs.burstShaping.Load() {
		t.Fatal("expected burst shaping disabled by default")
	}
	// Use a 100ms burst window so coarse Windows timer granularity during
	// sleep does not decay the shaper back to Idle before the loop finishes.
	obfs.shaper = NewBurstShaper(BurstShaperConfig{
		BurstThreshold: 4,
		Window:         100 * time.Millisecond,
		BaseGap:        200 * time.Microsecond,
		MaxGap:         1 * time.Millisecond,
	})
	obfs.EnableBurstShaping(true)

	payload := []byte("ping-burst-test")
	for i := 0; i < 10; i++ {
		if _, err := obfs.WriteTo(payload, pcB.LocalAddr()); err != nil {
			t.Fatalf("WriteTo %d: %v", i, err)
		}
	}
	if obfs.shaper.State() != ShaperSurge {
		t.Fatalf("expected ShaperSurge after 10-packet burst, got %v", obfs.shaper.State())
	}
}
