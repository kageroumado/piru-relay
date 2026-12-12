package relay

import (
	"context"
	"testing"
	"time"
)

// A waiter blocked only by the pool total sits at the head; when it times out and leaves,
// the smaller waiter behind it (which fits) should be granted.
func TestWaiterLeavingTheHeadUnblocksTheQueue(t *testing.T) {
	s := newSlots(10)
	hold, ok := s.acquire(context.Background(), time.Second, 5, slotCap{key: "a", cap: 100, weighted: true})
	if !ok {
		t.Fatal("first")
	}
	defer hold()
	go s.acquire(context.Background(), 100*time.Millisecond, 6, slotCap{key: "b", cap: 100, weighted: true})
	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	small, ok := s.acquire(context.Background(), time.Second, 1, slotCap{key: "c", cap: 100, weighted: true})
	if ok {
		defer small()
	}

	if !ok || time.Since(start) > 500*time.Millisecond {
		t.Errorf("stranded behind a waiter that already left")
	}
}
