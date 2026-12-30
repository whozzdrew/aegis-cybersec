package limit

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestBudgetIsExact(t *testing.T) {
	l := New(1e6)
	exp := time.Now().Add(time.Minute)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 50 {
		wg.Go(func() {
			if l.Acquire(context.Background(), "d", 1e6, "g", 20, exp) == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if ok != 20 {
		t.Fatalf("%d requests allowed, budget is 20", ok)
	}
	if err := l.Acquire(context.Background(), "d", 1e6, "g", 20, exp); !errors.Is(err, ErrBudget) {
		t.Fatalf("got %v", err)
	}
}

func TestRateIsSharedAcrossGrantsAndCapped(t *testing.T) {
	l := New(50) // the server cap wins over the grant's 1000
	start := time.Now()
	for i := range 6 {
		if err := l.Acquire(context.Background(), "d", 1000, string(rune('a'+i)), 5, start.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 95*time.Millisecond {
		t.Fatalf("6 requests at 50/s took %v", d)
	}
}

func TestCancelStopsWaiting(t *testing.T) {
	l := New(0.1)
	exp := time.Now().Add(time.Minute)
	_ = l.Acquire(context.Background(), "d", 1, "g", 9, exp)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := l.Acquire(ctx, "d", 1, "g", 9, exp); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
}
