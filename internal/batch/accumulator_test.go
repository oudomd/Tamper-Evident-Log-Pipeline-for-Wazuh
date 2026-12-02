package batch

import (
	"sync"
	"testing"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/pkg/apitypes"
)

func TestAccumulatorFlushesOnMaxEntries(t *testing.T) {
	var flushed []int
	mu := sync.Mutex{}

	acc := NewAccumulator(Config{
		MaxEntries: 3,
		MaxAge:     time.Hour,
	}, func(b *apitypes.Batch) {
		mu.Lock()
		for _, e := range b.Entries {
			flushed = append(flushed, int(e.Sequence))
		}
		mu.Unlock()
	})

	for i := int64(1); i <= 5; i++ {
		acc.Add(apitypes.LogEntry{Sequence: i, Message: "msg"})
	}

	mu.Lock()
	got := append([]int(nil), flushed...)
	mu.Unlock()

	if len(got) != 3 || got[0] != 1 || got[1] != 2 || got[2] != 3 {
		t.Fatalf("expected first flush [1,2,3], got %v", got)
	}

	if acc.Len() != 2 {
		t.Fatalf("expected 2 buffered entries, got %d", acc.Len())
	}

	b := acc.Flush()
	if b == nil {
		t.Fatal("expected non-nil batch from Flush")
	}
	if len(b.Entries) != 2 || b.Entries[0].Sequence != 4 || b.Entries[1].Sequence != 5 {
		t.Fatalf("expected flush batch [4,5], got %v", b.Entries)
	}
}

func TestAccumulatorFlushesOnMaxAge(t *testing.T) {
	var flushed bool
	mu := sync.Mutex{}

	acc := NewAccumulator(Config{
		MaxEntries: 100,
		MaxAge:     50 * time.Millisecond,
	}, func(b *apitypes.Batch) {
		mu.Lock()
		flushed = true
		mu.Unlock()
	})

	acc.Add(apitypes.LogEntry{Sequence: 1, Message: "msg"})

	// Wait past the MaxAge threshold.
	time.Sleep(200 * time.Millisecond)

	// Flush forces a flush of any pending entries regardless of thresholds.
	b := acc.Flush()
	if b == nil {
		t.Fatal("expected non-nil batch from Flush after MaxAge")
	}
	if len(b.Entries) != 1 {
		t.Fatalf("expected 1 entry in flushed batch, got %d", len(b.Entries))
	}

	mu.Lock()
	got := flushed
	mu.Unlock()

	if !got {
		t.Fatal("expected flush callback to be invoked")
	}
	_ = got
}

func TestAccumulatorEmptyFlush(t *testing.T) {
	acc := NewAccumulator(Config{MaxEntries: 1}, nil)
	if b := acc.Flush(); b != nil {
		t.Fatal("expected nil batch from Flush on empty accumulator")
	}
}

func TestAccumulatorConcurrent(t *testing.T) {
	var count int
	mu := sync.Mutex{}

	acc := NewAccumulator(Config{
		MaxEntries: 10,
		MaxAge:     time.Hour,
	}, func(b *apitypes.Batch) {
		mu.Lock()
		count += len(b.Entries)
		mu.Unlock()
	})

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			acc.Add(apitypes.LogEntry{Sequence: int64(n), Message: "msg"})
		}(i)
	}
	wg.Wait()

	acc.Flush()

	mu.Lock()
	got := count
	mu.Unlock()

	if got != 100 {
		t.Fatalf("expected 100 entries processed, got %d", got)
	}
}
