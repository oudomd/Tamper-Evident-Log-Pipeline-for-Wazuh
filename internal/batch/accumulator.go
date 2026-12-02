// Package batch provides a time/size-based accumulator for collecting log
// entries into batches ready for signing and transmission.
package batch

import (
	"sync"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/pkg/apitypes"
)

// Config holds the batching thresholds.
type Config struct {
	MaxEntries int           // maximum number of entries before flush
	MaxAge     time.Duration // maximum age of oldest entry before flush
}

// Accumulator collects LogEntry instances and flushes a Batch when either
// MaxEntries or MaxAge is reached. Safe for concurrent use.
type Accumulator struct {
	mu      sync.Mutex
	config  Config
	entries []apitypes.LogEntry
	started time.Time
	flushFn func(*apitypes.Batch)
}

// NewAccumulator creates an Accumulator with the given config. flushFn is
// called whenever a batch is ready to be sent.
func NewAccumulator(config Config, flushFn func(*apitypes.Batch)) *Accumulator {
	return &Accumulator{
		config:  config,
		flushFn: flushFn,
	}
}

// Add appends an entry to the current batch. If MaxEntries or MaxAge is
// reached, the batch is flushed via flushFn.
func (a *Accumulator) Add(entry apitypes.LogEntry) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if len(a.entries) == 0 {
		a.started = time.Now()
	}
	a.entries = append(a.entries, entry)

	if a.shouldFlush() {
		a.flush()
	}
}

// shouldFlush checks if the current batch meets flush criteria. Must be
// called with the lock held.
func (a *Accumulator) shouldFlush() bool {
	if len(a.entries) >= a.config.MaxEntries {
		return true
	}
	if a.config.MaxAge > 0 && time.Since(a.started) >= a.config.MaxAge {
		return true
	}
	return false
}

// flush sends the current batch via flushFn and resets the accumulator.
// Must be called with the lock held.
func (a *Accumulator) flush() {
	if len(a.entries) == 0 || a.flushFn == nil {
		a.entries = nil
		a.started = time.Time{}
		return
	}

	batch := &apitypes.Batch{
		Entries: a.entries,
	}
	a.flushFn(batch)

	a.entries = nil
	a.started = time.Time{}
}

// Flush forces a flush of any pending entries, even if thresholds aren't met.
// Returns the batch that was flushed, or nil if there were no entries.
func (a *Accumulator) Flush() *apitypes.Batch {
	a.mu.Lock()
	defer a.mu.Unlock()

	if len(a.entries) == 0 {
		return nil
	}

	batch := &apitypes.Batch{
		Entries: a.entries,
	}
	if a.flushFn != nil {
		a.flushFn(batch)
	}

	a.entries = nil
	a.started = time.Time{}
	return batch
}

// Len returns the number of entries currently buffered.
func (a *Accumulator) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.entries)
}
