package chain

import (
	"testing"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/pkg/apitypes"
)

func TestHashEntryDeterministic(t *testing.T) {
	e := apitypes.LogEntry{
		Sequence:  1,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Source:    "/var/log/auth.log",
		Message:   "sshd login",
		BatchID:   "batch-1",
	}

	h1, err := HashEntry(zeroHash, e)
	if err != nil {
		t.Fatalf("HashEntry failed: %v", err)
	}
	if len(h1) != HashSize {
		t.Fatalf("expected hash size %d, got %d", HashSize, len(h1))
	}

	h2, err := HashEntry(zeroHash, e)
	if err != nil {
		t.Fatalf("HashEntry failed on second call: %v", err)
	}
	if !hashEqual(h1, h2) {
		t.Fatal("HashEntry is not deterministic")
	}
}

func TestNewEntryComputesHash(t *testing.T) {
	e := apitypes.LogEntry{
		Sequence:  1,
		Timestamp: "2026-11-29T00:00:00Z",
		Source:    "/var/log/auth.log",
		Message:   "test login",
		BatchID:   "batch-1",
	}

	entry, err := NewEntry(zeroHash, e)
	if err != nil {
		t.Fatalf("NewEntry failed: %v", err)
	}

	if entry.Hash == nil {
		t.Fatal("Hash should be computed")
	}
	if !hashEqual(entry.PrevHash, zeroHash) {
		t.Fatal("PrevHash should be zero hash for genesis")
	}
}

func TestVerifyChainValid(t *testing.T) {
	entries := make([]apitypes.LogEntry, 0, 5)
	var prev []byte = zeroHash
	for i := int64(1); i <= 5; i++ {
		e, err := NewEntry(prev, apitypes.LogEntry{
			Sequence:  i,
			Timestamp: "2026-11-29T00:00:00Z",
			Source:    "/var/log/auth.log",
			Message:   "msg",
			BatchID:   "batch-1",
		})
		if err != nil {
			t.Fatalf("NewEntry failed: %v", err)
		}
		entries = append(entries, e)
		prev = e.Hash
	}

	valid, idx, reason := VerifyChain(entries)
	if !valid {
		t.Fatalf("expected valid chain, got invalid at index %d: %s", idx, reason)
	}
	if idx != -1 {
		t.Fatalf("expected firstBadIndex -1, got %d", idx)
	}
}

func TestVerifyChainTamperedHash(t *testing.T) {
	entries := make([]apitypes.LogEntry, 0, 3)
	var prev []byte = zeroHash
	for i := int64(1); i <= 3; i++ {
		e, err := NewEntry(prev, apitypes.LogEntry{
			Sequence:  i,
			Timestamp: "2026-11-29T00:00:00Z",
			Source:    "/var/log/auth.log",
			Message:   "msg",
			BatchID:   "batch-1",
		})
		if err != nil {
			t.Fatalf("NewEntry failed: %v", err)
		}
		entries = append(entries, e)
		prev = e.Hash
	}

	// Tamper with the middle entry's message.
	entries[1].Message = "TAMPERED"

	valid, idx, reason := VerifyChain(entries)
	if valid {
		t.Fatal("expected invalid chain after tampering")
	}
	// The tampered entry (index 1) fails its own hash recomputation.
	if idx != 1 {
		t.Fatalf("expected firstBadIndex 1 (tampered entry itself), got %d", idx)
	}
	if reason == "" {
		t.Fatal("expected non-empty reason")
	}
}

func TestVerifyChainSequenceGap(t *testing.T) {
	entries := make([]apitypes.LogEntry, 0, 3)
	var prev []byte = zeroHash
	for i := int64(1); i <= 3; i++ {
		e, err := NewEntry(prev, apitypes.LogEntry{
			Sequence:  i,
			Timestamp: "2026-11-29T00:00:00Z",
			Source:    "/var/log/auth.log",
			Message:   "msg",
			BatchID:   "batch-1",
		})
		if err != nil {
			t.Fatalf("NewEntry failed: %v", err)
		}
		entries = append(entries, e)
		prev = e.Hash
	}

	// Break sequence continuity: entry 3 now claims sequence 10.
	entries[2].Sequence = 10

	valid, idx, reason := VerifyChain(entries)
	if valid {
		t.Fatal("expected invalid chain after sequence gap")
	}
	if idx != 2 {
		t.Fatalf("expected firstBadIndex 2, got %d", idx)
	}
	if reason == "" {
		t.Fatal("expected non-empty reason")
	}
}

func TestVerifyChainEmpty(t *testing.T) {
	valid, _, reason := VerifyChain(nil)
	if valid {
		t.Fatal("expected empty chain to be invalid")
	}
	if reason == "" {
		t.Fatal("expected non-empty reason")
	}
}

func TestChainRoot(t *testing.T) {
	entries := make([]apitypes.LogEntry, 0, 3)
	var prev []byte = zeroHash
	for i := int64(1); i <= 3; i++ {
		e, err := NewEntry(prev, apitypes.LogEntry{
			Sequence:  i,
			Timestamp: "2026-11-29T00:00:00Z",
			Source:    "/var/log/auth.log",
			Message:   "msg",
			BatchID:   "batch-1",
		})
		if err != nil {
			t.Fatalf("NewEntry failed: %v", err)
		}
		entries = append(entries, e)
		prev = e.Hash
	}

	root := ChainRoot(entries)
	if root == nil {
		t.Fatal("ChainRoot should not be nil for non-empty chain")
	}
	if !hashEqual(root, entries[len(entries)-1].Hash) {
		t.Fatal("ChainRoot should equal last entry's hash")
	}

	if ChainRoot(nil) != nil {
		t.Fatal("ChainRoot of empty chain should be nil")
	}
}
