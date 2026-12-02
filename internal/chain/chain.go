// Package chain implements a SHA-256 hash chain for tamper-evident log entries.
// Each entry is linked to its predecessor via a hash of the previous entry's
// hash concatenated with the current entry's canonical content.
package chain

import (
	"crypto/sha256"
	"fmt"
	"sort"

	"github.com/sherlocked/tamper-evident-log-pipeline/pkg/apitypes"
)

// HashSize is the length of a SHA-256 hash in bytes.
const HashSize = 32

// zeroHash is the genesis previous-hash (all zeros).
var zeroHash = make([]byte, HashSize)

// canonicalPayload returns the deterministic JSON encoding of the fields
// that participate in the hash: sequence, timestamp, source, message, prev_hash.
// Signature and BatchID are intentionally excluded -- they are batch-level,
// not entry-level, metadata.
func canonicalPayload(e apitypes.LogEntry) ([]byte, error) {
	fields := map[string]interface{}{
		"sequence":  e.Sequence,
		"timestamp": e.Timestamp,
		"source":    e.Source,
		"message":   e.Message,
		"prev_hash": string(e.PrevHash),
	}

	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b []byte
	b = append(b, '{')
	for i, k := range keys {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, '"')
		b = append(b, k...)
		b = append(b, '"', ':')
		v := fields[k]
		switch val := v.(type) {
		case string:
			b = append(b, '"')
			b = append(b, val...)
			b = append(b, '"')
		case int64:
			b = append(b, []byte(fmt.Sprintf("%d", val))...)
		default:
			return nil, fmt.Errorf("unsupported field type for %s: %T", k, v)
		}
	}
	b = append(b, '}')
	return b, nil
}

// HashEntry computes the hash for a single entry: SHA256(prev_hash || canonical(entry)).
func HashEntry(prevHash []byte, e apitypes.LogEntry) ([]byte, error) {
	if len(prevHash) != HashSize {
		return nil, fmt.Errorf("prev_hash must be %d bytes, got %d", HashSize, len(prevHash))
	}

	payload, err := canonicalPayload(e)
	if err != nil {
		return nil, err
	}

	h := sha256.New()
	_, _ = h.Write(prevHash)
	_, _ = h.Write(payload)
	return h.Sum(nil), nil
}

// NewEntry creates a new chain link, computing its Hash from prevHash and the
// entry's content. PrevHash is set on the entry before hashing so the stored
// hash is reproducible during verification.
func NewEntry(prevHash []byte, e apitypes.LogEntry) (apitypes.LogEntry, error) {
	if len(prevHash) != HashSize {
		return apitypes.LogEntry{}, fmt.Errorf("prev_hash must be %d bytes, got %d", HashSize, len(prevHash))
	}
	e.PrevHash = prevHash
	h, err := HashEntry(prevHash, e)
	if err != nil {
		return apitypes.LogEntry{}, err
	}
	e.Hash = h
	return e, nil
}

// VerifyChain walks entries in order, recomputing each hash and comparing it
// to the stored Hash.
func VerifyChain(entries []apitypes.LogEntry) (bool, int, string) {
	if len(entries) == 0 {
		return false, -1, "empty chain"
	}

	for i, e := range entries {
		if i > 0 && e.Sequence != entries[i-1].Sequence+1 {
			return false, i, fmt.Sprintf("sequence gap at index %d: expected %d, got %d", i, entries[i-1].Sequence+1, e.Sequence)
		}

		if i > 0 {
			if !hashEqual(e.PrevHash, entries[i-1].Hash) {
				return false, i, fmt.Sprintf("prev_hash mismatch at index %d", i)
			}
		} else if !hashEqual(e.PrevHash, zeroHash) {
			return false, i, "genesis entry must have zero prev_hash"
		}

		expected, err := HashEntry(e.PrevHash, apitypes.LogEntry{
			Sequence:  e.Sequence,
			Timestamp: e.Timestamp,
			Source:    e.Source,
			Message:   e.Message,
			PrevHash:  e.PrevHash,
		})
		if err != nil {
			return false, i, err.Error()
		}
		if !hashEqual(e.Hash, expected) {
			return false, i, fmt.Sprintf("hash mismatch at index %d", i)
		}
	}

	return true, -1, ""
}

// ChainRoot returns the hash of the last entry in the chain.
func ChainRoot(entries []apitypes.LogEntry) []byte {
	if len(entries) == 0 {
		return nil
	}
	return entries[len(entries)-1].Hash
}

// hashEqual compares two byte slices for equality.
func hashEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

var _ = fmt.Sprintf
