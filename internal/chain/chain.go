// Package chain implements the SHA-256 hash chain for tamper-evident log entries.
//
// Each entry is linked to its predecessor via:
//
//	h_i = SHA256("tamperlog/entry/v1\x00" || fixed32(h_{i-1}) || u64(seq) || i64(timestamp_ns)
//	           || string(agent_id) || string(source) || bytes(raw))
//
// Genesis: h_0 = SHA256("tamperlog/genesis/v1\x00" || string(agent_id))
//
// Binding agent_id into both genesis and every entry prevents splicing entries
// from another agent's chain. The verifier recomputes hashes from canonical
// fields and compares; stored hashes are never trusted.
package chain

import (
	"crypto/sha256"
	"errors"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/canonical"
)

const HashSize = 32

// Hash represents a SHA-256 hash (32 bytes).
type Hash [32]byte

// Entry represents one log line plus metadata, chained to the previous entry.
type Entry struct {
	AgentID     string
	Seq         uint64
	TimestampNs int64
	Source      string
	Raw         []byte
	PrevHash    Hash
	Hash        Hash
}

// Genesis computes the genesis hash for an agent.
// h_0 = SHA256("tamperlog/genesis/v1\x00" || string(agent_id))
func Genesis(agentID string) Hash {
	var h Hash
	e := canonical.NewEncoder()
	e.Prefix("tamperlog/genesis/v1\x00")
	_ = e.String(agentID)
	hash := sha256.Sum256(e.Sum())
	copy(h[:], hash[:])
	return h
}

// ComputeHash computes the chain hash for an entry from its canonical fields.
// The entry's PrevHash and Hash fields are IGNORED — this function recomputes
// purely from the canonical fields so the verifier can independently verify.
func ComputeHash(prev Hash, entry Entry) (Hash, error) {
	e := canonical.NewEncoder()
	e.Prefix("tamperlog/entry/v1\x00")
	e.Fixed32(prev)
	e.U64(entry.Seq)
	e.I64(entry.TimestampNs)
	_ = e.String(entry.AgentID)
	_ = e.String(entry.Source)
	if err := e.Bytes(entry.Raw); err != nil {
		return Hash{}, err
	}
	hash := sha256.Sum256(e.Sum())
	var out Hash
	copy(out[:], hash[:])
	return out, nil
}

// Link creates a new chain entry, setting PrevHash and computing Hash.
func Link(prev Hash, entry Entry) (Entry, error) {
	h, err := ComputeHash(prev, entry)
	if err != nil {
		return Entry{}, err
	}
	entry.PrevHash = prev
	entry.Hash = h
	return entry, nil
}

// VerifyChain walks entries in sequence order, recomputing each hash and
// comparing to the stored Hash. The first entry must link to the agent genesis.
// Returns (valid, firstBadIndex, reason).
func VerifyChain(entries []Entry) (bool, int, string) {
	if len(entries) == 0 {
		return false, -1, "empty chain"
	}
	return VerifyChainFrom(entries, Genesis(entries[0].AgentID))
}

// VerifyChainFrom verifies a contiguous run of entries whose first entry must
// link to expectedFirstPrev. For the first batch this is the agent genesis;
// for later batches it is the hash of the previous batch's last entry.
func VerifyChainFrom(entries []Entry, expectedFirstPrev Hash) (bool, int, string) {
	if len(entries) == 0 {
		return false, -1, "empty chain"
	}

	for i, entry := range entries {
		if i == 0 {
			if !constantTimeEqual(entry.PrevHash[:], expectedFirstPrev[:]) {
				return false, i, "CHAIN_BREAK: first prev_hash mismatch"
			}
		} else {
			prevSeq := entries[i-1].Seq
			if entry.Seq == prevSeq {
				return false, i, "SEQ_DUPLICATE"
			}
			if entry.Seq != prevSeq+1 {
				return false, i, "SEQ_GAP"
			}
			if !constantTimeEqual(entry.PrevHash[:], entries[i-1].Hash[:]) {
				return false, i, "CHAIN_BREAK: prev_hash mismatch"
			}
		}

		// Recompute hash from canonical fields
		expected, err := ComputeHash(entry.PrevHash, entry)
		if err != nil {
			return false, i, "HASH_MISMATCH: " + err.Error()
		}
		if !constantTimeEqual(entry.Hash[:], expected[:]) {
			return false, i, "HASH_MISMATCH"
		}
	}

	return true, -1, ""
}

// constantTimeEqual compares two byte slices in constant time.
func constantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// Compile-time checks.
var _ = sha256.New
var _ = errors.New
