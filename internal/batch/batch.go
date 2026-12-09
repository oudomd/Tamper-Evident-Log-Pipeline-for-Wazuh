// Package batch implements batch headers, signing, and verification.
// Batches are chained via prev_batch_hash to detect dropped batches.
// Heartbeats (kind=1) provide truncation detection.
package batch

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/canonical"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
)

// Kind represents the batch kind.
type Kind uint8

const (
	KindData     Kind = 0 // normal batch with entries
	KindHeartbeat Kind = 1 // heartbeat batch (count=0)
)

// Header represents a batch header (the signed data).
type Header struct {
	Kind          Kind
	AgentID       string
	KeyID         string
	BatchID       uint64
	FirstSeq      uint64
	LastSeq       uint64
	Count         uint64
	FirstPrevHash chain.Hash
	LastHash      chain.Hash
	PrevBatchHash chain.Hash
	CreatedNs     int64
}

// Signed represents a header with its Ed25519 signature.
type Signed struct {
	Header     Header
	Signature  []byte // 64 bytes
	Entries    []chain.Entry
}

// BatchGenesis computes the batch-chain genesis hash for an agent.
// prev_batch_hash of batch 1 = SHA256("tamperlog/batchgenesis/v1\x00" || agent_id)
func BatchGenesis(agentID string) chain.Hash {
	var h chain.Hash
	e := canonical.NewEncoder()
	e.Prefix("tamperlog/batchgenesis/v1\x00")
	_ = e.String(agentID)
	hash := sha256.Sum256(e.Sum())
	copy(h[:], hash[:])
	return h
}

// CanonicalBytes returns the canonical encoding of the header (the signed bytes).
// Encoding: "tamperlog/batch/v1\x00" || u8(kind) || string(agent_id) || string(key_id)
// || u64(batch_id) || u64(first_seq) || u64(last_seq) || u64(count)
// || fixed32(first_prev_hash) || fixed32(last_hash) || fixed32(prev_batch_hash) || i64(created_ns)
func (h Header) CanonicalBytes() ([]byte, error) {
	e := canonical.NewEncoder()
	e.Prefix("tamperlog/batch/v1\x00")
	e.U8(uint8(h.Kind))
	if err := e.String(h.AgentID); err != nil {
		return nil, err
	}
	if err := e.String(h.KeyID); err != nil {
		return nil, err
	}
	e.U64(h.BatchID)
	e.U64(h.FirstSeq)
	e.U64(h.LastSeq)
	e.U64(h.Count)
	e.Fixed32(h.FirstPrevHash)
	e.Fixed32(h.LastHash)
	e.Fixed32(h.PrevBatchHash)
	e.I64(h.CreatedNs)
	return e.Sum(), nil
}

// Hash returns SHA256 of the canonical header bytes.
func (h Header) Hash() (chain.Hash, error) {
	bytes, err := h.CanonicalBytes()
	if err != nil {
		return chain.Hash{}, err
	}
	hash := sha256.Sum256(bytes)
	var out chain.Hash
	copy(out[:], hash[:])
	return out, nil
}

// Validate checks the header invariants per design.md §6.2.
func (h Header) Validate() error {
	if h.Kind == KindData {
		if h.Count == 0 {
			return errors.New("data batch must have count > 0")
		}
		if h.LastSeq < h.FirstSeq {
			return errors.New("last_seq < first_seq")
		}
		if h.Count != h.LastSeq-h.FirstSeq+1 {
			return errors.New("count != last_seq - first_seq + 1")
		}
	} else if h.Kind == KindHeartbeat {
		if h.Count != 0 {
			return errors.New("heartbeat must have count = 0")
		}
		if h.LastSeq != h.FirstSeq-1 {
			return errors.New("heartbeat last_seq must be first_seq - 1")
		}
	} else {
		return fmt.Errorf("unknown batch kind: %d", h.Kind)
	}
	return nil
}

// Sign signs the header with the given private key.
func (h Header) Sign(priv ed25519.PrivateKey) ([]byte, error) {
	bytes, err := h.CanonicalBytes()
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, bytes), nil
}

// VerifySignature verifies the signature over the header.
func (h Header) VerifySignature(pub ed25519.PublicKey, sig []byte) bool {
	bytes, err := h.CanonicalBytes()
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, bytes, sig)
}

// SignedBatch combines a signed header with its entries.
type SignedBatch struct {
	Header    Header
	Signature []byte // 64 bytes
	Entries   []chain.Entry
}

// NewDataBatch creates a signed data batch from entries.
func NewDataBatch(agentID, keyID string, batchID uint64, entries []chain.Entry, prevBatchHash chain.Hash) (*SignedBatch, error) {
	if len(entries) == 0 {
		return nil, errors.New("data batch must have at least one entry")
	}

	// Validate sequence continuity
	for i, e := range entries {
		if i > 0 && e.Seq != entries[i-1].Seq+1 {
			return nil, fmt.Errorf("sequence gap at index %d", i)
		}
	}

	first := entries[0]
	last := entries[len(entries)-1]

	h := Header{
		Kind:          KindData,
		AgentID:       agentID,
		KeyID:         keyID,
		BatchID:       batchID,
		FirstSeq:      first.Seq,
		LastSeq:       last.Seq,
		Count:         uint64(len(entries)),
		FirstPrevHash: first.PrevHash,
		LastHash:      last.Hash,
		PrevBatchHash: prevBatchHash,
		CreatedNs:     time.Now().UnixNano(),
	}

	if err := h.Validate(); err != nil {
		return nil, err
	}

	return &SignedBatch{
		Header:  h,
		Entries: entries,
	}, nil
}

// NewHeartbeatBatch creates a signed heartbeat batch.
func NewHeartbeatBatch(agentID, keyID string, batchID uint64, currentHead chain.Hash, nextSeq uint64, prevBatchHash chain.Hash) (*SignedBatch, error) {
	h := Header{
		Kind:          KindHeartbeat,
		AgentID:       agentID,
		KeyID:         keyID,
		BatchID:       batchID,
		FirstSeq:      nextSeq,
		LastSeq:       nextSeq - 1,
		Count:         0,
		FirstPrevHash: currentHead,
		LastHash:      currentHead,
		PrevBatchHash: prevBatchHash,
		CreatedNs:     time.Now().UnixNano(),
	}

	if err := h.Validate(); err != nil {
		return nil, err
	}

	return &SignedBatch{
		Header:  h,
		Entries: nil,
	}, nil
}

// Verify verifies the signature and all entries in the batch.
// Returns nil on success, or a descriptive error.
func (sb *SignedBatch) Verify(pub ed25519.PublicKey) error {
	// 1. Verify signature
	if !sb.Header.VerifySignature(pub, sb.Signature) {
		return errors.New("BAD_SIGNATURE")
	}

	// 2. Validate header invariants
	if err := sb.Header.Validate(); err != nil {
		return fmt.Errorf("header validation: %w", err)
	}

	// 3. Verify entries match header
	if sb.Header.Kind == KindData {
		if len(sb.Entries) != int(sb.Header.Count) {
			return errors.New("entry count mismatch")
		}
		if len(sb.Entries) == 0 {
			return errors.New("data batch has no entries")
		}

		// Check first/last seq match
		if sb.Entries[0].Seq != sb.Header.FirstSeq {
			return errors.New("first entry seq mismatch")
		}
		if sb.Entries[len(sb.Entries)-1].Seq != sb.Header.LastSeq {
			return errors.New("last entry seq mismatch")
		}

		// Check first prev_hash
		if !constantTimeEqual(sb.Entries[0].PrevHash[:], sb.Header.FirstPrevHash[:]) {
			return errors.New("first entry prev_hash mismatch")
		}

		// Verify chain
		valid, idx, reason := chain.VerifyChain(sb.Entries)
		if !valid {
			return fmt.Errorf("CHAIN_BREAK at index %d: %s", idx, reason)
		}

		// Check last hash
		lastHash := sb.Entries[len(sb.Entries)-1].Hash
		if !constantTimeEqual(lastHash[:], sb.Header.LastHash[:]) {
			return errors.New("HASH_MISMATCH: last entry hash != header.last_hash")
		}
	} else if sb.Header.Kind == KindHeartbeat {
		if sb.Entries != nil && len(sb.Entries) > 0 {
			return errors.New("heartbeat must have no entries")
		}
	}

	return nil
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

// ToWire converts a SignedBatch to the wire format (JSON-ready).
func (sb *SignedBatch) ToWire() (map[string]interface{}, error) {
	sigB64 := hex.EncodeToString(sb.Signature)

	header := map[string]interface{}{
		"version":           1,
		"kind":              sb.Header.Kind,
		"agent_id":          sb.Header.AgentID,
		"key_id":            sb.Header.KeyID,
		"batch_id":          sb.Header.BatchID,
		"first_seq":         sb.Header.FirstSeq,
		"last_seq":          sb.Header.LastSeq,
		"count":             sb.Header.Count,
		"first_prev_hash":   hex.EncodeToString(sb.Header.FirstPrevHash[:]),
		"last_hash":         hex.EncodeToString(sb.Header.LastHash[:]),
		"prev_batch_hash":   hex.EncodeToString(sb.Header.PrevBatchHash[:]),
		"created_ns":        sb.Header.CreatedNs,
	}

	entries := make([]map[string]interface{}, len(sb.Entries))
	for i, e := range sb.Entries {
		entries[i] = map[string]interface{}{
			"seq":          e.Seq,
			"timestamp_ns": e.TimestampNs,
			"source":       e.Source,
			"raw_b64":      hex.EncodeToString(e.Raw),
			"prev_hash":    hex.EncodeToString(e.PrevHash[:]),
			"hash":         hex.EncodeToString(e.Hash[:]),
		}
	}

	return map[string]interface{}{
		"header":    header,
		"signature": sigB64,
		"entries":   entries,
	}, nil
}

// FromWire parses a wire-format batch into a SignedBatch.
func FromWire(data map[string]interface{}) (*SignedBatch, error) {
	return nil, errors.New("not implemented")
}

// Compile-time checks
var _ = time.Now
