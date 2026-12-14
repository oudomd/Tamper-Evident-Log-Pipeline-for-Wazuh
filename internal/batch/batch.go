// Package batch implements batch headers, signing, and verification.
// Batches are chained via prev_batch_hash to detect dropped batches.
// Heartbeats (kind=1) provide truncation detection.
package batch

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/canonical"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
)

// Kind represents the batch kind.
type Kind uint8

const (
	KindData      Kind = 0 // normal batch with entries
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
	Header    Header
	Signature []byte // 64 bytes
	Entries   []chain.Entry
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
		// The last entry timestamp makes retries byte-for-byte deterministic,
		// so a batch can be safely replayed after a crash.
		CreatedNs: last.TimestampNs,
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

		// Verify the batch's internal chain. Cross-batch continuity is checked
		// by the verifier against its persisted high-water mark.
		valid, idx, reason := chain.VerifyChainFrom(sb.Entries, sb.Header.FirstPrevHash)
		if !valid {
			return fmt.Errorf("chain verification failed at index %d: %s", idx, reason)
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

type wireHeader struct {
	Version       int    `json:"version"`
	Kind          uint8  `json:"kind"`
	AgentID       string `json:"agent_id"`
	KeyID         string `json:"key_id"`
	BatchID       uint64 `json:"batch_id"`
	FirstSeq      uint64 `json:"first_seq"`
	LastSeq       uint64 `json:"last_seq"`
	Count         uint64 `json:"count"`
	FirstPrevHash string `json:"first_prev_hash"`
	LastHash      string `json:"last_hash"`
	PrevBatchHash string `json:"prev_batch_hash"`
	CreatedNs     int64  `json:"created_ns"`
}

type wireEntry struct {
	Seq         uint64 `json:"seq"`
	TimestampNs int64  `json:"timestamp_ns"`
	Source      string `json:"source"`
	RawB64      string `json:"raw_b64"`
	PrevHash    string `json:"prev_hash"`
	Hash        string `json:"hash"`
}

type wireBatch struct {
	Header    wireHeader  `json:"header"`
	Signature string      `json:"signature"`
	Entries   []wireEntry `json:"entries"`
}

// MarshalWire encodes a SignedBatch as the version-1 JSON wire format.
func (sb *SignedBatch) MarshalWire() ([]byte, error) {
	entries := make([]wireEntry, len(sb.Entries))
	for i, e := range sb.Entries {
		entries[i] = wireEntry{
			Seq:         e.Seq,
			TimestampNs: e.TimestampNs,
			Source:      e.Source,
			RawB64:      base64.StdEncoding.EncodeToString(e.Raw),
			PrevHash:    hex.EncodeToString(e.PrevHash[:]),
			Hash:        hex.EncodeToString(e.Hash[:]),
		}
	}

	return json.Marshal(wireBatch{
		Header: wireHeader{
			Version:       1,
			Kind:          uint8(sb.Header.Kind),
			AgentID:       sb.Header.AgentID,
			KeyID:         sb.Header.KeyID,
			BatchID:       sb.Header.BatchID,
			FirstSeq:      sb.Header.FirstSeq,
			LastSeq:       sb.Header.LastSeq,
			Count:         sb.Header.Count,
			FirstPrevHash: hex.EncodeToString(sb.Header.FirstPrevHash[:]),
			LastHash:      hex.EncodeToString(sb.Header.LastHash[:]),
			PrevBatchHash: hex.EncodeToString(sb.Header.PrevBatchHash[:]),
			CreatedNs:     sb.Header.CreatedNs,
		},
		Signature: base64.StdEncoding.EncodeToString(sb.Signature),
		Entries:   entries,
	})
}

// ParseWire strictly parses a version-1 JSON batch. Unknown fields, malformed
// encodings, and trailing data are rejected.
func ParseWire(data []byte) (*SignedBatch, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var w wireBatch
	if err := dec.Decode(&w); err != nil {
		return nil, fmt.Errorf("parse wire batch: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return nil, err
	}
	if w.Header.Version != 1 {
		return nil, fmt.Errorf("unsupported batch version %d", w.Header.Version)
	}
	if w.Header.AgentID == "" || w.Header.KeyID == "" {
		return nil, errors.New("agent_id and key_id are required")
	}
	if w.Header.BatchID == 0 {
		return nil, errors.New("batch_id must be greater than zero")
	}
	if w.Header.Kind != uint8(KindData) && w.Header.Kind != uint8(KindHeartbeat) {
		return nil, fmt.Errorf("unknown batch kind %d", w.Header.Kind)
	}

	firstPrev, err := decodeHash(w.Header.FirstPrevHash)
	if err != nil {
		return nil, fmt.Errorf("first_prev_hash: %w", err)
	}
	lastHash, err := decodeHash(w.Header.LastHash)
	if err != nil {
		return nil, fmt.Errorf("last_hash: %w", err)
	}
	prevBatch, err := decodeHash(w.Header.PrevBatchHash)
	if err != nil {
		return nil, fmt.Errorf("prev_batch_hash: %w", err)
	}

	sig, err := base64.StdEncoding.Strict().DecodeString(w.Signature)
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("signature must be %d bytes, got %d", ed25519.SignatureSize, len(sig))
	}

	entries := make([]chain.Entry, len(w.Entries))
	for i, e := range w.Entries {
		raw, err := base64.StdEncoding.Strict().DecodeString(e.RawB64)
		if err != nil {
			return nil, fmt.Errorf("entry %d raw_b64: %w", i, err)
		}
		prev, err := decodeHash(e.PrevHash)
		if err != nil {
			return nil, fmt.Errorf("entry %d prev_hash: %w", i, err)
		}
		hash, err := decodeHash(e.Hash)
		if err != nil {
			return nil, fmt.Errorf("entry %d hash: %w", i, err)
		}
		entries[i] = chain.Entry{
			AgentID:     w.Header.AgentID,
			Seq:         e.Seq,
			TimestampNs: e.TimestampNs,
			Source:      e.Source,
			Raw:         raw,
			PrevHash:    prev,
			Hash:        hash,
		}
	}

	sb := &SignedBatch{
		Header: Header{
			Kind:          Kind(w.Header.Kind),
			AgentID:       w.Header.AgentID,
			KeyID:         w.Header.KeyID,
			BatchID:       w.Header.BatchID,
			FirstSeq:      w.Header.FirstSeq,
			LastSeq:       w.Header.LastSeq,
			Count:         w.Header.Count,
			FirstPrevHash: firstPrev,
			LastHash:      lastHash,
			PrevBatchHash: prevBatch,
			CreatedNs:     w.Header.CreatedNs,
		},
		Signature: sig,
		Entries:   entries,
	}
	if err := sb.Header.Validate(); err != nil {
		return nil, err
	}
	if sb.Header.Count != uint64(len(entries)) {
		return nil, fmt.Errorf("header count %d does not match %d entries", sb.Header.Count, len(entries))
	}
	if sb.Header.Kind == KindHeartbeat && len(entries) != 0 {
		return nil, errors.New("heartbeat must not contain entries")
	}
	return sb, nil
}

func decodeHash(s string) (chain.Hash, error) {
	var out chain.Hash
	if len(s) != hex.EncodedLen(len(out)) {
		return out, fmt.Errorf("must be %d lowercase hex characters", hex.EncodedLen(len(out)))
	}
	if strings.ToLower(s) != s {
		return out, errors.New("must be lowercase hex")
	}
	if _, err := hex.Decode(out[:], []byte(s)); err != nil {
		return out, err
	}
	return out, nil
}

func ensureEOF(dec *json.Decoder) error {
	var extra interface{}
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON value")
		}
		return fmt.Errorf("trailing data: %w", err)
	}
	return nil
}

// Compile-time checks
var _ = time.Now
