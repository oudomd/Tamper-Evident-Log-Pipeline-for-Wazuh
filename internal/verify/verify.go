// Package verify implements the verification logic for tamper-evident log batches.
// It verifies signatures, hash chains, sequence continuity, and batch continuity.
package verify

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batch"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
	
)

// FailureKind represents the type of verification failure.
type FailureKind string

const (
	HashMismatch   FailureKind = "HASH_MISMATCH"   // Entry hash doesn't match recomputed
	ChainBreak     FailureKind = "CHAIN_BREAK"     // prev_hash link broken
	SeqGap         FailureKind = "SEQ_GAP"         // Missing sequence number
	SeqDuplicate   FailureKind = "SEQ_DUPLICATE"   // Duplicate sequence number
	BadSignature   FailureKind = "BAD_SIGNATURE"   // Ed25519 signature verification failed
	BatchGap       FailureKind = "BATCH_GAP"       // Missing batch in sequence
	Truncation     FailureKind = "TRUNCATION"      // Tail truncation detected (stale heartbeat)
	UnknownAgent   FailureKind = "UNKNOWN_AGENT"   // Agent not in allowlist
)

// VerifyError represents a verification failure with structured details.
type VerifyError struct {
	Kind      FailureKind
	AgentID   string
	BatchID   uint64
	Seq       uint64
	Detail    string
	Cause     error
}

func (e *VerifyError) Error() string {
	return fmt.Sprintf("%s: agent=%s batch=%d seq=%d: %s", e.Kind, e.AgentID, e.BatchID, e.Seq, e.Detail)
}

func (e *VerifyError) Unwrap() error {
	return e.Cause
}

func (e *VerifyError) Is(target error) bool {
	var te *VerifyError
	if errors.As(target, &te) {
		return te.Kind == e.Kind
	}
	return false
}

// AllowlistEntry represents a trusted agent and its public keys.
type AllowlistEntry struct {
	AgentID   string
	KeyID     string
	PubKey    ed25519.PublicKey
	ValidFrom time.Time
	ValidTo   time.Time
}

// VerifierConfig holds configuration for the verifier.
type VerifierConfig struct {
	Allowlist          []AllowlistEntry
	HeartbeatInterval  time.Duration
	TruncationFactor   int // K in design.md (default 3)
	MaxBatchGap        int // Maximum allowed batch_id gap before BATCH_GAP
}

// DefaultVerifierConfig returns a default configuration.
func DefaultVerifierConfig() VerifierConfig {
	return VerifierConfig{
		HeartbeatInterval: 10 * time.Second,
		TruncationFactor:  3,
		MaxBatchGap:       1,
	}
}

// Verifier verifies batches for an agent.
type Verifier struct {
	config       VerifierConfig
	allowlist    map[string]map[string]AllowlistEntry // agentID -> keyID -> AllowlistEntry
	highWater    map[string]HighWaterMark             // agentID -> HighWaterMark
}

// HighWaterMark tracks the last verified batch for an agent.
type HighWaterMark struct {
	BatchID      uint64
	BatchHash    chain.Hash
	LastVerified time.Time
}

// NewVerifier creates a new verifier with the given config.
func NewVerifier(config VerifierConfig) *Verifier {
	allowlist := make(map[string]map[string]AllowlistEntry)
	for _, entry := range config.Allowlist {
		if allowlist[entry.AgentID] == nil {
			allowlist[entry.AgentID] = make(map[string]AllowlistEntry)
		}
		allowlist[entry.AgentID][entry.KeyID] = entry
	}
	return &Verifier{
		config:    config,
		allowlist: allowlist,
		highWater: make(map[string]HighWaterMark),
	}
}

// VerifyResult holds the result of verifying a batch.
type VerifyResult struct {
	Valid      bool
	Failures   []VerifyError
	HighWater  chain.Hash
	BatchID    uint64
}

// VerifyBatch verifies a signed batch against the allowlist and high-water mark.
// Returns VerifyResult with any failures.
func (v *Verifier) VerifyBatch(sb *batch.SignedBatch) VerifyResult {
	result := VerifyResult{Valid: true}
	agentID := sb.Header.AgentID
	keyID := sb.Header.KeyID
	batchID := sb.Header.BatchID

	// 1. Check allowlist (UNKNOWN_AGENT)
	entryMap, ok := v.allowlist[agentID]
	if !ok {
		return result.fail(agentID, batchID, 0, UnknownAgent, fmt.Sprintf("agent %s not in allowlist", agentID))
	}
	entry, ok := entryMap[keyID]
	if !ok {
		return result.fail(agentID, batchID, 0, UnknownAgent, fmt.Sprintf("key %s not in allowlist for agent %s", keyID, agentID))
	}

	// Check key validity period
	now := time.Now()
	if now.Before(entry.ValidFrom) || now.After(entry.ValidTo) {
		return result.fail(agentID, batchID, 0, BadSignature, fmt.Sprintf("key %s not valid at %s", keyID, now))
	}

	// 2. Verify signature (BAD_SIGNATURE)
	if !sb.Header.VerifySignature(entry.PubKey, sb.Signature) {
		return result.fail(agentID, batchID, 0, BadSignature, "signature verification failed")
	}

	// 3. Validate header invariants
	if err := sb.Header.Validate(); err != nil {
		return result.fail(agentID, batchID, 0, HashMismatch, fmt.Sprintf("header validation: %v", err))
	}

	// 4. Check batch continuity (BATCH_GAP)
	hw, hasHW := v.highWater[agentID]
	if hasHW {
		// Check batch_id continuity
		expectedBatchID := hw.BatchID + 1
		if batchID != expectedBatchID {
			if batchID > hw.BatchID+uint64(v.config.MaxBatchGap) {
				return result.fail(agentID, batchID, 0, BatchGap,
					fmt.Sprintf("batch_id gap: expected %d, got %d", expectedBatchID, batchID))
			}
		}
		// Check prev_batch_hash
		if !constantTimeEqual(sb.Header.PrevBatchHash[:], hw.BatchHash[:]) {
			return result.fail(agentID, batchID, 0, BatchGap,
				fmt.Sprintf("prev_batch_hash mismatch: expected %x, got %x", hw.BatchHash, sb.Header.PrevBatchHash))
		}
	}

	// 5. For data batches, verify entries
	if sb.Header.Kind == batch.KindData {
		if err := sb.Verify(entry.PubKey); err != nil {
			// Classify the failure
			failure := v.classifyChainError(agentID, batchID, err)
			return result.failWithError(failure)
		}
	}

	// 6. Update high-water mark on success
	batchHash, _ := sb.Header.Hash()
	v.highWater[agentID] = HighWaterMark{
		BatchID:      sb.Header.BatchID,
		BatchHash:    batchHash,
		LastVerified: time.Now(),
	}

	return VerifyResult{Valid: true}
}

// classifyChainError maps chain.VerifyChain errors to FailureKind.
func (v *Verifier) classifyChainError(agentID string, batchID uint64, err error) VerifyError {
	errStr := err.Error()
	var kind FailureKind
	var seq uint64
	_ = errStr

	switch {
	case contains(errStr, "SEQ_GAP"):
		kind = SeqGap
	case contains(errStr, "SEQ_DUPLICATE"):
		kind = SeqDuplicate
	case contains(errStr, "CHAIN_BREAK"):
		kind = ChainBreak
	case contains(errStr, "HASH_MISMATCH"):
		kind = HashMismatch
	default:
		kind = HashMismatch
	}

	seq = extractSeq(errStr)
	_ = errStr

	return VerifyError{
		Kind:    kind,
		AgentID: agentID,
		BatchID: batchID,
		Seq:     seq,
		Detail:  err.Error(),
	}
}

// fail creates a failed VerifyResult with a single failure.
func (r VerifyResult) fail(agentID string, batchID uint64, seq uint64, kind FailureKind, detail string) VerifyResult {
	return VerifyResult{
		Valid: false,
		Failures: []VerifyError{
			{Kind: kind, AgentID: agentID, BatchID: batchID, Seq: 0, Detail: detail},
		},
	}
}

// failWithError creates a VerifyResult with a given VerifyError.
func (r VerifyResult) failWithError(err VerifyError) VerifyResult {
	return VerifyResult{
		Valid:    false,
		Failures: []VerifyError{err},
	}
}

// UpdateHighWater manually updates the high-water mark (e.g., from persisted state).
func (v *Verifier) UpdateHighWater(agentID string, hw HighWaterMark) {
	v.highWater[agentID] = hw
}

// GetHighWater returns the current high-water mark for an agent.
func (v *Verifier) GetHighWater(agentID string) (HighWaterMark, bool) {
	hw, ok := v.highWater[agentID]
	return hw, ok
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

// contains checks if a string contains a substring.
func contains(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// extractSeq extracts a sequence number from an error string.
func extractSeq(s string) uint64 {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			j := i
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			if j > i {
				var val uint64
				for k := i; k < j; k++ {
					val = val*10 + uint64(s[k]-'0')
				}
				return val
			}
		}
	}
	return 0
}

// FailureKind represents the type of verification failure.
