// Package verify checks signatures, entry chains, and continuity across an
// agent's complete ordered batch history.
package verify

import (
	"crypto/ed25519"
	"crypto/subtle"
	"fmt"
	"strings"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batch"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
)

// FailureKind is a stable alert category understood by the Wazuh rules.
type FailureKind string

const (
	HashMismatch FailureKind = "HASH_MISMATCH"
	ChainBreak   FailureKind = "CHAIN_BREAK"
	SeqGap       FailureKind = "SEQ_GAP"
	SeqDuplicate FailureKind = "SEQ_DUPLICATE"
	BadSignature FailureKind = "BAD_SIGNATURE"
	BatchGap     FailureKind = "BATCH_GAP"
	Truncation   FailureKind = "TRUNCATION"
	UnknownAgent FailureKind = "UNKNOWN_AGENT"
)

// VerifyError describes one verification failure.
type VerifyError struct {
	Kind    FailureKind
	AgentID string
	BatchID uint64
	Seq     uint64
	Detail  string
	Cause   error
}

func (e *VerifyError) Error() string {
	return fmt.Sprintf("%s: agent=%s batch=%d seq=%d: %s", e.Kind, e.AgentID, e.BatchID, e.Seq, e.Detail)
}

func (e *VerifyError) Unwrap() error { return e.Cause }

func (e *VerifyError) Is(target error) bool {
	other, ok := target.(*VerifyError)
	return ok && other.Kind == e.Kind
}

// AllowlistEntry pins one public key for an agent and key ID. Zero validity
// times mean unbounded in that direction.
type AllowlistEntry struct {
	AgentID   string
	KeyID     string
	PubKey    ed25519.PublicKey
	ValidFrom time.Time
	ValidTo   time.Time
}

// VerifierConfig controls verification and heartbeat staleness.
type VerifierConfig struct {
	Allowlist         []AllowlistEntry
	HeartbeatInterval time.Duration
	TruncationFactor  int
	Now               func() time.Time
}

// DefaultVerifierConfig returns safe demo defaults.
func DefaultVerifierConfig() VerifierConfig {
	return VerifierConfig{HeartbeatInterval: 10 * time.Second, TruncationFactor: 3, Now: time.Now}
}

// HighWaterMark is the last fully verified agent position.
type HighWaterMark struct {
	BatchID       uint64
	BatchHash     chain.Hash
	LastSeq       uint64
	LastHash      chain.Hash
	LastCreatedNs int64
	LastVerified  time.Time
}

// Verifier is stateful and must process each agent's batches in batch ID order.
type Verifier struct {
	config    VerifierConfig
	allowlist map[string]map[string]AllowlistEntry
	highWater map[string]HighWaterMark
	now       func() time.Time
}

// NewVerifier constructs a verifier with no restored high-water marks.
func NewVerifier(config VerifierConfig) *Verifier {
	allowlist := make(map[string]map[string]AllowlistEntry)
	for _, entry := range config.Allowlist {
		if allowlist[entry.AgentID] == nil {
			allowlist[entry.AgentID] = make(map[string]AllowlistEntry)
		}
		allowlist[entry.AgentID][entry.KeyID] = entry
	}
	if config.HeartbeatInterval <= 0 {
		config.HeartbeatInterval = 10 * time.Second
	}
	if config.TruncationFactor <= 0 {
		config.TruncationFactor = 3
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	return &Verifier{config: config, allowlist: allowlist, highWater: make(map[string]HighWaterMark), now: now}
}

// VerifyResult contains either a successful high-water update or failures.
type VerifyResult struct {
	Valid     bool
	Failures  []VerifyError
	HighWater HighWaterMark
	BatchID   uint64
}

// VerifyBatch verifies one batch and advances the in-memory high-water mark.
func (v *Verifier) VerifyBatch(sb *batch.SignedBatch) VerifyResult {
	if sb == nil {
		return failed(UnknownAgent, "", 0, 0, "nil batch")
	}
	h := sb.Header
	if h.AgentID == "" {
		return failed(UnknownAgent, "", h.BatchID, 0, "missing agent ID")
	}
	keys, ok := v.allowlist[h.AgentID]
	if !ok {
		return failed(UnknownAgent, h.AgentID, h.BatchID, 0, fmt.Sprintf("agent %s is not allowlisted", h.AgentID))
	}
	key, ok := keys[h.KeyID]
	if !ok {
		return failed(UnknownAgent, h.AgentID, h.BatchID, 0, fmt.Sprintf("key %s is not allowlisted", h.KeyID))
	}
	now := v.now()
	signedAt := time.Unix(0, h.CreatedNs)
	if (!key.ValidFrom.IsZero() && signedAt.Before(key.ValidFrom)) || (!key.ValidTo.IsZero() && signedAt.After(key.ValidTo)) {
		return failed(BadSignature, h.AgentID, h.BatchID, 0, fmt.Sprintf("key %s was not valid at the signed batch time", h.KeyID))
	}
	if !h.VerifySignature(key.PubKey, sb.Signature) {
		return failed(BadSignature, h.AgentID, h.BatchID, 0, "Ed25519 signature verification failed")
	}
	if err := h.Validate(); err != nil {
		return failedWithCause(HashMismatch, h.AgentID, h.BatchID, 0, "invalid batch header", err)
	}

	hw, hasHistory := v.highWater[h.AgentID]
	if hasHistory && h.BatchID == hw.BatchID {
		// Revalidate the newest previously verified batch so edits made after
		// an earlier successful cycle are still detected.
		if err := sb.Verify(key.PubKey); err != nil {
			return VerifyResult{Valid: false, BatchID: h.BatchID, Failures: []VerifyError{classifyChainError(sb, err)}}
		}
		currentHash, err := h.Hash()
		if err != nil {
			return failedWithCause(HashMismatch, h.AgentID, h.BatchID, 0, "cannot hash batch header", err)
		}
		if !equalHash(currentHash, hw.BatchHash) {
			return failed(HashMismatch, h.AgentID, h.BatchID, h.FirstSeq, "previously verified batch header changed")
		}
		return VerifyResult{Valid: true, BatchID: h.BatchID, HighWater: hw}
	}
	if !hasHistory {
		genesisBatch := batch.BatchGenesis(h.AgentID)
		if h.BatchID != 1 || !equalHash(h.PrevBatchHash, genesisBatch) {
			return failed(BatchGap, h.AgentID, h.BatchID, h.FirstSeq, "first verified batch must be batch 1 with batch genesis")
		}
		genesis := chain.Genesis(h.AgentID)
		if h.FirstSeq != 1 || !equalHash(h.FirstPrevHash, genesis) || (h.Kind == batch.KindHeartbeat && !equalHash(h.LastHash, genesis)) {
			return failed(ChainBreak, h.AgentID, h.BatchID, h.FirstSeq, "first batch does not start at entry genesis")
		}
	} else {
		if h.BatchID != hw.BatchID+1 {
			return failed(BatchGap, h.AgentID, h.BatchID, h.FirstSeq, fmt.Sprintf("expected batch %d after verified batch %d", hw.BatchID+1, hw.BatchID))
		}
		if !equalHash(h.PrevBatchHash, hw.BatchHash) {
			return failed(BatchGap, h.AgentID, h.BatchID, h.FirstSeq, "prev_batch_hash does not match the verified batch hash")
		}
		if h.FirstSeq != hw.LastSeq+1 {
			kind := SeqGap
			if h.FirstSeq <= hw.LastSeq {
				kind = SeqDuplicate
			}
			return failed(kind, h.AgentID, h.BatchID, h.FirstSeq, fmt.Sprintf("expected first sequence %d", hw.LastSeq+1))
		}
		if !equalHash(h.FirstPrevHash, hw.LastHash) {
			return failed(ChainBreak, h.AgentID, h.BatchID, h.FirstSeq, "first_prev_hash does not match the previous batch tail")
		}
		if h.Kind == batch.KindHeartbeat && !equalHash(h.LastHash, hw.LastHash) {
			return failed(ChainBreak, h.AgentID, h.BatchID, h.FirstSeq, "heartbeat changed the chain head")
		}
	}

	if err := sb.Verify(key.PubKey); err != nil {
		return VerifyResult{Valid: false, BatchID: h.BatchID, Failures: []VerifyError{classifyChainError(sb, err)}}
	}
	batchHash, err := h.Hash()
	if err != nil {
		return failedWithCause(HashMismatch, h.AgentID, h.BatchID, 0, "cannot hash batch header", err)
	}
	lastSeq := h.LastSeq
	if h.Kind == batch.KindHeartbeat {
		lastSeq = h.FirstSeq - 1
	}
	updated := HighWaterMark{
		BatchID:       h.BatchID,
		BatchHash:     batchHash,
		LastSeq:       lastSeq,
		LastHash:      h.LastHash,
		LastCreatedNs: h.CreatedNs,
		LastVerified:  now,
	}
	v.highWater[h.AgentID] = updated
	return VerifyResult{Valid: true, BatchID: h.BatchID, HighWater: updated}
}

// CheckTruncation reports a stale signed heartbeat or data batch.
func (v *Verifier) CheckTruncation(agentID string) *VerifyError {
	hw, ok := v.highWater[agentID]
	if !ok {
		return nil
	}
	latest := time.Unix(0, hw.LastCreatedNs)
	threshold := time.Duration(v.config.TruncationFactor) * v.config.HeartbeatInterval
	if age := v.now().Sub(latest); age > threshold {
		failure := VerifyError{
			Kind:    Truncation,
			AgentID: agentID,
			BatchID: hw.BatchID,
			Seq:     hw.LastSeq,
			Detail:  fmt.Sprintf("latest signed batch is %s old (threshold %s)", age.Round(time.Second), threshold),
		}
		return &failure
	}
	return nil
}

// RestoreHighWater installs a durable mark before processing new batches.
func (v *Verifier) RestoreHighWater(agentID string, mark HighWaterMark) {
	v.highWater[agentID] = mark
}

// HighWater returns a copy of an agent's current verified position.
func (v *Verifier) HighWater(agentID string) (HighWaterMark, bool) {
	mark, ok := v.highWater[agentID]
	return mark, ok
}

func classifyChainError(sb *batch.SignedBatch, err error) VerifyError {
	h := sb.Header
	kind := HashMismatch
	text := err.Error()
	switch {
	case strings.Contains(text, "SEQ_DUPLICATE"):
		kind = SeqDuplicate
	case strings.Contains(text, "SEQ_GAP"), strings.Contains(text, "count mismatch"), strings.Contains(text, "seq mismatch"):
		kind = SeqGap
	case strings.Contains(text, "CHAIN_BREAK"), strings.Contains(text, "prev_hash mismatch"):
		kind = ChainBreak
	case strings.Contains(text, "BAD_SIGNATURE"):
		kind = BadSignature
	}
	var index int
	seq := h.FirstSeq
	if _, scanErr := fmt.Sscanf(text, "chain verification failed at index %d:", &index); scanErr == nil && index >= 0 && index < len(sb.Entries) {
		seq = sb.Entries[index].Seq
	}
	return VerifyError{Kind: kind, AgentID: h.AgentID, BatchID: h.BatchID, Seq: seq, Detail: text, Cause: err}
}

func failed(kind FailureKind, agentID string, batchID, seq uint64, detail string) VerifyResult {
	return failedWithCause(kind, agentID, batchID, seq, detail, nil)
}

func failedWithCause(kind FailureKind, agentID string, batchID, seq uint64, detail string, cause error) VerifyResult {
	return VerifyResult{
		Valid:    false,
		BatchID:  batchID,
		Failures: []VerifyError{{Kind: kind, AgentID: agentID, BatchID: batchID, Seq: seq, Detail: detail, Cause: cause}},
	}
}

func equalHash(a, b chain.Hash) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}
