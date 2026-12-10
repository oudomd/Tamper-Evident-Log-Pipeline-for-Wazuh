package verify

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batch"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/crypto"
)

func TestFailureKindConstants(t *testing.T) {
	kinds := []FailureKind{
		HashMismatch,
		ChainBreak,
		SeqGap,
		SeqDuplicate,
		BadSignature,
		BatchGap,
		Truncation,
		UnknownAgent,
	}
	for _, k := range kinds {
		if k == "" {
			t.Errorf("empty FailureKind")
		}
	}
}

func TestVerifyErrorError(t *testing.T) {
	err := &VerifyError{
		Kind:    HashMismatch,
		AgentID: "agent-01",
		BatchID: 5,
		Seq:     42,
		Detail:  "hash mismatch at seq 42",
	}
	s := err.Error()
	if s == "" {
		t.Fatal("Error() returned empty string")
	}
}

func TestVerifyErrorIs(t *testing.T) {
	err1 := &VerifyError{Kind: HashMismatch}
	err2 := &VerifyError{Kind: HashMismatch}
	err3 := &VerifyError{Kind: BadSignature}

	if !err1.Is(err2) {
		t.Fatal("VerifyError.Is should return true for same kind")
	}
	if err1.Is(err3) {
		t.Fatal("VerifyError.Is should return false for different kind")
	}
}

func TestDefaultVerifierConfig(t *testing.T) {
	config := DefaultVerifierConfig()
	if config.HeartbeatInterval != 10*time.Second {
		t.Errorf("expected 10s heartbeat, got %v", config.HeartbeatInterval)
	}
	if config.TruncationFactor != 3 {
		t.Errorf("expected factor 3, got %d", config.TruncationFactor)
	}
	if config.MaxBatchGap != 1 {
		t.Errorf("expected max gap 1, got %d", config.MaxBatchGap)
	}
}

func TestNewVerifier(t *testing.T) {
	_, pub, _ := crypto.GenerateKey()
	v := NewVerifier(VerifierConfig{
		Allowlist: []AllowlistEntry{
			{AgentID: "agent-01", KeyID: "k1", PubKey: pub, ValidFrom: time.Now().Add(-time.Hour), ValidTo: time.Now().Add(time.Hour)},
		},
	})

	_, ok := v.allowlist["agent-01"]
	if !ok {
		t.Fatal("agent not in allowlist")
	}
}

func TestVerifyBatchUnknownAgent(t *testing.T) {
	_, pub, _ := crypto.GenerateKey()
	v := NewVerifier(VerifierConfig{Allowlist: []AllowlistEntry{}})

	sb := createTestSignedBatch("unknown-agent", "k1", 1, pub)
	result := v.VerifyBatch(sb)

	if result.Valid {
		t.Fatal("expected invalid for unknown agent")
	}
	if len(result.Failures) != 1 || result.Failures[0].Kind != UnknownAgent {
		t.Fatalf("expected UnknownAgent, got %v", result.Failures)
	}
}

func TestVerifyBatchUnknownKey(t *testing.T) {
	_, pub, _ := crypto.GenerateKey()
	_, pub2, _ := crypto.GenerateKey()
	v := NewVerifier(VerifierConfig{
		Allowlist: []AllowlistEntry{
			{AgentID: "agent-01", KeyID: "k1", PubKey: pub, ValidFrom: time.Now().Add(-time.Hour), ValidTo: time.Now().Add(time.Hour)},
		},
	})

	sb := createTestSignedBatch("agent-01", "k2", 1, pub2) // wrong key
	result := v.VerifyBatch(sb)

	if result.Valid {
		t.Fatal("expected invalid for unknown key")
	}
	if len(result.Failures) != 1 || result.Failures[0].Kind != UnknownAgent {
		t.Fatalf("expected UnknownAgent, got %v", result.Failures)
	}
}

func TestVerifyBatchBadSignature(t *testing.T) {
	_, pub, _ := crypto.GenerateKey()
	priv2, _, _ := crypto.GenerateKey()
	v := NewVerifier(VerifierConfig{
		Allowlist: []AllowlistEntry{
			{AgentID: "agent-01", KeyID: "k1", PubKey: pub, ValidFrom: time.Now().Add(-time.Hour), ValidTo: time.Now().Add(time.Hour)},
		},
	})

	// Sign with wrong private key
	sb := createTestSignedBatch("agent-01", "k1", 1, pub)
	canonicalBytes, _ := sb.Header.CanonicalBytes()
	sb.Signature = ed25519.Sign(priv2, canonicalBytes)

	result := v.VerifyBatch(sb)

	if result.Valid {
		t.Fatal("expected invalid for bad signature")
	}
	if len(result.Failures) != 1 || result.Failures[0].Kind != BadSignature {
		t.Fatalf("expected BadSignature, got %v", result.Failures)
	}
}

func TestVerifyBatchValidData(t *testing.T) {
	priv, pub, _ := crypto.GenerateKey()

	v := NewVerifier(VerifierConfig{
		Allowlist: []AllowlistEntry{
			{AgentID: "agent-01", KeyID: "k1", PubKey: pub, ValidFrom: time.Now().Add(-time.Hour), ValidTo: time.Now().Add(time.Hour)},
		},
	})

	// Create entries
	var entries []chain.Entry
	genesisHash := chain.Genesis("agent-01")
	prevHash := genesisHash
	for i := uint64(1); i <= 3; i++ {
		e := chain.Entry{
			AgentID:     "agent-01",
			Seq:         i,
			TimestampNs: 1700000000000000000 + int64(i)*1000000,
			Source:      "/var/log/test.log",
			Raw:         []byte("message " + string(rune('a'+i))),
			PrevHash:    prevHash,
		}
		linked, _ := chain.Link(prevHash, e)
		entries = append(entries, linked)
		prevHash = linked.Hash
	}

	// For first batch, FirstPrevHash should match the first entry's PrevHash (genesis)
	sb := createTestSignedBatchWithEntries("agent-01", "k1", 1, genesisHash, entries, entries[len(entries)-1].Hash, batch.BatchGenesis("agent-01"))
	canonicalBytes, _ := sb.Header.CanonicalBytes()
	sb.Signature = ed25519.Sign(priv, canonicalBytes)

	result := v.VerifyBatch(sb)

	if !result.Valid {
		t.Fatalf("expected valid, got failures: %v", result.Failures)
	}
}

func TestVerifyBatchBatchGap(t *testing.T) {
	priv, pub, _ := crypto.GenerateKey()

	v := NewVerifier(VerifierConfig{
		Allowlist: []AllowlistEntry{
			{AgentID: "agent-01", KeyID: "k1", PubKey: pub, ValidFrom: time.Now().Add(-time.Hour), ValidTo: time.Now().Add(time.Hour)},
		},
		MaxBatchGap: 1,
	})

	// First batch
	var entries []chain.Entry
	genesisHash := chain.Genesis("agent-01")
	prevHash := genesisHash
	for i := uint64(1); i <= 3; i++ {
		e := chain.Entry{
			AgentID:     "agent-01",
			Seq:         i,
			TimestampNs: 1700000000000000000 + int64(i)*1000000,
			Source:      "/var/log/test.log",
			Raw:         []byte("msg"),
			PrevHash:    prevHash,
		}
		linked, _ := chain.Link(prevHash, e)
		entries = append(entries, linked)
		prevHash = linked.Hash
	}

	// First batch: FirstPrevHash should match first entry's PrevHash (genesis)
	sb1 := createTestSignedBatchWithEntries("agent-01", "k1", 1, genesisHash, entries, entries[len(entries)-1].Hash, batch.BatchGenesis("agent-01"))
	canonicalBytes1, _ := sb1.Header.CanonicalBytes()
	sb1.Signature = ed25519.Sign(priv, canonicalBytes1)

	// Verify first batch
	r1 := v.VerifyBatch(sb1)
	if !r1.Valid {
		t.Fatalf("first batch should be valid: %v", r1.Failures)
	}

	// Second batch with batch_id gap (jump from 1 to 3)
	// The first entry of second batch (seq 4) has PrevHash = prevHash (hash of entry 3)
	entries = nil
	for i := uint64(4); i <= 6; i++ {
		e := chain.Entry{
			AgentID:     "agent-01",
			Seq:         i,
			TimestampNs: 1700000000000000000 + int64(i)*1000000,
			Source:      "/var/log/test.log",
			Raw:         []byte("msg"),
			PrevHash:    prevHash,
		}
		linked, _ := chain.Link(prevHash, e)
		entries = append(entries, linked)
		prevHash = linked.Hash
	}

	hash1, _ := sb1.Header.Hash()

	// Second batch: FirstPrevHash should match first entry's PrevHash (hash of entry 3)
	sb2 := createTestSignedBatchWithEntries("agent-01", "k1", 3, entries[0].PrevHash, entries, entries[len(entries)-1].Hash, hash1)
	canonicalBytes2, _ := sb2.Header.CanonicalBytes()
	sb2.Signature = ed25519.Sign(priv, canonicalBytes2)

	r2 := v.VerifyBatch(sb2)

	if r2.Valid {
		t.Fatal("expected invalid due to batch gap")
	}
	if len(r2.Failures) != 1 || r2.Failures[0].Kind != BatchGap {
		t.Fatalf("expected BatchGap, got %v", r2.Failures)
	}
}

// Helper functions
func createTestSignedBatch(agentID, keyID string, batchID uint64, pub ed25519.PublicKey) *batch.SignedBatch {
	_ = batch.BatchGenesis(agentID)
	h := batch.Header{
		Kind:          batch.KindData,
		AgentID:       agentID,
		KeyID:         keyID,
		BatchID:       batchID,
		FirstSeq:      1,
		LastSeq:       3,
		Count:         3,
		FirstPrevHash: chain.Hash{},
		LastHash:      chain.Hash{0xAA},
		PrevBatchHash: batch.BatchGenesis(agentID),
		CreatedNs:     1700000000000000000,
	}
	return &batch.SignedBatch{
		Header:    h,
		Signature: nil,
		Entries:   nil,
	}
}

func createTestSignedBatchWithEntries(agentID string, keyID string, batchID uint64, firstPrevHash chain.Hash, entries []chain.Entry, lastHash chain.Hash, prevBatchHash chain.Hash) *batch.SignedBatch {
	h := batch.Header{
		Kind:          batch.KindData,
		AgentID:       agentID,
		KeyID:         "k1",
		BatchID:       batchID,
		FirstSeq:      entries[0].Seq,
		LastSeq:       entries[len(entries)-1].Seq,
		Count:         uint64(len(entries)),
		FirstPrevHash: firstPrevHash,
		LastHash:      lastHash,
		PrevBatchHash: prevBatchHash,
		CreatedNs:     1700000000000000000,
	}
	return &batch.SignedBatch{
		Header:    h,
		Signature: nil,
		Entries:   entries,
	}
}
