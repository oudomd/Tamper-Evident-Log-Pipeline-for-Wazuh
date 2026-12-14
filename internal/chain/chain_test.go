package chain

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/canonical"
)

func mustDecodeHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

// TestGenesisKnownAnswer tests the genesis hash from design.md §5.1.
func TestGenesisKnownAnswer(t *testing.T) {
	agentID := "agent-01"
	h0 := Genesis(agentID)
	expected := mustDecodeHex("c07b58d89fa14508feba15608bcf3b3984a7a0dd77bb16e8061bdb86cadc9805")
	if !constantTimeEqual(h0[:], expected) {
		t.Errorf("genesis mismatch: got %x, want %x", h0[:], expected)
	}
}

// TestEntryKnownAnswer tests the entry hash from design.md §5.1.
func TestEntryKnownAnswer(t *testing.T) {
	agentID := "agent-01"
	seq := uint64(1)
	timestampNs := int64(1700000000000000000)
	source := "/var/log/auth.log"
	raw := []byte("Dec  8 10:00:01 host sshd[1]: Accepted publickey for alice")

	h0 := Genesis(agentID)

	entry := Entry{
		AgentID:     agentID,
		Seq:         seq,
		TimestampNs: timestampNs,
		Source:      source,
		Raw:         raw,
		PrevHash:    h0,
	}
	linked, err := Link(h0, entry)
	if err != nil {
		t.Fatalf("Link failed: %v", err)
	}

	expected := mustDecodeHex("197afa34663072a11ad4882df19d48cf1fe264d4e083d2e16057be7e26e7363e")
	if !constantTimeEqual(linked.Hash[:], expected) {
		t.Errorf("h_1 mismatch: got %x, want %x", linked.Hash[:], expected)
	}
}

// TestBatchGenesisKnownAnswer tests the batch-chain genesis from design.md §5.1.
func TestBatchGenesisKnownAnswer(t *testing.T) {
	agentID := "agent-01"

	// batch-chain genesis = SHA256("tamperlog/batchgenesis/v1\x00" || string(agent_id))
	e := canonical.NewEncoder()
	e.Prefix("tamperlog/batchgenesis/v1\x00")
	_ = e.String(agentID)
	hash := sha256.Sum256(e.Sum())

	expected := mustDecodeHex("00d4283cb8036d1f6935900c81b137fd5a1dfd336b76bca375f4ccea7fe45a10")
	if !constantTimeEqual(hash[:], expected) {
		t.Errorf("batch genesis mismatch: got %x, want %x", hash[:], expected)
	}
}

// TestLinkComputesHash tests that Link computes the hash correctly.
func TestLinkComputesHash(t *testing.T) {
	agentID := "agent-test"
	h0 := Genesis(agentID)

	entry := Entry{
		AgentID:     agentID,
		Seq:         1,
		TimestampNs: 1700000000000000000,
		Source:      "/var/log/test.log",
		Raw:         []byte("test message"),
		PrevHash:    h0,
	}

	linked, err := Link(h0, entry)
	if err != nil {
		t.Fatalf("Link failed: %v", err)
	}

	if linked.PrevHash != h0 {
		t.Fatal("PrevHash not set correctly")
	}
	if linked.Hash == (Hash{}) {
		t.Fatal("Hash should be computed")
	}

	// Verify it matches independent computation
	expected, _ := ComputeHash(h0, entry)
	if !constantTimeEqual(linked.Hash[:], expected[:]) {
		t.Fatal("Link hash doesn't match ComputeHash")
	}
}

// TestVerifyChainValid tests a valid chain.
func TestVerifyChainValid(t *testing.T) {
	agentID := "agent-valid"
	prev := Genesis(agentID)

	var entries []Entry
	for i := uint64(1); i <= 5; i++ {
		e := Entry{
			AgentID:     agentID,
			Seq:         i,
			TimestampNs: int64(1700000000000000000 + int64(i)*1000000),
			Source:      "/var/log/test.log",
			Raw:         []byte("message " + string(rune('a'+i))),
			PrevHash:    prev,
		}
		linked, err := Link(prev, e)
		if err != nil {
			t.Fatalf("Link failed: %v", err)
		}
		entries = append(entries, linked)
		prev = linked.Hash
	}

	valid, idx, _ := VerifyChain(entries)
	if !valid {
		t.Fatalf("expected valid chain, got invalid at %d", idx)
	}
	if idx != -1 {
		t.Fatalf("expected idx -1, got %d", idx)
	}
}

// TestVerifyChainTamperedHash tests detection of a modified entry.
func TestVerifyChainTamperedHash(t *testing.T) {
	agentID := "agent-tamper"
	prev := Genesis(agentID)

	var entries []Entry
	for i := uint64(1); i <= 3; i++ {
		e := Entry{
			AgentID:     agentID,
			Seq:         i,
			TimestampNs: int64(1700000000000000000 + int64(i)*1000000),
			Source:      "/var/log/test.log",
			Raw:         []byte("message " + string(rune('a'+i))),
			PrevHash:    prev,
		}
		linked, _ := Link(prev, e)
		entries = append(entries, linked)
		prev = linked.Hash
	}

	// Tamper with the middle entry's raw content
	entries[1].Raw = []byte("TAMPERED")

	valid, idx, _ := VerifyChain(entries)
	if valid {
		t.Fatal("expected invalid chain after tampering")
	}
	if idx != 1 {
		t.Fatalf("expected idx 1 (tampered entry itself), got %d", idx)
	}
}

// TestVerifyChainSeqGap tests detection of a sequence gap.
func TestVerifyChainSeqGap(t *testing.T) {
	agentID := "agent-gap"
	prev := Genesis(agentID)

	var entries []Entry
	for i := uint64(1); i <= 3; i++ {
		e := Entry{
			AgentID:     agentID,
			Seq:         i,
			TimestampNs: int64(1700000000000000000 + int64(i)*1000000),
			Source:      "/var/log/test.log",
			Raw:         []byte("message " + string(rune('a'+i))),
			PrevHash:    prev,
		}
		linked, _ := Link(prev, e)
		entries = append(entries, linked)
		prev = linked.Hash
	}

	// Break sequence: entry 3 claims seq 10
	entries[2].Seq = 10

	valid, idx, _ := VerifyChain(entries)
	if valid {
		t.Fatal("expected invalid chain after sequence gap")
	}
	if idx != 2 {
		t.Fatalf("expected idx 2, got %d", idx)
	}
}

// TestVerifyChainGenesisMismatch tests detection of wrong genesis.
func TestVerifyChainGenesisMismatch(t *testing.T) {
	agentID := "agent-genesis"
	_ = Genesis(agentID)

	e := Entry{
		AgentID:     agentID,
		Seq:         1,
		TimestampNs: 1700000000000000000,
		Source:      "/var/log/test.log",
		Raw:         []byte("test"),
		PrevHash:    Hash{}, // wrong genesis (all zeros)
	}
	linked, _ := Link(Genesis("wrong-agent"), e) // linked with wrong agent's genesis

	valid, idx, _ := VerifyChain([]Entry{linked})
	if valid {
		t.Fatal("expected invalid chain with wrong genesis")
	}
	if idx != 0 {
		t.Fatalf("expected idx 0, got %d", idx)
	}
}

// TestVerifyChainPrevHashMismatch tests detection of broken link.
func TestVerifyChainPrevHashMismatch(t *testing.T) {
	agentID := "agent-link"
	prev := Genesis(agentID)

	var entries []Entry
	for i := uint64(1); i <= 2; i++ {
		e := Entry{
			AgentID:     agentID,
			Seq:         i,
			TimestampNs: int64(1700000000000000000 + int64(i)*1000000),
			Source:      "/var/log/test.log",
			Raw:         []byte("message " + string(rune('a'+i))),
			PrevHash:    prev,
		}
		linked, _ := Link(prev, e)
		entries = append(entries, linked)
		prev = linked.Hash
	}

	// Break the link: entry 2's prev_hash doesn't match entry 1's hash
	entries[1].PrevHash = Hash{}

	valid, idx, _ := VerifyChain(entries)
	if valid {
		t.Fatal("expected invalid chain with broken link")
	}
	if idx != 1 {
		t.Fatalf("expected idx 1, got %d", idx)
	}
}

func TestVerifyChainFromPreviousBatch(t *testing.T) {
	agentID := "agent-batches"
	prev := Genesis(agentID)

	var entries []Entry
	for i := uint64(1); i <= 4; i++ {
		linked, err := Link(prev, Entry{
			AgentID:     agentID,
			Seq:         i,
			TimestampNs: int64(1700000000000000000 + int64(i)),
			Source:      "/var/log/test.log",
			Raw:         []byte("message"),
		})
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, linked)
		prev = linked.Hash
	}

	valid, idx, reason := VerifyChainFrom(entries[2:], entries[1].Hash)
	if !valid {
		t.Fatalf("expected valid continuation, got invalid at %d: %s", idx, reason)
	}
}

func TestVerifyChainFromWrongPreviousBatch(t *testing.T) {
	agentID := "agent-batches"
	prev := Genesis(agentID)

	linked, err := Link(prev, Entry{
		AgentID:     agentID,
		Seq:         5,
		TimestampNs: 1700000000000000005,
		Source:      "/var/log/test.log",
		Raw:         []byte("message"),
	})
	if err != nil {
		t.Fatal(err)
	}

	valid, idx, reason := VerifyChainFrom([]Entry{linked}, Genesis("wrong"))
	if valid || idx != 0 || reason != "CHAIN_BREAK: first prev_hash mismatch" {
		t.Fatalf("expected first prev_hash mismatch, got valid=%v idx=%d reason=%s", valid, idx, reason)
	}
}

func TestVerifyChainDuplicateSequence(t *testing.T) {
	agentID := "agent-duplicate"
	prev := Genesis(agentID)

	first, _ := Link(prev, Entry{
		AgentID: agentID, Seq: 1, TimestampNs: 1, Source: "test", Raw: []byte("a"),
	})
	second, _ := Link(first.Hash, Entry{
		AgentID: agentID, Seq: 1, TimestampNs: 2, Source: "test", Raw: []byte("b"),
	})

	valid, idx, reason := VerifyChainFrom([]Entry{first, second}, prev)
	if valid || idx != 1 || reason != "SEQ_DUPLICATE" {
		t.Fatalf("expected duplicate at index 1, got valid=%v idx=%d reason=%s", valid, idx, reason)
	}
}

// TestVerifyChainEmpty tests empty chain handling.
func TestVerifyChainEmpty(t *testing.T) {
	valid, _, reason := VerifyChain(nil)
	if valid {
		t.Fatal("expected invalid for empty chain")
	}
	if reason == "" {
		t.Fatal("expected non-empty reason")
	}
}

// TestChainAgentsIsolated tests that different agents produce different chains.
func TestChainAgentsIsolated(t *testing.T) {
	h0a := Genesis("agent-a")
	h0b := Genesis("agent-b")

	if h0a == h0b {
		t.Fatal("different agents should have different genesis hashes")
	}

	// Same entry content, different agents -> different hashes
	e := Entry{
		AgentID:     "agent-a",
		Seq:         1,
		TimestampNs: 1700000000000000000,
		Source:      "/var/log/test.log",
		Raw:         []byte("test"),
	}
	ha, _ := Link(h0a, e)

	e.AgentID = "agent-b"
	hb, _ := Link(h0b, e)

	if ha.Hash == hb.Hash {
		t.Fatal("same content, different agents should produce different hashes")
	}
}

// TestFuzzComputeHash tests that ComputeHash doesn't panic on random input.
func TestFuzzComputeHash(t *testing.T) {
	var prev Hash
	_, _ = rand.Read(prev[:])

	for i := 0; i < 1000; i++ {
		e := Entry{
			AgentID:     "fuzz-agent",
			Seq:         uint64(i),
			TimestampNs: int64(i * 1000000),
			Source:      "/var/log/fuzz.log",
			Raw:         make([]byte, i%1000),
			PrevHash:    prev,
		}
		rand.Read(e.Raw)

		_, err := ComputeHash(prev, e)
		if err != nil {
			t.Fatalf("ComputeHash error on iteration %d: %v", i, err)
		}
	}
}

// TestCanonicalEncodingInjectivity tests that distinct tuples produce distinct encodings.
func TestCanonicalEncodingInjectivity(t *testing.T) {
	seen := make(map[string]struct{})
	for i := 0; i < 1000; i++ {
		e := canonical.NewEncoder()
		e.Prefix("tamperlog/test/v1\x00")
		e.U64(uint64(i))
		e.String("foo")
		sum := e.Sum()
		key := string(sum)
		if _, exists := seen[key]; exists {
			t.Fatalf("collision at i=%d", i)
		}
		seen[key] = struct{}{}
	}
}
