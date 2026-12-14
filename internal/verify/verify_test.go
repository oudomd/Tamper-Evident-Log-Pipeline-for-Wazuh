package verify

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batch"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
)

const testAgent = "agent-01"

func newTestVerifier(agentID string, public ed25519.PublicKey, now func() time.Time) *Verifier {
	return NewVerifier(VerifierConfig{
		Allowlist:         []AllowlistEntry{{AgentID: agentID, KeyID: "k1", PubKey: public}},
		HeartbeatInterval: 10 * time.Second,
		TruncationFactor:  3,
		Now:               now,
	})
}

func signedData(t *testing.T, private ed25519.PrivateKey, batchID, firstSeq, count uint64, previous, previousBatch chain.Hash, timestamp int64) *batch.SignedBatch {
	t.Helper()
	entries := make([]chain.Entry, count)
	head := previous
	for i := range entries {
		linked, err := chain.Link(head, chain.Entry{
			AgentID: testAgent, Seq: firstSeq + uint64(i), TimestampNs: timestamp + int64(i),
			Source: "/var/log/auth.log", Raw: []byte("log line"),
		})
		if err != nil {
			t.Fatal(err)
		}
		entries[i] = linked
		head = linked.Hash
	}
	sb, err := batch.NewDataBatch(testAgent, "k1", batchID, entries, previousBatch)
	if err != nil {
		t.Fatal(err)
	}
	sb.Signature, err = sb.Header.Sign(private)
	if err != nil {
		t.Fatal(err)
	}
	return sb
}

func signedHeartbeat(t *testing.T, private ed25519.PrivateKey, batchID, nextSeq uint64, head, previousBatch chain.Hash) *batch.SignedBatch {
	t.Helper()
	sb, err := batch.NewHeartbeatBatch(testAgent, "k1", batchID, head, nextSeq, previousBatch)
	if err != nil {
		t.Fatal(err)
	}
	sb.Signature, err = sb.Header.Sign(private)
	if err != nil {
		t.Fatal(err)
	}
	return sb
}

func requireValid(t *testing.T, result VerifyResult) {
	t.Helper()
	if !result.Valid {
		t.Fatalf("expected valid result, got %v", result.Failures)
	}
}

func requireFailure(t *testing.T, result VerifyResult, kind FailureKind) {
	t.Helper()
	if result.Valid || len(result.Failures) == 0 || result.Failures[0].Kind != kind {
		t.Fatalf("expected %s, got valid=%v failures=%v", kind, result.Valid, result.Failures)
	}
}

func TestFailureKindConstants(t *testing.T) {
	for _, kind := range []FailureKind{HashMismatch, ChainBreak, SeqGap, SeqDuplicate, BadSignature, BatchGap, Truncation, UnknownAgent} {
		if kind == "" {
			t.Fatal("empty failure kind")
		}
	}
}

func TestVerifyErrorIs(t *testing.T) {
	if !(&VerifyError{Kind: HashMismatch}).Is(&VerifyError{Kind: HashMismatch}) {
		t.Fatal("same failure kinds should match")
	}
	if (&VerifyError{Kind: HashMismatch}).Is(&VerifyError{Kind: BatchGap}) {
		t.Fatal("different failure kinds should not match")
	}
}

func TestDefaultVerifierConfig(t *testing.T) {
	cfg := DefaultVerifierConfig()
	if cfg.HeartbeatInterval != 10*time.Second || cfg.TruncationFactor != 3 || cfg.Now == nil {
		t.Fatalf("unexpected defaults: %#v", cfg)
	}
}

func TestMultipleDataBatchesAndHeartbeat(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	verifier := newTestVerifier(testAgent, public, time.Now)

	first := signedData(t, private, 1, 1, 3, chain.Genesis(testAgent), batch.BatchGenesis(testAgent), 100)
	requireValid(t, verifier.VerifyBatch(first))
	firstHash, _ := first.Header.Hash()

	heartbeat := signedHeartbeat(t, private, 2, 4, first.Header.LastHash, firstHash)
	requireValid(t, verifier.VerifyBatch(heartbeat))
	heartbeatHash, _ := heartbeat.Header.Hash()

	second := signedData(t, private, 3, 4, 2, first.Header.LastHash, heartbeatHash, 200)
	requireValid(t, verifier.VerifyBatch(second))

	mark, ok := verifier.HighWater(testAgent)
	if !ok || mark.BatchID != 3 || mark.LastSeq != 5 || mark.LastHash != second.Header.LastHash {
		t.Fatalf("unexpected high-water mark: %#v", mark)
	}
}

func TestBatchGap(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	verifier := newTestVerifier(testAgent, public, time.Now)
	first := signedData(t, private, 1, 1, 1, chain.Genesis(testAgent), batch.BatchGenesis(testAgent), 100)
	requireValid(t, verifier.VerifyBatch(first))
	firstHash, _ := first.Header.Hash()

	third := signedData(t, private, 3, 2, 1, first.Header.LastHash, firstHash, 200)
	requireFailure(t, verifier.VerifyBatch(third), BatchGap)
}

func TestCrossBatchChainBreak(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	verifier := newTestVerifier(testAgent, public, time.Now)
	first := signedData(t, private, 1, 1, 1, chain.Genesis(testAgent), batch.BatchGenesis(testAgent), 100)
	requireValid(t, verifier.VerifyBatch(first))
	firstHash, _ := first.Header.Hash()

	second := signedData(t, private, 2, 2, 1, chain.Genesis("wrong"), firstHash, 200)
	requireFailure(t, verifier.VerifyBatch(second), ChainBreak)
}

func TestDuplicateSequenceAcrossBatches(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	verifier := newTestVerifier(testAgent, public, time.Now)
	first := signedData(t, private, 1, 1, 2, chain.Genesis(testAgent), batch.BatchGenesis(testAgent), 100)
	requireValid(t, verifier.VerifyBatch(first))
	firstHash, _ := first.Header.Hash()

	duplicate := signedData(t, private, 2, 2, 1, first.Header.LastHash, firstHash, 200)
	requireFailure(t, verifier.VerifyBatch(duplicate), SeqDuplicate)
}

func TestEntryTampering(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	verifier := newTestVerifier(testAgent, public, time.Now)
	sb := signedData(t, private, 1, 1, 2, chain.Genesis(testAgent), batch.BatchGenesis(testAgent), 100)
	sb.Entries[0].Raw = []byte("tampered")
	requireFailure(t, verifier.VerifyBatch(sb), HashMismatch)
}

func TestTamperingAfterSuccessfulVerification(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	verifier := newTestVerifier(testAgent, public, time.Now)
	sb := signedData(t, private, 1, 1, 2, chain.Genesis(testAgent), batch.BatchGenesis(testAgent), 100)
	requireValid(t, verifier.VerifyBatch(sb))

	sb.Entries[1].Raw = []byte("changed in storage")
	requireFailure(t, verifier.VerifyBatch(sb), HashMismatch)
}

func TestBadSignature(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	verifier := newTestVerifier(testAgent, public, time.Now)
	sb := signedData(t, private, 1, 1, 1, chain.Genesis(testAgent), batch.BatchGenesis(testAgent), 100)
	sb.Signature[0] ^= 0xff
	requireFailure(t, verifier.VerifyBatch(sb), BadSignature)
}

func TestUnknownAgent(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	verifier := newTestVerifier("another-agent", public, time.Now)
	sb := signedData(t, private, 1, 1, 1, chain.Genesis(testAgent), batch.BatchGenesis(testAgent), 100)
	requireFailure(t, verifier.VerifyBatch(sb), UnknownAgent)
}

func TestKeyValidityUsesSignedBatchTime(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	signedTime := time.Unix(0, 1000)
	verifier := NewVerifier(VerifierConfig{
		Allowlist: []AllowlistEntry{{
			AgentID: testAgent, KeyID: "k1", PubKey: public,
			ValidFrom: signedTime.Add(-time.Second), ValidTo: signedTime.Add(time.Second),
		}},
		Now: func() time.Time { return signedTime.Add(24 * time.Hour) },
	})
	sb := signedData(t, private, 1, 1, 1, chain.Genesis(testAgent), batch.BatchGenesis(testAgent), signedTime.UnixNano())
	requireValid(t, verifier.VerifyBatch(sb))
}

func TestTruncationDetection(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	now := time.Unix(0, 1000)
	verifier := newTestVerifier(testAgent, public, func() time.Time { return now })
	sb := signedData(t, private, 1, 1, 1, chain.Genesis(testAgent), batch.BatchGenesis(testAgent), 1000)
	requireValid(t, verifier.VerifyBatch(sb))

	now = now.Add(31 * time.Second)
	failure := verifier.CheckTruncation(testAgent)
	if failure == nil || failure.Kind != Truncation {
		t.Fatalf("expected truncation failure, got %v", failure)
	}
}
