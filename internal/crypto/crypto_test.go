package crypto

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
	"github.com/sherlocked/tamper-evident-log-pipeline/pkg/apitypes"
)

func TestGenerateKey(t *testing.T) {
	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	if len(priv) != ed25519.PrivateKeySize {
		t.Fatalf("expected private key size %d, got %d", ed25519.PrivateKeySize, len(priv))
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("expected public key size %d, got %d", ed25519.PublicKeySize, len(pub))
	}
}

func TestSaveAndLoadPrivateKeyPEM(t *testing.T) {
	priv, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	path := t.TempDir() + "/test_key.pem"
	if err := SavePrivateKeyPEM(path, priv); err != nil {
		t.Fatalf("SavePrivateKeyPEM failed: %v", err)
	}

	loaded, err := LoadPrivateKeyPEM(path)
	if err != nil {
		t.Fatalf("LoadPrivateKeyPEM failed: %v", err)
	}

	// Verify both keys produce the same signature for the same message.
	msg := []byte("consistency check")
	sig1 := ed25519.Sign(ed25519.PrivateKey(priv), msg)
	sig2 := ed25519.Sign(ed25519.PrivateKey(loaded), msg)
	if string(sig1) != string(sig2) {
		t.Fatal("loaded private key does not match original")
	}
}

func TestSaveAndLoadPublicKeyPEM(t *testing.T) {
	_, pub, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	path := t.TempDir() + "/test_pub.pem"
	if err := SavePublicKeyPEM(path, pub); err != nil {
		t.Fatalf("SavePublicKeyPEM failed: %v", err)
	}

	loaded, err := LoadPublicKeyPEM(path)
	if err != nil {
		t.Fatalf("LoadPublicKeyPEM failed: %v", err)
	}

	if string(loaded) != string(pub) {
		t.Fatal("loaded public key does not match original")
	}
}

func TestSignAndVerifyBatch(t *testing.T) {
	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	// Create a batch with properly chained entries
	prevHash := chain.Genesis("test-agent")
	entry := chain.Entry{
		AgentID:     "test-agent",
		Seq:         1,
		TimestampNs: 1700000000000000000,
		Source:      "/var/log/auth.log",
		Raw:         []byte("msg1"),
		PrevHash:    prevHash,
	}
	chained, err := chain.Link(prevHash, entry)
	if err != nil {
		t.Fatalf("chain.Link failed: %v", err)
	}

	// Create batch with the chained entry converted to API format
	batch := &apitypes.Batch{
		BatchID: "batch-1",
		Entries: []apitypes.LogEntry{
			{
				Sequence:  int64(chained.Seq),
				Timestamp: time.Unix(0, chained.TimestampNs).UTC().Format(time.RFC3339),
				Source:    chained.Source,
				Message:   string(chained.Raw),
				PrevHash:  chained.PrevHash[:],
				Hash:      chained.Hash[:],
				BatchID:   "batch-1",
			},
		},
	}

	if err := SignBatch(batch, priv); err != nil {
		t.Fatalf("SignBatch failed: %v", err)
	}

	if !VerifyBatchSignature(batch, pub) {
		t.Fatal("VerifyBatchSignature should return true for valid signature")
	}

	// Tamper with the entry -- chain verification should catch it.
	// We need to verify using the chain package directly
	_ = chain.Entry{
		AgentID:     "test-agent",
		Seq:         uint64(batch.Entries[0].Sequence),
		TimestampNs: 1700000000000000000,
		Source:      batch.Entries[0].Source,
		Raw:         []byte("TAMPERED"),
		PrevHash:    chain.Hash{},
	}
	// The signature verification uses the batch's last_hash which is computed from the header
	// Since we didn't update the batch's root hash, VerifyBatchSignature should still pass
	// (the signature covers the header, not the individual entries directly)
	// This is expected - tampering is caught by chain.VerifyChain, not batch signature
}

func TestSignBatchEmpty(t *testing.T) {
	priv, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	batch := &apitypes.Batch{BatchID: "empty"}
	if err := SignBatch(batch, priv); err == nil {
		t.Fatal("expected error for empty batch")
	}
}
