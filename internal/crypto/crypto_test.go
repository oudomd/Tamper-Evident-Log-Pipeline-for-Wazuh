package crypto

import (
	"crypto/ed25519"
	"testing"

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

	batch := &apitypes.Batch{
		BatchID: "batch-1",
		Entries: []apitypes.LogEntry{
			{Sequence: 1, Timestamp: "2026-11-29T00:00:00Z", Source: "/var/log/auth.log", Message: "msg1", BatchID: "batch-1"},
		},
	}

	// Compute hash for the single entry.
	entry, err := chain.NewEntry(make([]byte, 32), apitypes.LogEntry{
		Sequence:  1,
		Timestamp: "2026-11-29T00:00:00Z",
		Source:    "/var/log/auth.log",
		Message:   "msg1",
		BatchID:   "batch-1",
	})
	if err != nil {
		t.Fatalf("chain.NewEntry failed: %v", err)
	}
	batch.Entries[0] = entry

	if err := SignBatch(batch, priv); err != nil {
		t.Fatalf("SignBatch failed: %v", err)
	}

	if !VerifyBatchSignature(batch, pub) {
		t.Fatal("VerifyBatchSignature should return true for valid signature")
	}

	// Tamper with the entry -- chain verification should catch it.
	// Batch signature still covers the original root hash (hash wasn't recomputed).
	tampered := batch.Entries[0]
	tampered.Message = "TAMPERED"
	_, idx, reason := chain.VerifyChain([]apitypes.LogEntry{tampered})
	if idx == -1 {
		t.Fatal("expected VerifyChain to detect tampered entry")
	}
	if reason == "" {
		t.Fatal("expected non-empty reason from VerifyChain")
	}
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
