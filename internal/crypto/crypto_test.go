package crypto

import (
	"crypto/ed25519"
	"testing"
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
