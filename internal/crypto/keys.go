// Package crypto provides Ed25519 key generation, PEM loading, and batch
// signing/verification for the tamper-evident log pipeline.
package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
)

// PrivateKeyPEMType is the PEM block type for Ed25519 private keys.
const PrivateKeyPEMType = "ED25519 PRIVATE KEY"

// PublicKeyPEMType is the PEM block type for Ed25519 public keys.
const PublicKeyPEMType = "PUBLIC KEY"

// GenerateKey creates a new Ed25519 key pair and returns raw private and
// public keys in the formats used by crypto/ed25519.
func GenerateKey() (priv []byte, pub []byte, err error) {
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("ed25519 key generation: %w", err)
	}
	return privKey, pubKey, nil
}

// SavePrivateKeyPEM writes an Ed25519 private key to path in PEM format
// with mode 0600.
func SavePrivateKeyPEM(path string, priv ed25519.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal PKCS8 private key: %w", err)
	}

	block := &pem.Block{
		Type:  PrivateKeyPEMType,
		Bytes: der,
	}

	return writePEMFile(path, block, 0600)
}

// LoadPrivateKeyPEM reads an Ed25519 private key from a PEM file.
func LoadPrivateKeyPEM(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file %s: %w", path, err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	if block.Type != PrivateKeyPEMType {
		return nil, fmt.Errorf("unexpected PEM type %q, expected %q", block.Type, PrivateKeyPEMType)
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS8 private key: %w", err)
	}

	edKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("parsed key is not Ed25519 private key")
	}
	return edKey, nil
}

// SavePublicKeyPEM writes an Ed25519 public key to path in PEM format
// with mode 0644.
func SavePublicKeyPEM(path string, pub ed25519.PublicKey) error {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("marshal PKIX public key: %w", err)
	}

	block := &pem.Block{
		Type:  PublicKeyPEMType,
		Bytes: der,
	}

	return writePEMFile(path, block, 0644)
}

// LoadPublicKeyPEM reads an Ed25519 public key from a PEM file.
func LoadPublicKeyPEM(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file %s: %w", path, err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	if block.Type != PublicKeyPEMType {
		return nil, fmt.Errorf("unexpected PEM type %q, expected %q", block.Type, PublicKeyPEMType)
	}

	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX public key: %w", err)
	}

	edKey, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("parsed key is not Ed25519 public key")
	}
	return edKey, nil
}

// writePEMFile writes a PEM block to path with the given file mode.
func writePEMFile(path string, block *pem.Block, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	if err := pem.Encode(f, block); err != nil {
		return fmt.Errorf("encode PEM: %w", err)
	}
	return nil
}
