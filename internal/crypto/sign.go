package crypto

import (
	"crypto/ed25519"
	"fmt"

	"github.com/sherlocked/tamper-evident-log-pipeline/pkg/apitypes"
)

// SignBatch computes an Ed25519 signature over the batch's root hash and
// stores it in batch.Signature.
func SignBatch(batch *apitypes.Batch, priv ed25519.PrivateKey) error {
	root := chainRoot(batch.Entries)
	if root == nil {
		return fmt.Errorf("cannot sign batch with no entries")
	}

	signature := ed25519.Sign(priv, root)
	batch.Signature = signature
	return nil
}

// VerifyBatchSignature verifies the Ed25519 signature over the batch's root
// hash using the provided public key. Returns true if valid.
func VerifyBatchSignature(batch *apitypes.Batch, pub ed25519.PublicKey) bool {
	root := chainRoot(batch.Entries)
	if root == nil {
		return false
	}
	return ed25519.Verify(pub, root, batch.Signature)
}

// chainRoot computes the hash of the last entry in the batch.
func chainRoot(entries []apitypes.LogEntry) []byte {
	if len(entries) == 0 {
		return nil
	}
	return entries[len(entries)-1].Hash
}
