package batch

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/canonical"
)

func mustDecodeHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

func TestBatchGenesisKnownAnswer(t *testing.T) {
	agentID := "agent-01"

	e := canonical.NewEncoder()
	e.Prefix("tamperlog/batchgenesis/v1\x00")
	_ = e.String(agentID)
	hash := sha256.Sum256(e.Sum())

	expected := mustDecodeHex("00d4283cb8036d1f6935900c81b137fd5a1dfd336b76bca375f4ccea7fe45a10")
	if !constantTimeEqual(hash[:], expected) {
		t.Errorf("batch genesis mismatch: got %x, want %x", hash[:], expected)
	}
}
