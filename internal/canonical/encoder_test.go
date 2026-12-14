package canonical

import "io"

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// TestEncoderBasics tests the basic encoder primitives.
func TestEncoderBasics(t *testing.T) {
	e := NewEncoder()
	e.U8(0x42).U64(0x0102030405060708).I64(-1)
	var h [32]byte
	h[0] = 0xAA
	e.Fixed32(h)
	_ = e.Bytes([]byte("hello"))
	_ = e.String("world")

	sum := e.Sum()
	if len(sum) == 0 {
		t.Fatal("empty output")
	}

	// Decode back
	d := NewDecoder(sum)
	v8, _ := d.ReadU8()
	if v8 != 0x42 {
		t.Errorf("U8: got %x, want 42", v8)
	}
	v64, _ := d.ReadU64()
	if v64 != 0x0102030405060708 {
		t.Errorf("U64: got %x, want 0102030405060708", v64)
	}
	i64, _ := d.ReadI64()
	if i64 != -1 {
		t.Errorf("I64: got %d, want -1", i64)
	}
	fixed, _ := d.ReadFixed32()
	if fixed[0] != 0xAA {
		t.Errorf("Fixed32: got %x, want AA", fixed[0])
	}
	bytes, _ := d.ReadBytes()
	if string(bytes) != "hello" {
		t.Errorf("Bytes: got %q, want hello", string(bytes))
	}
	str, _ := d.ReadString()
	if str != "world" {
		t.Errorf("String: got %q, want world", str)
	}
}

func TestSumIsIndependentAfterEncoderReuse(t *testing.T) {
	e := NewEncoder()
	e.U8(1)
	first := e.Sum()
	e.U8(2)
	second := e.Sum()
	if first[0] != 1 || second[0] != 2 {
		t.Fatalf("Sum aliases reused buffer: first=%v second=%v", first, second)
	}
}

// TestEncoderErrors tests error conditions.
func TestEncoderErrors(t *testing.T) {
	// Exercise the overflow check without allocating 4 GiB.
	if err := CheckLength(int(uint64(MaxLen) + 1)); err == nil {
		t.Fatal("expected error for oversized length")
	}
	if err := CheckLength(-1); err == nil {
		t.Fatal("expected error for negative length")
	}

	// Decoder truncated
	d := NewDecoder([]byte{0x01})
	_, err := d.ReadU64()
	if err != io.ErrUnexpectedEOF {
		t.Fatal("expected ErrUnexpectedEOF for truncated U64")
	}

	// Fixed32 truncated
	d = NewDecoder(make([]byte, 16))
	_, err = d.ReadFixed32()
	if err != io.ErrUnexpectedEOF {
		t.Fatal("expected ErrUnexpectedEOF for truncated Fixed32")
	}

	// Prefix mismatch
	d = NewDecoder([]byte("wrong"))
	err = d.ExpectPrefix("tamperlog/entry/v1\x00")
	if err == nil {
		t.Fatal("expected error for prefix mismatch")
	}
}

// TestKnownAnswerGenesis reproduces h_0 from design.md §5.1.
//
// Inputs: agent_id = "agent-01"
//
// Expected: h_0 = c07b58d89fa14508feba15608bcf3b3984a7a0dd77bb16e8061bdb86cadc9805
func TestKnownAnswerGenesis(t *testing.T) {
	agentID := "agent-01"

	// h_0 = SHA256("tamperlog/genesis/v1\x00" || string(agent_id))
	e := NewEncoder()
	e.Prefix("tamperlog/genesis/v1\x00")
	_ = e.String(agentID)
	genesisBytes := e.Sum()

	h0 := sha256.Sum256(genesisBytes)
	expected, _ := hex.DecodeString("c07b58d89fa14508feba15608bcf3b3984a7a0dd77bb16e8061bdb86cadc9805")

	if !bytesEqual(h0[:], expected) {
		t.Errorf("h_0 mismatch:\n  got: %x\n  exp: %x", h0[:], expected)
	}
}

// TestKnownAnswerEntry reproduces h_1 from design.md §5.1.
//
// Inputs:
//
//	agent_id = "agent-01"
//	seq = 1
//	timestamp_ns = 1700000000000000000
//	source = "/var/log/auth.log"
//	raw = "Dec  8 10:00:01 host sshd[1]: Accepted publickey for alice" (note two spaces after "Dec")
//
// Expected: h_1 = 197afa34663072a11ad4882df19d48cf1fe264d4e083d2e16057be7e26e7363e
func TestKnownAnswerEntry(t *testing.T) {
	agentID := "agent-01"
	seq := uint64(1)
	timestampNs := int64(1700000000000000000)
	source := "/var/log/auth.log"
	raw := []byte("Dec  8 10:00:01 host sshd[1]: Accepted publickey for alice") // two spaces after Dec

	// h_0 from TestKnownAnswerGenesis
	e := NewEncoder()
	e.Prefix("tamperlog/genesis/v1\x00")
	_ = e.String(agentID)
	h0 := sha256.Sum256(e.Sum())

	// h_1 = SHA256("tamperlog/entry/v1\x00" || fixed32(h_0) || u64(seq) || i64(timestamp_ns) || string(agent_id) || string(source) || bytes(raw))
	e = NewEncoder()
	e.Prefix("tamperlog/entry/v1\x00")
	e.Fixed32(h0)
	e.U64(seq)
	e.I64(timestampNs)
	_ = e.String(agentID)
	_ = e.String(source)
	_ = e.Bytes(raw)
	entryBytes := e.Sum()

	h1 := sha256.Sum256(entryBytes)
	expected, _ := hex.DecodeString("197afa34663072a11ad4882df19d48cf1fe264d4e083d2e16057be7e26e7363e")

	if !bytesEqual(h1[:], expected) {
		t.Errorf("h_1 mismatch:\n  got: %x\n  exp: %x", h1[:], expected)
	}
}

// TestKnownAnswerBatchGenesis reproduces batch-chain genesis from design.md §5.1.
//
// Expected: batch-chain genesis = 00d4283cb8036d1f6935900c81b137fd5a1dfd336b76bca375f4ccea7fe45a10
func TestKnownAnswerBatchGenesis(t *testing.T) {
	agentID := "agent-01"

	// batch-chain genesis = SHA256("tamperlog/batchgenesis/v1\x00" || string(agent_id))
	e := NewEncoder()
	e.Prefix("tamperlog/batchgenesis/v1\x00")
	_ = e.String(agentID)
	genesisBytes := e.Sum()

	h := sha256.Sum256(genesisBytes)
	expected, _ := hex.DecodeString("00d4283cb8036d1f6935900c81b137fd5a1dfd336b76bca375f4ccea7fe45a10")

	if !bytesEqual(h[:], expected) {
		t.Errorf("batch genesis mismatch:\n  got: %x\n  exp: %x", h[:], expected)
	}
}

// TestDecoderExpectPrefix tests the domain prefix validation.
func TestDecoderExpectPrefix(t *testing.T) {
	d := NewDecoder([]byte("tamperlog/entry/v1\x00data"))
	err := d.ExpectPrefix("tamperlog/entry/v1\x00")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// After prefix, should be at "data"
	remaining := d.Remaining()
	if remaining != 4 {
		t.Errorf("expected 4 bytes remaining, got %d", remaining)
	}

	// Wrong prefix
	d = NewDecoder([]byte("tamperlog/wrong/v1\x00data"))
	err = d.ExpectPrefix("tamperlog/entry/v1\x00")
	if err == nil {
		t.Fatal("expected error for wrong prefix")
	}
}

// TestInjectivity tests that distinct field tuples produce distinct encodings.
func TestInjectivity(t *testing.T) {
	seen := make(map[string]struct{})
	for i := 0; i < 1000; i++ {
		e := NewEncoder()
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

// bytesEqual compares two byte slices in constant time-ish.
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
