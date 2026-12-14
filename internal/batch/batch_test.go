package batch

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/canonical"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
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

func makeSignedBatch(t *testing.T) (*SignedBatch, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	agentID := "agent-01"
	prev := chain.Genesis(agentID)
	entries := make([]chain.Entry, 2)
	for i := range entries {
		linked, err := chain.Link(prev, chain.Entry{
			AgentID:     agentID,
			Seq:         uint64(i + 1),
			TimestampNs: int64(1700000000000000000 + i),
			Source:      "/var/log/auth.log",
			Raw:         []byte("line"),
		})
		if err != nil {
			t.Fatal(err)
		}
		entries[i] = linked
		prev = linked.Hash
	}
	sb, err := NewDataBatch(agentID, "k1", 1, entries, BatchGenesis(agentID))
	if err != nil {
		t.Fatal(err)
	}
	sb.Signature, err = sb.Header.Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	return sb, pub
}

func TestWireRoundTrip(t *testing.T) {
	sb, pub := makeSignedBatch(t)
	if sb.Header.CreatedNs != sb.Entries[len(sb.Entries)-1].TimestampNs {
		t.Fatal("data batch creation time must be deterministic")
	}

	data, err := sb.MarshalWire()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseWire(data)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Header != sb.Header {
		t.Fatalf("header mismatch: %#v != %#v", parsed.Header, sb.Header)
	}
	if len(parsed.Entries) != len(sb.Entries) {
		t.Fatal("entry count mismatch")
	}
	for i := range parsed.Entries {
		if parsed.Entries[i].AgentID != sb.Entries[i].AgentID ||
			parsed.Entries[i].Seq != sb.Entries[i].Seq ||
			parsed.Entries[i].TimestampNs != sb.Entries[i].TimestampNs ||
			parsed.Entries[i].Source != sb.Entries[i].Source ||
			!bytes.Equal(parsed.Entries[i].Raw, sb.Entries[i].Raw) ||
			parsed.Entries[i].PrevHash != sb.Entries[i].PrevHash ||
			parsed.Entries[i].Hash != sb.Entries[i].Hash {
			t.Fatalf("entry %d mismatch", i)
		}
	}
	if err := parsed.Verify(pub); err != nil {
		t.Fatalf("signature did not survive round trip: %v", err)
	}
}

func TestParseWireRejectsUnknownField(t *testing.T) {
	sb, _ := makeSignedBatch(t)
	data, err := sb.MarshalWire()
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte(`"version":1`), []byte(`"version":1,"unexpected":true`), 1)
	if _, err := ParseWire(data); err == nil {
		t.Fatal("expected unknown field to be rejected")
	}
}

func TestParseWireRejectsUppercaseHash(t *testing.T) {
	sb, _ := makeSignedBatch(t)
	hash := hex.EncodeToString(sb.Header.LastHash[:])
	data, err := sb.MarshalWire()
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte(hash), []byte(strings.ToUpper(hash)), 1)
	if _, err := ParseWire(data); err == nil {
		t.Fatal("expected uppercase hash to be rejected")
	}
}

func TestParseWireRejectsTrailingJSON(t *testing.T) {
	sb, _ := makeSignedBatch(t)
	data, err := sb.MarshalWire()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseWire(append(data, []byte(` {}`)...)); err == nil {
		t.Fatal("expected trailing JSON to be rejected")
	}
}

func TestParseWireRejectsWrongVersion(t *testing.T) {
	sb, _ := makeSignedBatch(t)
	data, err := sb.MarshalWire()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["header"].(map[string]interface{})["version"] = 2
	data, _ = json.Marshal(doc)
	if _, err := ParseWire(data); err == nil {
		t.Fatal("expected unsupported version to be rejected")
	}
}
