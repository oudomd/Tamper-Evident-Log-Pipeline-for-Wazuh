package receiver

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batch"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/ingest"
)

func testPayload(t *testing.T) ([]byte, *batch.SignedBatch) {
	t.Helper()
	_, private, _ := ed25519.GenerateKey(nil)
	agentID := "agent-01"
	genesis := chain.Genesis(agentID)
	entry, err := chain.Link(genesis, chain.Entry{AgentID: agentID, Seq: 1, TimestampNs: 100, Source: "test", Raw: []byte("message")})
	if err != nil {
		t.Fatal(err)
	}
	sb, err := batch.NewDataBatch(agentID, "k1", 1, []chain.Entry{entry}, batch.BatchGenesis(agentID))
	if err != nil {
		t.Fatal(err)
	}
	sb.Signature, err = sb.Header.Sign(private)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := sb.MarshalWire()
	if err != nil {
		t.Fatal(err)
	}
	return payload, sb
}

func archiveLines(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(data), "\n")
}

func TestHTTPIngestIdempotencyConflictAndAuthentication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "batches.jsonl")
	archive, err := OpenArchive(path)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewServer(archive, "secret", 1<<20))
	defer server.Close()
	client := ingest.NewClient(server.URL, "secret")
	payload, sb := testPayload(t)

	ack, err := client.Send(context.Background(), payload)
	if err != nil {
		t.Fatal(err)
	}
	expectedHash, _ := sb.Header.Hash()
	if ack.BatchID != 1 || ack.BatchHash != hex.EncodeToString(expectedHash[:]) {
		t.Fatalf("unexpected ack: %#v", ack)
	}
	if _, err := client.Send(context.Background(), payload); err != nil {
		t.Fatalf("identical replay failed: %v", err)
	}
	if lines := archiveLines(t, path); lines != 1 {
		t.Fatalf("duplicate was appended: %d lines", lines)
	}

	sb.Header.CreatedNs++
	conflicting, err := sb.MarshalWire()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Send(context.Background(), conflicting); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("expected 409 conflict, got %v", err)
	}
	unauthorized := ingest.NewClient(server.URL, "wrong")
	if _, err := unauthorized.Send(context.Background(), payload); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401, got %v", err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}

	archive, err = OpenArchive(path)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	if _, err := archive.Append(payload); err != nil {
		t.Fatalf("replay after archive restart failed: %v", err)
	}
	if lines := archiveLines(t, path); lines != 1 {
		t.Fatalf("restart replay was appended: %d lines", lines)
	}
}
