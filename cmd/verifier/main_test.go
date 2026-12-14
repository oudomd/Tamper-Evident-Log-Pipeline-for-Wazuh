package main

import (
	"context"
	"crypto/ed25519"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/alert"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batch"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batchsource"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/verifierstate"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/verify"
)

func serviceBatch(t *testing.T, private ed25519.PrivateKey, id, firstSeq uint64, previous, previousBatch chain.Hash) ([]byte, *batch.SignedBatch) {
	t.Helper()
	entries := make([]chain.Entry, 2)
	head := previous
	now := time.Now().UnixNano()
	for i := range entries {
		linked, err := chain.Link(head, chain.Entry{
			AgentID: "agent-01", Seq: firstSeq + uint64(i), TimestampNs: now + int64(i),
			Source: "auth.log", Raw: []byte("original"),
		})
		if err != nil {
			t.Fatal(err)
		}
		entries[i] = linked
		head = linked.Hash
	}
	sb, err := batch.NewDataBatch("agent-01", "k1", id, entries, previousBatch)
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

func newServiceForTest(t *testing.T, archivePath, statePath, alertPath string, public ed25519.PublicKey) *verificationService {
	t.Helper()
	state, err := verifierstate.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	allowlist := []verify.AllowlistEntry{{AgentID: "agent-01", KeyID: "k1", PubKey: public}}
	verifier := verify.NewVerifier(verify.VerifierConfig{Allowlist: allowlist, HeartbeatInterval: time.Hour, TruncationFactor: 3})
	for agentID, mark := range state.Agents {
		decoded, err := mark.VerifyMark()
		if err != nil {
			t.Fatal(err)
		}
		verifier.RestoreHighWater(agentID, decoded)
	}
	writer, err := alert.Open(alertPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	return &verificationService{
		source: batchsource.FileSource{Path: archivePath}, verifier: verifier, state: state,
		alerts: writer, allowlist: allowlist,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)), seen: make(map[string]struct{}),
	}
}

func writeArchive(t *testing.T, path string, payloads ...[]byte) {
	t.Helper()
	var data []byte
	for _, payload := range payloads {
		data = append(data, payload...)
		data = append(data, '\n')
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestServiceVerifiesBatchesAndDetectsStoredTampering(t *testing.T) {
	dir := t.TempDir()
	archivePath := filepath.Join(dir, "batches.jsonl")
	statePath := filepath.Join(dir, "verifier.json")
	alertPath := filepath.Join(dir, "alerts.jsonl")
	public, private, _ := ed25519.GenerateKey(nil)
	firstPayload, first := serviceBatch(t, private, 1, 1, chain.Genesis("agent-01"), batch.BatchGenesis("agent-01"))
	firstHash, _ := first.Header.Hash()
	secondPayload, second := serviceBatch(t, private, 2, 3, first.Header.LastHash, firstHash)
	writeArchive(t, archivePath, firstPayload, secondPayload)

	service := newServiceForTest(t, archivePath, statePath, alertPath, public)
	if err := service.runOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if service.state.Agents["agent-01"].BatchID != 2 {
		t.Fatalf("expected batch 2 high-water mark: %#v", service.state.Agents)
	}
	if data, _ := os.ReadFile(alertPath); len(data) != 0 {
		t.Fatalf("valid archive generated alerts: %s", data)
	}

	second.Entries[0].Raw = []byte("tampered")
	tamperedPayload, err := second.MarshalWire()
	if err != nil {
		t.Fatal(err)
	}
	writeArchive(t, archivePath, firstPayload, tamperedPayload)
	if err := service.runOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(alertPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"tamperlog"`) || !strings.Contains(string(data), `"kind":"HASH_MISMATCH"`) {
		t.Fatalf("expected Wazuh hash mismatch alert, got %s", data)
	}
}

func TestServiceDetectsMissingPreviouslyVerifiedBatch(t *testing.T) {
	dir := t.TempDir()
	archivePath := filepath.Join(dir, "batches.jsonl")
	statePath := filepath.Join(dir, "verifier.json")
	alertPath := filepath.Join(dir, "alerts.jsonl")
	public, private, _ := ed25519.GenerateKey(nil)
	firstPayload, first := serviceBatch(t, private, 1, 1, chain.Genesis("agent-01"), batch.BatchGenesis("agent-01"))
	firstHash, _ := first.Header.Hash()
	secondPayload, _ := serviceBatch(t, private, 2, 3, first.Header.LastHash, firstHash)
	writeArchive(t, archivePath, firstPayload, secondPayload)

	service := newServiceForTest(t, archivePath, statePath, alertPath, public)
	if err := service.runOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	writeArchive(t, archivePath, firstPayload)

	restarted := newServiceForTest(t, archivePath, statePath, alertPath, public)
	if err := restarted.runOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(alertPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"kind":"BATCH_GAP"`) || !strings.Contains(string(data), "no longer present") {
		t.Fatalf("expected missing high-water alert, got %s", data)
	}
}
