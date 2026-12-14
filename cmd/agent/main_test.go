package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/receiver"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/tailer"
)

func TestRuntimeReplaysExactBatchAfterCrash(t *testing.T) {
	dir := t.TempDir()
	archive, err := receiver.OpenArchive(filepath.Join(dir, "batches.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	server := httptest.NewServer(receiver.NewServer(archive, "", 1<<20))
	defer server.Close()

	cfg := &Config{
		ReceiverURL: server.URL,
		AgentID:     "agent-01",
		StatePath:   filepath.Join(dir, "agent-state.json"),
		SpoolDir:    filepath.Join(dir, "spool"),
		MaxEntries:  2,
	}
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := newRuntime(cfg, private)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.addLine(tailer.Line{Path: "auth.log", Inode: 10, Offset: 5, Data: []byte("one")}); err != nil {
		t.Fatal(err)
	}
	if err := r.queueData(); err != nil {
		t.Fatal(err)
	}
	if len(r.queue) != 1 || r.state.NextBatchID != 1 {
		t.Fatalf("batch was not queued without committing: queue=%d state=%d", len(r.queue), r.state.NextBatchID)
	}
	originalPayload := append([]byte(nil), r.queue[0].payload...)
	// A second line is journaled but not yet batched when the process "crashes".
	if err := r.addLine(tailer.Line{Path: "auth.log", Inode: 10, Offset: 10, Data: []byte("two")}); err != nil {
		t.Fatal(err)
	}
	if err := r.spool.Close(); err != nil {
		t.Fatal(err)
	}

	recovered, err := newRuntime(cfg, private)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered.queue) != 1 || !bytes.Equal(recovered.queue[0].payload, originalPayload) {
		t.Fatal("recovery did not preserve the exact signed payload")
	}
	if len(recovered.pending) != 1 || recovered.pending[0].Sequence != 2 || recovered.nextSeq != 3 || recovered.batchSeq != 2 {
		t.Fatalf("unexpected recovered positions: pending=%d next=%d batchSeq=%d", len(recovered.pending), recovered.nextSeq, recovered.batchSeq)
	}
	if err := recovered.drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if recovered.state.CommittedSeq != 1 || recovered.state.NextBatchID != 2 {
		t.Fatalf("unexpected acknowledged state: %#v", recovered.state)
	}
	entries, err := recovered.spool.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Sequence != 2 {
		t.Fatalf("acknowledged entries were not compacted: %#v", entries)
	}
	if err := recovered.queueData(); err != nil {
		t.Fatal(err)
	}
	if err := recovered.drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if recovered.state.CommittedSeq != 2 || recovered.state.NextBatchID != 3 || len(recovered.queue) != 0 {
		t.Fatalf("second batch did not commit: %#v", recovered.state)
	}
	if err := recovered.spool.Close(); err != nil {
		t.Fatal(err)
	}

	final, err := newRuntime(cfg, private)
	if err != nil {
		t.Fatal(err)
	}
	defer final.spool.Close()
	if final.state.CommittedSeq != 2 || final.batchID != 3 || final.nextSeq != 3 || len(final.pending) != 0 || len(final.queue) != 0 {
		t.Fatalf("final recovery mismatch: state=%#v batchID=%d nextSeq=%d pending=%d queue=%d", final.state, final.batchID, final.nextSeq, len(final.pending), len(final.queue))
	}
}
