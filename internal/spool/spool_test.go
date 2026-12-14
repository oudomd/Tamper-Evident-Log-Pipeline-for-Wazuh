package spool

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestEntryAndBatchRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	journal, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 3; i++ {
		if err := journal.Append(Entry{Sequence: i, TimestampNs: int64(i), Source: "auth.log", Offset: int64(i * 10), Message: []byte{0xff, byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.SaveBatch(2, []byte("batch-two")); err != nil {
		t.Fatal(err)
	}
	if err := journal.SaveBatch(1, []byte("batch-one")); err != nil {
		t.Fatal(err)
	}

	entries, err := journal.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 || !bytes.Equal(entries[0].Message, []byte{0xff, 1}) {
		t.Fatalf("unexpected entries: %#v", entries)
	}
	batches, err := journal.ReadBatches()
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 2 || batches[0].BatchID != 1 || batches[1].BatchID != 2 {
		t.Fatalf("batch order mismatch: %#v", batches)
	}
	if err := journal.Compact(2); err != nil {
		t.Fatal(err)
	}
	if err := journal.DeleteBatch(1); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}

	journal, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	entries, err = journal.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Sequence != 3 {
		t.Fatalf("compaction did not survive reopen: %#v", entries)
	}
	batches, err = journal.ReadBatches()
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 1 || batches[0].BatchID != 2 || string(batches[0].Payload) != "batch-two" {
		t.Fatalf("unexpected recovered batches: %#v", batches)
	}
}

func TestCorruptEntryJournalFailsClosed(t *testing.T) {
	dir := t.TempDir()
	journal, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if err := journal.Append(Entry{Sequence: 1, Source: "test"}); err != nil {
		t.Fatal(err)
	}
	// Simulate a partially corrupted journal by replacing it with invalid JSON.
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "entries.jsonl"), []byte("not-json\n"), 0600); err != nil {
		t.Fatal(err)
	}
	journal, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := journal.ReadAll(); err == nil {
		t.Fatal("expected corrupt journal error")
	}
}
