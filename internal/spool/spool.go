// Package spool provides durable, crash-recoverable storage for agent entries
// and signed batches awaiting acknowledgement.
package spool

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Entry is one source log line and its durable file position.
type Entry struct {
	Sequence    uint64 `json:"sequence"`
	TimestampNs int64  `json:"timestamp_ns"`
	Source      string `json:"source"`
	Inode       uint64 `json:"inode"`
	Offset      int64  `json:"offset"`
	Message     []byte `json:"message"`
}

// StoredBatch is an exact signed wire payload awaiting acknowledgement.
type StoredBatch struct {
	BatchID uint64
	Payload []byte
}

// Spool persists entries and signed batches in one private directory.
type Spool struct {
	mu     sync.Mutex
	dir    string
	path   string
	file   *os.File
	writer *bufio.Writer
	closed bool
}

// Open creates or opens a spool directory.
func Open(dir string) (*Spool, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create spool dir: %w", err)
	}
	path := filepath.Join(dir, "entries.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, fmt.Errorf("open spool: %w", err)
	}
	return &Spool{dir: dir, path: path, file: f, writer: bufio.NewWriterSize(f, 64*1024)}, nil
}

// Append durably records an entry before it is chained or sent.
func (s *Spool) Append(entry Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("spool is closed")
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal entry: %w", err)
	}
	line = append(line, '\n')
	if _, err := s.writer.Write(line); err != nil {
		return fmt.Errorf("write spool: %w", err)
	}
	if err := s.writer.Flush(); err != nil {
		return fmt.Errorf("flush spool: %w", err)
	}
	if err := s.file.Sync(); err != nil {
		return fmt.Errorf("sync spool: %w", err)
	}
	return nil
}

// ReadAll reads entries in sequence order. Corruption is reported rather than
// silently discarded because it can hide evidence loss.
func (s *Spool) ReadAll() ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writer.Flush(); err != nil {
		return nil, fmt.Errorf("flush spool: %w", err)
	}
	f, err := os.Open(s.path)
	if err != nil {
		return nil, fmt.Errorf("open spool for reading: %w", err)
	}
	defer f.Close()

	var entries []Entry
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		if len(scanner.Bytes()) == 0 {
			continue
		}
		var entry Entry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			return nil, fmt.Errorf("spool line %d: %w", lineNo, err)
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read spool: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Sequence < entries[j].Sequence })
	return entries, nil
}

// Compact atomically removes entries through the acknowledged sequence.
func (s *Spool) Compact(upToSequence uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writer.Flush(); err != nil {
		return fmt.Errorf("flush spool: %w", err)
	}
	entries, err := s.readAllLocked()
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(s.dir, ".entries-*.tmp")
	if err != nil {
		return fmt.Errorf("create compacted spool: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	writer := bufio.NewWriterSize(tmp, 64*1024)
	for _, entry := range entries {
		if entry.Sequence <= upToSequence {
			continue
		}
		line, err := json.Marshal(entry)
		if err != nil {
			tmp.Close()
			return fmt.Errorf("marshal compacted entry: %w", err)
		}
		line = append(line, '\n')
		if _, err := writer.Write(line); err != nil {
			tmp.Close()
			return fmt.Errorf("write compacted spool: %w", err)
		}
	}
	if err := writer.Flush(); err != nil {
		tmp.Close()
		return fmt.Errorf("flush compacted spool: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync compacted spool: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close compacted spool: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("replace spool: %w", err)
	}
	if err := s.file.Close(); err != nil {
		return fmt.Errorf("close old spool: %w", err)
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return fmt.Errorf("reopen compacted spool: %w", err)
	}
	s.file = f
	s.writer = bufio.NewWriterSize(f, 64*1024)
	return syncDir(s.dir)
}

func (s *Spool) readAllLocked() ([]Entry, error) {
	f, err := os.Open(s.path)
	if err != nil {
		return nil, fmt.Errorf("open spool for reading: %w", err)
	}
	defer f.Close()
	var entries []Entry
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		var entry Entry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			return nil, fmt.Errorf("spool line %d: %w", lineNo, err)
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read spool: %w", err)
	}
	return entries, nil
}

// SaveBatch atomically persists an exact signed payload before transmission.
func (s *Spool) SaveBatch(batchID uint64, payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := s.batchPath(batchID)
	tmp, err := os.CreateTemp(s.dir, ".batch-*.tmp")
	if err != nil {
		return fmt.Errorf("create batch spool: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod batch spool: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		tmp.Close()
		return fmt.Errorf("write batch spool: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync batch spool: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close batch spool: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace batch spool: %w", err)
	}
	return syncDir(s.dir)
}

// ReadBatches returns all pending batch payloads in batch ID order.
func (s *Spool) ReadBatches() ([]StoredBatch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	matches, err := filepath.Glob(filepath.Join(s.dir, "batch-*.json"))
	if err != nil {
		return nil, fmt.Errorf("list batch spool: %w", err)
	}
	batches := make([]StoredBatch, 0, len(matches))
	for _, path := range matches {
		base := strings.TrimSuffix(filepath.Base(path), ".json")
		id, err := strconv.ParseUint(strings.TrimPrefix(base, "batch-"), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid batch spool name %q", filepath.Base(path))
		}
		payload, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read batch spool %d: %w", id, err)
		}
		batches = append(batches, StoredBatch{BatchID: id, Payload: payload})
	}
	sort.Slice(batches, func(i, j int) bool { return batches[i].BatchID < batches[j].BatchID })
	return batches, nil
}

// DeleteBatch removes a batch after its acknowledgement is committed.
func (s *Spool) DeleteBatch(batchID uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(s.batchPath(batchID)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("delete batch spool: %w", err)
	}
	return syncDir(s.dir)
}

// Close flushes and closes the entry journal.
func (s *Spool) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if err := s.writer.Flush(); err != nil {
		s.file.Close()
		return err
	}
	return s.file.Close()
}

func (s *Spool) batchPath(batchID uint64) string {
	return filepath.Join(s.dir, fmt.Sprintf("batch-%020d.json", batchID))
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open spool directory: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync spool directory: %w", err)
	}
	return nil
}
