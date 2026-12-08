// Package main - local spool for the tamper-evident log agent.
// Provides append-only storage of unsigned log entries so evidence
// survives network outages and agent restarts.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/pkg/apitypes"
)

// Spool stores log entries in an append-only local file.
// Each entry is written as a single JSON line.
// Safe for concurrent use.
type Spool struct {
	mu     sync.Mutex
	path   string
	file   *os.File
	writer *bufio.Writer
}

// NewSpool creates or opens a spool file at the given path.
// If the directory doesn't exist, it is created.
func NewSpool(dir string) (*Spool, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create spool dir: %w", err)
	}

	path := filepath.Join(dir, "entries.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, fmt.Errorf("open spool file: %w", err)
	}

	return &Spool{
		path:   path,
		file:   f,
		writer: bufio.NewWriterSize(f, 64*1024),
	}, nil
}

// Append writes a LogEntry to the spool as a JSON line.
// Returns an error if the write fails (caller should retry).
func (s *Spool) Append(entry apitypes.LogEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal entry: %w", err)
	}
	line = append(line, '\n')

	if _, err := s.writer.Write(line); err != nil {
		return fmt.Errorf("write to spool: %w", err)
	}
	if err := s.writer.Flush(); err != nil {
		return fmt.Errorf("flush spool: %w", err)
	}
	if err := s.file.Sync(); err != nil {
		return fmt.Errorf("sync spool: %w", err)
	}
	return nil
}

// ReadAll reads all entries from the spool in order.
// Used on restart to resume sending from where we left off.
func (s *Spool) ReadAll() ([]apitypes.LogEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Flush any pending writes before reading.
	if err := s.writer.Flush(); err != nil {
		return nil, fmt.Errorf("flush before read: %w", err)
	}

	if _, err := s.file.Seek(0, 0); err != nil {
		return nil, fmt.Errorf("seek to start: %w", err)
	}

	var entries []apitypes.LogEntry
	scanner := bufio.NewScanner(s.file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var entry apitypes.LogEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			// Skip corrupt lines but continue.
			continue
		}
		entries = append(entries, entry)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read spool: %w", err)
	}

	return entries, nil
}

// MarkSent removes all entries up to and including the given sequence number.
// This is called after a batch has been successfully sent to Wazuh.
func (s *Spool) MarkSent(upToSequence int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.writer.Flush(); err != nil {
		return fmt.Errorf("flush before compact: %w", err)
	}

	entries, err := s.ReadAll()
	if err != nil {
		return err
	}

	// Find the last entry to keep (those after upToSequence).
	var keep []apitypes.LogEntry
	for _, e := range entries {
		if e.Sequence > upToSequence {
			keep = append(keep, e)
		}
	}

	// Rewrite the spool file with only the entries to keep.
	if err := s.file.Truncate(0); err != nil {
		return fmt.Errorf("truncate spool: %w", err)
	}
	if _, err := s.file.Seek(0, 0); err != nil {
		return fmt.Errorf("seek after truncate: %w", err)
	}
	s.writer = bufio.NewWriterSize(s.file, 64*1024)

	for _, e := range keep {
		line, err := json.Marshal(e)
		if err != nil {
			continue
		}
		line = append(line, '\n')
		if _, err := s.writer.Write(line); err != nil {
			return fmt.Errorf("rewrite entry: %w", err)
		}
	}

	if err := s.writer.Flush(); err != nil {
		return fmt.Errorf("flush after compact: %w", err)
	}
	if err := s.file.Sync(); err != nil {
		return fmt.Errorf("sync after compact: %w", err)
	}

	return nil
}

// Close flushes and closes the spool file.
func (s *Spool) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.writer.Flush(); err != nil {
		return err
	}
	return s.file.Close()
}

// Ensure filepath and time are referenced (for future use).
var _ = filepath.Join
var _ = time.Second
