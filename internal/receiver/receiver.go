// Package receiver implements durable batch ingestion with idempotent
// acknowledgements. Its JSONL archive can be monitored by Wazuh Logcollector
// and read directly by the verifier.
package receiver

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batch"
)

// ErrConflict means a different batch already exists under the same agent and
// batch ID. This can indicate a fork, a bug, or an attack.
var ErrConflict = errors.New("conflicting batch")

// ValidationError identifies malformed or unprocessable batch input.
type ValidationError struct {
	err error
}

func (e *ValidationError) Error() string { return e.err.Error() }
func (e *ValidationError) Unwrap() error { return e.err }

func invalid(err error) error { return &ValidationError{err: err} }

// Acknowledgement is returned only after the archive is synchronized to disk.
type Acknowledgement struct {
	BatchID   uint64 `json:"batch_id"`
	BatchHash string `json:"batch_hash"`
}

// Archive is an append-only JSONL store and its durable idempotency index.
type Archive struct {
	mu      sync.Mutex
	path    string
	file    *os.File
	writer  *bufio.Writer
	batches map[string]string
}

// OpenArchive opens an archive and rebuilds its idempotency index.
func OpenArchive(path string) (*Archive, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create archive directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, fmt.Errorf("open archive: %w", err)
	}
	a := &Archive{path: path, file: file, writer: bufio.NewWriterSize(file, 64*1024), batches: make(map[string]string)}
	if err := a.load(); err != nil {
		file.Close()
		return nil, err
	}
	return a, nil
}

func (a *Archive) load() error {
	f, err := os.Open(a.path)
	if err != nil {
		return fmt.Errorf("open archive for indexing: %w", err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	line := 0
	for scanner.Scan() {
		line++
		if len(scanner.Bytes()) == 0 {
			continue
		}
		sb, err := batch.ParseWire(scanner.Bytes())
		if err != nil {
			return fmt.Errorf("archive line %d: %w", line, err)
		}
		hash, err := sb.Header.Hash()
		if err != nil {
			return fmt.Errorf("archive line %d: %w", line, err)
		}
		key := batchKey(sb.Header.AgentID, sb.Header.BatchID)
		encoded := hex.EncodeToString(hash[:])
		if previous, exists := a.batches[key]; exists && previous != encoded {
			return fmt.Errorf("archive contains conflicting batch %s/%d", sb.Header.AgentID, sb.Header.BatchID)
		}
		a.batches[key] = encoded
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read archive: %w", err)
	}
	return nil
}

// Append validates and durably stores one batch. Repeating an identical batch
// returns the original acknowledgement without appending another document.
func (a *Archive) Append(payload []byte) (*Acknowledgement, error) {
	sb, err := batch.ParseWire(payload)
	if err != nil {
		return nil, invalid(err)
	}
	hash, err := sb.Header.Hash()
	if err != nil {
		return nil, invalid(err)
	}
	encoded := hex.EncodeToString(hash[:])
	key := batchKey(sb.Header.AgentID, sb.Header.BatchID)

	var compact bytes.Buffer
	if err := json.Compact(&compact, payload); err != nil {
		return nil, invalid(fmt.Errorf("compact batch: %w", err))
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if previous, exists := a.batches[key]; exists {
		if previous != encoded {
			return nil, fmt.Errorf("%w for agent %s batch %d", ErrConflict, sb.Header.AgentID, sb.Header.BatchID)
		}
		return &Acknowledgement{BatchID: sb.Header.BatchID, BatchHash: encoded}, nil
	}
	if _, err := a.writer.Write(compact.Bytes()); err != nil {
		return nil, fmt.Errorf("write archive: %w", err)
	}
	if err := a.writer.WriteByte('\n'); err != nil {
		return nil, fmt.Errorf("write archive newline: %w", err)
	}
	if err := a.writer.Flush(); err != nil {
		return nil, fmt.Errorf("flush archive: %w", err)
	}
	if err := a.file.Sync(); err != nil {
		return nil, fmt.Errorf("sync archive: %w", err)
	}
	a.batches[key] = encoded
	return &Acknowledgement{BatchID: sb.Header.BatchID, BatchHash: encoded}, nil
}

// Close flushes and closes the archive.
func (a *Archive) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.writer.Flush(); err != nil {
		a.file.Close()
		return err
	}
	return a.file.Close()
}

func batchKey(agentID string, batchID uint64) string {
	return fmt.Sprintf("%s\x00%d", agentID, batchID)
}

// Server exposes the receiver HTTP API.
type Server struct {
	archive  *Archive
	token    string
	maxBytes int64
}

// NewServer constructs an HTTP handler. A zero maxBytes uses the 8 MiB default.
func NewServer(archive *Archive, token string, maxBytes int64) *Server {
	if maxBytes <= 0 {
		maxBytes = 8 << 20
	}
	return &Server{archive: archive, token: token, maxBytes: maxBytes}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		return
	case "/v1/batches":
		s.handleBatch(w, r)
		return
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.token != "" {
		authorization := r.Header.Get("Authorization")
		expected := "Bearer " + s.token
		if subtle.ConstantTimeCompare([]byte(authorization), []byte(expected)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.maxBytes)
	payload, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "request body too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	ack, err := s.archive.Append(payload)
	if err != nil {
		status := http.StatusInternalServerError
		var validation *ValidationError
		if errors.Is(err, ErrConflict) {
			status = http.StatusConflict
		} else if errors.As(err, &validation) {
			status = http.StatusBadRequest
		}
		http.Error(w, err.Error(), status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(ack); err != nil {
		return
	}
}
