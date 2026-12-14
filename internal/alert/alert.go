// Package alert writes Wazuh-logcollector-compatible tamper alerts.
package alert

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/verify"
)

// Event is the JSON document expected by wazuh/decoders/tamper-evidence.xml.
type Event struct {
	TamperLog Fields `json:"tamperlog"`
}

// Fields describes one verification failure.
type Fields struct {
	Event      string `json:"event"`
	Kind       string `json:"kind"`
	AgentID    string `json:"agent_id"`
	BatchID    uint64 `json:"batch_id"`
	Seq        uint64 `json:"seq"`
	Detail     string `json:"detail"`
	DetectedNs int64  `json:"detected_ns"`
	RuleID     string `json:"rule_id"`
	Level      int    `json:"level"`
}

// Writer appends one synchronized JSON object per line.
type Writer struct {
	mu   sync.Mutex
	file *os.File
}

// Open opens or creates an alert file.
func Open(path string) (*Writer, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return nil, fmt.Errorf("create alert directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return nil, fmt.Errorf("open alert file: %w", err)
	}
	return &Writer{file: file}, nil
}

// Write emits a critical alert for a verification failure.
func (w *Writer) Write(failure verify.VerifyError) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	event := Event{TamperLog: Fields{
		Event:      "verification_failed",
		Kind:       string(failure.Kind),
		AgentID:    failure.AgentID,
		BatchID:    failure.BatchID,
		Seq:        failure.Seq,
		Detail:     failure.Detail,
		DetectedNs: time.Now().UnixNano(),
		RuleID:     "100001",
		Level:      15,
	}}
	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal alert: %w", err)
	}
	data = append(data, '\n')
	if _, err := w.file.Write(data); err != nil {
		return fmt.Errorf("write alert: %w", err)
	}
	if err := w.file.Sync(); err != nil {
		return fmt.Errorf("sync alert: %w", err)
	}
	return nil
}

// Close closes the alert file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.file.Close()
}
