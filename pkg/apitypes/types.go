// Package apitypes defines shared JSON request/response types used by both
// the agent and verifier, and exposed for external consumers.
package apitypes

import "time"

// LogEntry represents a single tamper-evident log entry as it appears on the wire.
type LogEntry struct {
	Sequence  int64  `json:"sequence"`
	Timestamp string `json:"timestamp"`
	Source    string `json:"source"`
	Message   string `json:"message"`
	PrevHash  []byte `json:"prev_hash"`
	Hash      []byte `json:"hash"`
	BatchID   string `json:"batch_id"`
}

// Batch represents a signed batch of log entries.
type Batch struct {
	BatchID   string     `json:"batch_id"`
	Entries   []LogEntry `json:"entries"`
	RootHash  []byte     `json:"root_hash"`
	Signature []byte     `json:"signature"`
	SignedAt  string     `json:"signed_at"`
}

// IngestRequest is the payload the agent POSTs to the Wazuh API.
type IngestRequest struct {
	AgentID string  `json:"agent_id"`
	Batch   *Batch  `json:"batch"`
}

// IngestResponse is the Wazuh API response to an ingest request.
type IngestResponse struct {
	Status   string `json:"status"`
	BatchID  string `json:"batch_id"`
	Received int    `json:"received"`
}

// AlertRequest is the payload the verifier POSTs to inject a CRITICAL alert.
type AlertRequest struct {
	AgentID   string    `json:"agent_id"`
	RuleID    string    `json:"rule_id"`
	Level     int       `json:"level"`
	Message   string    `json:"message"`
	BatchID   string    `json:"batch_id"`
	Reason    string    `json:"reason"`
	FirstBad  int       `json:"first_bad_index"`
	Timestamp string    `json:"timestamp"`
}

// VerifyResult is the outcome of verifying a batch.
type VerifyResult struct {
	BatchID   string `json:"batch_id"`
	Valid     bool   `json:"valid"`
	FirstBad  int    `json:"first_bad_index"`
	Reason    string `json:"reason"`
}

// Now returns the current UTC timestamp as RFC3339. Exists for testability.
var Now = func() string { return time.Now().UTC().Format(time.RFC3339) }
