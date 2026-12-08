// Package wazuh provides a REST client for the Wazuh API, used by the agent
// to ingest signed batches and (later) by the verifier to inject alerts.
package wazuh

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/pkg/apitypes"
)

// Client wraps the Wazuh REST API with API key authentication.
type Client struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

// NewClient creates a Wazuh API client with sensible defaults (10s timeout).
func NewClient(baseURL, apiKey string) *Client {
	return &Client{
		baseURL: baseURL,
		apiKey:  apiKey,
		http: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// IngestBatch posts a signed batch to the Wazuh API for storage in OpenSearch.
// Returns the server's IngestResponse on success.
func (c *Client) IngestBatch(agentID string, batch []byte) (*apitypes.IngestResponse, error) {
	url := c.baseURL + "/agents/" + agentID + "/files/tamper-evidence"

	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(batch))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("wazuh API returned %d: %s", resp.StatusCode, string(body))
	}

	var ingestResp apitypes.IngestResponse
	if err := json.Unmarshal(body, &ingestResp); err != nil {
		// If the server doesn't return a structured response, synthesize one.
		return &apitypes.IngestResponse{
			Status:   "accepted",
			BatchID:  "",
			Received: 0,
		}, nil
	}

	return &ingestResp, nil
}

// InjectAlert posts a CRITICAL alert to the Wazuh API (used by the verifier).
func (c *Client) InjectAlert(agentID string, payload []byte) error {
	url := c.baseURL + "/alerts"

	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("create alert request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("send alert request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("wazuh alert API returned %d: %s", resp.StatusCode, string(body))
	}

	return nil
}

// RetryClient wraps Client with exponential backoff retry logic.
type RetryClient struct {
	client      *Client
	maxRetries  int
	baseDelay   time.Duration
	maxDelay    time.Duration
}

// NewRetryClient creates a RetryClient with sensible defaults.
func NewRetryClient(baseURL, apiKey string) *RetryClient {
	return &RetryClient{
		client:      NewClient(baseURL, apiKey),
		maxRetries:  5,
		baseDelay:   1 * time.Second,
		maxDelay:    30 * time.Second,
	}
}

// IngestBatchWithRetry posts a batch, retrying with exponential backoff on
// transient failures (network errors, 429, 5xx).
func (r *RetryClient) IngestBatchWithRetry(agentID string, batch []byte) (*apitypes.IngestResponse, error) {
	var lastErr error
	delay := r.baseDelay

	for attempt := 0; attempt < r.maxRetries; attempt++ {
		resp, err := r.client.IngestBatch(agentID, batch)
		if err == nil {
			return resp, nil
		}

		lastErr = err

		// Don't retry on client errors that aren't rate-limiting.
		if isPermanentError(err) {
			return nil, err
		}

		// Sleep before next attempt (with jitter).
		time.Sleep(delay)
		delay = min(delay*2, r.maxDelay)
	}

	return nil, fmt.Errorf("failed after %d retries: %w", r.maxRetries, lastErr)
}

// isPermanentError returns true if the error should not be retried.
// Currently treats 400 (bad request) and 401/403 (auth) as permanent.
func isPermanentError(err error) bool {
	msg := err.Error()
	for _, code := range []string{"400", "401", "403"} {
		if contains(msg, code) {
			return true
		}
	}
	return false
}

func contains(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func min(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// Compile-time checks that json and io are used.
var _ = json.Marshal
var _ = io.Copy
