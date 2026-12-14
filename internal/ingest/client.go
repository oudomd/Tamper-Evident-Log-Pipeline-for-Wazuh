// Package ingest implements the agent-to-receiver HTTP protocol.
package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Acknowledgement identifies the exact signed batch accepted by a receiver.
type Acknowledgement struct {
	BatchID   uint64 `json:"batch_id"`
	BatchHash string `json:"batch_hash"`
}

// Client sends batches with bounded exponential backoff.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
	retries int
}

// NewClient constructs a receiver client. Token may be empty for a trusted lab
// network, but production deployments should require it.
func NewClient(baseURL, token string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		http:    &http.Client{Timeout: 15 * time.Second},
		retries: 5,
	}
}

// Send posts one exact signed payload. Repeating the same payload is safe
// because receivers deduplicate by agent ID, batch ID, and batch hash.
func (c *Client) Send(ctx context.Context, payload []byte) (*Acknowledgement, error) {
	var lastErr error
	delay := 250 * time.Millisecond
	for attempt := 0; attempt < c.retries; attempt++ {
		ack, retry, err := c.sendOnce(ctx, payload)
		if err == nil {
			return ack, nil
		}
		lastErr = err
		if !retry || attempt == c.retries-1 {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		if delay < 4*time.Second {
			delay *= 2
		}
	}
	return nil, fmt.Errorf("send batch after retries: %w", lastErr)
}

func (c *Client) sendOnce(ctx context.Context, payload []byte) (*Acknowledgement, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/batches", bytes.NewReader(payload))
	if err != nil {
		return nil, false, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, true, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return nil, retry, fmt.Errorf("receiver returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var ack Acknowledgement
	if err := json.Unmarshal(body, &ack); err != nil {
		return nil, false, fmt.Errorf("parse acknowledgement: %w", err)
	}
	if ack.BatchID == 0 || ack.BatchHash == "" {
		return nil, false, fmt.Errorf("invalid acknowledgement: missing batch ID or hash")
	}
	return &ack, false, nil
}
