// Package wazuh provides a REST client for the Wazuh API, used by both the
// agent (to ingest signed batches) and the verifier (to read batches and
// inject CRITICAL alerts).
package wazuh

import (
	"fmt"
	"net/http"
)

// Client wraps the Wazuh REST API with API key authentication.
type Client struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

// NewClient creates a Wazuh API client.
func NewClient(baseURL, apiKey string) *Client {
	return &Client{
		baseURL: baseURL,
		apiKey:  apiKey,
		http:    &http.Client{},
	}
}

// IngestBatch posts a signed batch to the Wazuh API for storage in OpenSearch.
func (c *Client) IngestBatch(agentID string, payload []byte) error {
	_ = agentID
	_ = payload
	return fmt.Errorf("Wazuh ingest not yet implemented — see PLAN.md Phase 2")
}

// InjectAlert posts a CRITICAL alert to the Wazuh API.
func (c *Client) InjectAlert(payload []byte) error {
	_ = payload
	return fmt.Errorf("Wazuh alert injection not yet implemented — see PLAN.md Phase 3")
}
