// Package opensearch provides read helpers for querying OpenSearch via the
// Wazuh API. Used by the verifier to fetch batches for verification.
package opensearch

import (
	"fmt"
)

// Client wraps OpenSearch read access (via Wazuh API).
type Client struct {
	endpoint string
}

// NewClient creates an OpenSearch client.
func NewClient(endpoint string) *Client {
	return &Client{endpoint: endpoint}
}

// FetchBatches retrieves batches in a given time window.
func (c *Client) FetchBatches(from, to string) ([][]byte, error) {
	_ = from
	_ = to
	return nil, fmt.Errorf("OpenSearch fetch not yet implemented — see PLAN.md Phase 3")
}
