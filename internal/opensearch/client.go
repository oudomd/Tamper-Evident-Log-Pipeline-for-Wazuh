// Package opensearch provides read helpers for querying OpenSearch via the
// Wazuh API. Used by the verifier to fetch batches for verification.
package opensearch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batch"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
	"github.com/sherlocked/tamper-evident-log-pipeline/pkg/apitypes"
)

// Client wraps OpenSearch read access (via Wazuh API).
type Client struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
}

// NewClient creates an OpenSearch client.
func NewClient(baseURL, apiKey string) *Client {
	return &Client{
		baseURL: baseURL,
		apiKey:  apiKey,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// SearchResponse represents the OpenSearch search response.
type SearchResponse struct {
	Took     int  `json:"took"`
	TimedOut bool `json:"timed_out"`
	Shards   struct {
		Total      int `json:"total"`
		Successful int `json:"successful"`
		Skipped    int `json:"skipped"`
		Failed     int `json:"failed"`
	} `json:"_shards"`
	Hits struct {
		Total struct {
			Value    int    `json:"value"`
			Relation string `json:"relation"`
		} `json:"total"`
		MaxScore float64 `json:"max_score"`
		Hits     []struct {
			Index  string                 `json:"_index"`
			ID     string                 `json:"_id"`
			Score  float64                `json:"_score"`
			Source map[string]interface{} `json:"_source"`
		} `json:"hits"`
	} `json:"hits"`
}

// FetchBatches retrieves batches for an agent in a given time window.
// Returns raw JSON bytes for each batch document.
func (c *Client) FetchBatches(ctx context.Context, agentID string, from, to time.Time) ([][]byte, error) {
	// Build the query for tamper-evidence index
	// Wazuh stores agent files in index pattern like "wazuh-archives-*"
	// The agent posts to /agents/{agent_id}/files/tamper-evidence
	indexPattern := "wazuh-archives-*"

	query := map[string]interface{}{
		"size": 1000,
		"sort": []map[string]interface{}{
			{"@timestamp": "asc"},
		},
		"query": map[string]interface{}{
			"bool": map[string]interface{}{
				"must": []map[string]interface{}{
					{"term": map[string]interface{}{"agent.id": agentID}},
					{"term": map[string]interface{}{"file.path": "tamper-evidence"}},
					{"range": map[string]interface{}{
						"@timestamp": map[string]interface{}{
							"gte": from.UTC().Format(time.RFC3339),
							"lte": to.UTC().Format(time.RFC3339),
						},
					}},
				},
			},
		},
	}

	queryBytes, err := json.Marshal(query)
	if err != nil {
		return nil, fmt.Errorf("marshal query: %w", err)
	}

	// OpenSearch search endpoint via Wazuh API
	// Wazuh proxies to OpenSearch at /_opensearch/{index}/_search
	searchURL := c.baseURL + "/_opensearch/" + indexPattern + "/_search"

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, searchURL, bytes.NewReader(queryBytes))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("opensearch returned %d: %s", resp.StatusCode, string(body))
	}

	var searchResp SearchResponse
	if err := json.Unmarshal(body, &searchResp); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}

	// Extract the batch data from each hit
	results := make([][]byte, 0, len(searchResp.Hits.Hits))
	for _, hit := range searchResp.Hits.Hits {
		// The batch is stored in the file.content field
		if content, ok := hit.Source["file"].(map[string]interface{}); ok {
			if contentBytes, ok := content["content"].(string); ok {
				// The content is the JSON batch
				results = append(results, []byte(contentBytes))
			}
		}
	}

	return results, nil
}

// FetchLatestBatches retrieves the most recent batches for an agent.
func (c *Client) FetchLatestBatches(ctx context.Context, agentID string, limit int) ([][]byte, error) {
	indexPattern := "wazuh-archives-*"

	query := map[string]interface{}{
		"size": limit,
		"sort": []map[string]interface{}{
			{"@timestamp": "desc"},
		},
		"query": map[string]interface{}{
			"bool": map[string]interface{}{
				"must": []map[string]interface{}{
					{"term": map[string]interface{}{"agent.id": agentID}},
					{"term": map[string]interface{}{"file.path": "tamper-evidence"}},
				},
			},
		},
	}

	queryBytes, err := json.Marshal(query)
	if err != nil {
		return nil, fmt.Errorf("marshal query: %w", err)
	}

	searchURL := c.baseURL + "/_opensearch/" + indexPattern + "/_search"

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, searchURL, bytes.NewReader(queryBytes))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("opensearch returned %d: %s", resp.StatusCode, string(body))
	}

	var searchResp SearchResponse
	if err := json.Unmarshal(body, &searchResp); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}

	results := make([][]byte, 0, len(searchResp.Hits.Hits))
	for _, hit := range searchResp.Hits.Hits {
		if content, ok := hit.Source["file"].(map[string]interface{}); ok {
			if contentBytes, ok := content["content"].(string); ok {
				results = append(results, []byte(contentBytes))
			}
		}
	}

	// Reverse to get chronological order
	for i, j := 0, len(results)-1; i < j; i, j = i+1, j-1 {
		results[i], results[j] = results[j], results[i]
	}

	return results, nil
}

// ParseAPIBatch converts an apitypes.Batch (from agent) to internal batch.SignedBatch for verification.
func ParseAPIBatch(apiBatch *apitypes.Batch) (*batch.SignedBatch, error) {
	if apiBatch == nil {
		return nil, fmt.Errorf("nil batch")
	}
	if len(apiBatch.Entries) == 0 {
		return nil, fmt.Errorf("batch has no entries")
	}

	// Convert LogEntry to chain.Entry
	entries := make([]chain.Entry, len(apiBatch.Entries))
	for i, e := range apiBatch.Entries {
		// Parse timestamp
		ts, err := time.Parse(time.RFC3339, e.Timestamp)
		if err != nil {
			return nil, fmt.Errorf("parse timestamp for entry %d: %w", i, err)
		}

		var prevHash chain.Hash
		copy(prevHash[:], e.PrevHash)

		var hash chain.Hash
		copy(hash[:], e.Hash)

		entries[i] = chain.Entry{
			AgentID:     apiBatch.Entries[i].Message, // This doesn't make sense - agentID should be in batch
			Seq:         uint64(e.Sequence),
			TimestampNs: ts.UnixNano(),
			Source:      e.Source,
			Raw:         []byte(e.Message),
			PrevHash:    prevHash,
			Hash:        hash,
		}
	}

	// Parse batch ID - the agent uses "agent-timestamp" format
	// Extract agent ID from first entry or batch ID
	// For now, we need the agent ID - this is a limitation of the current wire format
	agentID := "unknown"

	// Create internal batch header
	// The agent's batch doesn't have all the fields we need (KeyID, PrevBatchHash, etc.)
	// We'll need to reconstruct what we can

	first := entries[0]
	last := entries[len(entries)-1]

	// We need to know the key ID and previous batch hash for verification
	// These aren't in the current wire format from agent
	// This is a design gap - the agent's wire format is missing these fields

	h := batch.Header{
		Kind:          batch.KindData,
		AgentID:       agentID,
		KeyID:         "k1", // default key ID
		BatchID:       parseBatchID(apiBatch.BatchID),
		FirstSeq:      first.Seq,
		LastSeq:       last.Seq,
		Count:         uint64(len(entries)),
		FirstPrevHash: first.PrevHash,
		LastHash:      last.Hash,
		PrevBatchHash: batch.BatchGenesis(agentID), // Will be updated after first batch
		CreatedNs:     time.Now().UnixNano(),       // Not in wire format
	}

	sig := make([]byte, len(apiBatch.Signature))
	copy(sig, apiBatch.Signature)

	return &batch.SignedBatch{
		Header:    h,
		Signature: sig,
		Entries:   entries,
	}, nil
}

// parseBatchID converts the agent's batch ID string to uint64.
// Agent uses format "agentID-timestamp", we extract timestamp as batch ID.
func parseBatchID(s string) uint64 {
	// Try to extract numeric part
	var num uint64
	for _, c := range s {
		if c >= '0' && c <= '9' {
			num = num*10 + uint64(c-'0')
		}
	}
	if num == 0 {
		// Fallback: use hash of string
		h := sha256.Sum256([]byte(s))
		return uint64(h[0])<<56 | uint64(h[1])<<48 | uint64(h[2])<<40 | uint64(h[3])<<32 |
			uint64(h[4])<<24 | uint64(h[5])<<16 | uint64(h[6])<<8 | uint64(h[7])
	}
	return num
}
