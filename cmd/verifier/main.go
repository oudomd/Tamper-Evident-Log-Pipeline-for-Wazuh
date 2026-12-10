// Command verifier runs the tamper-evident log verifier on the SIEM server.
// It periodically fetches batches from OpenSearch via the Wazuh API,
// verifies hash chains and signatures, and injects CRITICAL alerts on tamper.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batch"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/config"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/crypto"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/log"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/opensearch"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/verify"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/wazuh"
	"github.com/sherlocked/tamper-evident-log-pipeline/pkg/apitypes"
)

// VerifierConfig holds all verifier configuration loaded from flags, YAML, and environment.
type VerifierConfig struct {
	ConfigPath   string
	WazuhAPIURL  string
	WazuhAPIKey  string
	Allowlist    []AllowlistEntry
	Interval     time.Duration
	Lookback     time.Duration
	AlertFile    string
	GenerateKey  bool
	PublicKeyPath string
}

// AllowlistEntry represents a trusted agent and its public key (for CLI/config).
type AllowlistEntry struct {
	AgentID    string
	KeyID      string
	PubKeyPEM  string // Path to PEM file
	ValidFrom  string
	ValidTo    string
}

func main() {
	logger := log.New("verifier")

	cfg, err := parseConfig()
	if err != nil {
		logger.Error("configuration error", "err", err)
		os.Exit(1)
	}

	logger.Info("verifier starting", "interval", cfg.Interval, "lookback", cfg.Lookback)

	if err := run(cfg, logger); err != nil {
		logger.Error("verifier failed", "err", err)
		os.Exit(1)
	}
}

func parseConfig() (*VerifierConfig, error) {
	cfg := &VerifierConfig{}

	var configPath string
	var intervalStr, lookbackStr string

	flag.StringVar(&configPath, "config", "", "Path to YAML config file")
	flag.StringVar(&cfg.WazuhAPIURL, "wazuh-api-url", "", "Wazuh REST API base URL")
	flag.StringVar(&cfg.WazuhAPIKey, "wazuh-api-key", "", "Wazuh API key")
	flag.StringVar(&intervalStr, "interval", "", "Verification interval (e.g., 30s, 1m, 5m)")
	flag.StringVar(&lookbackStr, "lookback", "", "How far back to fetch batches (e.g., 1h, 24h)")
	flag.StringVar(&cfg.AlertFile, "alert-file", "", "Path to Wazuh logcollector alert file")
	flag.StringVar(&cfg.PublicKeyPath, "public-key", "", "Path to default public key PEM (for single agent)")
	flag.BoolVar(&cfg.GenerateKey, "generate-key", false, "Generate a new key pair and exit")
	flag.Parse()

	// Load from YAML if provided
	if configPath != "" {
		var yamlCfg config.VerifierConfig
		if err := config.LoadYAML(configPath, &yamlCfg); err != nil {
			return nil, fmt.Errorf("load config: %w", err)
		}
		// Override with YAML values if flags not set
		if cfg.WazuhAPIURL == "" {
			cfg.WazuhAPIURL = yamlCfg.WazuhAPIURL
		}
		if cfg.WazuhAPIKey == "" {
			cfg.WazuhAPIKey = yamlCfg.WazuhAPIKey
		}
		if intervalStr == "" && yamlCfg.Interval != "" {
			intervalStr = yamlCfg.Interval
		}
		if lookbackStr == "" && yamlCfg.Lookback != "" {
			lookbackStr = yamlCfg.Lookback
		}
		if cfg.AlertFile == "" && yamlCfg.AlertFile != "" {
			cfg.AlertFile = yamlCfg.AlertFile
		}
		// Parse allowlist from YAML
		for _, a := range yamlCfg.Allowlist {
			cfg.Allowlist = append(cfg.Allowlist, AllowlistEntry{
				AgentID:   a.AgentID,
				KeyID:     a.KeyID,
				PubKeyPEM: a.PubKeyPEM,
				ValidFrom: a.ValidFrom,
				ValidTo:   a.ValidTo,
			})
		}
	}

	// Environment overrides
	if cfg.WazuhAPIURL == "" {
		if v := os.Getenv("WAZUH_API_URL"); v != "" {
			cfg.WazuhAPIURL = v
		}
	}
	if cfg.WazuhAPIKey == "" {
		if v := os.Getenv("WAZUH_API_KEY"); v != "" {
			cfg.WazuhAPIKey = v
		}
	}
	if intervalStr == "" {
		if v := os.Getenv("VERIFIER_INTERVAL"); v != "" {
			intervalStr = v
		}
	}
	if lookbackStr == "" {
		if v := os.Getenv("VERIFIER_LOOKBACK"); v != "" {
			lookbackStr = v
		}
	}
	if cfg.AlertFile == "" {
		if v := os.Getenv("ALERT_FILE"); v != "" {
			cfg.AlertFile = v
		}
	}

	// Parse durations
	var err error
	if intervalStr != "" {
		cfg.Interval, err = config.ParseDuration(intervalStr)
		if err != nil {
			return nil, fmt.Errorf("parse interval: %w", err)
		}
	} else {
		cfg.Interval = 30 * time.Second // default
	}

	if lookbackStr != "" {
		cfg.Lookback, err = config.ParseDuration(lookbackStr)
		if err != nil {
			return nil, fmt.Errorf("parse lookback: %w", err)
		}
	} else {
		cfg.Lookback = 1 * time.Hour // default
	}

	// Validate required fields
	if cfg.WazuhAPIURL == "" {
		return nil, fmt.Errorf("wazuh-api-url is required (--wazuh-api-url, WAZUH_API_URL, or config)")
	}
	if cfg.WazuhAPIKey == "" {
		return nil, fmt.Errorf("wazuh-api-key is required (--wazuh-api-key, WAZUH_API_KEY, or config)")
	}
	if cfg.AlertFile == "" {
		return nil, fmt.Errorf("alert-file is required (--alert-file, ALERT_FILE, or config)")
	}
	if len(cfg.Allowlist) == 0 && cfg.PublicKeyPath == "" {
		return nil, fmt.Errorf("at least one allowlist entry or --public-key is required")
	}

	// If only --public-key provided, create a single allowlist entry
	if len(cfg.Allowlist) == 0 && cfg.PublicKeyPath != "" {
		cfg.Allowlist = []AllowlistEntry{
			{
				AgentID:   "default",
				KeyID:     "k1",
				PubKeyPEM: cfg.PublicKeyPath,
			},
		}
	}

	return cfg, nil
}

// loadAllowlist loads public keys from PEM files and builds the verifier allowlist.
func loadAllowlist(entries []AllowlistEntry) ([]verify.AllowlistEntry, error) {
	var allowlist []verify.AllowlistEntry
	for _, e := range entries {
		pubKey, err := crypto.LoadPublicKeyPEM(e.PubKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("load public key for agent %s key %s: %w", e.AgentID, e.KeyID, err)
		}

		var validFrom, validTo time.Time
		if e.ValidFrom != "" {
			validFrom, err = time.Parse(time.RFC3339, e.ValidFrom)
			if err != nil {
				return nil, fmt.Errorf("parse valid_from for %s: %w", e.AgentID, err)
			}
		} else {
			validFrom = time.Time{} // zero time = no lower bound
		}
		if e.ValidTo != "" {
			validTo, err = time.Parse(time.RFC3339, e.ValidTo)
			if err != nil {
				return nil, fmt.Errorf("parse valid_to for %s: %w", e.AgentID, err)
			}
		} else {
			validTo = time.Time{} // zero time = no upper bound
		}

		// If both zero, set default validity window (1 year from now)
		if validFrom.IsZero() && validTo.IsZero() {
			validFrom = time.Now().Add(-24 * time.Hour)
			validTo = time.Now().Add(365 * 24 * time.Hour)
		}

		allowlist = append(allowlist, verify.AllowlistEntry{
			AgentID:   e.AgentID,
			KeyID:     e.KeyID,
			PubKey:    pubKey,
			ValidFrom: validFrom,
			ValidTo:   validTo,
		})
	}
	return allowlist, nil
}

func run(cfg *VerifierConfig, logger *slog.Logger) error {
	// Load allowlist
	allowlist, err := loadAllowlist(cfg.Allowlist)
	if err != nil {
		return fmt.Errorf("load allowlist: %w", err)
	}

	// Create verifier
	v := verify.NewVerifier(verify.VerifierConfig{
		Allowlist:         allowlist,
		HeartbeatInterval: 10 * time.Second,
		TruncationFactor:  3,
		MaxBatchGap:       1,
	})

	// Create clients
	osClient := opensearch.NewClient(cfg.WazuhAPIURL, cfg.WazuhAPIKey)
	wazuhClient := wazuh.NewClient(cfg.WazuhAPIURL, cfg.WazuhAPIKey)

	// Shutdown signal handling
	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		logger.Info("shutdown signal received")
		cancel()
	}()

	// Track last verified batch per agent to avoid re-verifying
	lastVerified := make(map[string]uint64)

	// Main verification loop
	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()

	// Run once immediately
	if err := verifyOnce(ctx, osClient, wazuhClient, v, logger, lastVerified, cfg.Lookback); err != nil {
		logger.Error("verification cycle failed", "err", err)
	}

	for {
		select {
		case <-ctx.Done():
			logger.Info("verifier shutting down")
			return nil
		case <-ticker.C:
			if err := verifyOnce(ctx, osClient, wazuhClient, v, logger, lastVerified, cfg.Lookback); err != nil {
				logger.Error("verification cycle failed", "err", err)
			}
		}
	}
}

func verifyOnce(ctx context.Context, osClient *opensearch.Client, wazuhClient *wazuh.Client, verifier *verify.Verifier, logger *slog.Logger, lastVerified map[string]uint64, lookback time.Duration) error {
	now := time.Now()
	from := now.Add(-lookback)

	// Fetch batches for all agents in the time window
	batches, err := osClient.FetchBatches(ctx, "", from, now)
	if err != nil {
		return fmt.Errorf("fetch batches: %w", err)
	}

	logger.Info("fetched batches", "count", len(batches))

	// Process each batch
	for _, batchData := range batches {
		// Parse the batch (agent's wire format)
		var apiBatch apitypes.Batch
		if err := json.Unmarshal(batchData, &apiBatch); err != nil {
			logger.Error("failed to unmarshal batch", "err", err)
			continue
		}

		// Convert to internal format for verification
		sb, err := convertAPIBatchToSignedBatch(&apiBatch)
		if err != nil {
			logger.Error("failed to convert batch", "err", err, "batch_id", apiBatch.BatchID)
			continue
		}

		// Verify the batch
		result := verifier.VerifyBatch(sb)

		if !result.Valid {
			logger.Error("verification failed",
				"agent", sb.Header.AgentID,
				"batch_id", sb.Header.BatchID,
				"failures", result.Failures,
			)

			// Inject CRITICAL alert for each failure
			for _, failure := range result.Failures {
				alert := apitypes.AlertRequest{
					AgentID:   failure.AgentID,
					RuleID:    "100001", // Custom rule ID for tamper detection
					Level:     15,       // CRITICAL
					Message:   fmt.Sprintf("Tamper-evident log verification failed: %s", failure.Detail),
					BatchID:   fmt.Sprintf("%d", failure.BatchID),
					Reason:    string(failure.Kind),
					FirstBad:  int(failure.Seq),
					Timestamp: time.Now().UTC().Format(time.RFC3339),
				}

				alertBytes, _ := json.Marshal(alert)
				if err := wazuhClient.InjectAlert(failure.AgentID, alertBytes); err != nil {
					logger.Error("failed to inject alert", "err", err)
				} else {
					logger.Info("injected CRITICAL alert", "agent", failure.AgentID, "kind", failure.Kind)
				}
			}
		} else {
			logger.Info("verification passed",
				"agent", sb.Header.AgentID,
				"batch_id", sb.Header.BatchID,
				"entries", sb.Header.Count,
			)
		}
	}

	return nil
}

// convertAPIBatchToSignedBatch converts the agent's wire format batch to internal SignedBatch.
func convertAPIBatchToSignedBatch(apiBatch *apitypes.Batch) (*batch.SignedBatch, error) {
	// This is a simplified conversion - the agent's wire format is missing some fields
	// needed by the verifier (KeyID, PrevBatchHash, etc.)
	// In production, the agent should send the full internal batch format

	if apiBatch == nil {
		return nil, fmt.Errorf("nil batch")
	}
	if len(apiBatch.Entries) == 0 {
		return nil, fmt.Errorf("batch has no entries")
	}

	// Parse entries
	entries := make([]chain.Entry, len(apiBatch.Entries))
	for i, e := range apiBatch.Entries {
		ts, err := time.Parse(time.RFC3339, e.Timestamp)
		if err != nil {
			return nil, fmt.Errorf("parse timestamp for entry %d: %w", i, err)
		}

		var prevHash chain.Hash
		copy(prevHash[:], e.PrevHash)

		var hash chain.Hash
		copy(hash[:], e.Hash)

		entries[i] = chain.Entry{
			AgentID:     "unknown", // Will be set from batch context
			Seq:         uint64(e.Sequence),
			TimestampNs: ts.UnixNano(),
			Source:      e.Source,
			Raw:         []byte(e.Message),
			PrevHash:    prevHash,
			Hash:        hash,
		}
	}

	// Extract agent ID from first entry's source or use a default
	agentID := "unknown"
	if len(entries) > 0 {
		// The agent ID is not in the wire format - this is a limitation
		// We'd need to extract it from the batch ID or have it in the index
		agentID = entries[0].AgentID
	}

	first := entries[0]
	last := entries[len(entries)-1]

	// Parse batch ID
	batchID := parseBatchID(apiBatch.BatchID)

	h := batch.Header{
		Kind:          batch.KindData,
		AgentID:       agentID,
		KeyID:         "k1", // Default key ID
		BatchID:       batchID,
		FirstSeq:      first.Seq,
		LastSeq:       last.Seq,
		Count:         uint64(len(entries)),
		FirstPrevHash: first.PrevHash,
		LastHash:      last.Hash,
		PrevBatchHash: batch.BatchGenesis(agentID),
		CreatedNs:     time.Now().UnixNano(),
	}

	sig := make([]byte, len(apiBatch.Signature))
	copy(sig, apiBatch.Signature)

	return &batch.SignedBatch{
		Header:    h,
		Signature: sig,
		Entries:   entries,
	}, nil
}

func parseBatchID(s string) uint64 {
	var num uint64
	for _, c := range s {
		if c >= '0' && c <= '9' {
			num = num*10 + uint64(c-'0')
		}
	}
	if num == 0 {
		h := sha256.Sum256([]byte(s))
		return uint64(h[0])<<56 | uint64(h[1])<<48 | uint64(h[2])<<40 | uint64(h[3])<<32 |
			uint64(h[4])<<24 | uint64(h[5])<<16 | uint64(h[6])<<8 | uint64(h[7])
	}
	return num
}