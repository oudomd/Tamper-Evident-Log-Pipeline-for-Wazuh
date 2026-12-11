// Command agent runs the tamper-evident log agent on a monitored endpoint.
// It tails configured log files, builds a SHA-256 hash chain, signs batches
// with Ed25519, and POSTs them to the Wazuh API.
//
// Pipeline: tail → chain → batch → sign → send (with local spool for crash recovery)
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batch"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/crypto"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/wazuh"
	"github.com/sherlocked/tamper-evident-log-pipeline/pkg/apitypes"
)

// Config holds all agent configuration loaded from flags and environment.
type Config struct {
	WazuhAPIURL  string
	WazuhAPIKey  string
	AgentID      string
	KeyPath      string
	LogPaths     []string
	SpoolDir     string
	MaxEntries   int
	MaxAge       time.Duration
	GenerateKey  bool
}

const KeyID = "k1"

// parseConfig loads configuration from command-line flags and environment.
func parseConfig() (*Config, error) {
	cfg := &Config{}

	var logPathsStr string

	flag.StringVar(&cfg.WazuhAPIURL, "wazuh-api-url", "", "Wazuh REST API base URL")
	flag.StringVar(&cfg.WazuhAPIKey, "wazuh-api-key", "", "Wazuh API key")
	flag.StringVar(&cfg.AgentID, "agent-id", "", "Unique agent identifier")
	flag.StringVar(&cfg.KeyPath, "key-path", "", "Path to Ed25519 private key PEM")
	flag.StringVar(&cfg.SpoolDir, "spool-dir", "/var/lib/tamper-agent/spool", "Local spool directory")
	flag.IntVar(&cfg.MaxEntries, "max-entries", 100, "Max entries per batch")
	flag.DurationVar(&cfg.MaxAge, "max-age", 30*time.Second, "Max age before batch flush")
	flag.BoolVar(&cfg.GenerateKey, "generate-key", false, "Generate a new key pair and exit")
	flag.StringVar(&logPathsStr, "log-paths", "", "Comma-separated log file paths")
	flag.Parse()

	// Environment overrides
	if v := os.Getenv("WAZUH_API_URL"); v != "" {
		cfg.WazuhAPIURL = v
	}
	if v := os.Getenv("WAZUH_API_KEY"); v != "" {
		cfg.WazuhAPIKey = v
	}
	if v := os.Getenv("AGENT_ID"); v != "" {
		cfg.AgentID = v
	}
	if v := os.Getenv("KEY_PATH"); v != "" {
		cfg.KeyPath = v
	}
	if v := os.Getenv("SPOOL_DIR"); v != "" {
		cfg.SpoolDir = v
	}
	if v := os.Getenv("LOG_PATHS"); v != "" {
		logPathsStr = v
	}

	// Parse comma-separated log paths
	if logPathsStr != "" {
		for _, p := range strings.Split(logPathsStr, ",") {
			if p = strings.TrimSpace(p); p != "" {
				cfg.LogPaths = append(cfg.LogPaths, p)
			}
		}
	}

	// Validate required fields
	if cfg.WazuhAPIURL == "" {
		return nil, fmt.Errorf("wazuh-api-url is required (--wazuh-api-url or WAZUH_API_URL)")
	}
	if cfg.WazuhAPIKey == "" {
		return nil, fmt.Errorf("wazuh-api-key is required (--wazuh-api-key or WAZUH_API_KEY)")
	}
	if cfg.AgentID == "" {
		return nil, fmt.Errorf("agent-id is required (--agent-id or AGENT_ID)")
	}
	if cfg.KeyPath == "" {
		return nil, fmt.Errorf("key-path is required (--key-path or KEY_PATH)")
	}
	if len(cfg.LogPaths) == 0 {
		return nil, fmt.Errorf("at least one log-path is required (--log-paths or LOG_PATHS)")
	}

	return cfg, nil
}

// loadOrGenerateKey loads an Ed25519 private key from disk, or generates one
// if the file doesn't exist.
func loadOrGenerateKey(path string) (ed25519.PrivateKey, error) {
	// Try to load existing key.
	if _, err := os.Stat(path); err == nil {
		priv, err := crypto.LoadPrivateKeyPEM(path)
		if err != nil {
			return nil, fmt.Errorf("load existing key: %w", err)
		}
		return priv, nil
	}

	// Generate a new key pair.
	priv, pub, err := crypto.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}

	// Save private key.
	if err := crypto.SavePrivateKeyPEM(path, priv); err != nil {
		return nil, fmt.Errorf("save private key: %w", err)
	}

	// Save public key alongside.
	pubPath := path + ".pub"
	if err := crypto.SavePublicKeyPEM(pubPath, pub); err != nil {
		return nil, fmt.Errorf("save public key: %w", err)
	}

	log.Printf("Generated new Ed25519 key pair: %s (public: %s)", path, pubPath)
	return priv, nil
}

// chainEntryToAPI converts a chain.Entry to apitypes.LogEntry for the wire format.
func chainEntryToAPI(e chain.Entry) apitypes.LogEntry {
	return apitypes.LogEntry{
		Sequence:  int64(e.Seq),
		Timestamp: time.Unix(0, e.TimestampNs).UTC().Format(time.RFC3339),
		Source:    e.Source,
		Message:   string(e.Raw),
		PrevHash:  e.PrevHash[:],
		Hash:      e.Hash[:],
		BatchID:   "", // filled when batched
	}
}

// run executes the agent pipeline.
func run(cfg *Config) error {
	// Load or generate the signing key.
	privKey, err := loadOrGenerateKey(cfg.KeyPath)
	if err != nil {
		return fmt.Errorf("key setup: %w", err)
	}

	// Open the local spool for crash recovery.
	spool, err := NewSpool(cfg.SpoolDir)
	if err != nil {
		return fmt.Errorf("open spool: %w", err)
	}
	defer spool.Close()

	// Recover any unsent entries from the spool.
	spooledEntries, err := spool.ReadAll()
	if err != nil {
		return fmt.Errorf("read spool: %w", err)
	}
	if len(spooledEntries) > 0 {
		log.Printf("Recovered %d unsent entries from spool", len(spooledEntries))
	}

	// Create the Wazuh client with retry.
	wazuhClient := wazuh.NewRetryClient(cfg.WazuhAPIURL, cfg.WazuhAPIKey)

	// Channel for raw log lines from the tailer.
	lineCh := make(chan string, 1000)

	// Create and start the tailer.
	tailer := NewTailer(lineCh)
	for _, logPath := range cfg.LogPaths {
		if err := tailer.AddFile(logPath); err != nil {
			log.Printf("Warning: could not add %s: %v", logPath, err)
		}
	}

	// Channel for shutdown signals.
	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, os.Interrupt, syscall.SIGTERM)

	// Pipeline state.
	var prevHash chain.Hash = chain.Genesis(cfg.AgentID) // genesis
	var sequence uint64 = 0
	var batchEntries []chain.Entry
	var batchID uint64 = 1
	var prevBatchHash chain.Hash = batch.BatchGenesis(cfg.AgentID)

	// sendBatch chains, signs, and sends a batch of entries.
	sendBatch := func(entries []chain.Entry) error {
		if len(entries) == 0 {
			return nil
		}

		// Chain each entry.
		chained := make([]chain.Entry, len(entries))
		for i, e := range entries {
			ce, err := chain.Link(prevHash, e)
			if err != nil {
				return fmt.Errorf("chain entry %d: %w", i, err)
			}
			chained[i] = ce
			prevHash = ce.Hash
		}

		// Create internal batch with all header fields.
		sb, err := batch.NewDataBatch(cfg.AgentID, KeyID, batchID, chained, prevBatchHash)
		if err != nil {
			return fmt.Errorf("create batch: %w", err)
		}

		// Sign the batch header.
		sig, err := sb.Header.Sign(privKey)
		if err != nil {
			return fmt.Errorf("sign batch: %w", err)
		}
		sb.Signature = sig

		// Convert to wire format (JSON).
		wire, err := sb.ToWire()
		if err != nil {
			return fmt.Errorf("to wire: %w", err)
		}
		payload, err := json.Marshal(wire)
		if err != nil {
			return fmt.Errorf("marshal batch: %w", err)
		}

		// Send to Wazuh with retry.
		if _, err := wazuhClient.IngestBatchWithRetry(cfg.AgentID, payload); err != nil {
			return fmt.Errorf("send batch: %w", err)
		}

		// Update batch chain state.
		batchHash, _ := sb.Header.Hash()
		prevBatchHash = batchHash
		batchID++

		// Mark entries as sent in the spool.
		lastSeq := chained[len(chained)-1].Seq
		if err := spool.MarkSent(int64(lastSeq)); err != nil {
			log.Printf("Warning: failed to mark spool up to sequence %d: %v", lastSeq, err)
		}

		log.Printf("Sent batch %d with %d entries (up to sequence %d)", batchID-1, len(chained), lastSeq)
		return nil
	}

	// sendHeartbeat sends a heartbeat batch for truncation detection.
	sendHeartbeat := func() error {
		sb, err := batch.NewHeartbeatBatch(cfg.AgentID, KeyID, batchID, prevHash, sequence+1, prevBatchHash)
		if err != nil {
			return fmt.Errorf("create heartbeat: %w", err)
		}

		sig, err := sb.Header.Sign(privKey)
		if err != nil {
			return fmt.Errorf("sign heartbeat: %w", err)
		}
		sb.Signature = sig

		wire, err := sb.ToWire()
		if err != nil {
			return fmt.Errorf("to wire: %w", err)
		}
		payload, err := json.Marshal(wire)
		if err != nil {
			return fmt.Errorf("marshal heartbeat: %w", err)
		}

		if _, err := wazuhClient.IngestBatchWithRetry(cfg.AgentID, payload); err != nil {
			return fmt.Errorf("send heartbeat: %w", err)
		}

		batchHash, _ := sb.Header.Hash()
		prevBatchHash = batchHash
		batchID++

		log.Printf("Sent heartbeat batch %d", batchID-1)
		return nil
	}

	// Flush any remaining entries on shutdown.
	flush := func() error {
		if len(batchEntries) > 0 {
			if err := sendBatch(batchEntries); err != nil {
				return err
			}
			batchEntries = nil
		}
		return nil
	}

	// Process spooled entries first (recovery).
	for _, e := range spooledEntries {
		sequence++
		ce := chain.Entry{
			AgentID:     cfg.AgentID,
			Seq:         sequence,
			TimestampNs: parseTimestamp(e.Timestamp),
			Source:      e.Source,
			Raw:         []byte(e.Message),
		}
		batchEntries = append(batchEntries, ce)
		if len(batchEntries) >= cfg.MaxEntries {
			if err := sendBatch(batchEntries); err != nil {
				log.Printf("Error sending recovery batch: %v", err)
				break
			}
			batchEntries = nil
		}
	}

	// Heartbeat ticker for truncation detection (every 10s).
	heartbeatTicker := time.NewTicker(10 * time.Second)
	defer heartbeatTicker.Stop()

	// Main pipeline loop: read lines, chain, batch, send.
	for {
		select {
		case <-shutdown:
			log.Println("Shutdown signal received, flushing remaining entries...")
			if err := flush(); err != nil {
				log.Printf("Error during shutdown flush: %v", err)
			}
			tailer.Stop()
			return nil

		case line, ok := <-lineCh:
			if !ok {
				// lineCh closed (tailer stopped).
				if err := flush(); err != nil {
					log.Printf("Error during final flush: %v", err)
				}
				tailer.Stop()
				return nil
			}

			sequence++
			entry := chain.Entry{
				AgentID:     cfg.AgentID,
				Seq:         sequence,
				TimestampNs: time.Now().UnixNano(),
				Source:      "agent",
				Raw:         []byte(line),
			}

			// Persist to spool before processing (crash recovery).
			if err := spool.Append(apitypes.LogEntry{
				Sequence:  int64(sequence),
				Timestamp: time.Now().UTC().Format(time.RFC3339),
				Source:    "agent",
				Message:   line,
			}); err != nil {
				log.Printf("Error appending to spool: %v", err)
				continue
			}

			batchEntries = append(batchEntries, entry)

			// Flush on size threshold.
			if len(batchEntries) >= cfg.MaxEntries {
				if err := sendBatch(batchEntries); err != nil {
					log.Printf("Error sending batch: %v", err)
				} else {
					batchEntries = nil
				}
			}

		case <-time.After(cfg.MaxAge):
			// Flush on age threshold.
			if len(batchEntries) > 0 {
				if err := sendBatch(batchEntries); err != nil {
					log.Printf("Error sending age-flush batch: %v", err)
				} else {
					batchEntries = nil
				}
			}

		case <-heartbeatTicker.C:
			// Send heartbeat for truncation detection.
			if err := sendHeartbeat(); err != nil {
				log.Printf("Error sending heartbeat: %v", err)
			}
		}
	}
}

// parseTimestamp parses RFC3339 timestamp to Unix nanoseconds.
func parseTimestamp(s string) int64 {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Now().UnixNano()
	}
	return t.UnixNano()
}

func main() {
	cfg, err := parseConfig()
	if err != nil {
		log.Fatalf("Configuration error: %v", err)
	}

	if cfg.GenerateKey {
		if _, err := loadOrGenerateKey(cfg.KeyPath); err != nil {
			log.Fatalf("Key generation failed: %v", err)
		}
		log.Println("Key generation complete.")
		return
	}

	if err := run(cfg); err != nil {
		log.Fatalf("Agent failed: %v", err)
	}
}
