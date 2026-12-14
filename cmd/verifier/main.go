// Command verifier reads the receiver archive, verifies complete agent batch
// histories, persists high-water marks, and appends Wazuh-compatible alerts.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/alert"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batch"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batchsource"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/config"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/crypto"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/log"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/verifierstate"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/verify"
)

// VerifierConfig holds verifier CLI, YAML, and environment settings.
type VerifierConfig struct {
	ArchiveFile      string
	AlertFile        string
	StateFile        string
	Allowlist        []AllowlistEntry
	Interval         time.Duration
	Heartbeat        time.Duration
	TruncationFactor int
}

// AllowlistEntry is the file-based CLI/YAML key configuration.
type AllowlistEntry struct {
	AgentID   string
	KeyID     string
	PubKeyPEM string
	ValidFrom string
	ValidTo   string
}

func parseConfig() (*VerifierConfig, error) {
	cfg := &VerifierConfig{}
	var configPath, interval, heartbeat, publicKeyPath, singleAgentID string
	flag.StringVar(&configPath, "config", "", "YAML configuration file")
	flag.StringVar(&cfg.ArchiveFile, "archive-file", "", "Receiver JSONL archive")
	flag.StringVar(&cfg.AlertFile, "alert-file", "", "Wazuh Logcollector alert JSONL file")
	flag.StringVar(&cfg.StateFile, "state-file", "", "Durable verifier high-water state")
	flag.StringVar(&interval, "interval", "", "Verification interval")
	flag.StringVar(&heartbeat, "heartbeat", "", "Expected signed heartbeat interval")
	flag.IntVar(&cfg.TruncationFactor, "truncation-factor", 0, "Heartbeat staleness multiplier")
	flag.StringVar(&publicKeyPath, "public-key", "", "Single-agent public key PEM")
	flag.StringVar(&singleAgentID, "agent-id", "agent-01", "Agent ID for --public-key")
	flag.Parse()

	if configPath != "" {
		var yamlConfig config.VerifierConfig
		if err := config.LoadYAML(configPath, &yamlConfig); err != nil {
			return nil, err
		}
		if cfg.ArchiveFile == "" {
			cfg.ArchiveFile = yamlConfig.ArchiveFile
		}
		if cfg.AlertFile == "" {
			cfg.AlertFile = yamlConfig.AlertFile
		}
		if cfg.StateFile == "" {
			cfg.StateFile = yamlConfig.StateFile
		}
		if interval == "" {
			interval = yamlConfig.Interval
		}
		if heartbeat == "" {
			heartbeat = yamlConfig.Heartbeat
		}
		if cfg.TruncationFactor == 0 {
			cfg.TruncationFactor = yamlConfig.TruncationFactor
		}
		for _, entry := range yamlConfig.Allowlist {
			cfg.Allowlist = append(cfg.Allowlist, AllowlistEntry{
				AgentID: entry.AgentID, KeyID: entry.KeyID, PubKeyPEM: entry.PubKeyPEM,
				ValidFrom: entry.ValidFrom, ValidTo: entry.ValidTo,
			})
		}
	}

	overrideString(&cfg.ArchiveFile, "ARCHIVE_FILE")
	overrideString(&cfg.AlertFile, "ALERT_FILE")
	overrideString(&cfg.StateFile, "VERIFIER_STATE_FILE")
	overrideString(&interval, "VERIFIER_INTERVAL")
	overrideString(&heartbeat, "HEARTBEAT_INTERVAL")
	overrideString(&publicKeyPath, "PUBLIC_KEY_PATH")

	if cfg.ArchiveFile == "" {
		cfg.ArchiveFile = "/var/log/tamperlog/batches.jsonl"
	}
	if cfg.AlertFile == "" {
		cfg.AlertFile = "/var/log/tamperlog/alerts.json"
	}
	if cfg.StateFile == "" {
		cfg.StateFile = "/var/lib/tamperlog/verifier-state.json"
	}
	if interval == "" {
		interval = "5s"
	}
	if heartbeat == "" {
		heartbeat = "10s"
	}
	if cfg.TruncationFactor == 0 {
		cfg.TruncationFactor = 3
	}

	var err error
	cfg.Interval, err = config.ParseDuration(interval)
	if err != nil || cfg.Interval <= 0 {
		return nil, fmt.Errorf("invalid verification interval %q", interval)
	}
	cfg.Heartbeat, err = config.ParseDuration(heartbeat)
	if err != nil || cfg.Heartbeat <= 0 {
		return nil, fmt.Errorf("invalid heartbeat interval %q", heartbeat)
	}
	if cfg.TruncationFactor <= 0 {
		return nil, fmt.Errorf("truncation-factor must be greater than zero")
	}
	if len(cfg.Allowlist) == 0 {
		if publicKeyPath == "" {
			return nil, fmt.Errorf("an allowlist or --public-key is required")
		}
		cfg.Allowlist = []AllowlistEntry{{AgentID: singleAgentID, KeyID: "k1", PubKeyPEM: publicKeyPath}}
	}
	return cfg, nil
}

func overrideString(target *string, environment string) {
	if value := os.Getenv(environment); value != "" {
		*target = value
	}
}

func loadAllowlist(entries []AllowlistEntry) ([]verify.AllowlistEntry, error) {
	allowlist := make([]verify.AllowlistEntry, 0, len(entries))
	seen := make(map[string]struct{})
	for _, entry := range entries {
		if entry.AgentID == "" || entry.KeyID == "" || entry.PubKeyPEM == "" {
			return nil, fmt.Errorf("allowlist entries require agent_id, key_id, and public_key_pem")
		}
		key := entry.AgentID + "\x00" + entry.KeyID
		if _, exists := seen[key]; exists {
			return nil, fmt.Errorf("duplicate allowlist entry for %s/%s", entry.AgentID, entry.KeyID)
		}
		seen[key] = struct{}{}
		publicKey, err := crypto.LoadPublicKeyPEM(entry.PubKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("load public key for %s/%s: %w", entry.AgentID, entry.KeyID, err)
		}
		var validFrom, validTo time.Time
		if entry.ValidFrom != "" {
			validFrom, err = time.Parse(time.RFC3339, entry.ValidFrom)
			if err != nil {
				return nil, fmt.Errorf("valid_from for %s: %w", entry.AgentID, err)
			}
		}
		if entry.ValidTo != "" {
			validTo, err = time.Parse(time.RFC3339, entry.ValidTo)
			if err != nil {
				return nil, fmt.Errorf("valid_to for %s: %w", entry.AgentID, err)
			}
		}
		if !validFrom.IsZero() && !validTo.IsZero() && !validFrom.Before(validTo) {
			return nil, fmt.Errorf("valid_from must precede valid_to for %s", entry.AgentID)
		}
		allowlist = append(allowlist, allowlistEntry(entry.AgentID, entry.KeyID, publicKey, validFrom, validTo))
	}
	return allowlist, nil
}

func allowlistEntry(agentID, keyID string, publicKey []byte, validFrom, validTo time.Time) verify.AllowlistEntry {
	return verify.AllowlistEntry{AgentID: agentID, KeyID: keyID, PubKey: publicKey, ValidFrom: validFrom, ValidTo: validTo}
}

type verificationService struct {
	source    batchsource.Source
	verifier  *verify.Verifier
	state     *verifierstate.State
	alerts    *alert.Writer
	allowlist []verify.AllowlistEntry
	logger    *slog.Logger
	seen      map[string]struct{}
}

func (s *verificationService) runOnce(ctx context.Context) error {
	documents, err := s.source.Fetch(ctx)
	if err != nil {
		return err
	}
	startingMarks := make(map[string]verifierstate.Mark, len(s.state.Agents))
	for agentID, mark := range s.state.Agents {
		startingMarks[agentID] = mark
	}

	groups := make(map[string][]*batch.SignedBatch)
	for _, document := range documents {
		sb, err := batch.ParseWire(document)
		if err != nil {
			if err := s.emit(verify.VerifyError{Kind: verify.HashMismatch, Detail: "invalid stored batch: " + err.Error()}); err != nil {
				return err
			}
			continue
		}
		groups[sb.Header.AgentID] = append(groups[sb.Header.AgentID], sb)
	}
	present := make(map[string]struct{})
	for agentID, batches := range groups {
		sort.SliceStable(batches, func(i, j int) bool { return batches[i].Header.BatchID < batches[j].Header.BatchID })
		seenBatchIDs := make(map[uint64]struct{})
		for _, sb := range batches {
			h := sb.Header
			if _, duplicate := seenBatchIDs[h.BatchID]; duplicate {
				if err := s.emit(verify.VerifyError{Kind: verify.SeqDuplicate, AgentID: agentID, BatchID: h.BatchID, Seq: h.FirstSeq, Detail: "duplicate stored batch ID"}); err != nil {
					return err
				}
				continue
			}
			seenBatchIDs[h.BatchID] = struct{}{}
			present[agentBatchKey(agentID, h.BatchID)] = struct{}{}

			highWater, hasHistory := s.verifier.HighWater(agentID)
			if hasHistory && h.BatchID < highWater.BatchID {
				continue
			}
			result := s.verifier.VerifyBatch(sb)
			if !result.Valid {
				for _, failure := range result.Failures {
					if err := s.emit(failure); err != nil {
						return err
					}
				}
				continue
			}
			if !hasHistory || h.BatchID > highWater.BatchID {
				s.state.Set(agentID, result.HighWater)
				if err := s.state.Save(); err != nil {
					return err
				}
			}
			s.logger.Info("verification passed", "agent_id", agentID, "batch_id", h.BatchID, "entries", h.Count)
		}
	}

	for agentID, mark := range startingMarks {
		if _, ok := present[agentBatchKey(agentID, mark.BatchID)]; !ok {
			if err := s.emit(verify.VerifyError{
				Kind: verify.BatchGap, AgentID: agentID, BatchID: mark.BatchID, Seq: mark.LastSeq,
				Detail: "previously verified batch is no longer present in the archive",
			}); err != nil {
				return err
			}
		}
	}
	for _, entry := range s.allowlist {
		if failure := s.verifier.CheckTruncation(entry.AgentID); failure != nil {
			if err := s.emit(*failure); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *verificationService) emit(failure verify.VerifyError) error {
	key := strings.Join([]string{string(failure.Kind), failure.AgentID, fmt.Sprint(failure.BatchID), fmt.Sprint(failure.Seq), failure.Detail}, "\x00")
	if _, exists := s.seen[key]; exists {
		return nil
	}
	if err := s.alerts.Write(failure); err != nil {
		return err
	}
	s.seen[key] = struct{}{}
	s.logger.Error("tamper verification failed", "kind", failure.Kind, "agent_id", failure.AgentID, "batch_id", failure.BatchID, "seq", failure.Seq, "detail", failure.Detail)
	return nil
}

func agentBatchKey(agentID string, batchID uint64) string {
	return fmt.Sprintf("%s\x00%d", agentID, batchID)
}

func run(cfg *VerifierConfig, logger *slog.Logger) error {
	allowlist, err := loadAllowlist(cfg.Allowlist)
	if err != nil {
		return err
	}
	state, err := verifierstate.Load(cfg.StateFile)
	if err != nil {
		return err
	}
	verifier := verify.NewVerifier(verify.VerifierConfig{
		Allowlist: allowlist, HeartbeatInterval: cfg.Heartbeat, TruncationFactor: cfg.TruncationFactor,
	})
	for agentID, mark := range state.Agents {
		decoded, err := mark.VerifyMark()
		if err != nil {
			return fmt.Errorf("restore %s: %w", agentID, err)
		}
		verifier.RestoreHighWater(agentID, decoded)
	}
	alertWriter, err := alert.Open(cfg.AlertFile)
	if err != nil {
		return err
	}
	defer alertWriter.Close()

	service := &verificationService{
		source: batchsource.FileSource{Path: cfg.ArchiveFile}, verifier: verifier, state: state,
		alerts: alertWriter, allowlist: allowlist, logger: logger, seen: make(map[string]struct{}),
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := service.runOnce(ctx); err != nil && ctx.Err() == nil {
		logger.Error("verification cycle failed", "err", err)
	}
	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := service.runOnce(ctx); err != nil && ctx.Err() == nil {
				logger.Error("verification cycle failed", "err", err)
			}
		}
	}
}

func main() {
	logger := log.New("verifier")
	cfg, err := parseConfig()
	if err != nil {
		logger.Error("configuration error", "err", err)
		os.Exit(1)
	}
	logger.Info("verifier starting", "archive", cfg.ArchiveFile, "interval", cfg.Interval)
	if err := run(cfg, logger); err != nil {
		logger.Error("verifier failed", "err", err)
		os.Exit(1)
	}
}
