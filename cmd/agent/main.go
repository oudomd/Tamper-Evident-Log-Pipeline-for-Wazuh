// Command agent tails log files, chains and signs entries, and delivers exact
// signed batches to the receiver with durable crash recovery.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/agentstate"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batch"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/crypto"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/ingest"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/spool"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/tailer"
)

const KeyID = "k1"

// Config holds agent configuration loaded from flags and environment.
type Config struct {
	ReceiverURL   string
	ReceiverToken string
	AgentID       string
	KeyPath       string
	StatePath     string
	LogPaths      []string
	SpoolDir      string
	MaxEntries    int
	MaxAge        time.Duration
	Heartbeat     time.Duration
	MaxLineBytes  int
	StartAtEnd    bool
	GenerateKey   bool
}

func parseConfig() (*Config, error) {
	cfg := &Config{}
	var logPaths string
	var startAt string

	flag.StringVar(&cfg.ReceiverURL, "receiver-url", "", "Receiver base URL, for example http://127.0.0.1:8080")
	flag.StringVar(&cfg.ReceiverToken, "receiver-token", "", "Optional receiver bearer token")
	flag.StringVar(&cfg.AgentID, "agent-id", "", "Unique agent identifier")
	flag.StringVar(&cfg.KeyPath, "key-path", "", "Path to Ed25519 private key PEM")
	flag.StringVar(&cfg.StatePath, "state-path", "/var/lib/tamper-agent/state.json", "Atomic agent state file")
	flag.StringVar(&cfg.SpoolDir, "spool-dir", "/var/lib/tamper-agent/spool", "Durable spool directory")
	flag.IntVar(&cfg.MaxEntries, "max-entries", 100, "Maximum entries per data batch")
	flag.DurationVar(&cfg.MaxAge, "max-age", 30*time.Second, "Maximum age of the oldest unbatched entry")
	flag.DurationVar(&cfg.Heartbeat, "heartbeat", 10*time.Second, "Signed heartbeat interval (0 disables)")
	flag.IntVar(&cfg.MaxLineBytes, "max-line-bytes", 1024*1024, "Maximum raw log line size before a chained marker")
	flag.BoolVar(&cfg.GenerateKey, "generate-key", false, "Generate a key pair and exit")
	flag.StringVar(&logPaths, "log-paths", "", "Comma-separated log file paths")
	flag.StringVar(&startAt, "start-at", "beginning", "Initial file position: beginning or end")
	flag.Parse()

	overrideString(&cfg.ReceiverURL, "RECEIVER_URL")
	overrideString(&cfg.ReceiverToken, "RECEIVER_TOKEN")
	overrideString(&cfg.AgentID, "AGENT_ID")
	overrideString(&cfg.KeyPath, "KEY_PATH")
	overrideString(&cfg.StatePath, "STATE_PATH")
	overrideString(&cfg.SpoolDir, "SPOOL_DIR")
	overrideString(&logPaths, "LOG_PATHS")
	if value := os.Getenv("START_AT"); value != "" {
		startAt = value
	}

	if cfg.GenerateKey {
		if cfg.KeyPath == "" {
			return nil, fmt.Errorf("key-path is required (--key-path or KEY_PATH)")
		}
		return cfg, nil
	}

	for _, path := range strings.Split(logPaths, ",") {
		if path = strings.TrimSpace(path); path != "" {
			cfg.LogPaths = append(cfg.LogPaths, path)
		}
	}
	if cfg.ReceiverURL == "" {
		return nil, fmt.Errorf("receiver-url is required (--receiver-url or RECEIVER_URL)")
	}
	if cfg.AgentID == "" {
		return nil, fmt.Errorf("agent-id is required (--agent-id or AGENT_ID)")
	}
	if cfg.KeyPath == "" {
		return nil, fmt.Errorf("key-path is required (--key-path or KEY_PATH)")
	}
	if cfg.StatePath == "" || cfg.SpoolDir == "" {
		return nil, fmt.Errorf("state-path and spool-dir must not be empty")
	}
	if len(cfg.LogPaths) == 0 {
		return nil, fmt.Errorf("at least one log path is required (--log-paths or LOG_PATHS)")
	}
	if cfg.MaxEntries <= 0 {
		return nil, fmt.Errorf("max-entries must be greater than zero")
	}
	if cfg.MaxAge < 0 || cfg.Heartbeat < 0 {
		return nil, fmt.Errorf("max-age and heartbeat must not be negative")
	}
	if cfg.MaxLineBytes <= 0 {
		return nil, fmt.Errorf("max-line-bytes must be greater than zero")
	}
	switch startAt {
	case "beginning":
		cfg.StartAtEnd = false
	case "end":
		cfg.StartAtEnd = true
	default:
		return nil, fmt.Errorf("start-at must be beginning or end")
	}
	return cfg, nil
}

func overrideString(target *string, environment string) {
	if value := os.Getenv(environment); value != "" {
		*target = value
	}
}

func loadOrGenerateKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err == nil {
		if info.Mode().Perm()&0077 != 0 {
			return nil, fmt.Errorf("private key %s must have mode 0600", path)
		}
		priv, err := crypto.LoadPrivateKeyPEM(path)
		if err != nil {
			return nil, fmt.Errorf("load existing key: %w", err)
		}
		return priv, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat key: %w", err)
	}

	priv, pub, err := crypto.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	if err := crypto.SavePrivateKeyPEM(path, priv); err != nil {
		return nil, fmt.Errorf("save private key: %w", err)
	}
	if err := crypto.SavePublicKeyPEM(path+".pub", pub); err != nil {
		return nil, fmt.Errorf("save public key: %w", err)
	}
	log.Printf("Generated new Ed25519 key pair: %s (public: %s.pub)", path, path)
	return priv, nil
}

type queuedBatch struct {
	signed  *batch.SignedBatch
	payload []byte
}

type runtime struct {
	cfg       *Config
	private   ed25519.PrivateKey
	spool     *spool.Spool
	state     *agentstate.State
	client    *ingest.Client
	chainHead chain.Hash
	prevBatch chain.Hash
	batchID   uint64
	batchSeq  uint64
	nextSeq   uint64
	cursors   map[string]agentstate.FileCursor
	pending   []spool.Entry
	oldest    time.Time
	queue     []queuedBatch
}

func newRuntime(cfg *Config, private ed25519.PrivateKey) (*runtime, error) {
	journal, err := spool.Open(cfg.SpoolDir)
	if err != nil {
		return nil, err
	}
	r := &runtime{
		cfg:     cfg,
		private: private,
		spool:   journal,
		client:  ingest.NewClient(cfg.ReceiverURL, cfg.ReceiverToken),
		cursors: make(map[string]agentstate.FileCursor),
	}
	fail := func(err error) (*runtime, error) {
		journal.Close()
		return nil, err
	}

	r.state, err = agentstate.Load(cfg.StatePath, cfg.AgentID)
	if err != nil {
		return fail(err)
	}
	r.chainHead, err = r.state.ChainHeadHash()
	if err != nil {
		return fail(err)
	}
	r.prevBatch, err = r.state.PrevBatchHashValue()
	if err != nil {
		return fail(err)
	}
	r.batchID = r.state.NextBatchID
	r.batchSeq = r.state.CommittedSeq + 1
	r.nextSeq = r.batchSeq
	for path, cursor := range r.state.Files {
		r.cursors[path] = cursor
	}

	stored, err := journal.ReadBatches()
	if err != nil {
		return fail(err)
	}
	public := private.Public().(ed25519.PublicKey)
	for _, item := range stored {
		sb, err := batch.ParseWire(item.Payload)
		if err != nil {
			return fail(fmt.Errorf("parse spooled batch %d: %w", item.BatchID, err))
		}
		if item.BatchID < r.state.NextBatchID {
			if err := journal.DeleteBatch(item.BatchID); err != nil {
				return fail(err)
			}
			continue
		}
		if item.BatchID != r.batchID {
			return fail(fmt.Errorf("spooled batch gap: expected %d, found %d", r.batchID, item.BatchID))
		}
		if sb.Header.AgentID != cfg.AgentID || sb.Header.PrevBatchHash != r.prevBatch {
			return fail(fmt.Errorf("spooled batch %d does not continue agent state", item.BatchID))
		}
		if sb.Header.Kind == batch.KindData {
			if sb.Header.FirstSeq != r.batchSeq || sb.Header.FirstPrevHash != r.chainHead {
				return fail(fmt.Errorf("spooled batch %d does not continue entry chain", item.BatchID))
			}
		} else if sb.Header.FirstSeq != r.batchSeq || sb.Header.FirstPrevHash != r.chainHead || sb.Header.LastHash != r.chainHead {
			return fail(fmt.Errorf("spooled heartbeat %d does not continue entry chain", item.BatchID))
		}
		if err := sb.Verify(public); err != nil {
			return fail(fmt.Errorf("spooled batch %d verification: %w", item.BatchID, err))
		}
		batchHash, err := sb.Header.Hash()
		if err != nil {
			return fail(err)
		}
		r.queue = append(r.queue, queuedBatch{signed: sb, payload: item.Payload})
		r.prevBatch = batchHash
		r.batchID++
		r.chainHead = sb.Header.LastHash
		if sb.Header.Kind == batch.KindData {
			r.batchSeq = sb.Header.LastSeq + 1
			r.nextSeq = r.batchSeq
		}
	}

	entries, err := journal.ReadAll()
	if err != nil {
		return fail(err)
	}
	expected := r.state.CommittedSeq + 1
	for _, entry := range entries {
		if entry.Sequence < expected {
			continue
		}
		if entry.Sequence != expected {
			return fail(fmt.Errorf("spool sequence gap: expected %d, found %d", expected, entry.Sequence))
		}
		expected++
		r.cursors[entry.Source] = agentstate.FileCursor{Inode: entry.Inode, Offset: entry.Offset}
		if entry.Sequence >= r.batchSeq {
			r.pending = append(r.pending, entry)
		}
		r.nextSeq = entry.Sequence + 1
	}
	if r.nextSeq < r.batchSeq {
		r.nextSeq = r.batchSeq
	}
	if uint64(len(r.pending)) != r.nextSeq-r.batchSeq {
		return fail(fmt.Errorf("spool does not contain the complete unbatched sequence"))
	}
	if len(r.pending) > 0 {
		r.oldest = time.Unix(0, r.pending[0].TimestampNs)
	}
	return r, nil
}

func (r *runtime) addLine(line tailer.Line) error {
	entry := spool.Entry{
		Sequence:    r.nextSeq,
		TimestampNs: time.Now().UnixNano(),
		Source:      line.Path,
		Inode:       line.Inode,
		Offset:      line.Offset,
		Message:     append([]byte(nil), line.Data...),
	}
	if err := r.spool.Append(entry); err != nil {
		return err
	}
	if len(r.pending) == 0 {
		r.oldest = time.Unix(0, entry.TimestampNs)
	}
	r.pending = append(r.pending, entry)
	r.cursors[line.Path] = agentstate.FileCursor{Inode: line.Inode, Offset: line.Offset}
	r.nextSeq++
	return nil
}

func (r *runtime) flushData(ctx context.Context) error {
	if len(r.pending) > 0 {
		if err := r.queueData(); err != nil {
			return err
		}
	}
	return r.drain(ctx)
}

// queueData signs and durably queues the current entries without attempting
// network delivery. Keeping this separate makes crash recovery deterministic.
func (r *runtime) queueData() error {
	if len(r.pending) == 0 {
		return nil
	}
	chained := make([]chain.Entry, len(r.pending))
	head := r.chainHead
	for i, entry := range r.pending {
		if entry.Sequence != r.batchSeq+uint64(i) {
			return fmt.Errorf("pending sequence gap at entry %d", i)
		}
		linked, err := chain.Link(head, chain.Entry{
			AgentID:     r.cfg.AgentID,
			Seq:         entry.Sequence,
			TimestampNs: entry.TimestampNs,
			Source:      entry.Source,
			Raw:         entry.Message,
		})
		if err != nil {
			return err
		}
		chained[i] = linked
		head = linked.Hash
	}
	sb, err := batch.NewDataBatch(r.cfg.AgentID, KeyID, r.batchID, chained, r.prevBatch)
	if err != nil {
		return err
	}
	if err := r.enqueue(sb, head, sb.Header.LastSeq+1); err != nil {
		return err
	}
	r.pending = nil
	r.oldest = time.Time{}
	return nil
}

func (r *runtime) heartbeat(ctx context.Context) error {
	if len(r.pending) > 0 {
		if err := r.flushData(ctx); err != nil {
			return err
		}
	}
	if len(r.queue) > 0 {
		return r.drain(ctx)
	}
	sb, err := batch.NewHeartbeatBatch(r.cfg.AgentID, KeyID, r.batchID, r.chainHead, r.batchSeq, r.prevBatch)
	if err != nil {
		return err
	}
	if err := r.enqueue(sb, r.chainHead, r.batchSeq); err != nil {
		return err
	}
	return r.drain(ctx)
}

func (r *runtime) enqueue(sb *batch.SignedBatch, head chain.Hash, nextBatchSeq uint64) error {
	signature, err := sb.Header.Sign(r.private)
	if err != nil {
		return err
	}
	sb.Signature = signature
	payload, err := sb.MarshalWire()
	if err != nil {
		return err
	}
	if err := r.spool.SaveBatch(sb.Header.BatchID, payload); err != nil {
		return err
	}
	batchHash, err := sb.Header.Hash()
	if err != nil {
		return err
	}
	r.queue = append(r.queue, queuedBatch{signed: sb, payload: payload})
	r.chainHead = head
	r.batchSeq = nextBatchSeq
	r.prevBatch = batchHash
	r.batchID++
	return nil
}

func (r *runtime) drain(parent context.Context) error {
	for len(r.queue) > 0 {
		item := r.queue[0]
		header := item.signed.Header
		batchHash, err := header.Hash()
		if err != nil {
			return err
		}
		expectedHash := hex.EncodeToString(batchHash[:])

		if r.state.NextBatchID == header.BatchID {
			ctx, cancel := context.WithTimeout(parent, 90*time.Second)
			ack, err := r.client.Send(ctx, item.payload)
			cancel()
			if err != nil {
				return err
			}
			if ack.BatchID != header.BatchID || ack.BatchHash != expectedHash {
				return fmt.Errorf("acknowledgement mismatch: got batch %d hash %s", ack.BatchID, ack.BatchHash)
			}

			next := *r.state
			next.Files = cloneCursors(r.cursors)
			next.ChainHead = hex.EncodeToString(header.LastHash[:])
			next.PrevBatchHash = expectedHash
			next.NextBatchID = header.BatchID + 1
			if header.Kind == batch.KindData {
				next.CommittedSeq = header.LastSeq
			}
			if err := agentstate.Save(r.cfg.StatePath, &next); err != nil {
				return err
			}
			r.state = &next
		} else if r.state.NextBatchID < header.BatchID {
			return fmt.Errorf("committed batch gap: state expects %d, queue has %d", r.state.NextBatchID, header.BatchID)
		}

		if header.Kind == batch.KindData {
			if err := r.spool.Compact(header.LastSeq); err != nil {
				return err
			}
		}
		if err := r.spool.DeleteBatch(header.BatchID); err != nil {
			return err
		}
		r.queue = r.queue[1:]
		log.Printf("Acknowledged batch %d agent=%s entries=%d", header.BatchID, header.AgentID, header.Count)
	}
	return nil
}

func cloneCursors(source map[string]agentstate.FileCursor) map[string]agentstate.FileCursor {
	clone := make(map[string]agentstate.FileCursor, len(source))
	for path, cursor := range source {
		clone[path] = cursor
	}
	return clone
}

func run(cfg *Config) error {
	private, err := loadOrGenerateKey(cfg.KeyPath)
	if err != nil {
		return fmt.Errorf("key setup: %w", err)
	}
	r, err := newRuntime(cfg, private)
	if err != nil {
		return fmt.Errorf("recover agent: %w", err)
	}
	defer r.spool.Close()

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	if err := r.drain(ctx); err != nil && ctx.Err() == nil {
		log.Printf("Initial spool delivery pending: %v", err)
	}

	lineCh := make(chan tailer.Line, 1000)
	cursors := make(map[string]tailer.Cursor, len(r.cursors))
	for path, cursor := range r.cursors {
		cursors[path] = tailer.Cursor{Inode: cursor.Inode, Offset: cursor.Offset}
	}
	fileTailer, err := tailer.New(tailer.Config{
		Paths:        cfg.LogPaths,
		Cursors:      cursors,
		StartAtEnd:   cfg.StartAtEnd,
		MaxLineBytes: cfg.MaxLineBytes,
	}, lineCh)
	if err != nil {
		return err
	}
	fileTailer.Start()
	defer fileTailer.Stop()

	flushTicker := time.NewTicker(500 * time.Millisecond)
	defer flushTicker.Stop()
	var heartbeatC <-chan time.Time
	var heartbeatTicker *time.Ticker
	if cfg.Heartbeat > 0 {
		heartbeatTicker = time.NewTicker(cfg.Heartbeat)
		heartbeatC = heartbeatTicker.C
		defer heartbeatTicker.Stop()
	}

	for {
		select {
		case <-ctx.Done():
			fileTailer.Stop()
			for draining := true; draining; {
				select {
				case line := <-lineCh:
					if err := r.addLine(line); err != nil {
						return fmt.Errorf("spool shutdown line: %w", err)
					}
				default:
					draining = false
				}
			}
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
			defer cancel()
			if err := r.flushData(shutdownCtx); err != nil {
				log.Printf("Shutdown delivery remains spooled: %v", err)
			}
			return nil

		case line := <-lineCh:
			if err := r.addLine(line); err != nil {
				return fmt.Errorf("spool log line: %w", err)
			}
			if len(r.pending) >= cfg.MaxEntries {
				if err := r.flushData(ctx); err != nil && ctx.Err() == nil {
					log.Printf("Batch delivery remains spooled: %v", err)
				}
			}

		case <-flushTicker.C:
			if cfg.MaxAge > 0 && len(r.pending) > 0 && time.Since(r.oldest) >= cfg.MaxAge {
				if err := r.flushData(ctx); err != nil && ctx.Err() == nil {
					log.Printf("Timed batch delivery remains spooled: %v", err)
				}
			}

		case <-heartbeatC:
			if err := r.heartbeat(ctx); err != nil && ctx.Err() == nil {
				log.Printf("Heartbeat delivery remains spooled: %v", err)
			}
		}
	}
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
