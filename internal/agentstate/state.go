// Package agentstate persists the agent's committed chain position and file
// cursors. A state file only advances after the receiver acknowledges a batch.
package agentstate

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/batch"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
)

const Version = 1

// FileCursor is the last fully spooled position in a log file.
type FileCursor struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

// State is the durable, acknowledged position of an agent.
type State struct {
	Version       int                   `json:"version"`
	AgentID       string                `json:"agent_id"`
	CommittedSeq  uint64                `json:"committed_seq"`
	ChainHead     string                `json:"chain_head"`
	NextBatchID   uint64                `json:"next_batch_id"`
	PrevBatchHash string                `json:"prev_batch_hash"`
	Files         map[string]FileCursor `json:"files"`
}

// New returns the initial state for a new agent.
func New(agentID string) *State {
	head := chain.Genesis(agentID)
	batchHead := batch.BatchGenesis(agentID)
	return &State{
		Version:       Version,
		AgentID:       agentID,
		ChainHead:     hex.EncodeToString(head[:]),
		NextBatchID:   1,
		PrevBatchHash: hex.EncodeToString(batchHead[:]),
		Files:         make(map[string]FileCursor),
	}
}

// Load reads an agent state file. A missing file creates a new state.
func Load(path, agentID string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return New(agentID), nil
		}
		return nil, fmt.Errorf("read state: %w", err)
	}

	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse state: %w", err)
	}
	if st.Version != Version {
		return nil, fmt.Errorf("unsupported state version %d", st.Version)
	}
	if st.AgentID != agentID {
		return nil, fmt.Errorf("state belongs to agent %q, not %q", st.AgentID, agentID)
	}
	if st.NextBatchID == 0 {
		return nil, fmt.Errorf("state next_batch_id must be greater than zero")
	}
	if st.Files == nil {
		st.Files = make(map[string]FileCursor)
	}
	if _, err := st.ChainHeadHash(); err != nil {
		return nil, err
	}
	if _, err := st.PrevBatchHashValue(); err != nil {
		return nil, err
	}
	return &st, nil
}

// Save atomically replaces the state file.
func Save(path string, st *State) error {
	if st == nil {
		return fmt.Errorf("nil state")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary state: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod temporary state: %w", err)
	}
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(st); err != nil {
		tmp.Close()
		return fmt.Errorf("encode state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync temporary state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary state: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return err
	}
	return nil
}

// ChainHeadHash returns the decoded committed chain head.
func (s *State) ChainHeadHash() (chain.Hash, error) {
	return decodeHash("chain_head", s.ChainHead)
}

// PrevBatchHashValue returns the decoded committed batch hash.
func (s *State) PrevBatchHashValue() (chain.Hash, error) {
	return decodeHash("prev_batch_hash", s.PrevBatchHash)
}

func decodeHash(field, value string) (chain.Hash, error) {
	var out chain.Hash
	if len(value) != hex.EncodedLen(len(out)) {
		return out, fmt.Errorf("%s must be 64 lowercase hex characters", field)
	}
	if _, err := hex.Decode(out[:], []byte(value)); err != nil {
		return out, fmt.Errorf("%s: %w", field, err)
	}
	return out, nil
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open state directory: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync state directory: %w", err)
	}
	return nil
}
