// Package verifierstate persists verification high-water marks atomically.
package verifierstate

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/chain"
	"github.com/sherlocked/tamper-evident-log-pipeline/internal/verify"
)

const Version = 1

// Mark is the JSON representation of a verification high-water mark.
type Mark struct {
	BatchID       uint64    `json:"batch_id"`
	BatchHash     string    `json:"batch_hash"`
	LastSeq       uint64    `json:"last_seq"`
	LastHash      string    `json:"last_hash"`
	LastCreatedNs int64     `json:"last_created_ns"`
	LastVerified  time.Time `json:"last_verified"`
}

// State contains all known agent positions.
type State struct {
	Version int             `json:"version"`
	Agents  map[string]Mark `json:"agents"`
	path    string
}

// Load opens a state file, returning an empty state when it does not exist.
func Load(path string) (*State, error) {
	state := &State{Version: Version, Agents: make(map[string]Mark), path: path}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return state, nil
		}
		return nil, fmt.Errorf("read verifier state: %w", err)
	}
	if err := json.Unmarshal(data, state); err != nil {
		return nil, fmt.Errorf("parse verifier state: %w", err)
	}
	state.path = path
	if state.Version != Version {
		return nil, fmt.Errorf("unsupported verifier state version %d", state.Version)
	}
	if state.Agents == nil {
		state.Agents = make(map[string]Mark)
	}
	for agentID, mark := range state.Agents {
		if _, err := mark.VerifyMark(); err != nil {
			return nil, fmt.Errorf("agent %s: %w", agentID, err)
		}
	}
	return state, nil
}

// Set validates and records a newly verified position.
func (s *State) Set(agentID string, verified verify.HighWaterMark) {
	s.Agents[agentID] = Mark{
		BatchID:       verified.BatchID,
		BatchHash:     hex.EncodeToString(verified.BatchHash[:]),
		LastSeq:       verified.LastSeq,
		LastHash:      hex.EncodeToString(verified.LastHash[:]),
		LastCreatedNs: verified.LastCreatedNs,
		LastVerified:  verified.LastVerified,
	}
}

// Save atomically replaces the state file.
func (s *State) Save() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return fmt.Errorf("create verifier state directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".verifier-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create verifier state: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	encoder := json.NewEncoder(tmp)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(s); err != nil {
		tmp.Close()
		return fmt.Errorf("encode verifier state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync verifier state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, s.path); err != nil {
		return fmt.Errorf("replace verifier state: %w", err)
	}
	dir, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync verifier state directory: %w", err)
	}
	return nil
}

// VerifyMark decodes the durable representation.
func (m Mark) VerifyMark() (verify.HighWaterMark, error) {
	batchHash, err := decodeHash("batch_hash", m.BatchHash)
	if err != nil {
		return verify.HighWaterMark{}, err
	}
	lastHash, err := decodeHash("last_hash", m.LastHash)
	if err != nil {
		return verify.HighWaterMark{}, err
	}
	if m.BatchID == 0 {
		return verify.HighWaterMark{}, fmt.Errorf("batch_id must be greater than zero")
	}
	return verify.HighWaterMark{
		BatchID:       m.BatchID,
		BatchHash:     batchHash,
		LastSeq:       m.LastSeq,
		LastHash:      lastHash,
		LastCreatedNs: m.LastCreatedNs,
		LastVerified:  m.LastVerified,
	}, nil
}

func decodeHash(field, value string) (chain.Hash, error) {
	var hash chain.Hash
	if len(value) != hex.EncodedLen(len(hash)) {
		return hash, fmt.Errorf("%s must be 64 lowercase hex characters", field)
	}
	if _, err := hex.Decode(hash[:], []byte(value)); err != nil {
		return hash, fmt.Errorf("%s: %w", field, err)
	}
	return hash, nil
}
