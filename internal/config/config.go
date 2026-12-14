// Package config defines YAML configuration shared by the services.
package config

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// AgentConfig is the optional YAML representation of agent settings.
type AgentConfig struct {
	ReceiverURL   string `yaml:"receiver_url"`
	ReceiverToken string `yaml:"receiver_token"`
	AgentID       string `yaml:"agent_id"`
	KeyPath       string `yaml:"key_path"`
	StatePath     string `yaml:"state_path"`
	LogPaths      string `yaml:"log_paths"`
	SpoolDir      string `yaml:"spool_dir"`
	MaxEntries    int    `yaml:"max_entries"`
	MaxAge        string `yaml:"max_age"`
	Heartbeat     string `yaml:"heartbeat"`
}

// AllowlistEntry pins a trusted agent public key.
type AllowlistEntry struct {
	AgentID   string `yaml:"agent_id"`
	KeyID     string `yaml:"key_id"`
	PubKeyPEM string `yaml:"public_key_pem"`
	ValidFrom string `yaml:"valid_from,omitempty"`
	ValidTo   string `yaml:"valid_to,omitempty"`
}

// VerifierConfig is the verifier YAML file schema.
type VerifierConfig struct {
	ArchiveFile      string           `yaml:"archive_file"`
	AlertFile        string           `yaml:"alert_file"`
	StateFile        string           `yaml:"state_file"`
	Interval         string           `yaml:"interval"`
	Heartbeat        string           `yaml:"heartbeat"`
	TruncationFactor int              `yaml:"truncation_factor"`
	Allowlist        []AllowlistEntry `yaml:"allowlist"`
}

// ParseDuration parses a Go duration such as 30s or 24h.
func ParseDuration(value string) (time.Duration, error) {
	if value == "" {
		return 0, fmt.Errorf("empty duration")
	}
	return time.ParseDuration(value)
}

// LoadYAML strictly loads a YAML configuration file.
func LoadYAML(path string, out interface{}) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config %s: %w", path, err)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("parse config %s: %w", path, err)
	}
	var extra interface{}
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("parse config %s: multiple YAML documents are not allowed", path)
		}
		return fmt.Errorf("parse config %s: %w", path, err)
	}
	return nil
}
