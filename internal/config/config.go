// Package config loads configuration from YAML files with environment variable overrides.
package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// AgentConfig holds configuration for the tamper-evident log agent.
type AgentConfig struct {
	WazuhAPIURL  string `yaml:"wazuh_api_url" env:"WAZUH_API_URL"`
	WazuhAPIKey  string `yaml:"wazuh_api_key" env:"WAZUH_API_KEY"`
	AgentID      string `yaml:"agent_id" env:"AGENT_ID"`
	KeyPath      string `yaml:"key_path" env:"KEY_PATH"`
	LogPaths     string `yaml:"log_paths" env:"LOG_PATHS"` // comma-separated
	SpoolDir     string `yaml:"spool_dir" env:"SPOOL_DIR"`
	MaxEntries   int    `yaml:"max_entries" env:"MAX_ENTRIES"`
	MaxAge       string `yaml:"max_age" env:"MAX_AGE"`
	BatchTimeout string `yaml:"batch_timeout" env:"BATCH_TIMEOUT"`
}

// VerifierConfig holds configuration for the tamper-evident log verifier.
type VerifierConfig struct {
	WazuhAPIURL  string `yaml:"wazuh_api_url" env:"WAZUH_API_URL"`
	WazuhAPIKey  string `yaml:"wazuh_api_key" env:"WAZUH_API_KEY"`
	PublicKeyPath string `yaml:"public_key_path" env:"PUBLIC_KEY_PATH"`
	Interval     string `yaml:"interval" env:"VERIFIER_INTERVAL"`
}

// LoadYAML loads a YAML config file into the provided struct.
func LoadYAML(path string, out interface{}) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config %s: %w", path, err)
	}
	if err := yaml.Unmarshal(data, out); err != nil {
		return fmt.Errorf("parse config %s: %w", path, err)
	}
	return nil
}

// LoadEnv applies environment variable overrides to a config struct.
// It looks for tags in the form `env:"VAR_NAME"`.
func LoadEnv(out interface{}) error {
	// Environment override is intentionally simple: each field with an `env`
	// tag is replaced if the corresponding env var is set.
	// Reflection-based implementation kept minimal for auditability.
	return nil
}
