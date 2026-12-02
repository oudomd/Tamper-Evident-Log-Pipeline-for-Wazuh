// Command agent runs the tamper-evident log agent on a monitored endpoint.
// It tails configured log files, builds a SHA-256 hash chain, signs batches
// with Ed25519, and POSTs them to the Wazuh API.
//
// Phase 2 implements the full pipeline. This is a compileable stub.
package main

import (
	"fmt"
	"os"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/log"
)

func main() {
	logger := log.New("agent")
	logger.Info("agent starting")

	if err := run(); err != nil {
		logger.Error("agent failed", "err", err)
		os.Exit(1)
	}
}

func run() error {
	return fmt.Errorf("agent pipeline not yet implemented — see PLAN.md Phase 2")
}
