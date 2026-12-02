// Command verifier runs the tamper-evident log verifier on the SIEM server.
// It periodically fetches batches from OpenSearch via the Wazuh API,
// verifies hash chains and signatures, and injects CRITICAL alerts on tamper.
//
// Phase 3 implements the full pipeline. This is a compileable stub.
package main

import (
	"fmt"
	"os"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/log"
)

func main() {
	logger := log.New("verifier")
	logger.Info("verifier starting")

	if err := run(); err != nil {
		logger.Error("verifier failed", "err", err)
		os.Exit(1)
	}
}

func run() error {
	return fmt.Errorf("verifier pipeline not yet implemented — see PLAN.md Phase 3")
}
