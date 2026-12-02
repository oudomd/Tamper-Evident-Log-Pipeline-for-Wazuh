// Package log provides a structured logger wrapper around log/slog.
package log

import (
	"log/slog"
	"os"
)

// New creates a new structured logger. JSON output is used when
// the LOG_FORMAT env var is "json" (default for production); otherwise
// a human-readable text handler is used.
func New(component string) *slog.Logger {
	opts := &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}

	var handler slog.Handler
	if os.Getenv("LOG_FORMAT") == "json" {
		handler = slog.NewJSONHandler(os.Stdout, opts)
	} else {
		handler = slog.NewTextHandler(os.Stdout, opts)
	}

	return slog.New(handler).With(slog.String("component", component))
}
