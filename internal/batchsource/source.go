// Package batchsource retrieves stored wire batches for verification.
package batchsource

import (
	"bufio"
	"context"
	"fmt"
	"os"
)

// Source returns independent wire documents. Callers are responsible for
// grouping and ordering them by agent and batch ID.
type Source interface {
	Fetch(context.Context) ([][]byte, error)
}

// FileSource reads the receiver's JSONL archive on every verification cycle.
type FileSource struct {
	Path string
}

// Fetch implements Source.
func (s FileSource) Fetch(ctx context.Context) ([][]byte, error) {
	file, err := os.Open(s.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("open batch archive: %w", err)
	}
	defer file.Close()

	var documents [][]byte
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	line := 0
	for scanner.Scan() {
		line++
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		if len(scanner.Bytes()) == 0 {
			continue
		}
		documents = append(documents, append([]byte(nil), scanner.Bytes()...))
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read batch archive line %d: %w", line, err)
	}
	return documents, nil
}
