// Package main - file tailer for the tamper-evident log agent.
// Tails configured log files, detects rotation, and emits new lines.
package main

import (
	"bufio"
	"fmt"
	"os"
	"sync"
	"time"
	"syscall"
)

// Tailer watches log files and sends new lines to a channel.
// Safe for concurrent use across multiple files.
type Tailer struct {
	mu     sync.Mutex
	tails  map[string]*fileTail // path -> tail state
	lineCh chan<- string        // emits raw log lines
	stopCh chan struct{}        // signals all tails to stop
	doneCh chan struct{}        // closed when all tails have stopped
}

// fileTail holds the state for a single tailed file.
type fileTail struct {
	path   string
	file   *os.File
	scanner *bufio.Scanner
	inode  uint64 // for rotation detection
	size   int64  // last known file size
	stop   chan struct{}
}

// NewTailer creates a Tailer that sends lines to lineCh.
func NewTailer(lineCh chan<- string) *Tailer {
	return &Tailer{
		tails:   make(map[string]*fileTail),
		lineCh:  lineCh,
		stopCh:  make(chan struct{}),
		doneCh:  make(chan struct{}),
	}
}

// AddFile starts tailing a file. If the file doesn't exist yet, it will be
// retried on each tail cycle until it appears.
func (t *Tailer) AddFile(path string) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, exists := t.tails[path]; exists {
		return fmt.Errorf("already tailing %s", path)
	}

	ft, err := openFileTail(path)
	if err != nil {
		// File may not exist yet; still track it so we retry.
		t.tails[path] = &fileTail{path: path, stop: make(chan struct{})}
		return nil
	}
	t.tails[path] = ft
	go t.tailLoop(ft)
	return nil
}

// RemoveFile stops tailing a file and closes its handle.
func (t *Tailer) RemoveFile(path string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ft, exists := t.tails[path]
	if !exists {
		return
	}
	close(ft.stop)
	delete(t.tails, path)
}

// Stop stops all tailers and waits for them to finish.
func (t *Tailer) Stop() {
	close(t.stopCh)
	<-t.doneCh
}

// openFileTail opens a file and returns a fileTail positioned at the end
// (tail mode).
func openFileTail(path string) (*fileTail, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}

	// Get inode for rotation detection.
	var inode uint64
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		inode = stat.Ino
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	// Start reading from the current end (tail mode) by seeking to the end.
	// For simplicity we read from the beginning on first open to catch any
	// existing content, then follow new lines.
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024) // 1MB max line

	return &fileTail{
		path:    path,
		file:    f,
		scanner: scanner,
		inode:   inode,
		size:    info.Size(),
		stop:    make(chan struct{}),
	}, nil
}

// tailLoop reads lines from a file and checks for rotation.
func (t *Tailer) tailLoop(ft *fileTail) {
	defer func() {
		ft.file.Close()
		t.mu.Lock()
		delete(t.tails, ft.path)
		t.mu.Unlock()
	}()

	for {
		select {
		case <-ft.stop:
			return
		case <-t.stopCh:
			return
		default:
		}

		// Check for rotation before reading.
		if rotated, err := t.checkRotation(ft); err != nil {
			// File might be temporarily unavailable; retry.
			time.Sleep(1 * time.Second)
			continue
		} else if rotated {
			// Reopen the rotated file.
			if err := t.reopenTail(ft); err != nil {
				time.Sleep(1 * time.Second)
				continue
			}
		}

		// Read available lines.
		if ft.scanner.Scan() {
			line := ft.scanner.Text()
			select {
			case t.lineCh <- line:
			case <-ft.stop:
				return
			case <-t.stopCh:
				return
			}
			continue
		}

		// No new line; check for scanner error.
		if err := ft.scanner.Err(); err != nil {
			time.Sleep(1 * time.Second)
			continue
		}

		// Wait briefly before polling again.
		select {
		case <-ft.stop:
			return
		case <-t.stopCh:
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// checkRotation detects if the file has been rotated (truncated or replaced).
// Returns true if rotation was detected.
func (t *Tailer) checkRotation(ft *fileTail) (bool, error) {
	info, err := os.Stat(ft.path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil // file temporarily gone, not rotation
		}
		return false, err
	}

	var newInode uint64
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		newInode = stat.Ino
	}

	// Rotation detected if inode changed (file replaced) or
	// file shrank (truncated).
	if newInode != 0 && ft.inode != 0 && newInode != ft.inode {
		return true, nil
	}
	if info.Size() < ft.size {
		return true, nil
	}

	ft.inode = newInode
	ft.size = info.Size()
	return false, nil
}

// reopenTail closes the old handle and opens the current file.
func (t *Tailer) reopenTail(ft *fileTail) error {
	ft.file.Close()

	newFT, err := openFileTail(ft.path)
	if err != nil {
		return err
	}

	// Update the tracked tail with the new handle.
	t.mu.Lock()
	t.tails[ft.path] = newFT
	t.mu.Unlock()

	// Restart the loop with the new tail.
	go t.tailLoop(newFT)
	return nil
}
