package tailer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func waitLine(t *testing.T, lines <-chan Line) Line {
	t.Helper()
	select {
	case line := <-lines:
		return line
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for log line")
		return Line{}
	}
}

func TestTailerFollowsFilesAndRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "application.log")
	lines := make(chan Line, 32)
	follower, err := New(Config{Paths: []string{path}, PollInterval: 10 * time.Millisecond, MaxLineBytes: 16}, lines)
	if err != nil {
		t.Fatal(err)
	}
	follower.Start()

	if err := os.WriteFile(path, []byte("one\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := string(waitLine(t, lines).Data); got != "one" {
		t.Fatalf("got %q", got)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("two\nthree"); err != nil {
		t.Fatal(err)
	}
	file.Close()
	if got := string(waitLine(t, lines).Data); got != "two" {
		t.Fatalf("got %q", got)
	}
	select {
	case line := <-lines:
		t.Fatalf("partial line emitted early: %q", line.Data)
	case <-time.After(50 * time.Millisecond):
	}
	file, _ = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	_, _ = file.WriteString("\n12345678901234567\n")
	file.Close()
	if got := string(waitLine(t, lines).Data); got != "three" {
		t.Fatalf("got %q", got)
	}
	if got := string(waitLine(t, lines).Data); !strings.Contains(got, "[OVERSIZE 17 bytes sha256=") {
		t.Fatalf("expected oversize marker, got %q", got)
	}

	if err := os.WriteFile(path, []byte("new\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := string(waitLine(t, lines).Data); !strings.Contains(got, "[LOG_TRUNCATED") {
		t.Fatalf("expected truncation marker, got %q", got)
	}
	if got := string(waitLine(t, lines).Data); got != "new" {
		t.Fatalf("got %q after truncation", got)
	}

	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("rotated\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := string(waitLine(t, lines).Data); !strings.Contains(got, "[LOG_ROTATED") {
		t.Fatalf("expected rotation marker, got %q", got)
	}
	if got := string(waitLine(t, lines).Data); got != "rotated" {
		t.Fatalf("got %q after rotation", got)
	}

	stopped := make(chan struct{})
	go func() {
		follower.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("tailer Stop deadlocked")
	}
}
