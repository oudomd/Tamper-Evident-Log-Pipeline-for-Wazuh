// Package tailer follows log files, including files that appear later,
// copytruncate, and inode-based rotation.
package tailer

import (
	"context"
	"crypto/sha256"
	"fmt"
	"hash"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

// Cursor identifies a durable position in a source file.
type Cursor struct {
	Inode  uint64
	Offset int64
}

// Line is a complete log line. Offset points immediately after its newline.
type Line struct {
	Path   string
	Inode  uint64
	Offset int64
	Data   []byte
}

// Config controls a set of file followers.
type Config struct {
	Paths        []string
	Cursors      map[string]Cursor
	StartAtEnd   bool
	PollInterval time.Duration
	MaxLineBytes int
}

// Tailer owns one follower goroutine per path.
type Tailer struct {
	cfg    Config
	lineCh chan<- Line
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
}

// New validates configuration and constructs a tailer.
func New(cfg Config, lineCh chan<- Line) (*Tailer, error) {
	if len(cfg.Paths) == 0 {
		return nil, fmt.Errorf("at least one log path is required")
	}
	if lineCh == nil {
		return nil, fmt.Errorf("line channel is required")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 200 * time.Millisecond
	}
	if cfg.MaxLineBytes <= 0 {
		cfg.MaxLineBytes = 1024 * 1024
	}
	if cfg.Cursors == nil {
		cfg.Cursors = make(map[string]Cursor)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Tailer{cfg: cfg, lineCh: lineCh, ctx: ctx, cancel: cancel}, nil
}

// Start begins following all configured paths.
func (t *Tailer) Start() {
	for _, path := range t.cfg.Paths {
		ft := &fileTail{
			tailer:  t,
			path:    path,
			cursor:  t.cfg.Cursors[path],
			parser:  newLineParser(t.cfg.Cursors[path].Offset, t.cfg.MaxLineBytes),
			started: t.cfg.Cursors[path].Inode != 0 || t.cfg.Cursors[path].Offset != 0,
		}
		t.wg.Add(1)
		go ft.run()
	}
}

// Stop cancels all followers and waits for them to exit.
func (t *Tailer) Stop() {
	t.once.Do(t.cancel)
	t.wg.Wait()
}

type fileTail struct {
	tailer  *Tailer
	path    string
	cursor  Cursor
	parser  *lineParser
	started bool
}

func (f *fileTail) run() {
	defer f.tailer.wg.Done()
	for {
		if err := f.poll(); err != nil && f.tailer.ctx.Err() == nil {
			// Missing files, permission errors, and short-lived rotation states
			// are retried on the next polling cycle.
			_ = err
		}
		select {
		case <-f.tailer.ctx.Done():
			return
		case <-time.After(f.tailer.cfg.PollInterval):
		}
	}
}

func (f *fileTail) poll() error {
	info, err := os.Stat(f.path)
	if err != nil {
		return err
	}
	inode := inodeOf(info)

	if !f.started {
		f.cursor.Inode = inode
		if f.tailer.cfg.StartAtEnd {
			f.cursor.Offset = info.Size()
		}
		f.parser = newLineParser(f.cursor.Offset, f.tailer.cfg.MaxLineBytes)
		f.started = true
		return nil
	}

	if f.cursor.Inode != 0 && inode != f.cursor.Inode {
		f.cursor = Cursor{Inode: inode}
		f.parser = newLineParser(0, f.tailer.cfg.MaxLineBytes)
		if err := f.emit([]byte(fmt.Sprintf("[LOG_ROTATED path=%s]", f.path)), 0); err != nil {
			return err
		}
	} else if info.Size() < f.cursor.Offset {
		f.cursor.Offset = 0
		f.parser = newLineParser(0, f.tailer.cfg.MaxLineBytes)
		if err := f.emit([]byte(fmt.Sprintf("[LOG_TRUNCATED path=%s]", f.path)), 0); err != nil {
			return err
		}
	}

	if info.Size() == f.cursor.Offset {
		return nil
	}
	file, err := os.Open(f.path)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Seek(f.cursor.Offset, io.SeekStart); err != nil {
		return err
	}

	buf := make([]byte, 64*1024)
	for {
		n, readErr := file.Read(buf)
		if n > 0 {
			if err := f.parser.consume(buf[:n], f.emit); err != nil {
				return err
			}
			f.cursor.Offset = f.parser.offset
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
		select {
		case <-f.tailer.ctx.Done():
			return f.tailer.ctx.Err()
		default:
		}
	}
}

func (f *fileTail) emit(data []byte, offset int64) error {
	line := Line{Path: f.path, Inode: f.cursor.Inode, Offset: offset, Data: append([]byte(nil), data...)}
	select {
	case f.tailer.lineCh <- line:
		return nil
	case <-f.tailer.ctx.Done():
		return f.tailer.ctx.Err()
	}
}

func inodeOf(info os.FileInfo) uint64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return stat.Ino
	}
	return 0
}

type lineParser struct {
	offset   int64
	max      int
	partial  []byte
	oversize bool
	total    int64
	digest   hash.Hash
}

func newLineParser(offset int64, max int) *lineParser {
	return &lineParser{offset: offset, max: max}
}

func (p *lineParser) consume(data []byte, emit func([]byte, int64) error) error {
	for len(data) > 0 {
		newline := -1
		for i, b := range data {
			if b == '\n' {
				newline = i
				break
			}
		}
		if newline < 0 {
			p.append(data)
			p.offset += int64(len(data))
			return nil
		}

		segment := data[:newline]
		p.append(segment)
		p.offset += int64(len(segment) + 1)
		var line []byte
		if p.oversize {
			line = []byte(fmt.Sprintf("[OVERSIZE %d bytes sha256=%x]", p.total, p.digest.Sum(nil)))
		} else {
			line = append([]byte(nil), p.partial...)
		}
		if err := emit(line, p.offset); err != nil {
			return err
		}
		p.resetLine()
		data = data[newline+1:]
	}
	return nil
}

func (p *lineParser) append(segment []byte) {
	if p.oversize {
		p.total += int64(len(segment))
		_, _ = p.digest.Write(segment)
		return
	}
	if len(p.partial)+len(segment) > p.max {
		p.total = int64(len(p.partial) + len(segment))
		p.digest = sha256.New()
		_, _ = p.digest.Write(p.partial)
		_, _ = p.digest.Write(segment)
		p.partial = nil
		p.oversize = true
		return
	}
	p.partial = append(p.partial, segment...)
}

func (p *lineParser) resetLine() {
	p.partial = p.partial[:0]
	p.oversize = false
	p.total = 0
	p.digest = nil
}
