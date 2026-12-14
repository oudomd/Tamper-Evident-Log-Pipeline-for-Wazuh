// Package canonical provides length-prefixed binary encoding for all data
// that is hashed or signed. Never use encoding/json for crypto purposes.
//
// Domain separation: every encoded structure begins with an ASCII prefix
// ending in \x00 (e.g., "tamperlog/entry/v1\x00") so bytes valid for one
// purpose can never be reinterpreted for another.
package canonical

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
)

const (
	// MaxUint32 is the maximum length we accept for length-prefixed fields.
	// If a field exceeds this, encoding returns an error.
	MaxLen = math.MaxUint32
)

// Encoder builds a canonical byte slice. Methods append to the internal buffer
// and return the encoder for chaining. Call Sum() to get the final bytes.
type Encoder struct {
	buf []byte
}

// NewEncoder returns a fresh encoder with a pre-allocated buffer.
func NewEncoder() *Encoder {
	return &Encoder{buf: make([]byte, 0, 256)}
}

// Prefix writes a domain separation prefix (must end with \x00).
// Panics if prefix doesn't end with \x00 — domain prefixes are compile-time constants.
func (e *Encoder) Prefix(prefix string) *Encoder {
	if prefix == "" || prefix[len(prefix)-1] != '\x00' {
		panic("domain prefix must end with \\x00")
	}
	e.buf = append(e.buf, prefix...)
	return e
}

// U8 writes a single byte.
func (e *Encoder) U8(v uint8) *Encoder {
	e.buf = append(e.buf, v)
	return e
}

// U64 writes a uint64 as 8 bytes big-endian.
func (e *Encoder) U64(v uint64) *Encoder {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	e.buf = append(e.buf, b[:]...)
	return e
}

// I64 writes an int64 as 8 bytes big-endian (two's complement).
func (e *Encoder) I64(v int64) *Encoder {
	e.U64(uint64(v))
	return e
}

// Fixed32 writes exactly 32 raw bytes (for hashes). No length prefix.
func (e *Encoder) Fixed32(h [32]byte) *Encoder {
	e.buf = append(e.buf, h[:]...)
	return e
}

// CheckLength validates that a value can be encoded with the u32 length prefix.
// It is exported separately so the overflow path can be tested without
// allocating a multi-gigabyte slice.
func CheckLength(n int) error {
	if n < 0 || uint64(n) > MaxLen {
		return errors.New("bytes length exceeds MaxUint32")
	}
	return nil
}

// Bytes writes a byte slice with a u32 length prefix.
// Returns error if len(b) > MaxLen.
func (e *Encoder) Bytes(b []byte) error {
	if err := CheckLength(len(b)); err != nil {
		return err
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	e.buf = append(e.buf, lenBuf[:]...)
	e.buf = append(e.buf, b...)
	return nil
}

// String writes a UTF-8 string as Bytes (length-prefixed).
func (e *Encoder) String(s string) error {
	return e.Bytes([]byte(s))
}

// Sum returns the encoded bytes and resets the encoder for reuse.
func (e *Encoder) Sum() []byte {
	out := append([]byte(nil), e.buf...)
	e.buf = e.buf[:0]
	return out
}

// Decoder reads canonical binary data from a byte slice.
// Use for parsing in tests and verifier. Fail closed on any unexpected condition.
type Decoder struct {
	data []byte
	off  int
}

// NewDecoder creates a decoder for the given data.
func NewDecoder(data []byte) *Decoder {
	return &Decoder{data: data}
}

// Remaining returns the number of unread bytes.
func (d *Decoder) Remaining() int {
	return len(d.data) - d.off
}

// ReadU8 reads a single byte.
func (d *Decoder) ReadU8() (uint8, error) {
	if d.off >= len(d.data) {
		return 0, io.ErrUnexpectedEOF
	}
	v := d.data[d.off]
	d.off++
	return v, nil
}

// ReadU64 reads a uint64 (8 bytes big-endian).
func (d *Decoder) ReadU64() (uint64, error) {
	if d.off+8 > len(d.data) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.BigEndian.Uint64(d.data[d.off : d.off+8])
	d.off += 8
	return v, nil
}

// ReadI64 reads an int64 (8 bytes big-endian, two's complement).
func (d *Decoder) ReadI64() (int64, error) {
	v, err := d.ReadU64()
	return int64(v), err
}

// ReadFixed32 reads exactly 32 bytes into a [32]byte array.
func (d *Decoder) ReadFixed32() ([32]byte, error) {
	var out [32]byte
	if d.off+32 > len(d.data) {
		return out, io.ErrUnexpectedEOF
	}
	copy(out[:], d.data[d.off:d.off+32])
	d.off += 32
	return out, nil
}

// ReadBytes reads a length-prefixed byte slice.
// Returns error if length > MaxLen or data truncated.
func (d *Decoder) ReadBytes() ([]byte, error) {
	if d.off+4 > len(d.data) {
		return nil, io.ErrUnexpectedEOF
	}
	l := binary.BigEndian.Uint32(d.data[d.off : d.off+4])
	d.off += 4
	if l > MaxLen {
		return nil, errors.New("bytes length exceeds MaxUint32")
	}
	if d.off+int(l) > len(d.data) {
		return nil, io.ErrUnexpectedEOF
	}
	out := make([]byte, l)
	copy(out, d.data[d.off:d.off+int(l)])
	d.off += int(l)
	return out, nil
}

// ReadString reads a length-prefixed UTF-8 string.
func (d *Decoder) ReadString() (string, error) {
	b, err := d.ReadBytes()
	return string(b), err
}

// ExpectPrefix verifies the next bytes match the given domain prefix.
// Returns error if not found.
func (d *Decoder) ExpectPrefix(prefix string) error {
	if len(prefix) == 0 {
		return errors.New("empty prefix")
	}
	if d.off+len(prefix) > len(d.data) {
		return io.ErrUnexpectedEOF
	}
	if string(d.data[d.off:d.off+len(prefix)]) != prefix {
		return errors.New("domain prefix mismatch")
	}
	d.off += len(prefix)
	return nil
}

// ErrUnexpectedEOF is re-exported for callers to check.
var ErrUnexpectedEOF = io.ErrUnexpectedEOF

// Compile-time check: primitives are used.
var _ = binary.BigEndian
