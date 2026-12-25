// Package hmacwire is the protocol between the ETL engine and the HMAC service.
//
// Section 4 of the design isolates the key from the parsers:
//
//	The process holding k_index should not be the process parsing untrusted
//	binary input. Parquet and Avro decoders are a productive memory-safety
//	attack surface; a parser bug in a process holding the key is a key
//	compromise.
//
// That argument applies to this protocol too. A hand-rolled variable-length
// wire format in the key-holding process would reintroduce exactly the class of
// bug the split exists to remove — length prefixes, offset arithmetic, and a
// decoder loop reading attacker-influenced sizes.
//
// So the frame carries no variable-length structure at all. PANs travel in
// fixed 20-byte slots, the count is bounded before a single byte of the body is
// read, and the body is a flat array with no internal offsets. The decoder is a
// bounds check and a slice.
//
// # Framing
//
//	request   magic 'HMQ1' | count uint32 | keyA uint16 | keyB uint16 | slots
//	slot      length uint8 (12..19) | 19 bytes of ASCII digits
//	response  magic 'HMR2' | status uint32 | count uint32 | blocks uint32 | keyA uint16 | keyB uint16 | data
//	data      blocks × count × 12 bytes, keyA's block first
//
// All integers are little-endian. Batched, because per-row IPC at these rates
// would cost more than the HMAC itself — section 4 notes that batched IPC at
// these rates is negligible.
//
// # Why a request names two key versions
//
// Rotation step A2 enables dual-write: "new assignments write HMAC(k1, PAN) and
// HMAC(k2, PAN) — cheap: the PAN is in hand at assignment time, no vault read."
//
// Cheap only if the PAN crosses the boundary once. Asking twice would double
// the IPC and, worse, put the same plaintext PAN on the wire a second time. So
// a request may name two key versions and the response carries both blocks from
// one pass over one copy of the batch.
//
// keyB of zero means a single version, which is the steady-state case. keyA of zero is the
// one version of a service that has no other. One with two refuses it: which of them the
// caller's index was built with is not its to guess. The answer names the versions it is of.
package hmacwire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/pan"
)

const (
	// SlotLen is the fixed width of one PAN on the wire.
	//
	// Fixed rather than length-prefixed so the key-holding process never
	// computes an offset from a value the caller controls. It also means the
	// frame size is a function of the count alone, which is checked before the
	// body is read.
	SlotLen = 1 + pan.MaxLen

	// MaxBatch bounds a single request. At 65536 the request body is 1.3 MB
	// and the response 786 KB, which keeps a malformed or hostile count from
	// turning into an allocation.
	MaxBatch = 65536

	// MaxPANs is how many of a request's slots are a caller's: the client keeps the
	// last one for index.CheckPAN.
	MaxPANs = MaxBatch - 1

	requestHeaderLen  = 12
	responseHeaderLen = 20

	// MaxKeyVersions is how many k_index versions one request may name.
	// Rotation needs exactly two; there is no case for more, and bounding it
	// keeps the response size a simple product.
	MaxKeyVersions = 2
)

var (
	requestMagic  = [4]byte{'H', 'M', 'Q', '1'}
	responseMagic = [4]byte{'H', 'M', 'R', '2'}
)

// Status codes. The service reports failures as a status rather than closing
// the connection, so the caller can distinguish a bad batch from a dead socket.
const (
	StatusOK uint32 = iota
	StatusBadRequest
	StatusInvalidPAN
	StatusInternal
	// StatusVersion is a k_index version that the service does not have, or none named to
	// a service that has more than one.
	StatusVersion
)

var (
	ErrBadMagic  = errors.New("hmacwire: bad frame magic")
	ErrTooLarge  = errors.New("hmacwire: batch exceeds MaxBatch")
	ErrBadSlot   = errors.New("hmacwire: malformed PAN slot")
	ErrShortRead = errors.New("hmacwire: truncated frame")
)

// StatusError is returned by the client when the service reports a failure.
type StatusError struct{ Status uint32 }

func (e StatusError) Error() string {
	switch e.Status {
	case StatusBadRequest:
		return "hmacwire: service rejected the request frame"
	case StatusInvalidPAN:
		return "hmacwire: batch contained a malformed PAN"
	case StatusInternal:
		return "hmacwire: service reported an internal error"
	case StatusVersion:
		return "hmacwire: the service does not have the k_index version asked for, or has more than one and was asked for none by number"
	default:
		return fmt.Sprintf("hmacwire: service returned status %d", e.Status)
	}
}

// EncodeRequest writes a batch of PANs into buf, growing it as needed, and
// returns the frame.
//
// keyA is the version to hash under; keyB is a second version for rotation
// dual-write, or zero for the steady-state single-version case.
//
// PANs are validated here, on the ETL side, so that the key-holding process
// receives digits it can trust. It revalidates anyway — see DecodeRequest —
// because a service that trusts its caller's validation is only as isolated as
// its caller.
func EncodeRequest(buf []byte, pans [][]byte, keyA, keyB uint16) ([]byte, error) {
	if len(pans) > MaxBatch {
		return nil, fmt.Errorf("%w: %d PANs, limit %d", ErrTooLarge, len(pans), MaxBatch)
	}

	need := requestHeaderLen + len(pans)*SlotLen
	if cap(buf) < need {
		buf = make([]byte, need)
	}
	buf = buf[:need]
	clear(buf)

	copy(buf[0:4], requestMagic[:])
	binary.LittleEndian.PutUint32(buf[4:8], uint32(len(pans))) // #nosec G115 -- len(pans) was checked against MaxBatch (65536) above
	binary.LittleEndian.PutUint16(buf[8:10], keyA)
	binary.LittleEndian.PutUint16(buf[10:12], keyB)

	off := requestHeaderLen
	for i, p := range pans {
		if err := pan.ValidateFormat(p); err != nil {
			return nil, fmt.Errorf("hmacwire: PAN %d: %w", i, err)
		}
		buf[off] = byte(len(p)) // #nosec G115 -- pan.ValidateFormat above passed, so len(p) is 12..19
		copy(buf[off+1:off+SlotLen], p)
		off += SlotLen
	}
	return buf, nil
}

// DecodeRequest parses a request frame and returns the PAN slices, which alias
// frame.
//
// The returned slices point into the caller's buffer so that no PAN is copied
// onto the heap on the way in. The caller must zero frame once the batch is
// hashed; the service does exactly that.
func DecodeRequest(frame []byte, into [][]byte) (pans [][]byte, keyA, keyB uint16, err error) {
	if len(frame) < requestHeaderLen {
		return nil, 0, 0, ErrShortRead
	}
	for i := range requestMagic {
		if frame[i] != requestMagic[i] {
			return nil, 0, 0, ErrBadMagic
		}
	}

	count := int(binary.LittleEndian.Uint32(frame[4:8]))
	if count > MaxBatch {
		return nil, 0, 0, fmt.Errorf("%w: %d", ErrTooLarge, count)
	}
	keyA = binary.LittleEndian.Uint16(frame[8:10])
	keyB = binary.LittleEndian.Uint16(frame[10:12])
	if len(frame) != requestHeaderLen+count*SlotLen {
		return nil, 0, 0, fmt.Errorf("%w: %d bytes for %d slots", ErrShortRead, len(frame), count)
	}

	out := into[:0]
	for i := 0; i < count; i++ {
		off := requestHeaderLen + i*SlotLen
		n := int(frame[off])

		// Revalidated here rather than trusted from the encoder. This process
		// holds k_index; it does not get to assume its peer is well-behaved.
		if n < pan.MinLen || n > pan.MaxLen {
			return nil, 0, 0, fmt.Errorf("%w: slot %d declares %d digits", ErrBadSlot, i, n)
		}
		p := frame[off+1 : off+1+n]
		if err := pan.ValidateFormat(p); err != nil {
			return nil, 0, 0, fmt.Errorf("%w: slot %d: %v", ErrBadSlot, i, err)
		}
		out = append(out, p)
	}
	return out, keyA, keyB, nil
}

// RequestSize returns the frame size for a given count, so a reader can size
// its buffer from the header alone.
func RequestSize(count int) int { return requestHeaderLen + count*SlotLen }

// RequestCount reads the count from a request header, before the body is read.
func RequestCount(header []byte) (int, error) {
	if len(header) < requestHeaderLen {
		return 0, ErrShortRead
	}
	for i := range requestMagic {
		if header[i] != requestMagic[i] {
			return 0, ErrBadMagic
		}
	}
	count := int(binary.LittleEndian.Uint32(header[4:8]))
	if count > MaxBatch {
		return 0, fmt.Errorf("%w: %d", ErrTooLarge, count)
	}
	return count, nil
}

// RequestHeaderLen is the fixed request header size, so a reader can read the
// header before sizing the body.
const RequestHeaderLen = requestHeaderLen

// EncodeResponse writes a response frame into buf.
//
// blocks is one slice of keys per requested key version, in the order the
// request named them. A single-version request produces one block. keyA and keyB are the
// versions they are of.
func EncodeResponse(buf []byte, status uint32, keyA, keyB uint16, blocks ...[]index.Key) []byte {
	count := 0
	if len(blocks) > 0 {
		count = len(blocks[0])
	}
	need := responseHeaderLen + len(blocks)*count*index.Len
	if cap(buf) < need {
		buf = make([]byte, need)
	}
	buf = buf[:need]

	copy(buf[0:4], responseMagic[:])
	binary.LittleEndian.PutUint32(buf[4:8], status)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(count))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(blocks))) // #nosec G115 -- one block per key version in the request: callers in hmacsvc pass one or two
	binary.LittleEndian.PutUint16(buf[16:18], keyA)
	binary.LittleEndian.PutUint16(buf[18:20], keyB)

	off := responseHeaderLen
	for _, block := range blocks {
		for _, k := range block {
			copy(buf[off:], k[:])
			off += index.Len
		}
	}
	return buf
}

// ResponseHeaderLen is exported so a reader can read the header before sizing
// the body.
const ResponseHeaderLen = responseHeaderLen

// DecodeResponseHeader returns the status, per-block count, and block count.
func DecodeResponseHeader(header []byte) (status uint32, count, blocks int, err error) {
	if len(header) < responseHeaderLen {
		return 0, 0, 0, ErrShortRead
	}
	for i := range responseMagic {
		if header[i] != responseMagic[i] {
			return 0, 0, 0, ErrBadMagic
		}
	}
	status = binary.LittleEndian.Uint32(header[4:8])
	count = int(binary.LittleEndian.Uint32(header[8:12]))
	blocks = int(binary.LittleEndian.Uint32(header[12:16]))
	if count > MaxBatch {
		return 0, 0, 0, fmt.Errorf("%w: %d", ErrTooLarge, count)
	}
	if blocks > MaxKeyVersions {
		return 0, 0, 0, fmt.Errorf("%w: %d blocks", ErrTooLarge, blocks)
	}
	return status, count, blocks, nil
}

// ResponseVersions are the versions a response header, which was decoded, says it is of.
func ResponseVersions(header []byte) (keyA, keyB uint16) {
	return binary.LittleEndian.Uint16(header[16:18]), binary.LittleEndian.Uint16(header[18:20])
}

// DecodeKeys fills dst from a response body.
func DecodeKeys(dst []index.Key, body []byte) error {
	if len(body) != len(dst)*index.Len {
		return fmt.Errorf("%w: %d bytes for %d keys", ErrShortRead, len(body), len(dst))
	}
	for i := range dst {
		copy(dst[i][:], body[i*index.Len:])
	}
	return nil
}

// WriteFrame writes a complete frame.
func WriteFrame(w io.Writer, frame []byte) error {
	if _, err := w.Write(frame); err != nil {
		return fmt.Errorf("hmacwire: write frame: %w", err)
	}
	return nil
}
