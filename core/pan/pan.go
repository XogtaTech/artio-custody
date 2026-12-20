// Package pan handles primary account numbers in their transient plaintext form.
//
// A PAN exists in this platform only in process memory, between the moment a
// batch row is decoded and the moment its index key or ciphertext is produced.
// Nothing here writes a PAN anywhere, and no type in this package renders one
// through fmt, encoding/json or log.
//
// The representation is a []byte of ASCII digits rather than a string, for two
// reasons that both come from the design: the Go runtime copies and relocates
// strings freely, scattering PAN bytes across the heap where they outlive the
// call and land in heap dumps; and the batch paths reuse per-worker buffers to
// avoid per-row allocation. Neither is possible with an immutable string.
package pan

import "errors"

// ISO/IEC 7812 permits 8 to 19 digits. Payment card PANs in practice run 12 to
// 19, and accepting shorter values here would only widen what a caller can feed
// into the index.
const (
	MinLen = 12
	MaxLen = 19

	// PackedLen is the fixed size of the packed plaintext handed to AEAD
	// encryption. It is constant across every PAN length by design: a
	// length-proportional ciphertext would leak the PAN's digit count, which
	// narrows the issuer and card brand for anyone holding the vault table.
	//
	// Layout is 20 nibbles:
	//
	//	nibble 0      length - MinLen, so 0..7
	//	nibble 1..19  digits, left aligned
	//	remainder     0xF padding
	//
	// This costs two bytes per row against the design's 24-byte pan_ct figure,
	// which assumed a bare 16-digit BCD packing. See docs/deviations.md.
	PackedLen = 10

	packedPad = 0xF
)

var (
	ErrLength   = errors.New("pan: length outside 12 to 19 digits")
	ErrNonDigit = errors.New("pan: contains a non-digit byte")
	ErrLuhn     = errors.New("pan: fails Luhn check")
	ErrPacked   = errors.New("pan: malformed packed representation")
	ErrShortBuf = errors.New("pan: destination buffer too short")
)

// Validate reports whether p is a well-formed PAN: correct length, ASCII digits
// only, and a valid Luhn check digit.
func Validate(p []byte) error {
	if err := ValidateFormat(p); err != nil {
		return err
	}
	if !luhn(p) {
		return ErrLuhn
	}
	return nil
}

// ValidateFormat checks length and digits but not the Luhn check digit.
//
// Batch ingest chooses between this and Validate by policy. Luhn rejects
// transcription errors and obvious test data early, but a batch is not the
// place to discover that an upstream system stores a PAN we consider malformed:
// a rejected row is an operational incident either way, and the choice belongs
// to the ingest configuration rather than to this package.
func ValidateFormat(p []byte) error {
	if len(p) < MinLen || len(p) > MaxLen {
		return ErrLength
	}
	for _, c := range p {
		if c < '0' || c > '9' {
			return ErrNonDigit
		}
	}
	return nil
}

// luhn assumes p is already known to be all ASCII digits.
func luhn(p []byte) bool {
	sum := 0
	double := false
	for i := len(p) - 1; i >= 0; i-- {
		d := int(p[i] - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// Pack writes p into dst as the fixed-size plaintext for AEAD encryption.
// It validates format but not Luhn; callers that require Luhn call Validate
// first. dst is fully overwritten on success and left untouched on error.
func Pack(dst *[PackedLen]byte, p []byte) error {
	if err := ValidateFormat(p); err != nil {
		return err
	}

	// Fill with padding first so trailing nibbles are defined regardless of
	// length, then overwrite the prefix.
	for i := range dst {
		dst[i] = packedPad<<4 | packedPad
	}

	setNibble(dst, 0, byte(len(p)-MinLen)) // #nosec G115 -- length of an in-memory buffer, bounded well below the target width
	for i, c := range p {
		setNibble(dst, i+1, c-'0')
	}
	return nil
}

// Unpack appends the decoded ASCII digits to dst and returns the extended
// slice, in the append idiom so callers can reuse a per-worker buffer.
func Unpack(dst []byte, src *[PackedLen]byte) ([]byte, error) {
	base := len(dst)

	n := int(nibble(src, 0)) + MinLen
	if n > MaxLen {
		return dst, ErrPacked
	}
	for i := 0; i < n; i++ {
		d := nibble(src, i+1)
		if d > 9 {
			return dst[:base], ErrPacked
		}
		dst = append(dst, '0'+d)
	}
	// Every nibble past the digits must be padding. A packed value that
	// decodes cleanly but carries data in the tail is a corrupted or crafted
	// record, not something to silently accept.
	for i := n + 1; i < PackedLen*2; i++ {
		if nibble(src, i) != packedPad {
			return dst[:base], ErrPacked
		}
	}
	return dst, nil
}

func nibble(b *[PackedLen]byte, i int) byte {
	if i%2 == 0 {
		return b[i/2] >> 4
	}
	return b[i/2] & 0x0F
}

func setNibble(b *[PackedLen]byte, i int, v byte) {
	if i%2 == 0 {
		b[i/2] = v<<4 | b[i/2]&0x0F
	} else {
		b[i/2] = b[i/2]&0xF0 | v
	}
}

// Zero overwrites b. Call it on every buffer that has held a PAN, packed or
// plaintext, as soon as the value is no longer needed.
//
// The compiler does not currently eliminate this loop for a slice that escapes,
// which every buffer in the batch paths does. That is an observation about the
// current implementation rather than a guarantee the language makes, so
// zeroization is a defence in depth here, not a proof.
func Zero(b []byte) {
	clear(b)
}

// Last4 returns the last four digits, the one PAN-derived value the card
// attributes endpoint may emit without producing cardholder data.
func Last4(p []byte) ([4]byte, error) {
	var out [4]byte
	if err := ValidateFormat(p); err != nil {
		return out, err
	}
	copy(out[:], p[len(p)-4:])
	return out, nil
}

// BIN returns the leading n digits. Six and eight are the meaningful values.
//
// A BIN is not cardholder data on its own, but PCI DSS v4.0 treats BIN
// alongside last four as a truncation and reconstitution question rather than a
// settled one. Section 13 of the design requires the attribute list to be
// signed off before this is exposed to a consumer.
func BIN(p []byte, n int) ([]byte, error) {
	if err := ValidateFormat(p); err != nil {
		return nil, err
	}
	if n <= 0 || n > len(p)-4 {
		return nil, ErrLength
	}
	out := make([]byte, n)
	copy(out, p[:n])
	return out, nil
}
