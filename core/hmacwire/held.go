package hmacwire

import (
	"errors"
	"fmt"
	"sync"

	"github.com/xogtatech/artio-custody/core/index"
)

// ErrOtherKey means the HMAC service has another k_index than it had when this process
// began: it was started again, with another key or as another version. Every known card
// would look new, and be given a second token. Nothing is answered after it: which of
// the two is the index's is for whoever starts this process again to have settled.
var ErrOtherKey = errors.New("hmacwire: the HMAC service was started again with another k_index than this process began with; " +
	"nothing is looked up or tokenized until it has the right one and this process is started again")

// heldKeys is what the k_index of each version made of index.CheckPAN the first time,
// shared by the connections of a pool.
type heldKeys struct {
	mu     sync.Mutex
	values map[uint16]index.Key
	named  uint16 // what a caller that names no version means
	served uint16 // the version the last such answer was of
	err    error
}

// failed is the error that check gave once, for good.
func (h *heldKeys) failed() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.err
}

// version is what is asked for when a caller names none: zero, the service's only one,
// until use has named one.
func (h *heldKeys) version() uint16 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.named
}

func (h *heldKeys) answered(version uint16) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.served = version
}

func (h *heldKeys) use(version uint16) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.named = version
}

// check compares a version's value with the first one. Version 0 is whichever the
// service calls its own.
func (h *heldKeys) check(version uint16, value []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.err != nil {
		return h.err
	}
	var got index.Key
	copy(got[:], value)
	was, known := h.values[version]
	switch {
	case !known:
		if h.values == nil {
			h.values = map[uint16]index.Key{}
		}
		h.values[version] = got
	case was != got:
		h.err = ErrOtherKey
		if version != 0 {
			h.err = fmt.Errorf("%w (k_index v%d)", ErrOtherKey, version)
		}
	}
	return h.err
}
