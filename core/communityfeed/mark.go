package communityfeed

import (
	"strings"
	"time"
)

// Mark is a box's place in its own list of what it may share (readings or questions): the time of an entry and a key that orders
// entries of the same time, so a share run starts right after the last entry it sent and never skips one of the same time. It stays
// on the box: nothing of it is in a submission.
type Mark struct {
	At  time.Time `json:"at,omitzero"`
	Key string    `json:"key,omitempty"`
}

// Compare orders two marks by time, then key: -1, 0 or +1.
func (m Mark) Compare(o Mark) int {
	if c := m.At.Compare(o.At); c != 0 {
		return c
	}
	return strings.Compare(m.Key, o.Key)
}

// After says m comes after o.
func (m Mark) After(o Mark) bool { return m.Compare(o) > 0 }
