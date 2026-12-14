// Package cveset is a compact, sorted set of CVE ids: what a distribution's security file lists for one release, kept by feeds as one
// blob per release and read by findings to tell a CVE the file never lists for the release. A CVE id is held as one number (its year
// and its sequence), so a set of tens of thousands costs a few bytes each, and the blob is the sorted numbers as varint deltas.
package cveset

import (
	"encoding/binary"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// Set is a sorted set of CVE ids. The zero Set is empty.
type Set struct{ keys []uint64 }

// Key is the number a CVE id ("CVE-2026-12345") is held as: its year above its sequence. ok is false for any other text (a
// distribution's own id such as Debian's "TEMP-0000000-ABCDEF").
func Key(cve string) (uint64, bool) {
	rest, ok := strings.CutPrefix(cve, "CVE-")
	if !ok {
		return 0, false
	}
	y, n, ok := strings.Cut(rest, "-")
	if !ok || len(y) != 4 || len(n) < 4 || len(n) > 12 {
		return 0, false
	}
	year, err1 := strconv.ParseUint(y, 10, 16)
	seq, err2 := strconv.ParseUint(n, 10, 40)
	if err1 != nil || err2 != nil || year < 1999 {
		return 0, false
	}
	return year<<40 | seq, true
}

// Of is the set of keys (Key), in any order and with repeats.
func Of(keys []uint64) Set {
	k := slices.Clone(keys)
	slices.Sort(k)
	return Set{keys: slices.Compact(k)}
}

// Has says whether the set holds cve.
func (s Set) Has(cve string) bool {
	k, ok := Key(cve)
	if !ok {
		return false
	}
	_, found := slices.BinarySearch(s.keys, k)
	return found
}

// Len is how many CVEs the set holds.
func (s Set) Len() int { return len(s.keys) }

// Union is the CVEs of any of sets.
func Union(sets ...Set) Set {
	n := 0
	for _, s := range sets {
		n += len(s.keys)
	}
	all := make([]uint64, 0, n)
	for _, s := range sets {
		all = append(all, s.keys...)
	}
	slices.Sort(all)
	return Set{keys: slices.Compact(all)}
}

// Encode is the set as stored: its count, then each key as the difference from the one before (the first from zero), all varints.
func (s Set) Encode() []byte {
	out := binary.AppendUvarint(make([]byte, 0, 4+3*len(s.keys)), uint64(len(s.keys)))
	prev := uint64(0)
	for _, k := range s.keys {
		out = binary.AppendUvarint(out, k-prev)
		prev = k
	}
	return out
}

// ErrBad is a blob that is not an encoded set (Decode).
var ErrBad = errors.New("cveset: not an encoded set")

// Decode reads a blob Encode wrote; a blob of more than limit ids, cut short, with bytes after its last id or ids out of order is
// refused whole.
func Decode(b []byte, limit int) (Set, error) {
	n, w := binary.Uvarint(b)
	if w <= 0 || limit < 0 || n > uint64(limit) { //nolint:gosec // limit is not negative here
		return Set{}, ErrBad
	}
	b = b[w:]
	keys := make([]uint64, 0, n)
	prev := uint64(0)
	for i := uint64(0); i < n; i++ {
		d, w := binary.Uvarint(b)
		if w <= 0 || i > 0 && d == 0 || prev+d < prev {
			return Set{}, ErrBad
		}
		prev += d
		keys = append(keys, prev)
		b = b[w:]
	}
	if len(b) != 0 {
		return Set{}, ErrBad
	}
	return Set{keys: keys}, nil
}
