package feeds

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ulikunitz/xz"
)

// The reader of NVD's copy on GitHub (fkie-cad/nvd-json-data-feeds, CVE-all.json.xz): untrusted input, read from a file on the box's
// disk, fail closed. The file is an xz stream of one JSON object {"timestamp", "cve_count", "feed_name", "source", "cve_items": [ the
// "cve" object of each record of NVD's CVE API 2.0 ]}; CVE-all.meta says its time, its size when decompressed and the sha256 of that.
const (
	// mirrorMaxXZ and mirrorMaxJSON bound the file and what it decompresses to (120 MB and 3.5 GB in December 2026).
	mirrorMaxXZ   = 512 << 20
	mirrorMaxJSON = 8 << 30
	// mirrorDictCap is the largest dictionary an xz stream may ask the reader to allocate.
	mirrorDictCap = 64 << 20
	// mirrorMaxElement bounds one record (the largest of NVD's is about 1 MB); mirrorElementSlack is what the reader may hold beyond it
	// (the decoder's read-ahead and the separators between records).
	mirrorMaxElement   = 4 << 20
	mirrorElementSlack = 64 << 10
	// A batch handed to the parser and the writer: at most mirrorBatchRecords records or mirrorBatchBytes of their JSON.
	mirrorBatchRecords = 1000
	mirrorBatchBytes   = 16 << 20
	// mirrorMetaMax bounds CVE-all.meta.
	mirrorMetaMax = 4 << 10
)

// mirrorMeta is what CVE-all.meta says of the file.
type mirrorMeta struct {
	Modified time.Time // lastModifiedDate: the time the copy is complete up to (T)
	Size     int64     // the JSON's size when decompressed
	SHA256   string    // of the decompressed JSON, lower case hex
}

// parseMirrorMeta reads CVE-all.meta: lines of "name:value" (lastModifiedDate, size, sha256 are used, the rest is ignored).
func parseMirrorMeta(b []byte) (mirrorMeta, error) {
	var m mirrorMeta
	if len(b) > mirrorMetaMax {
		return m, fail(ErrTooLarge, "its meta file is too large")
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "lastmodifieddate":
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return mirrorMeta{}, fail(ErrBadSample, "the time in its meta file is not readable")
			}
			m.Modified = t.UTC()
		case "size":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 || n > mirrorMaxJSON {
				return mirrorMeta{}, fail(ErrBadSample, "the size in its meta file is not usable")
			}
			m.Size = n
		case "sha256":
			v = strings.ToLower(v)
			if raw, err := hex.DecodeString(v); err != nil || len(raw) != sha256.Size {
				return mirrorMeta{}, fail(ErrBadSample, "the checksum in its meta file is not usable")
			}
			m.SHA256 = v
		}
	}
	if m.Modified.IsZero() || m.Size == 0 || m.SHA256 == "" {
		return mirrorMeta{}, fail(ErrBadSample, "its meta file lacks the time, the size or the checksum")
	}
	return m, nil
}

// errMirrorElement ends a read that met a record (or any value) larger than mirrorMaxElement.
var errMirrorElement = fail(ErrTooLarge, "it holds a record larger than %d MB", mirrorMaxElement>>20)

// elementCap limits what the JSON decoder may hold unconsumed: it never reads more than mirrorMaxElement plus mirrorElementSlack bytes
// past base, the offset the decoder consumed up to (the caller sets it after every value), so one huge value is refused while it is
// read instead of being buffered whole.
type elementCap struct {
	r          io.Reader
	read, base int64
}

func (c *elementCap) Read(p []byte) (int, error) {
	room := c.base + mirrorMaxElement + mirrorElementSlack - c.read
	if room <= 0 {
		return 0, errMirrorElement
	}
	if int64(len(p)) > room {
		p = p[:room]
	}
	n, err := c.r.Read(p)
	c.read += int64(n)
	return n, err
}

// sizeReader fails (rather than ends) once more than left bytes were read: a stream that decompresses past what the meta file said.
type sizeReader struct {
	r    io.Reader
	left int64
}

var errMirrorBomb = fail(ErrTooLarge, "it decompresses to more than its meta file says")

func (z *sizeReader) Read(p []byte) (int, error) {
	if z.left <= 0 {
		// the stream may end exactly here: only a further byte is too much
		var one [1]byte
		n, err := z.r.Read(one[:])
		if n > 0 {
			return 0, errMirrorBomb
		}
		return 0, err
	}
	if int64(len(p)) > z.left {
		p = p[:z.left]
	}
	n, err := z.r.Read(p)
	z.left -= int64(n)
	return n, err
}

// mirrorStream is the decompressed JSON of the file at a path, with its sha256 as it is read.
type mirrorStream struct {
	f    *os.File
	r    io.Reader
	hash hash.Hash
}

func (m *mirrorStream) Close() error { return m.f.Close() }

// sha256 is the checksum of what was read so far, as hex.
func (m *mirrorStream) sha() string { return hex.EncodeToString(m.hash.Sum(nil)) }

// openMirror opens the xz file at path: its size, the xz dictionary and the decompressed size are bounded (meta); summed says to
// compute the sha256 of the decompressed JSON as it is read.
func openMirror(path string, meta mirrorMeta, summed bool) (*mirrorStream, error) {
	f, err := os.Open(path) //nolint:gosec // path is the module's own work file (mirrorWorkDir)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.Size() > mirrorMaxXZ {
		_ = f.Close()
		return nil, fail(ErrTooLarge, "its file is larger than %d MB", mirrorMaxXZ>>20)
	}
	zr, err := xz.ReaderConfig{DictCap: mirrorDictCap, SingleStream: true}.NewReader(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		_ = f.Close()
		return nil, fail(ErrBadSample, "its file is not a readable xz file")
	}
	limit := min(meta.Size+meta.Size/100, mirrorMaxJSON)
	var r io.Reader = &sizeReader{r: zr, left: limit}
	s := &mirrorStream{f: f}
	if summed {
		h := sha256.New()
		r = io.TeeReader(r, h)
		s.hash = h
	}
	s.r = r
	return s, nil
}

// scanMirror reads the JSON of the copy from src: every element of cve_items goes to each (its position and its bytes, valid only
// during the call); it returns cve_count as the file says it and the number of elements read. Nothing but one object with one
// cve_items array is accepted, an element or any other value above mirrorMaxElement is refused while it is read, and more than
// walkMaxTotal elements are refused. stamp, when not nil, receives the object's "timestamp" ("" when it has none).
func scanMirror(src io.Reader, stamp *string, each func(i int, raw []byte) error) (count, n int, err error) {
	cr := &elementCap{r: src}
	dec := json.NewDecoder(cr)
	consumed := func() { cr.base = dec.InputOffset() }
	bad := func(format string, a ...any) error { return fail(ErrBadSample, format, a...) }
	tok := func() (json.Token, error) {
		t, err := dec.Token()
		consumed()
		return t, err
	}
	if t, err := tok(); err != nil || t != json.Delim('{') {
		return 0, 0, readErr(err, bad("it is not one JSON object"))
	}
	count, sawItems, sawCount := 0, false, false
	for dec.More() {
		k, err := tok()
		if err != nil {
			return 0, n, readErr(err, bad("it is not readable JSON"))
		}
		key, _ := k.(string)
		switch key {
		case "cve_count":
			if err := dec.Decode(&count); err != nil || count < 0 || sawCount {
				return 0, n, readErr(err, bad("cve_count is not usable"))
			}
			consumed()
			sawCount = true
		case "cve_items":
			if sawItems {
				return 0, n, bad("it lists its records twice")
			}
			sawItems = true
			if t, err := tok(); err != nil || t != json.Delim('[') {
				return 0, n, readErr(err, bad("cve_items is not a list"))
			}
			for dec.More() {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return 0, n, readErr(err, bad("a record is not readable JSON"))
				}
				consumed()
				if n >= walkMaxTotal {
					return 0, n, fail(ErrBadSample, "it holds more than %s records, more than Vedette expects", grouped(walkMaxTotal))
				}
				if err := each(n, raw); err != nil {
					return 0, n, err
				}
				n++
			}
			if t, err := tok(); err != nil || t != json.Delim(']') {
				return 0, n, readErr(err, bad("cve_items does not end"))
			}
		case "timestamp":
			var v string
			if err := dec.Decode(&v); err != nil {
				return 0, n, readErr(err, bad("its timestamp is not text"))
			}
			consumed()
			if stamp != nil {
				*stamp = v
			}
		default: // feed_name, source: read and dropped
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return 0, n, readErr(err, bad("it is not readable JSON"))
			}
			consumed()
		}
	}
	if t, err := tok(); err != nil || t != json.Delim('}') {
		return 0, n, readErr(err, bad("the object does not end"))
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return 0, n, readErr(err, bad("something follows the object"))
	}
	if !sawItems || !sawCount {
		return 0, n, bad("it lacks cve_count or cve_items")
	}
	return count, n, nil
}

// readErr is err when it is one the reader raised on purpose (too large, too big when decompressed, a bad file) or the context's,
// else fallback: a JSON error says only "not readable".
func readErr(err, fallback error) error {
	if err == nil {
		return fallback
	}
	var fe *Error
	if errors.As(err, &fe) || errors.Is(err, errMirrorElement) || errors.Is(err, errMirrorBomb) {
		return err
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return fail(ErrBadSample, "it ends before its last record")
	}
	var se *json.SyntaxError
	var ue *json.UnmarshalTypeError
	if errors.As(err, &se) || errors.As(err, &ue) {
		return fallback
	}
	return err // the file, the disk or the context
}

// mirrorSummary is what a read of the copy found.
type mirrorSummary struct {
	Count    int // cve_count as the file says it
	Elements int // the records the file lists
	Stats        // accepted and rejected by parseNVDRecord
}

// readNVDMirror reads the records of the copy from the decompressed JSON in src, from the element at position from on (the ones
// before are scanned, not parsed), and hands them to batch in groups of at most mirrorBatchRecords records or mirrorBatchBytes of
// JSON: the records parseNVDRecord accepts (the rule of the API's records), and next, the position after the group's last element.
// An error of batch stops the read and is returned as it is.
func readNVDMirror(src io.Reader, from int, batch func(recs []NVDRecord, next int) error) (mirrorSummary, error) {
	var (
		sum   mirrorSummary
		recs  []NVDRecord
		bytes int
		held  int
		tl    = newTally()
	)
	flush := func(next int) error {
		if held == 0 {
			return nil
		}
		out := recs
		recs, bytes, held = nil, 0, 0
		return batch(out, next)
	}
	count, n, err := scanMirror(src, nil, func(i int, raw []byte) error {
		if i < from {
			return nil
		}
		var v nvdCVEJSON
		if err := json.Unmarshal(raw, &v); err != nil {
			tl.reject(i+1, "the record is not an NVD CVE record")
		} else if rec, ok := parseNVDRecord(&v, i+1, tl); ok {
			recs = append(recs, rec)
		}
		held++
		bytes += len(raw)
		if held >= mirrorBatchRecords || bytes >= mirrorBatchBytes {
			return flush(i + 1)
		}
		return nil
	})
	sum.Count, sum.Elements, sum.Stats = count, n, tl.stats()
	if err != nil {
		return sum, err
	}
	if count != n {
		return sum, fail(ErrBadSample, "its file says it holds %s records and lists %s", grouped(count), grouped(n))
	}
	if err := flush(n); err != nil {
		return sum, err
	}
	return sum, nil
}
