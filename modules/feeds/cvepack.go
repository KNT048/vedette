package feeds

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/ulikunitz/xz"
)

// The CVE pack: NVD's and the CVE Program's records of the last ten years, read once a day by the project with this module's own readers
// and published signed in the feed repository's daily release, so a new box starts with its vulnerability data instead of reading
// NVD's copy and the CVE Program's whole list itself (13 minutes on a good line). It holds those two sources only; every other feed is
// pulled from its own source by each box.
//
// It is three files: the manifest (PackManifestFile, signed: PackStatement) and two xz files of JSON lines, one record a line
// (packLine). "recent" is every record published inside the reporting window and every record of a CVE on CISA's list; "older" is the
// rest of the last oldFloorYears years, which a box reads only for the products its devices run (oldtier.go). The manifest names the
// release its files are in, their sizes and hashes, and the times the data is complete up to, from which the box's own pulls go on.

const (
	// PackManifestFile is the manifest's name in a release; its signature is PackManifestFile + ".minisig".
	PackManifestFile = "cve-pack.json"
	// PackSchema names the format; a box reads no other.
	PackSchema = "vedette.cvepack.v1"
	// PackStatementHeader is the first line of the signed statement: no other document the keys sign begins with it.
	PackStatementHeader = "vedette cve pack v1"
	// PackRecent is the part a new box starts with.
	PackRecent = "recent"
	// PackOlder is the part any box takes older CVEs from.
	PackOlder = "older"

	packManifestMax = 64 << 10
	// packFileMax and packJSONMax bound one file, compressed and decompressed (measured 2026-12-22: 70 MB and 1.2 GB for older).
	packFileMax = 400 << 20
	packJSONMax = 6 << 30
	// packLineMax bounds one record (a CVE record is at most RecordMaxBytes before it is read).
	packLineMax = 16 << 20
	// packMaxRecords bounds the lines of one file.
	packMaxRecords = 3_000_000
	// packDictCap is the largest xz dictionary a file may ask for (xz -6: 8 MB).
	packDictCap = 16 << 20
)

// PackManifest is cve-pack.json.
type PackManifest struct {
	Schema  string `json:"schema"`
	Version string `json:"version"` // YYYY.MM.DD.N, newer is later
	Tag     string `json:"tag"`     // the release of the feed repository that holds the files
	// Reader is the revision of the CVE record reader (recordReader) that read the records.
	Reader string `json:"reader"`
	// NVDReader is the revision of the reader of NVD's records (nvdReader).
	NVDReader string `json:"nvd_reader"`
	// NVDAsOf and RecordsAsOf are the times NVD's and the CVE Program's data is complete up to.
	NVDAsOf     time.Time  `json:"nvd_as_of"`
	RecordsAsOf time.Time  `json:"records_as_of"`
	Files       []PackFile `json:"files"` // recent, then older
	// Notice is PackNotice: the terms of the data ask that every copy carries them.
	Notice string `json:"notice"`
}

// PackNotice is the attribution every pack carries (THIRD_PARTY_NOTICES.md): NVD's data is in the public domain, and the CVE Program's
// terms allow a copy that reproduces MITRE's copyright designation and licence.
const PackNotice = "NVD data: public domain, U.S. National Vulnerability Database. This product uses the NVD API but is not endorsed or certified by the NVD. " +
	"CVE records © The MITRE Corporation; CVE® is a registered trademark of The MITRE Corporation; CVE Program Terms of Use (https://www.cve.org/Legal/TermsOfUse). " +
	"CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, " +
	"publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE®). Any copy you make for such purposes is authorized provided that " +
	"you reproduce MITRE's copyright designation and this license in any such copy. ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN PROVIDED BY MITRE ARE PROVIDED ON AN " +
	"\"AS IS\" BASIS. The records are changed: read into Vedette's own form, with only the parts Vedette uses."

// PackFile is one part of the pack.
type PackFile struct {
	Part     string `json:"part"`
	Name     string `json:"name"`
	SHA256   string `json:"sha256"`
	Bytes    int64  `json:"bytes"`
	JSONSize int64  `json:"json_bytes"`
	NVD      int    `json:"nvd"`
	Records  int    `json:"records"`
}

// packLine is one line: NVD's record of a CVE or the CVE Program's.
type packLine struct {
	NVD    *NVDRecord `json:"n,omitempty"`
	Record *CVERecord `json:"r,omitempty"`
}

var (
	// ErrPack is every refusal of a pack: a manifest, a file or a line that does not read.
	ErrPack = errors.New("feeds: not a usable CVE pack")

	packVersionRE = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9]{1,6}$`)
	packFileRE    = regexp.MustCompile(`^cve-pack-(recent|older)-[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9]{1,6}\.jsonl\.xz$`)
	packReaderRE  = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	packSHARE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func packBad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrPack, fmt.Sprintf(format, a...))
}

// PackFileName is the name of a part of version.
func PackFileName(part, version string) string {
	return "cve-pack-" + part + "-" + version + ".jsonl.xz"
}

// PackStatement is the text the key signs for a manifest: the header, then the SHA-256 of the manifest's bytes and its name. The
// manifest carries the hashes of the files.
func PackStatement(manifest []byte) []byte {
	sum := sha256.Sum256(manifest)
	return []byte(PackStatementHeader + "\n" + hex.EncodeToString(sum[:]) + " " + PackManifestFile + "\n")
}

// ParsePackManifest reads a manifest whose signature already held, whole or not at all.
func ParsePackManifest(b []byte) (PackManifest, error) {
	var m PackManifest
	if len(b) > packManifestMax {
		return m, packBad("the manifest is too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&m); err != nil {
		return PackManifest{}, packBad("the manifest is not readable JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return PackManifest{}, packBad("something follows the manifest")
	}
	if err := m.check(); err != nil {
		return PackManifest{}, err
	}
	return m, nil
}

func (m PackManifest) check() error {
	switch {
	case m.Schema != PackSchema:
		return packBad("the format is not %s", PackSchema)
	case !packVersionRE.MatchString(m.Version):
		return packBad("the version does not read")
	case !packVersionRE.MatchString(m.Tag):
		return packBad("the release tag does not read")
	case !packReaderRE.MatchString(m.Reader) || !packReaderRE.MatchString(m.NVDReader):
		return packBad("the reader does not read")
	case m.NVDAsOf.IsZero() || m.RecordsAsOf.IsZero():
		return packBad("the time of the data is missing")
	case len(m.Files) != 2 || m.Files[0].Part != PackRecent || m.Files[1].Part != PackOlder:
		return packBad("it does not list the two parts")
	}
	for _, f := range m.Files {
		if !packFileRE.MatchString(f.Name) || !strings.HasPrefix(f.Name, "cve-pack-"+f.Part+"-") || !packSHARE.MatchString(f.SHA256) ||
			f.Bytes <= 0 || f.Bytes > packFileMax || f.JSONSize <= 0 || f.JSONSize > packJSONMax ||
			f.NVD <= 0 || f.Records <= 0 || f.NVD+f.Records > packMaxRecords {
			return packBad("the %s part does not read", f.Part)
		}
	}
	return nil
}

// AsOf is the older of the two times the pack's data is complete up to: its age.
func (m PackManifest) AsOf() time.Time {
	if m.RecordsAsOf.Before(m.NVDAsOf) {
		return m.RecordsAsOf
	}
	return m.NVDAsOf
}

// packWriter writes one part: JSON lines, xz, its hash and counts.
type packWriter struct {
	file PackFile
	out  *countingWriter
	json *countingWriter
	hash interface{ Sum([]byte) []byte }
	buf  *bufio.Writer
	xz   *xz.Writer
	enc  *json.Encoder
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// newPackWriter writes part of version to w.
func newPackWriter(w io.Writer, part, version string) (*packWriter, error) {
	h := sha256.New()
	p := &packWriter{file: PackFile{Part: part, Name: PackFileName(part, version)}, hash: h}
	p.out = &countingWriter{w: io.MultiWriter(w, h)}
	z, err := xz.WriterConfig{DictCap: 8 << 20}.NewWriter(p.out)
	if err != nil {
		return nil, fmt.Errorf("feeds: CVE pack: %w", err)
	}
	p.xz = z
	p.json = &countingWriter{w: z}
	p.buf = bufio.NewWriterSize(p.json, 1<<20)
	p.enc = json.NewEncoder(p.buf)
	p.enc.SetEscapeHTML(false)
	return p, nil
}

func (p *packWriter) putNVD(r NVDRecord) error {
	p.file.NVD++
	return p.enc.Encode(packLine{NVD: &r})
}

func (p *packWriter) putRecord(r CVERecord) error {
	p.file.Records++
	return p.enc.Encode(packLine{Record: &r})
}

// close ends the file and returns its manifest entry.
func (p *packWriter) close() (PackFile, error) {
	if err := p.buf.Flush(); err != nil {
		return PackFile{}, fmt.Errorf("feeds: CVE pack: %w", err)
	}
	if err := p.xz.Close(); err != nil {
		return PackFile{}, fmt.Errorf("feeds: CVE pack: %w", err)
	}
	p.file.Bytes, p.file.JSONSize, p.file.SHA256 = p.out.n, p.json.n, hex.EncodeToString(p.hash.Sum(nil))
	return p.file, nil
}

// wantLine says whether want asks for the CVE a line begins with; a line whose CVE is not where the writer puts it is parsed.
func wantLine(raw []byte, want func(cve string) bool) bool {
	const at = len(`{"n":{"CVE":"`)
	if len(raw) < at || string(raw[5:at]) != `{"CVE":"` {
		return true
	}
	cve, _, ok := bytes.Cut(raw[at:], []byte{'"'})
	return !ok || want(string(cve))
}

// readPackPart reads the lines of part f from src (the xz file, whose bytes the caller has already compared with f.SHA256) from the
// line at position from on, in order, and hands each to line with the position after it. A line that is not one record, one with a CVE
// id that does not read, a file longer than the manifest says or with other counts is refused. want, when not nil, says which CVEs'
// lines are read: another CVE's line is counted, not parsed.
func readPackPart(src io.Reader, f PackFile, from int, want func(cve string) bool, line func(l packLine, next int) error) error {
	z, err := xz.ReaderConfig{DictCap: packDictCap, SingleStream: true}.NewReader(bufio.NewReaderSize(src, 1<<20))
	if err != nil {
		return packBad("the %s part is not an xz file", f.Part)
	}
	sc := bufio.NewScanner(&sizeReader{r: z, left: f.JSONSize})
	sc.Buffer(make([]byte, 0, 1<<20), packLineMax)
	n, nvd, records := 0, 0, 0
	for sc.Scan() {
		raw := sc.Bytes()
		n++
		if n > f.NVD+f.Records {
			return packBad("the %s part holds more records than its manifest says", f.Part)
		}
		if n <= from || want != nil && !wantLine(raw, want) { // read before a stop, or not asked for: counted by its first key, not parsed
			if bytes.HasPrefix(raw, []byte(`{"n":`)) {
				nvd++
			} else {
				records++
			}
			continue
		}
		var l packLine
		if err := json.Unmarshal(raw, &l); err != nil || (l.NVD == nil) == (l.Record == nil) {
			return packBad("line %d of the %s part is not a record", n, f.Part)
		}
		var cve string
		if l.NVD != nil {
			nvd++
			cve = l.NVD.CVE
			if k := len(l.NVD.Affected); len(l.NVD.Platforms) > k || len(l.NVD.Hardware) > k {
				return packBad("line %d of the %s part is not a record", n, f.Part)
			}
		} else {
			records++
			cve = l.Record.CVE
		}
		if !cveRE.MatchString(cve) || len(cve) > 32 {
			return packBad("line %d of the %s part names no CVE", n, f.Part)
		}
		if err := line(l, n); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) || errors.Is(err, errMirrorBomb) {
			return packBad("the %s part is larger than its manifest says", f.Part)
		}
		return fmt.Errorf("%w: reading the %s part: %w", ErrPack, f.Part, err)
	}
	if nvd != f.NVD || records != f.Records {
		return packBad("the %s part holds %d and %d records, its manifest says %d and %d", f.Part, nvd, records, f.NVD, f.Records)
	}
	return nil
}
