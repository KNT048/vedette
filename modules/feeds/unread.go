package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/cvereadings"
)

// The list of CVE records the reader finds no usable version in: what the feed run reads another way (core/cvereadings Record). A CVE
// stated in a record's structured fields is read by the reader; this list is what is left, each with its reason, so nothing is left out
// without being counted.

// Unread says why the box has nothing to compare a device with for record r, as one of the cvereadings Reason constants; "" when it has
// something. nvd says NVD's analysis gives the CVE a version: then the box compares with NVD's and the record is not needed.
func Unread(r CVERecord, nvd bool) string {
	if nvd || r.State != RecordPublished || slices.ContainsFunc(r.Ranges, func(x Range) bool { return comparableRow(x, r.Description) }) {
		return ""
	}
	return unreadReason(r)
}

// comparableRow says a row of a record is one a device's version is compared with: by the generic comparison (NVD-style ranges and
// every-version statements), by a release line the vendor states in its own notation (OpensOnly) or by the product's version scheme
// (also from the releases its description states). A row that names no version only asks, and a row of a product findings compares
// with rules of its own (recordSkipVendors) that no scheme reads is not compared.
func comparableRow(r Range, description string) bool {
	switch {
	case r.Unaffected() || r.Unread():
		return false
	case SchemeProduct(r):
		return recordBounded(r) || describedProduct(r) && len(describedRows(r, description)) > 0
	case recordSkipped(r):
		return false
	case r.OpensOnly():
		return true
	}
	return r.Generic() && (recordBounded(r) || recordEvery(r))
}

// rawAffected is the affected entries of the record as it writes them: the CNA's, then every other publisher's.
func rawAffected(r CVERecord) []cnaAffected {
	var raw rawRecord
	if json.Unmarshal(r.raw, &raw) != nil {
		return nil
	}
	out := raw.Containers.CNA.Affected
	for _, c := range raw.Containers.ADP {
		out = append(out, c.Affected...)
	}
	return out
}

// namesProduct says the entry names a product, a package or CPE names.
func namesProduct(a cnaAffected) bool {
	return !noVendor[strings.ToLower(strings.TrimSpace(a.Product))] && RecordProductKey("", a.Product).Product != "" ||
		strings.TrimSpace(a.PackageName) != "" || len(a.CPEs) > 0
}

// statedVersions are the texts of the entry that state where the flaw is or stops: the affected versions, their bounds and changes,
// and, when every version not listed is affected, the unaffected ones too. A git commit names no release.
func statedVersions(a cnaAffected) (out []string) {
	every := cnaDefault(a.DefaultStatus) == DefaultAffected
	for _, v := range a.Versions {
		if strings.EqualFold(strings.TrimSpace(v.VersionType), "git") {
			continue
		}
		affected := affectedVersion(v) || every
		for _, c := range v.Changes {
			affected = true
			out = append(out, c.At)
		}
		if !affected {
			continue
		}
		out = append(out, v.Version)
		for _, p := range []*string{v.LessThan, v.LessThanOrEqual} {
			if p != nil {
				out = append(out, *p)
			}
		}
	}
	return out
}

// readsAsVersion says s is a version or a bound the reader's notations know; anything else standing in a version's place is words.
func readsAsVersion(s string) bool {
	if comparedVersion(s) {
		return true
	}
	if _, ok := comparatorBounds(s); ok {
		return true
	}
	return hyphenated(s)
}

func unreadReason(r CVERecord) string {
	entries := rawAffected(r)
	if !slices.ContainsFunc(entries, namesProduct) {
		return cvereadings.ReasonNoProduct
	}
	words := false
	for _, a := range entries {
		for _, s := range statedVersions(a) {
			s = strings.TrimSpace(s)
			switch w := strings.ToLower(s); {
			case w == "" || saysNothing[w] || w == "*":
			case readsAsVersion(s):
				return cvereadings.ReasonLeftOut
			default:
				words = true
			}
		}
	}
	if words {
		return cvereadings.ReasonWords
	}
	return cvereadings.ReasonNoVersion
}

// unreadList collects the lines of the list: NVD's versions of each CVE first (nvd), then each record (record).
type unreadList struct {
	w     io.Writer
	since time.Time // records published from then on are listed, and every one on CISA's list
	kev   map[string]bool
	rows  map[string][]cvereadings.NVDRow
}

func newUnreadList(w io.Writer, kev map[string]bool, now time.Time) *unreadList {
	return &unreadList{w: w, since: now.AddDate(0, 0, -windowDays), kev: kev, rows: map[string][]cvereadings.NVDRow{}}
}

func (u *unreadList) wants(cve string, published time.Time) bool {
	return u.kev[cve] || !published.Before(u.since)
}

func (u *unreadList) nvd(r NVDRecord) {
	if strings.EqualFold(r.Status, "Rejected") || !u.wants(r.CVE, r.Published) {
		return
	}
	var rows []cvereadings.NVDRow
	for _, a := range r.Affected {
		f := cpeFields(a.CPE)
		if len(f) < 6 {
			continue
		}
		row := cvereadings.NVDRow{Vendor: f[3], Product: f[4], Version: f[5], StartIncl: a.StartIncl, StartExcl: a.StartExcl, EndIncl: a.EndIncl, EndExcl: a.EndExcl}
		if row.Version == "*" || row.Version == "-" {
			row.Version = ""
		}
		if row.Version+row.StartIncl+row.StartExcl+row.EndIncl+row.EndExcl != "" && !slices.Contains(rows, row) {
			rows = append(rows, row)
		}
	}
	if len(rows) > 0 {
		u.rows[r.CVE] = rows
	}
}

// record writes r's line when the reader finds no usable version in it, with NVD's versions when it gives any.
func (u *unreadList) record(r CVERecord) error {
	if !u.wants(r.CVE, r.Published) {
		return nil
	}
	reason := Unread(r, false)
	if reason == "" {
		return nil
	}
	published := r.Published
	if published.IsZero() {
		published = r.Updated
	}
	out := cvereadings.Record{CVE: r.CVE, Assigner: r.Assigner, Published: published.UTC().Format(time.DateOnly), Exploited: u.kev[r.CVE],
		Reason: reason, Title: r.Title, Text: r.Description, NVD: u.rows[r.CVE]}
	for _, a := range rawAffected(r) {
		s := cvereadings.Stated{Vendor: a.Vendor, Product: a.Product, Package: a.PackageName, Collection: a.CollectionURL,
			Default: a.DefaultStatus, CPEs: a.CPEs, Platforms: a.Platforms}
		for _, v := range a.Versions {
			sv := cvereadings.StatedVersion{Version: v.Version, Status: v.Status}
			if v.LessThan != nil {
				sv.LessThan = *v.LessThan
			}
			if v.LessThanOrEqual != nil {
				sv.LessThanOrEqual = *v.LessThanOrEqual
			}
			s.Versions = append(s.Versions, sv)
		}
		out.Affected = append(out.Affected, s)
	}
	out.References = unreadReferences(r.Refs)
	b, err := json.Marshal(out)
	if err != nil {
		return fmt.Errorf("feeds: unread records: %w", err)
	}
	if _, err := u.w.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("feeds: unread records: %w", err)
	}
	return nil
}

// BuildUnread writes the list from sources already on disk, without building a pack: NVD's copy (NVDXZ, not checked against a meta
// file: the list is never published), the CVE Program's archive (RecordsZip) and CISA's list (KEV).
func BuildUnread(ctx context.Context, src PackSources, w io.Writer, now time.Time) error {
	u := newUnreadList(w, src.KEV, now)
	stream, err := openMirror(src.NVDXZ, mirrorMeta{Size: mirrorMaxJSON}, false)
	if err != nil {
		return fmt.Errorf("feeds: unread records: %w", err)
	}
	defer func() { _ = stream.Close() }()
	if _, err := readNVDMirror(&ctxReader{ctx: ctx, r: stream.r}, 0, func(recs []NVDRecord, _ int) error {
		for _, r := range recs {
			u.nvd(r)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("feeds: unread records: %w", err)
	}
	zf, err := os.Open(src.RecordsZip)
	if err != nil {
		return fmt.Errorf("feeds: unread records: %w", err)
	}
	defer func() { _ = zf.Close() }()
	info, err := zf.Stat()
	if err != nil {
		return fmt.Errorf("feeds: unread records: %w", err)
	}
	return walkDailyArchive(zf, info.Size(), func(e archiveEntry, body func() ([]byte, error)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.CVE == "" || e.Size > RecordMaxBytes {
			return nil
		}
		b, err := body()
		if err != nil {
			return err
		}
		if published, ok := recordPublished(b); ok && !u.wants(e.CVE, published) {
			return nil
		}
		r, err := ParseCVERecord(b, e.CVE)
		if err != nil {
			return nil //nolint:nilerr // left out, as a box leaves it out
		}
		return u.record(r)
	})
}

// unreadReferences are the CNA's addresses a page could be read at, its advisories first.
func unreadReferences(refs []RecordRef) (out []cvereadings.Reference) {
	for _, advisory := range []bool{true, false} {
		for _, r := range refs {
			if r.Source != OriginCNA || slices.Contains(r.Tags, "vendor-advisory") != advisory || !cvereadings.PageURL(strings.SplitN(r.URL, "#", 2)[0]) {
				continue
			}
			if len(out) < cvereadings.MaxReferences {
				out = append(out, cvereadings.Reference{URL: strings.SplitN(r.URL, "#", 2)[0], Advisory: advisory})
			}
		}
	}
	return out
}
