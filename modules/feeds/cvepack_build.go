package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PackSources are the public files a pack is built from, already on disk.
type PackSources struct {
	NVDXZ, NVDMeta string          // NVD's copy: CVE-all.json.xz and its CVE-all.meta (nvd_mirror.go)
	RecordsZip     string          // the CVE Program's daily archive of the whole list
	RecordsAsOf    time.Time       // the midnight that archive is of
	KEV            map[string]bool // the CVEs of CISA's list: their records are in the recent part whatever their age
}

// BuildPack reads the sources with the readers a box reads them with and writes the two parts and the manifest into dir. The caller
// signs the manifest (PackStatement). It fails on any source that does not check out; it writes no part of a record it could not read.
func BuildPack(ctx context.Context, src PackSources, dir, version, tag string, now time.Time) (PackManifest, error) {
	var none PackManifest
	mb, err := os.ReadFile(src.NVDMeta)
	if err != nil {
		return none, fmt.Errorf("feeds: CVE pack: %w", err)
	}
	meta, err := parseMirrorMeta(mb)
	if err != nil {
		return none, err
	}
	m := PackManifest{Schema: PackSchema, Version: version, Tag: tag, Reader: recordReader, NVDReader: nvdReader, Notice: PackNotice, NVDAsOf: meta.Modified.UTC(), RecordsAsOf: src.RecordsAsOf.UTC()}
	if !packVersionRE.MatchString(version) {
		return none, packBad("the version does not read")
	}
	parts := map[string]*packWriter{}
	for _, part := range []string{PackRecent, PackOlder} {
		f, err := os.OpenFile(filepath.Join(dir, PackFileName(part, version)), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644) //nolint:gosec // a public file of a release
		if err != nil {
			return none, fmt.Errorf("feeds: CVE pack: %w", err)
		}
		defer func() { _ = f.Close() }()
		if parts[part], err = newPackWriter(f, part, version); err != nil {
			return none, err
		}
	}
	cutoff, floor := now.AddDate(0, 0, -windowDays), now.AddDate(-oldFloorYears, 0, 0)
	partOf := func(cve string, published time.Time) *packWriter {
		switch {
		case src.KEV[cve] || !published.Before(cutoff):
			return parts[PackRecent]
		case !published.Before(floor):
			return parts[PackOlder]
		}
		return nil
	}

	stream, err := openMirror(src.NVDXZ, meta, true)
	if err != nil {
		return none, err
	}
	defer func() { _ = stream.Close() }()
	sum, err := readNVDMirror(&ctxReader{ctx: ctx, r: stream.r}, 0, func(recs []NVDRecord, _ int) error {
		for _, r := range recs {
			if strings.EqualFold(r.Status, "Rejected") {
				continue
			}
			if p := partOf(r.CVE, r.Published); p != nil {
				if err := p.putNVD(r); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return none, err
	}
	if stream.sha() != meta.SHA256 || sum.Count != sum.Elements {
		return none, packBad("NVD's copy does not match its meta file")
	}

	zf, err := os.Open(src.RecordsZip)
	if err != nil {
		return none, fmt.Errorf("feeds: CVE pack: %w", err)
	}
	defer func() { _ = zf.Close() }()
	info, err := zf.Stat()
	if err != nil {
		return none, fmt.Errorf("feeds: CVE pack: %w", err)
	}
	if err := walkDailyArchive(zf, info.Size(), func(e archiveEntry, body func() ([]byte, error)) error {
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
		r, err := ParseCVERecord(b, e.CVE)
		if err != nil || r.State != RecordPublished { // a record the box could not read either
			return nil //nolint:nilerr // left out, as a box leaves it out
		}
		if p := partOf(r.CVE, r.Published); p != nil {
			return p.putRecord(r)
		}
		return nil
	}); err != nil {
		return none, err
	}
	for _, part := range []string{PackRecent, PackOlder} {
		f, err := parts[part].close()
		if err != nil {
			return none, err
		}
		m.Files = append(m.Files, f)
	}
	if err := m.check(); err != nil {
		return none, err
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return none, fmt.Errorf("feeds: CVE pack: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, PackManifestFile), append(out, '\n'), 0o644); err != nil { //nolint:gosec // a public file of a release
		return none, fmt.Errorf("feeds: CVE pack: %w", err)
	}
	return m, nil
}
