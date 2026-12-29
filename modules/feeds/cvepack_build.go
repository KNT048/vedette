package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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
	// Unread, when set, is written the list of records the reader finds no usable version in (BuildUnread). The pack is the same with it
	// or without.
	Unread io.Writer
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

	var unread *unreadList
	if src.Unread != nil {
		unread = newUnreadList(src.Unread, src.KEV, now)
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
			if unread != nil {
				unread.nvd(r)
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
		if unread != nil {
			if err := unread.record(r); err != nil {
				return err
			}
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

// PackAddresses are where a pack's sources are published, as a box reads them: NVD's copy, its meta file, and the CVE Program's archive
// of the whole list as of day's midnight (UTC), which every hourly release of that day carries: the first (published about 00:40 that
// day), then the last, the one a box reads.
func PackAddresses(day time.Time) (nvdXZ, nvdMeta string, recordsZip []string, err error) {
	src, err := recordSourceOf(recordsRepo)
	if err != nil {
		return "", "", nil, err
	}
	last := src.archiveURL(day, true)
	return mirrorBaseURL + mirrorXZ, mirrorBaseURL + mirrorMetaFor, []string{firstRelease(last), last}, nil
}

// PackRedirectHost is the host a release file of PackAddresses may be redirected to.
func PackRedirectHost() string { return recordHosts[0] }

// NVDCopyCheck is what CheckNVDCopy compared.
type NVDCopyCheck struct {
	Records                  int // records the copy lists
	Exploited, ExploitedDiff int // records of CISA's list compared with NVD's API, and how many differ
	Sampled, SampledDiff     int // random older records compared, and how many differ
}

// CheckNVDCopy applies to NVD's copy the checks a box applies before it trusts it (nvd_mirror.go): checksum, count, the rules of its
// two times, and random older records asked of NVD's own API. A box takes the records of CISA's list from NVD's API and never from the
// copy; a pack takes them from the copy, so here every one of them is compared with the API too, and none may differ (none of 1,861 did
// on 2026-12-22). ask fetches one address of NVD's API,
// within its rate limit.
func CheckNVDCopy(ctx context.Context, src PackSources, now time.Time, ask func(ctx context.Context, url string) ([]byte, error)) (NVDCopyCheck, error) {
	var out NVDCopyCheck
	mb, err := os.ReadFile(src.NVDMeta)
	if err != nil {
		return out, fmt.Errorf("feeds: CVE pack: %w", err)
	}
	meta, err := parseMirrorMeta(mb)
	if err != nil {
		return out, err
	}
	if now.Sub(meta.Modified) > mirrorMaxAge || meta.Modified.After(now) {
		return out, packBad("NVD's copy is of %s: too old, or in the future", meta.Modified.Format(time.RFC3339))
	}
	stream, err := openMirror(src.NVDXZ, meta, true)
	if err != nil {
		return out, err
	}
	defer func() { _ = stream.Close() }()
	var (
		stamp   string
		newest  time.Time
		seen    int
		stable  = meta.Modified.Add(-mirrorStable)
		listed  = map[string]mirrorSample{}
		samples []mirrorSample
		tl      = newTally()
	)
	count, n, err := scanMirror(&ctxReader{ctx: ctx, r: stream.r}, &stamp, func(i int, raw []byte) error {
		var l struct {
			ID           string `json:"id"`
			LastModified string `json:"lastModified"`
		}
		if json.Unmarshal(raw, &l) != nil {
			return nil
		}
		mod, ok := nvdTime(l.LastModified)
		if !ok {
			return nil
		}
		if mod.After(newest) {
			newest = mod
		}
		id := strings.ToUpper(strings.TrimSpace(l.ID))
		slot := -1
		if !src.KEV[id] {
			if mod.After(stable) {
				return nil
			}
			seen++
			if slot = len(samples); slot >= mirrorSamplesMax {
				if slot = mirrorIntN(seen); slot >= mirrorSamplesMax {
					return nil
				}
			}
		}
		var v nvdCVEJSON
		if json.Unmarshal(raw, &v) != nil {
			return nil
		}
		rec, ok := parseNVDRecord(&v, i+1, tl)
		if !ok {
			return nil
		}
		s := mirrorSample{ID: rec.CVE, Mod: rec.LastModified, Key: affectedKey(rec)}
		switch {
		case slot < 0:
			listed[rec.CVE] = s
		case slot == len(samples):
			samples = append(samples, s)
		default:
			samples[slot] = s
		}
		return nil
	})
	if err != nil {
		return out, readErr(err, err)
	}
	if _, err := io.Copy(io.Discard, stream.r); err != nil {
		return out, readErr(err, err)
	}
	stampAt, stampOK := mirrorStamp(stamp)
	switch {
	case stream.sha() != meta.SHA256:
		return out, errMirrorSHA
	case count != n || n == 0:
		return out, packBad("NVD's copy says it holds %d records and lists %d", count, n)
	case meta.Modified.After(newest.Add(mirrorNewestSlack)):
		return out, packBad("the meta file of NVD's copy names a newer record than the copy holds")
	case !stampOK:
		return out, packBad("NVD's copy has no readable timestamp")
	}
	if why := mirrorStampWhy(stampAt, meta.Modified, now); why != "" {
		return out, packBad("NVD's copy: %s", why)
	}
	out.Records = n

	page := func(u string, err error) (NVDPage, error) {
		if err != nil {
			return NVDPage{}, err
		}
		b, err := ask(ctx, u)
		if err != nil {
			return NVDPage{}, err
		}
		return ParseNVD(b)
	}
	// compare says whether NVD's record r can be compared with the copy's (have false: the copy lacks it), and whether they differ. A
	// record NVD changed after the copy was made says nothing; one it changed well before that and the copy does not show, differs.
	compare := func(c mirrorSample, have bool, r NVDRecord) (compared, differs bool) {
		switch {
		case !have || r.LastModified.After(c.Mod):
			old := !r.LastModified.After(stable)
			return old, old
		case r.LastModified.Before(c.Mod):
			return true, true
		}
		return true, affectedKey(r) != c.Key
	}
	add := func(compared, differs bool, n, diff *int) {
		if compared {
			*n++
		}
		if differs {
			*diff++
		}
	}
	for start := 0; ; start += NVDPageSize {
		p, err := page(NVDPageURL(nvdDefaultURL, start, time.Time{}, time.Time{}))
		if err != nil {
			return out, err
		}
		for _, r := range p.Records {
			if src.KEV[r.CVE] {
				c, have := listed[r.CVE]
				compared, differs := compare(c, have, r)
				add(compared, differs, &out.Exploited, &out.ExploitedDiff)
			}
		}
		if p.Returned == 0 || start+NVDPageSize >= p.Total {
			break
		}
	}
	for i, s := range samples {
		if i >= mirrorSamples && out.Sampled >= mirrorNeed {
			break
		}
		p, err := page(CVEIDURL(nvdDefaultURL, s.ID))
		if err != nil {
			return out, err
		}
		for _, r := range p.Records {
			if r.CVE == s.ID {
				compared, differs := compare(s, true, r)
				add(compared, differs, &out.Sampled, &out.SampledDiff)
			}
		}
	}
	switch {
	case out.Sampled < mirrorNeed || out.Exploited*2 < len(src.KEV):
		return out, packBad("too few records of NVD's copy could be compared with NVD's API (%d older ones, %d of the %d on CISA's list)", out.Sampled, out.Exploited, len(src.KEV))
	case out.SampledDiff*100 > out.Sampled*mirrorMismatchPercent || out.ExploitedDiff > 0:
		return out, packBad("NVD's copy differs from NVD's API (%d of %d older records, %d of %d on CISA's list)", out.SampledDiff, out.Sampled, out.ExploitedDiff, out.Exploited)
	}
	return out, nil
}
