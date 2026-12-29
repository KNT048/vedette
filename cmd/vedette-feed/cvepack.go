package main

// The CVE pack (modules/feeds cvepack.go): NVD's and the CVE Program's records of the last ten years, for a new box to start with.
//
//	vedette-feed pack-build --dir DIR [--work DIR] [--previous FILE] [--accept-loss] [--unread FILE]
//	vedette-feed pack-build --unread FILE --records ZIP --nvd XZ --kev FILE
//
// downloads the public sources into --work (NVD's copy on GitHub and its meta file, the newest day of the CVE Program's archive still
// published, CISA's list), checks NVD's copy as a box does and against NVD's API (feeds.CheckNVDCopy), builds the pack and writes the
// manifest, not signed, and its two parts to --dir. It needs no secret; an NVD API key in NVD_API_KEY is sent to NVD only. --previous
// is the manifest of the pack published now: a pack that lost an abnormal share of it, or whose data is older, is refused (packLoss).
// Nothing is left in --dir when it fails. --unread also writes the list of records the reader finds no usable version in, one
// cvereadings.Record a line (feeds.BuildUnread); it is not part of the pack. With --records, --nvd and --kev, sources already on disk,
// only that list is made: nothing is downloaded.
//
// The pack gets its version when it is released: `vedette-feed review --pack DIR` gives it the release's version, tag and file names
// (the manifest is not signed yet), so a pack built before the release's version is known always names the release that holds it.
// When there is no new pack, or it does not check out, review carries the previous release's manifest with its signature: its tag
// still names the release that holds the parts.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	relkeys "github.com/knt048/vedette/internal/release"
	"github.com/knt048/vedette/modules/feeds"
)

const (
	// The most a pack may lose against the one published before. Both windows roll by a day and new CVEs replace what leaves them, so a
	// source's total only grows (about 350,000 records; the ten-year floor drops a few dozen a day): packLossTotal, 1%, is 3,500
	// records gone at once. A part can shrink by a burst of thousands of CVEs published on one day that leaves the 12 months on one day
	// (it moves to the other part), so a part is allowed packLossPart. The JSON's size catches records that are all there but lost
	// their versions.
	packLossTotal = 1
	packLossPart  = 5
	packLossJSON  = 10

	packMinKEV      = 1000 // CISA's list holds over 1,600: a shorter one is not whole
	packArchiveDays = 3    // days back an archive is looked for: a box reads the changes of 3 days, an older archive makes it read the whole list
	packTries       = 4    // of one request
	packMaxXZ       = 512 << 20
	packMaxZip      = 3 << 30
	packMaxSmall    = 64 << 10
	packStaleAfter  = 3 * 24 * time.Hour // a carried pack older than this is worth a note: boxes refuse one of 14 days
)

// packBuilder is pack-build with its connections; tests replace the client, the waits and the bounds.
type packBuilder struct {
	client    *http.Client // follows a redirect only to https on the same host or GitHub's host of release files
	now       func() time.Time
	sleep     func(ctx context.Context, d time.Duration) error
	nvdKey    string
	minKEV    int
	out       io.Writer
	version   string // the version the pack is built with; review replaces it with the release's
	askedLast time.Time
	unread    string // where to write the list of records the reader cannot use ("" for none)
}

func newPackBuilder(out io.Writer) *packBuilder {
	return &packBuilder{client: packClient(nil), now: time.Now, sleep: sleepCtx, nvdKey: strings.TrimSpace(os.Getenv(nvdKeyEnv)), minKEV: packMinKEV, out: out}
}

func packClient(rt http.RoundTripper) *http.Client {
	return &http.Client{Transport: rt, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > bfMaxRedirects || req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host && req.URL.Host != feeds.PackRedirectHost() {
			return errors.New("a redirect to another host, or too many")
		}
		return nil
	}}
}

func runPackBuild(ctx context.Context, args []string, b *packBuilder, stderr io.Writer) error {
	fs := flag.NewFlagSet("pack-build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "where to write the manifest and the two parts")
	work := fs.String("work", "", "where to keep the downloaded sources, about 800 MB (default: a temporary directory, removed at the end)")
	previous := fs.String("previous", "", "the manifest of the pack published now; without it any loss passes (the first pack)")
	acceptLoss := fs.Bool("accept-loss", false, "publish although the pack lost more than --previous allows (after a person looked at why)")
	unread := fs.String("unread", "", "also write the list of records the reader finds no usable version in, one JSON line each")
	records := fs.String("records", "", "with --unread: the CVE Program's archive on disk; only the list is made")
	nvd := fs.String("nvd", "", "with --records: NVD's copy (CVE-all.json.xz) on disk")
	kevFile := fs.String("kev", "", "with --records: CISA's list on disk")
	if err := fs.Parse(args); err == nil && fs.NArg() == 0 && *unread != "" && *records != "" && *nvd != "" && *kevFile != "" && *dir == "" {
		return b.unreadFromDisk(ctx, *unread, *records, *nvd, *kevFile)
	} else if err != nil || fs.NArg() > 0 || *dir == "" || *records != "" || *nvd != "" || *kevFile != "" {
		return errUsage
	}
	if *work == "" {
		tmp, err := os.MkdirTemp("", "vedette-pack-")
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		*work = tmp
	}
	for _, d := range []string{*dir, *work} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}
	b.version, b.unread = b.now().UTC().Format("2006.01.02")+".0", *unread
	var prev *feeds.PackManifest
	if *previous != "" {
		data, err := os.ReadFile(*previous)
		if err != nil {
			return fmt.Errorf("pack-build: --previous: %w", err)
		}
		m, err := feeds.ParsePackManifest(data)
		if err != nil {
			return fmt.Errorf("pack-build: --previous: %w", err)
		}
		prev = &m
	}
	m, err := b.build(ctx, *work, *dir)
	if err == nil && prev != nil {
		if lost := packLoss(*prev, m); len(lost) > 0 {
			if msg := strings.Join(lost, "; "); *acceptLoss {
				_, _ = fmt.Fprintf(b.out, "pack-build: accepted: %s\n", msg)
			} else {
				err = fmt.Errorf("the pack is not usable beside %s: %s", prev.Version, msg)
			}
		}
	}
	if err != nil {
		for _, part := range []string{feeds.PackRecent, feeds.PackOlder} {
			_ = os.Remove(filepath.Join(*dir, feeds.PackFileName(part, b.version)))
		}
		_ = os.Remove(filepath.Join(*dir, feeds.PackManifestFile))
		if b.unread != "" {
			_ = os.Remove(b.unread)
		}
		return fmt.Errorf("pack-build: %w", err)
	}
	for _, f := range m.Files {
		_, _ = fmt.Fprintf(b.out, "pack-build: %s: %d NVD and %d CVE Program records, %d bytes\n", f.Name, f.NVD, f.Records, f.Bytes)
	}
	_, _ = fmt.Fprintf(b.out, "pack-build: data as of %s (NVD) and %s (CVE Program)\n", m.NVDAsOf.Format(time.RFC3339), m.RecordsAsOf.Format(time.RFC3339))
	return nil
}

func (b *packBuilder) build(ctx context.Context, work, dir string) (feeds.PackManifest, error) {
	var none feeds.PackManifest
	now := b.now().UTC()
	src := feeds.PackSources{NVDXZ: filepath.Join(work, "nvd.json.xz"), NVDMeta: filepath.Join(work, "nvd.meta"), RecordsZip: filepath.Join(work, "records.zip")}
	var err error
	if src.KEV, err = b.exploited(ctx); err != nil {
		return none, err
	}
	if err := b.nvdCopy(ctx, src); err != nil {
		return none, err
	}
	sum, err := feeds.CheckNVDCopy(ctx, src, now, b.askNVD)
	if err != nil {
		return none, fmt.Errorf("NVD's copy: %w", err)
	}
	_, _ = fmt.Fprintf(b.out, "pack-build: NVD's copy: %d records; compared with NVD's API: %d of CISA's list (%d differ), %d older ones (%d differ)\n",
		sum.Records, sum.Exploited, sum.ExploitedDiff, sum.Sampled, sum.SampledDiff)
	if src.RecordsAsOf, err = b.archive(ctx, src.RecordsZip, now); err != nil {
		return none, err
	}
	if b.unread == "" {
		return feeds.BuildPack(ctx, src, dir, b.version, b.version, now)
	}
	var m feeds.PackManifest
	err = writeList(b.unread, func(w io.Writer) error {
		src.Unread = w
		m, err = feeds.BuildPack(ctx, src, dir, b.version, b.version, now)
		return err
	})
	return m, err
}

// writeList writes path through fill.
func writeList(path string, fill func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // G304: the file the command was given
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 1<<20)
	err = fill(w)
	return errors.Join(err, w.Flush(), f.Close())
}

// unreadFromDisk makes the list of --unread from sources downloaded before.
func (b *packBuilder) unreadFromDisk(ctx context.Context, out, records, nvd, kevFile string) error {
	data, err := os.ReadFile(kevFile) //nolint:gosec // G304: the file the command was given
	if err != nil {
		return fmt.Errorf("pack-build: --kev: %w", err)
	}
	cat, err := feeds.ParseKEV(data)
	if err != nil {
		return fmt.Errorf("pack-build: --kev: %w", err)
	}
	src := feeds.PackSources{NVDXZ: nvd, RecordsZip: records, KEV: map[string]bool{}}
	for _, v := range cat.Vulns {
		src.KEV[v.CVE] = true
	}
	err = writeList(out, func(w io.Writer) error { return feeds.BuildUnread(ctx, src, w, b.now().UTC()) })
	if err != nil {
		_ = os.Remove(out)
		return fmt.Errorf("pack-build: %w", err)
	}
	return nil
}

// exploited is the CVEs of CISA's list, from the first of its two addresses that gives a whole one: CISA's repository on GitHub, then
// its site, which refuses many automated clients (403, tried again for three minutes).
func (b *packBuilder) exploited(ctx context.Context) (map[string]bool, error) {
	for _, u := range slices.Backward(defaultIdentitySources().kevURLs) {
		data, err := b.small(ctx, u, feeds.MaxBodyBytes, nil)
		if err != nil {
			continue
		}
		cat, err := feeds.ParseKEV(data)
		if err != nil || len(cat.Vulns) < b.minKEV {
			continue
		}
		kev := make(map[string]bool, len(cat.Vulns))
		for _, v := range cat.Vulns {
			kev[v.CVE] = true
		}
		return kev, nil
	}
	return nil, errors.New("CISA's list could not be read whole")
}

// nvdCopy saves NVD's copy and its meta file. Both are of the latest release of that repository, which can change between the two
// requests: the meta file is read again after the copy, and both are fetched once more when it changed.
func (b *packBuilder) nvdCopy(ctx context.Context, src feeds.PackSources) error {
	xz, metaURL, _, err := feeds.PackAddresses(b.now())
	if err != nil {
		return err
	}
	for range 2 {
		before, err := b.small(ctx, metaURL, packMaxSmall, nil)
		if err != nil {
			return fmt.Errorf("NVD's copy: %w", err)
		}
		if err := b.save(ctx, xz, src.NVDXZ, packMaxXZ); err != nil {
			return fmt.Errorf("NVD's copy: %w", err)
		}
		after, err := b.small(ctx, metaURL, packMaxSmall, nil)
		if err != nil {
			return fmt.Errorf("NVD's copy: %w", err)
		}
		if bytes.Equal(before, after) {
			return writeFile(src.NVDMeta, before)
		}
	}
	return errors.New("NVD's copy changed while it was downloaded, twice")
}

// archive saves the CVE Program's archive of the newest day that has one and returns the midnight it is of.
func (b *packBuilder) archive(ctx context.Context, path string, now time.Time) (time.Time, error) {
	day := now.Truncate(24 * time.Hour)
	for back := range packArchiveDays + 1 {
		midnight := day.AddDate(0, 0, -back)
		_, _, addresses, err := feeds.PackAddresses(midnight)
		if err != nil {
			return time.Time{}, err
		}
		for _, u := range addresses {
			err := b.save(ctx, u, path, packMaxZip)
			if err == nil {
				return midnight, nil
			}
			var se *statusError
			if !errors.As(err, &se) || se.code != http.StatusNotFound {
				return time.Time{}, fmt.Errorf("the CVE Program's archive: %w", err)
			}
		}
	}
	return time.Time{}, fmt.Errorf("the CVE Program published no archive of the last %d days", packArchiveDays)
}

// askNVD makes one request of NVD's API, as far from the last one as NVD asks (6 seconds, or 1 with a key).
func (b *packBuilder) askNVD(ctx context.Context, u string) ([]byte, error) {
	gap, hdr := 6*time.Second, map[string]string(nil)
	if b.nvdKey != "" {
		gap, hdr = time.Second, map[string]string{"apiKey": b.nvdKey}
	}
	if wait := gap - b.now().Sub(b.askedLast); wait > 0 {
		if err := b.sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
	defer func() { b.askedLast = b.now() }()
	data, err := b.small(ctx, u, feeds.MaxBodyBytes, hdr)
	if err != nil {
		return nil, fmt.Errorf("NVD's API: %w", err)
	}
	return data, nil
}

type statusError struct{ code int }

func (e *statusError) Error() string { return fmt.Sprintf("answered %d", e.code) }

// small reads one file into memory.
func (b *packBuilder) small(ctx context.Context, u string, limit int64, hdr map[string]string) ([]byte, error) {
	var buf bytes.Buffer
	err := b.fetch(ctx, u, limit, hdr, time.Minute, func() (io.Writer, error) { buf.Reset(); return &buf, nil })
	return buf.Bytes(), err
}

// save writes one file to path.
func (b *packBuilder) save(ctx context.Context, u, path string, limit int64) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // G304: a work file of the directory the command was given
	if err != nil {
		return err
	}
	err = b.fetch(ctx, u, limit, nil, 15*time.Minute, func() (io.Writer, error) {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		return f, f.Truncate(0)
	})
	return errors.Join(err, f.Close())
}

// fetch makes one GET, tried again (30, 60, 90 seconds apart) when the source is busy or the connection breaks: 403 is how NVD says
// a client is over its rate. start gives an empty writer for each try.
func (b *packBuilder) fetch(ctx context.Context, u string, limit int64, hdr map[string]string, each time.Duration, start func() (io.Writer, error)) error {
	var err error
	for try := range packTries {
		if try > 0 {
			if serr := b.sleep(ctx, time.Duration(try)*30*time.Second); serr != nil {
				return serr
			}
		}
		w, werr := start()
		if werr != nil {
			return werr
		}
		if err = b.once(ctx, u, limit, hdr, each, w); err == nil {
			return nil
		}
		var se *statusError
		if errors.As(err, &se) && se.code != http.StatusForbidden && se.code != http.StatusTooManyRequests && se.code < 500 || errors.Is(err, errPackTooLarge) {
			return err
		}
	}
	return err
}

var errPackTooLarge = errors.New("larger than expected")

func (b *packBuilder) once(ctx context.Context, u string, limit int64, hdr map[string]string, each time.Duration, w io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, each)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", bfUserAgent)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return errors.New("could not be reached, or redirected to another host")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return &statusError{resp.StatusCode}
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	switch {
	case err != nil:
		return errors.New("the connection broke")
	case n > limit:
		return errPackTooLarge
	}
	return nil
}

// packLoss says why next may not follow prev: its data is older, or an abnormal share of the records is gone.
func packLoss(prev, next feeds.PackManifest) []string {
	var out []string
	older := func(what string, p, n time.Time) {
		if n.Before(p) {
			out = append(out, fmt.Sprintf("%s data is of %s, before the %s published", what, n.Format(time.RFC3339), p.Format(time.RFC3339)))
		}
	}
	less := func(what string, p, n int64, percent int64) {
		if (p-n)*100 > p*percent {
			out = append(out, fmt.Sprintf("%s went from %d to %d (more than %d%% less)", what, p, n, percent))
		}
	}
	older("NVD's", prev.NVDAsOf, next.NVDAsOf)
	older("the CVE Program's", prev.RecordsAsOf, next.RecordsAsOf)
	var pn, pr, nn, nr int64
	for i, p := range prev.Files {
		n := next.Files[i]
		less(p.Part+" NVD records", int64(p.NVD), int64(n.NVD), packLossPart)
		less(p.Part+" CVE Program records", int64(p.Records), int64(n.Records), packLossPart)
		less(p.Part+" JSON bytes", p.JSONSize, n.JSONSize, packLossJSON)
		pn, pr, nn, nr = pn+int64(p.NVD), pr+int64(p.Records), nn+int64(n.NVD), nr+int64(n.Records)
	}
	less("all NVD records", pn, nn, packLossTotal)
	less("all CVE Program records", pr, nr, packLossTotal)
	return out
}

// checkPackPart compares the part f in dir with its manifest entry; the error is iofs.ErrNotExist when the file is not there.
func checkPackPart(dir string, f feeds.PackFile) error {
	r, err := os.Open(filepath.Join(dir, f.Name)) //nolint:gosec // G304: a name ParsePackManifest accepted, in the directory given
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, f.Bytes+1))
	if err != nil {
		return err
	}
	if n != f.Bytes || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return fmt.Errorf("%s is not the file its manifest names", f.Name)
	}
	return nil
}

// readPack reads the manifest in dir; ok is false when dir has none.
func readPack(dir string) (data []byte, m feeds.PackManifest, ok bool, err error) {
	data, err = os.ReadFile(filepath.Join(dir, feeds.PackManifestFile)) //nolint:gosec // G304: a file of the directory the command was given
	if errors.Is(err, iofs.ErrNotExist) {
		return nil, m, false, nil
	}
	if err != nil {
		return nil, m, false, err
	}
	m, err = feeds.ParsePackManifest(data)
	return data, m, err == nil, err
}

// signPack signs the manifest in dir when it has no signature: only a new pack, with both its parts beside it as the manifest names them.
func signPack(dir string, key secretKey, trust relkeys.Trust) (int, error) {
	data, m, ok, err := readPack(dir)
	if err != nil || !ok {
		return 0, err
	}
	sigPath := filepath.Join(dir, feeds.PackManifestFile+".minisig")
	if _, err := os.Stat(sigPath); err == nil {
		return 0, nil // carried forward
	}
	for _, f := range m.Files {
		if err := checkPackPart(dir, f); err != nil {
			return 0, err
		}
	}
	stmt := feeds.PackStatement(data)
	sig := key.sign(stmt, "file:"+feeds.PackManifestFile+" version:"+m.Version)
	if err := relkeys.VerifyFeedContent(stmt, sig, trust); err != nil {
		return 0, fmt.Errorf("the new signature does not verify: %w", err)
	}
	return 1, writeFile(sigPath, sig)
}

// verifyPack checks the manifest in dir as a box does, and its parts when they are there: a release that carries an earlier pack has
// none, one of the two alone is an error. It writes a line for each file.
func verifyPack(dir string, trust relkeys.Trust, stdout io.Writer) (int, error) {
	data, m, ok, err := readPack(dir)
	if err != nil || !ok {
		return 0, err
	}
	sig, err := os.ReadFile(filepath.Join(dir, feeds.PackManifestFile+".minisig")) //nolint:gosec // G304: its signature next to it
	if err != nil {
		return 0, errors.New("no signature")
	}
	if err := relkeys.VerifyFeedContent(feeds.PackStatement(data), sig, trust); err != nil {
		return 0, err
	}
	sum := sha256.Sum256(data)
	_, _ = fmt.Fprintf(stdout, "%s %s %s\n", feeds.PackManifestFile, m.Version, hex.EncodeToString(sum[:]))
	missing := 0
	for _, f := range m.Files {
		switch err := checkPackPart(dir, f); {
		case errors.Is(err, iofs.ErrNotExist):
			missing++
		case err != nil:
			return 0, err
		default:
			_, _ = fmt.Fprintf(stdout, "%s %s %s\n", f.Name, m.Version, f.SHA256)
		}
	}
	if missing == 1 {
		return 0, errors.New("one of the two parts is missing")
	}
	return 1, nil
}

// dropBadPack removes the pack's manifest and signature from dir.
func dropBadPack(dir string) error {
	for _, n := range []string{feeds.PackManifestFile, feeds.PackManifestFile + ".minisig"} {
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, iofs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// checkNewPack says whether the pack in dir can be released: nil with a note when it cannot.
func (r *reviewRun) checkNewPack(dir string) *feeds.PackManifest {
	if dir == "" {
		return nil
	}
	_, m, ok, err := readPack(dir)
	if err == nil && ok {
		for _, f := range m.Files {
			err = errors.Join(err, checkPackPart(dir, f))
		}
	}
	switch {
	case err != nil:
		r.notes = append(r.notes, fmt.Sprintf("CVE pack: the new one is not usable (%s); the one before is carried.", oneLine(err.Error(), 200)))
		return nil
	case !ok:
		r.notes = append(r.notes, "CVE pack: no new one was built; the one before is carried.")
		return nil
	}
	return &m
}

// releasePack moves the pack m of dir to outDir as the release version's.
func releasePack(m feeds.PackManifest, dir, outDir, version string) ([]string, error) {
	m.Version, m.Tag, m.Files = version, version, slices.Clone(m.Files)
	var names []string
	for i, f := range m.Files {
		m.Files[i].Name = feeds.PackFileName(f.Part, version)
		if err := os.Rename(filepath.Join(dir, f.Name), filepath.Join(outDir, m.Files[i].Name)); err != nil {
			return nil, err
		}
		names = append(names, m.Files[i].Name)
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if _, err := feeds.ParsePackManifest(data); err != nil {
		return nil, err
	}
	return names, writeFile(filepath.Join(outDir, feeds.PackManifestFile), data)
}

// carryPack copies the base release's manifest and signature to outDir; false when the base has none.
func (r *reviewRun) carryPack(baseDir, outDir string) (bool, error) {
	data, m, ok, err := readPack(baseDir)
	if err != nil || !ok {
		return false, err
	}
	sig, err := os.ReadFile(filepath.Join(baseDir, feeds.PackManifestFile+".minisig")) //nolint:gosec // G304: its signature next to it
	if err != nil {
		return false, errors.New("the base release's CVE pack has no signature")
	}
	if age := r.now.Sub(m.AsOf()); age > packStaleAfter {
		r.notes = append(r.notes, fmt.Sprintf("CVE pack: the one carried is %d days old; boxes do not use one older than 14 days.", int(age/(24*time.Hour))))
	}
	return true, errors.Join(writeFile(filepath.Join(outDir, feeds.PackManifestFile), data), writeFile(filepath.Join(outDir, feeds.PackManifestFile+".minisig"), sig))
}
