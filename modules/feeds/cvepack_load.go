package feeds

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/store"
)

// A new box's first load from the CVE pack (cvepack.go). The pack holds NVD's and the CVE Program's records as this module's readers
// read them, so the box stores them in about two minutes instead of downloading NVD's copy and asking NVD first. The load is a job of
// its own (RunPack), started with the box:
//   - only a box whose catalogue was never loaded, with the built-in addresses of the feeds the pack stands for and nvd-recent and
//     cve-org on, takes it (packWanted); the heavy pull lane and the distribution feeds wait for its outcome (packHeld), at most
//     packHoldMax; the CISA list and every light feed do not;
//   - the manifest's signature is checked before the manifest is parsed, each file's hash before a byte of it is; a pack that is
//     dated in the future, older than packMaxAge or than packFloor is refused;
//   - the records go through the writers every pull uses, packBatch a transaction, with the line reached in the same transaction: a
//     restart goes on from there;
//   - then the pulls' cursors say the data is complete up to the pack's times, so nvd-kev, nvd-recent and cve-org read only what
//     changed since. The data does not count as loaded yet: DataLoadState waits for those pulls as ever, at most packCatchUp.
//
// Any refusal or failure lets the lanes go, and the box loads as it does without a pack. The older part is cvepack_older.go's.

const (
	// packBaseURL is where the feed repository's releases are.
	packBaseURL = "https://github.com/KNT048/vedette-feed/releases/"
	// packMaxAge is the oldest data a box takes from a pack: past it NVD's own copy and the whole list are the better start.
	packMaxAge = 14 * 24 * time.Hour
	// packClockAhead is how far in the future a pack may be dated (a box clock a little behind).
	packClockAhead = time.Hour
	// packKeep is how long a downloaded pack is read again without asking for a newer one.
	packKeep = 3 * 24 * time.Hour
	// packBatch records are stored per transaction, so the database's writer is free again several times a second.
	packBatch = 250
	// packTries is how many times an import is begun (a restart in the middle counts) before the box loads without the pack.
	packTries = 3
	// packAskTries asks for the manifest, packAskAgain apart, before the lanes go on without it: the box may still be learning its
	// own addresses or its network may come up just after it.
	packAskTries = 9
	packAskAgain = 10 * time.Second
	packAskMax   = 90 * time.Second
	// packDownloadMax bounds the download of a part. The recent part is less than half of what the box downloads without it (50 MB
	// against 120), so waiting for one that moves is never the slower way; packStall bounds one request of it, and two in a row that bring nothing end it.
	packDownloadMax = 15 * time.Minute
	packStall       = 90 * time.Second
	// packHoldMax is the longest the lanes wait for the pack, download and import together.
	packHoldMax = 25 * time.Minute
	// packCatchUp is how long after the import a vulnerability source may hold the devices for its first live pull: the changes of a
	// day are a few requests; past this the devices are checked with the pack's data and the source is named as missing.
	packCatchUp = 3 * time.Minute
	// packPruneWait is how long a box without the CISA list keeps the older records the pack brought for it.
	packPruneWait = 7 * 24 * time.Hour
)

// The rows of feeds_nvd_cursor the pack's loads keep.
const (
	// selectorPack is the import of the recent part: url "cve-pack/<step>/<version>"; from when it began or ended, to and until the times
	// the CVE Program's and NVD's data is complete up to, next_index the line reached, total the times it was begun.
	selectorPack = "cve_pack"
	// selectorPackOlder is the last load of the older part: url "cve-pack/older/<version>", from when, to and until as above, total the
	// kept CVEs a public list names that had no NVD record after it.
	selectorPackOlder = "cve_pack_older"
	// selectorPackNVD is what NVD changed since the pack, owed for the older records copied from it: mode update while owed (from, to:
	// the window asked, next_index: the record it goes on at).
	selectorPackNVD = "cve_pack_nvd"
	// selectorPackRecords is there while cve-org owes a look at every change since the pack's day (until).
	selectorPackRecords = "cve_pack_records"
)

// The steps of selectorPack's row.
const (
	packImporting = "import"
	packLeaving   = "leaving" // given up, and what it stored is being taken back (packAbandon): the pulls wait for the end of it
	packDone      = "done"
	packRefused   = "refused"
)

// packFloor is the oldest data a pack may hold for this build: a signed pack from before it is an old one served again.
var packFloor = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

var (
	// errPackLater is a pack that could not be fetched now: nothing is wrong with it, a later run asks again.
	errPackLater = errors.New("feeds: the CVE pack is not available now")
	// errPackStale ends a load whose feeds were turned off or edited meanwhile.
	errPackStale = errors.New("feeds: a feed the CVE pack stands for changed")
	errPackSlow  = errors.New("feeds: the CVE pack took too long")
)

// packSeam holds the addresses the pack uses; Service.packSeam nil means the real ones (tests point it at their own server).
type packSeam struct {
	base string
	feed map[string]string // the address of each feed the pack stands for
}

// packGate is what the job, the lanes and the readers of the older CVEs share in memory.
type packGate struct {
	mu      sync.Mutex
	asked   bool      // whether the box wants the pack was read (packHolds)
	hold    bool      // the pulls wait for the pack
	since   time.Time // when the wait began
	text    string    // what the job does now, for the feeds' notes
	alive   time.Time // when NVD last gave the check a record (packNVDAlive)
	failed  time.Time // when the older part last could not be read (packRetry)
	waiting []olderAsk
	running []olderAsk
}

// packFeeds are the feeds whose records the pack holds: with one of them at another address the box takes no pack.
var packFeeds = []string{recentFeedID, cveOrgFeedID, nvdFeedID}

func (s *Service) packAddr(id string) string {
	if s.packSeam != nil {
		return s.packSeam.feed[id]
	}
	b, _ := BuiltinByID(id)
	return b.URL
}

func (s *Service) packBase() string {
	if s.packSeam != nil {
		return s.packSeam.base
	}
	return packBaseURL
}

// packRows are the rows of nvd-recent and cve-org; ok says the box may use the pack: the build can check a signature, both feeds are
// on, and every feed the pack stands for has its built-in address (a customer's own mirror is read, never passed by).
func (s *Service) packRows(ctx context.Context) (nvd, records sourceRow, ok bool, err error) {
	if s.VerifyRelease == nil {
		return nvd, records, false, nil
	}
	got := map[string]sourceRow{}
	for _, id := range packFeeds {
		r, err := s.st.source(ctx, id)
		if errors.Is(err, ErrNotFound) {
			return nvd, records, false, nil
		}
		if err != nil {
			return nvd, records, false, err
		}
		if r.URL != s.packAddr(id) || !r.Enabled && id != nvdFeedID {
			return nvd, records, false, nil
		}
		got[id] = r
	}
	return got[recentFeedID], got[cveOrgFeedID], true, nil
}

func packURL(step, version string) string { return "cve-pack/" + step + "/" + version }

// packRow is selectorPack's row with its step and version; nil when there is none.
func (s *Store) packRow(ctx context.Context) (row *recentCursor, step, version string, err error) {
	c, err := s.nvdCursor(ctx, selectorPack)
	if err != nil || c == nil {
		return nil, "", "", err
	}
	parts := strings.Split(c.URL, "/")
	if len(parts) != 3 {
		return nil, "", "", nil
	}
	return c, parts[1], parts[2], nil
}

// packImported is the finished import (from: when; to, until: the times of its data); ok false when the box's data did not come with
// a pack, or that cannot be read.
func (s *Store) packImported(ctx context.Context) (recentCursor, bool) {
	c, step, _, err := s.packRow(ctx)
	if err != nil || c == nil || step != packDone {
		return recentCursor{}, false
	}
	return *c, true
}

// firstAfterPack says src has not ended a pull since the box's data came with a pack: what that pull changes is still the first load.
func (s *Service) firstAfterPack(ctx context.Context, src sourceRow) bool {
	if src.LastSuccess != nil {
		return false
	}
	_, ok := s.st.packImported(ctx)
	return ok
}

// packWanted says this box takes the pack: it may (packRows), its vulnerability data never loaded, and no pull of the feeds the pack
// stands for has begun; or an import of it was stopped in the middle.
func (s *Service) packWanted(ctx context.Context) (bool, error) {
	_, _, ok, err := s.packRows(ctx)
	if err != nil || !ok {
		return false, err
	}
	row, step, _, err := s.st.packRow(ctx)
	if err != nil || row != nil && step != packImporting && step != packLeaving {
		return false, err
	}
	var begun bool
	if err := s.DB.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM feeds_data_loaded)
OR EXISTS (SELECT 1 FROM feeds_nvd_cursor WHERE selector IN (?, ?, ?, ?))`, selectorRecent, selectorRecord, selectorMirror, selectorWalk).Scan(&begun); err != nil {
		return false, fmt.Errorf("feeds: whether the box wants the CVE pack: %w", err)
	}
	return !begun, nil
}

// packHolds says the pulls wait for the pack now. Whether the box wants it is read once; the job ends the wait (packRelease), and
// packHoldMax does if it cannot.
func (s *Service) packHolds(ctx context.Context) bool {
	s.pack.mu.Lock()
	defer s.pack.mu.Unlock()
	if !s.pack.asked {
		want, err := s.packWanted(ctx)
		if err != nil {
			return false
		}
		s.pack.asked, s.pack.hold, s.pack.since = true, want, s.now()
	}
	if s.pack.hold && s.now().Sub(s.pack.since) >= packHoldMax {
		s.pack.hold = false
	}
	return s.pack.hold
}

// packHeld says feed id waits for the pack: the heavy lane's feeds, whose data it brings, and the distribution feeds, which keep rows
// for the CVEs the catalogue holds (pulled before it is full, they would be pulled twice).
func (s *Service) packHeld(ctx context.Context, id string) bool {
	return (isHeavy(id) || distroFeeds[id]) && s.packHolds(ctx)
}

// packTakeHold makes the pulls wait again for a pack a later run of the job found; ok false when one of them has begun meanwhile. A pull
// reads the hold after it took its feed's lock (pullOne), so one of the two sees the other.
func (s *Service) packTakeHold(ctx context.Context) (ok bool, err error) {
	s.pack.mu.Lock()
	s.pack.asked, s.pack.hold, s.pack.since = true, true, s.now()
	s.pack.mu.Unlock()
	for _, id := range packFeeds {
		if s.busy(id) {
			return false, nil
		}
	}
	return s.packWanted(ctx)
}

// packRelease lets the pulls go and wakes their lanes.
func (s *Service) packRelease() {
	s.pack.mu.Lock()
	held := s.pack.hold
	s.pack.asked, s.pack.hold, s.pack.text = true, false, ""
	s.pack.mu.Unlock()
	s.storedMu.Lock()
	s.storedOK = false // the pack stored CVEs of nvd-recent's window
	s.storedMu.Unlock()
	if held && s.Wake != nil {
		s.Wake(JobPullHeavy)
		s.Wake(JobPull)
	}
}

func (s *Service) packSay(text string) {
	s.pack.mu.Lock()
	s.pack.text = text
	s.pack.mu.Unlock()
}

// withPackNote is r with what the CVE pack says of a feed that has not ended a pull of its own yet: that the pack is loading (nothing
// else runs for the feed then), or up to when the data it brought goes.
func (s *Service) withPackNote(ctx context.Context, r sourceRow) sourceRow {
	if r.Enabled && (r.ID == recentFeedID || r.ID == cveOrgFeedID) {
		if note := s.packCheckNote(ctx, r.ID); note != "" {
			text := strings.TrimSpace(orEmpty(r.Error) + " " + note)
			r.Error = &text
		}
	}
	if r.LastSuccess != nil || !r.Enabled || r.ID != recentFeedID && r.ID != cveOrgFeedID && r.ID != nvdFeedID {
		return r
	}
	if s.packHolds(ctx) {
		s.pack.mu.Lock()
		text := s.pack.text
		s.pack.mu.Unlock()
		if text == "" {
			text = "Loading the project's daily CVE pack."
		}
		r.Error = &text
		return r
	}
	if pack, ok := s.st.packImported(ctx); ok {
		text := strings.TrimSpace(packLoadedNote(pack, orgtime.At(ctx, s.Zone)) + " " + orEmpty(r.Error))
		r.Error = &text
	}
	return r
}

// packLoadedNote says up to when the data a pack brought goes.
func packLoadedNote(pack recentCursor, loc *time.Location) string {
	return fmt.Sprintf("Data up to %s came with the project's daily CVE pack; Vedette reads what changed since from the source.",
		orgtime.StampZone(minTime(pack.To, pack.Until), loc))
}

// packPruneWaits says the catalogue's pruning waits: the pack brought the records of every CVE on CISA's list, and the list, which
// keeps the older of them, has not loaded here yet. At most packPruneWait.
func (s *Service) packPruneWaits(ctx context.Context, now time.Time) (bool, error) {
	row, step, _, err := s.st.packRow(ctx)
	if err != nil || row == nil || step == packRefused || now.Sub(row.From) >= packPruneWait {
		return false, err
	}
	list, err := s.st.kevListReady(ctx)
	return err == nil && list != kevListLoaded, err
}

// ---- the files ----

// packWorkDir is where the pack is kept: the manifest with its signature, and the parts.
func (s *Service) packWorkDir() string {
	d := s.DataDir
	if d == "" {
		d = os.TempDir()
	}
	return filepath.Join(d, "feeds-cve-pack")
}

func (s *Service) packClean() { _ = os.RemoveAll(s.packWorkDir()) }

// packRead checks a manifest's signature, then reads it and says whether the box may use it at now.
func (s *Service) packRead(manifest, sig []byte, now time.Time) (PackManifest, error) {
	if err := s.VerifyRelease(PackStatement(manifest), sig); err != nil {
		return PackManifest{}, packBad("the signature does not verify")
	}
	m, err := ParsePackManifest(manifest)
	if err != nil {
		return PackManifest{}, err
	}
	for _, f := range m.Files {
		if f.NVD < mirrorNeed { // a real part holds some 100,000: one too small to be compared with NVD is no pack
			return PackManifest{}, packBad("the %s part holds too few of NVD's records to be checked", f.Part)
		}
	}
	// the CVE Program's half is of a midnight hours before the pack is published: never ahead of a clock that is a little behind, and
	// its records' read time is that midnight (forgetPack knows them by it)
	if m.NVDAsOf.After(now.Add(packClockAhead)) || m.RecordsAsOf.After(now) {
		return PackManifest{}, packBad("it is dated in the future (%s)", orgtime.StampZone(m.AsOf(), time.UTC))
	}
	switch at := m.AsOf(); {
	case at.Before(packFloor):
		return PackManifest{}, packBad("it is older than this version of Vedette accepts (%s)", orgtime.CalendarDay(at))
	case now.Sub(at) > packMaxAge:
		return PackManifest{}, packBad("its data is older than %d days (%s)", int(packMaxAge/(24*time.Hour)), orgtime.CalendarDay(at))
	}
	return m, nil
}

// packOnDisk is the manifest kept from an earlier download, checked again; ok false when there is none to use.
func (s *Service) packOnDisk(now time.Time) (PackManifest, bool) {
	p := filepath.Join(s.packWorkDir(), PackManifestFile)
	b, err := os.ReadFile(p) //nolint:gosec // the module's own work file
	if err != nil {
		return PackManifest{}, false
	}
	sig, err := os.ReadFile(p + ".minisig") //nolint:gosec // the module's own work file
	if err != nil {
		return PackManifest{}, false
	}
	m, err := s.packRead(b, sig, now)
	return m, err == nil
}

// packFetch downloads the newest manifest and its signature and keeps them once they check out; a pack of another version drops the
// files of the one before. A pack older than the last one the box used is refused.
func (s *Service) packFetch(ctx context.Context, now time.Time) (PackManifest, error) {
	get := func(name string, limit int64) ([]byte, error) {
		resp, err := s.get(ctx, Request{URL: s.packBase() + "latest/download/" + name, MaxBytes: limit, RedirectHosts: recordHosts})
		if err != nil {
			return nil, packFetchError(err)
		}
		return resp.Body, nil
	}
	b, err := get(PackManifestFile, packManifestMax)
	if err != nil {
		return PackManifest{}, err
	}
	sig, err := get(PackManifestFile+".minisig", openjdkSigMax)
	if err != nil {
		return PackManifest{}, err
	}
	m, err := s.packRead(b, sig, now)
	if err != nil {
		return PackManifest{}, err
	}
	if bad, err := s.st.packBad(ctx, m.Version); err != nil {
		return PackManifest{}, err
	} else if bad {
		return PackManifest{}, packBad("it did not agree with NVD before")
	}
	for _, sel := range []string{selectorPack, selectorPackOlder} {
		used, err := s.st.nvdCursor(ctx, sel)
		if err != nil {
			return PackManifest{}, err
		}
		if used != nil && m.AsOf().Before(minTime(used.To, used.Until)) {
			return PackManifest{}, packBad("it is older than the one this box used last")
		}
	}
	if have, ok := s.packOnDisk(now); ok && have.Version == m.Version && have.Files[0] == m.Files[0] && have.Files[1] == m.Files[1] {
		return m, nil
	}
	s.packClean()
	dir := s.packWorkDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return PackManifest{}, diskError(err)
	}
	for name, body := range map[string][]byte{PackManifestFile: b, PackManifestFile + ".minisig": sig} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			return PackManifest{}, diskError(err)
		}
	}
	return m, nil
}

// packFetchError sorts a failed request: the source busy, not reachable or without a pack is errPackLater.
func packFetchError(err error) error {
	var se *StatusError
	if nvdRetryable(err) || errors.Is(err, ErrBoxAddrsUnknown) || errors.As(err, &se) {
		return fmt.Errorf("%w: %w", errPackLater, err)
	}
	return err
}

// packAsk is packFetch, tried again tries times, packAskAgain apart, while the source cannot be reached. A release without a pack is an
// answer, not tried again.
func (s *Service) packAsk(ctx context.Context, tries int) (PackManifest, error) {
	actx, cancel := context.WithTimeout(ctx, packAskMax) // a network that swallows requests costs no more than one that refuses them
	defer cancel()
	for try := 1; ; try++ {
		m, err := s.packFetch(actx, s.now())
		var se *StatusError
		if err == nil || actx.Err() != nil || try >= tries || !errors.Is(err, errPackLater) || errors.As(err, &se) && !nvdRetryable(err) {
			return m, err
		}
		if serr := s.sleep(actx, packAskAgain); serr != nil {
			return PackManifest{}, err
		}
	}
}

// packFile returns the path of a part of m on the disk, downloading what is missing of it, once its size and hash are the manifest's.
func (s *Service) packFile(ctx context.Context, m PackManifest, part string) (string, error) {
	f := m.Files[0]
	if part == PackOlder {
		f = m.Files[1]
	}
	path := filepath.Join(s.packWorkDir(), f.Name)
	for try := 1; ; try++ {
		if err := s.packDownload(ctx, m, f, path); err != nil {
			return "", err
		}
		err := packIntact(path, f)
		if err == nil {
			return path, nil
		}
		_ = os.Remove(path) // damaged: once more from the start
		if !errors.Is(err, ErrPack) || try >= 2 {
			return "", err
		}
	}
}

func packIntact(path string, f PackFile) error {
	r, err := os.Open(path) //nolint:gosec // the module's own work file, its name checked by the manifest's rule
	if err != nil {
		return diskError(err)
	}
	defer func() { _ = r.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, f.Bytes+1))
	if err != nil {
		return diskError(err)
	}
	if n != f.Bytes || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return packBad("the %s part is not the file its manifest names", f.Part)
	}
	return nil
}

// packDownload gets the rest of f into path. It goes on after a broken connection as long as bytes come; packStall without any, twice,
// or packDownloadMax in all ends it.
func (s *Service) packDownload(ctx context.Context, m PackManifest, f PackFile, path string) error {
	began, idle := s.now(), 0
	for {
		cur := recentCursor{Total: int(f.Bytes)}
		if info, err := os.Stat(path); err == nil {
			cur.NextIndex = int(min(info.Size(), f.Bytes+1))
		}
		s.packSay(fmt.Sprintf("Loading the project's daily CVE pack: downloading, %d of %d MB.", cur.NextIndex>>20, f.Bytes>>20))
		dctx, cancel := context.WithTimeout(ctx, packStall)
		done, got, err := s.resumeDownload(dctx, downloadJob{URL: s.packBase() + "download/" + m.Tag + "/" + f.Name, Max: f.Bytes, Redirect: recordHosts,
			Guess: f.Bytes, What: "the CVE pack"}, &cur, path)
		cancel()
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case done:
			return nil
		case err != nil && !nvdRetryable(err):
			if errors.Is(err, ErrFileChanged) || errors.Is(err, ErrTooLarge) {
				return packBad("the %s part is not the file its manifest names", f.Part)
			}
			return packFetchError(err)
		case got == 0:
			if idle++; idle >= 2 {
				return fmt.Errorf("%w: %w", errPackLater, err)
			}
			if err := s.sleep(ctx, packAskAgain); err != nil {
				return err
			}
		default:
			idle = 0
		}
		if s.now().Sub(began) >= packDownloadMax {
			return errPackSlow
		}
	}
}

// ---- the import ----

// RunPack is one run of the pack's job: a new box's import, then what the older part is wanted for (packRest).
func (s *Service) RunPack(ctx context.Context) error {
	if err := s.ready(ctx); err != nil {
		return err
	}
	if err := s.packFirst(ctx); err != nil {
		return err
	}
	return s.packRest(ctx)
}

// packFirst imports the recent part on a box that wants it, and lets the pulls go whatever came of it. Only a stop of the job (the
// module off, a shutdown) or a database that cannot be read is an error: the pulls keep waiting then, for the run that goes on.
func (s *Service) packFirst(ctx context.Context) error {
	want, err := s.packWanted(ctx)
	if err != nil {
		return err
	}
	if !want {
		s.packRelease()
		return nil
	}
	tries := 1 // the lanes went on without a pack: one look a run, in case none of them got anywhere either
	if s.packHolds(ctx) {
		tries = packAskTries
	}
	row, step, _, err := s.st.packRow(ctx)
	if err != nil {
		return err
	}
	if step == packLeaving { // a stop in the middle of giving a pack up
		if err := s.packAbandon(ctx, PackManifest{}); err != nil {
			return err
		}
		s.packRelease()
		return nil
	}
	begun := row != nil && row.NextIndex > 0
	m, err := s.packForImport(ctx, tries)
	if err == nil {
		var ok bool
		if ok, err = s.packTakeHold(ctx); err == nil && !ok {
			s.packRelease()
			return nil
		}
	}
	if err == nil {
		err = s.packImport(ctx, m)
	}
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err == nil:
		s.Log.InfoContext(ctx, "the CVE pack is loaded; the feeds go on from its data", "version", m.Version, "nvd_as_of", m.NVDAsOf, "records_as_of", m.RecordsAsOf)
	case errors.Is(err, errPackLater) && !begun:
		s.Log.InfoContext(ctx, "the CVE pack could not be fetched; the feeds load from their sources", "error", err)
	default:
		s.Log.WarnContext(ctx, "the CVE pack is not used; the feeds load from their sources", "error", err)
		if aerr := s.packAbandon(ctx, m); aerr != nil {
			return aerr // the pulls wait: they would fill only the gaps between the records it left
		}
	}
	s.packRelease()
	if err == nil { // the index of what the records name follows them, after the pulls were let go
		s.identityWanted(cveOrgFeedID, false)
		s.identityAfterPull(ctx)
	}
	return nil
}

// packForImport is the manifest an import goes on with (the one it began with, from the disk), or the newest.
func (s *Service) packForImport(ctx context.Context, tries int) (PackManifest, error) {
	row, _, version, err := s.st.packRow(ctx)
	if err != nil {
		return PackManifest{}, err
	}
	if row != nil {
		if m, ok := s.packOnDisk(s.now()); ok && m.Version == version {
			return m, nil
		}
	}
	return s.packAsk(ctx, tries)
}

// packImport stores the recent part and leaves the pulls' cursors at the pack's times.
func (s *Service) packImport(ctx context.Context, m PackManifest) error {
	row, _, version, err := s.st.packRow(ctx)
	if err != nil {
		return err
	}
	at := recentCursor{URL: packURL(packImporting, m.Version), Mode: modeUpdate, From: s.now(), To: m.RecordsAsOf, Until: m.NVDAsOf, Total: 1}
	if row != nil {
		at.Total = row.Total + 1
		if version == m.Version {
			at.NextIndex = row.NextIndex
		}
	}
	if at.Total > packTries {
		return packBad("its import was stopped %d times", packTries)
	}
	path, err := s.packFile(ctx, m, PackRecent)
	if err != nil {
		return err
	}
	w, err := s.newPackStore(ctx, m)
	if err != nil {
		return err
	}
	if err := w.write(ctx, func(tx *sql.Tx) error { return saveNVDCursor(ctx, tx, selectorPack, at) }); err != nil {
		return err
	}
	check, err := s.packCheckOf(ctx, m, PackRecent)
	if err != nil {
		return err
	}
	saveCheck := func(tx *sql.Tx) error {
		if check == nil {
			return nil
		}
		return savePackCheck(ctx, tx, *check, s.now())
	}
	f := m.Files[0]
	of := f.NVD + f.Records
	flush := func(next int) error {
		s.pack.mu.Lock()
		slow := s.now().Sub(s.pack.since) >= packHoldMax
		s.pack.mu.Unlock()
		if slow { // the pulls stopped waiting
			return errPackSlow
		}
		at.NextIndex = next
		if err := w.flush(ctx, func(tx *sql.Tx) error {
			return errors.Join(saveCheck(tx), saveNVDCursor(ctx, tx, selectorPack, at))
		}); err != nil {
			return err
		}
		s.packSay(fmt.Sprintf("Loading the project's daily CVE pack: %s of %s records stored.", grouped(next), grouped(of)))
		if s.afterPackBatch != nil {
			s.afterPackBatch(next)
		}
		return nil
	}
	if err := readPackFile(ctx, path, f, at.NextIndex, nil, func(l packLine, next int) error {
		if err := packLineBad(m, l); err != nil {
			return err
		}
		if check != nil && l.NVD != nil {
			check.draw(*l.NVD)
		}
		if w.add(l) < packBatch {
			return nil
		}
		return flush(next)
	}); err != nil {
		return err
	}
	if check != nil {
		check.Drawn = true
	}
	if err := flush(of); err != nil {
		return err
	}
	now := s.now()
	done := func(url string, t time.Time) recentCursor {
		return recentCursor{URL: url, Mode: modeDone, From: t, To: t, Until: t}
	}
	if err := w.write(ctx, func(tx *sql.Tx) error {
		mirror := recentCursor{URL: w.nvd.URL, Mode: mirrorDone, From: now, Until: m.NVDAsOf} // NVD's copy has nothing to add
		// no row of the walk over NVD's whole set: the older records the lists and signals name come from the older part (packNamed), and a
		// box that cannot read it owes the walk as ever. No whole read of the CVE Program's list was made: from is its last midnight
		for sel, c := range map[string]recentCursor{
			selectorRecent:      done(w.nvd.URL, m.NVDAsOf),
			selectorMirror:      mirrorEncode(mirror, w.nvd.URL, false),
			selectorRecord:      {URL: w.records.URL + "#" + m.Reader, Mode: modeDone, From: m.RecordsAsOf, Until: m.RecordsAsOf},
			selectorPackRecords: {URL: packURL("records", m.Version), Mode: modeUpdate, From: now, To: now, Until: m.RecordsAsOf},
			selectorPack:        {URL: packURL(packDone, m.Version), Mode: modeDone, From: now, To: m.RecordsAsOf, Until: m.NVDAsOf, NextIndex: of, Total: at.Total},
		} {
			if err := saveNVDCursor(ctx, tx, sel, c); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	_ = os.Remove(path)
	return nil
}

// packAbandon marks the pack as not used and takes back what it stored (forgetPack): the load without the pack only fills gaps
// (nvd_mirror.go), and would leave what NVD changed since the pack as the pack had it. The row says it is under way first, so a stop in
// the middle goes on with it and never with the import.
func (s *Service) packAbandon(ctx context.Context, m PackManifest) error {
	row, _, version, err := s.st.packRow(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	if m.Version == "" {
		m.Version = version
	}
	if row != nil && row.NextIndex > 0 {
		leaving := *row
		leaving.URL = packURL(packLeaving, version)
		if err := writeDB(ctx, s.DB, func(tx *sql.Tx) error { return saveNVDCursor(ctx, tx, selectorPack, leaving) }); err != nil {
			return err
		}
		if err := s.forgetPack(ctx, row.Until, row.To); err != nil {
			return err
		}
	}
	s.packClean()
	out := recentCursor{URL: packURL(packRefused, m.Version), Mode: modeDone, From: now, To: now, Until: now}
	return writeDB(ctx, s.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM core_setting WHERE key = ?`, packCheckKey); err != nil { // its part was not read whole
			return fmt.Errorf("feeds: CVE pack: %w", err)
		}
		return saveNVDCursor(ctx, tx, selectorPack, out)
	})
}

// readPackFile is readPackPart over the file at path, stopping when ctx ends.
func readPackFile(ctx context.Context, path string, f PackFile, from int, want func(string) bool, line func(packLine, int) error) error {
	r, err := os.Open(path) //nolint:gosec // the module's own work file (packFile checked it)
	if err != nil {
		return diskError(err)
	}
	defer func() { _ = r.Close() }()
	err = readPackPart(&ctxReader{ctx: ctx, r: r}, f, from, want, line)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// packStore writes lines of a pack through the writers of the pulls.
type packStore struct {
	s            *Service
	m            PackManifest
	nvd, records sourceRow // the feeds as they were when the load began: once edited or turned off, nothing more is written
	recs         []NVDRecord
	cves         []CVERecord
	// kept, when set, are the CVEs the window keeps itself; every other CVE written is noted in the old tier (touchOld)
	kept map[string]bool
	// room is how many more CVEs a load of the older part may add to the tier: past its ceiling the prune would drop others for them
	room   int
	pinned map[string]bool // the CVEs a finding references
	// mineNVD and mine are the CVEs whose NVD record and CVE record this load wrote: the pack's two halves of a CVE are written as the
	// two sources' are
	mineNVD, mine map[string]bool
	asked         map[string]bool // the CVEs a public list names: the ones NVD is asked for by ID while their record is not read
	owed          []string        // of the lines being written, the ones NVD is still to be asked for (gaps)
	kevChanged    []string        // exploited-list CVEs whose ranges the load changed
	wrote         int
}

func (s *Service) newPackStore(ctx context.Context, m PackManifest) (*packStore, error) {
	nvd, records, ok, err := s.packRows(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errPackStale
	}
	w := &packStore{s: s, m: m, nvd: nvd, records: records, pinned: map[string]bool{}, mineNVD: map[string]bool{}, mine: map[string]bool{}}
	pins, err := s.pinned(ctx)
	if err != nil {
		return nil, err
	}
	for _, cve := range pins {
		w.pinned[cve] = true
	}
	win, err := s.st.Window(ctx, s.now())
	if err != nil {
		return nil, err
	}
	if w.asked, err = stringSet(ctx, s.DB.Reader(), win.publicListedSQL()); err != nil {
		return nil, err
	}
	return w, nil
}

// add holds a line for the next flush and says how many are held.
func (w *packStore) add(l packLine) int {
	if l.NVD != nil {
		w.recs = append(w.recs, *l.NVD)
	} else {
		r := *l.Record
		r.asOf = w.m.RecordsAsOf
		w.cves = append(w.cves, r)
	}
	return len(w.recs) + len(w.cves)
}

// write runs fn in a transaction, unless one of the two feeds changed since the load began.
func (w *packStore) write(ctx context.Context, fn func(tx *sql.Tx) error) error {
	stale := false
	if w.s.afterPackWrite != nil {
		defer func(t time.Time) { w.s.afterPackWrite(time.Since(t)) }(time.Now())
	}
	err := writeDB(ctx, w.s.DB, func(tx *sql.Tx) error {
		for _, was := range []sourceRow{w.nvd, w.records} {
			row, err := sourceTx(ctx, tx, was.ID)
			if err != nil {
				return err
			}
			if row.Rev != was.Rev || !row.Enabled {
				stale = true
				return nil
			}
		}
		return fn(tx)
	})
	if err == nil && stale {
		return errPackStale
	}
	return err
}

// packHeldRow is what the catalogue holds of a CVE before a load writes: whether each source's record was read, and the columns both
// sources write.
type packHeldRow struct {
	nvd, record bool
	published   time.Time
	description string
}

func (w *packStore) held(ctx context.Context, tx *sql.Tx, ids string) (map[string]packHeldRow, error) {
	rows, err := tx.QueryContext(ctx, `SELECT cve, nvd_at IS NOT NULL, ifnull(record_at > ?, 0), ifnull(published, ''), description FROM feeds_cve
WHERE cve IN (SELECT value FROM json_each(?))`, store.FormatTS(packUnread), ids)
	if err != nil {
		return nil, fmt.Errorf("feeds: CVE pack: %w", err)
	}
	out := map[string]packHeldRow{}
	for rows.Next() {
		var cve, published string
		var h packHeldRow
		if err := rows.Scan(&cve, &h.nvd, &h.record, &published, &h.description); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("feeds: CVE pack: %w", err)
		}
		h.published, _ = parseTS(published)
		out[cve] = h
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("feeds: CVE pack: %w", err)
	}
	return out, nil
}

// gaps leaves of the lines held the ones that fill a gap. A pack never changes what the box read: a source's record it holds stays,
// whatever the pack says of its own dates, and the changes since come from that source's own pulls. Where one source's record is held
// and the other's is missing, the pack's line brings only what is the other's alone: the publication day, the description, the
// weaknesses and the references, which both sources write, stay as the held record left them. NVD's own then are still missing, so a CVE a
// public list names stays owed to NVD (owed): it is asked for by ID within the pulls' bounds, and its answer replaces the pack's half. A CVE a finding references takes nothing
// from a pack once either record is held: its finding stands on what the sources said.
func (w *packStore) gaps(held map[string]packHeldRow) (recs []NVDRecord, cves []CVERecord) {
	w.owed = nil
	fits := func(cve string) bool {
		if _, ok := held[cve]; ok || w.kept == nil || w.kept[cve] {
			return true
		}
		if w.room <= 0 {
			return false
		}
		w.room--
		held[cve] = packHeldRow{}
		return true
	}
	for _, r := range w.recs {
		h := held[r.CVE]
		own := h.record && !w.mine[r.CVE]
		if h.nvd || own && w.pinned[r.CVE] || !fits(r.CVE) {
			continue
		}
		if own {
			if !h.published.IsZero() {
				r.Published = h.published
			}
			r.Description, r.CWE, r.Refs = h.description, nil, nil
			if w.asked[r.CVE] {
				w.owed = append(w.owed, r.CVE)
			}
		}
		recs = append(recs, r)
	}
	for _, r := range w.cves {
		h := held[r.CVE]
		if h.record || h.nvd && w.pinned[r.CVE] && !w.mineNVD[r.CVE] || !fits(r.CVE) {
			continue
		}
		if h.nvd && !w.mineNVD[r.CVE] {
			r.Description, r.CWE = "", nil
		}
		cves = append(cves, r)
	}
	return recs, cves
}

// flush stores the lines held that fill a gap (gaps) and runs then in the same transaction. What a load wants was decided before add.
// The rows carry the pack's times as their read times (nvd_at, record_at), which is how forgetPack finds them again.
func (w *packStore) flush(ctx context.Context, then func(tx *sql.Tx) error) error {
	now := w.s.now()
	names := make([]string, 0, len(w.recs)+len(w.cves))
	for _, r := range w.recs {
		names = append(names, r.CVE)
	}
	for _, r := range w.cves {
		names = append(names, r.CVE)
	}
	ids, err := json.Marshal(names)
	if err != nil {
		return err
	}
	var (
		changed []string
		recs    []NVDRecord
		cves    []CVERecord
	)
	room := w.room
	err = w.write(ctx, func(tx *sql.Tx) error {
		changed, w.room = nil, room
		held, err := w.held(ctx, tx, string(ids))
		if err != nil {
			return err
		}
		recs, cves = w.gaps(held)
		if len(recs) > 0 {
			got, err := writeNVDRecords(ctx, tx, recs, retention{all: true, readAt: w.m.NVDAsOf}, now)
			if err != nil {
				return err
			}
			changed = append(changed, got.KEVChanged...)
			if len(w.owed) > 0 { // not read from NVD: missingRecords asks for it, and whatever NVD answers is newer
				part, err := json.Marshal(w.owed)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE feeds_cve SET nvd_at = NULL, modified = NULL WHERE cve IN (SELECT value FROM json_each(?))`, string(part)); err != nil {
					return fmt.Errorf("feeds: CVE pack: %w", err)
				}
			}
			if w.m.NVDReader != nvdReader { // another reader's rows: read again by the walk a box owes after an update (walkReaderOwed)
				wrote := make([]string, len(recs))
				for i, r := range recs {
					wrote[i] = r.CVE
				}
				part, err := json.Marshal(wrote)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE feeds_cve_range SET platforms_read = NULL WHERE origin = 'nvd' AND cve IN (SELECT value FROM json_each(?))`, string(part)); err != nil {
					return fmt.Errorf("feeds: CVE pack: %w", err)
				}
			}
		}
		if len(cves) > 0 {
			have := map[string]bool{}
			for _, r := range cves {
				have[r.CVE] = true
			}
			got, err := writeRecords(ctx, tx, cves, recordKeep{have: have}, now)
			if err != nil {
				return err
			}
			changed = append(changed, got.KEVChanged...)
		}
		if w.kept != nil {
			for _, cve := range names {
				if _, there := held[cve]; there && !w.kept[cve] {
					if err := touchOld(ctx, tx, cve, now); err != nil {
						return err
					}
				}
			}
		}
		if then == nil {
			return nil
		}
		return then(tx)
	})
	if err != nil {
		return err
	}
	w.kevChanged = append(w.kevChanged, changed...)
	for _, r := range recs {
		w.mineNVD[r.CVE] = true
	}
	for _, r := range cves {
		w.mine[r.CVE] = true
	}
	w.wrote += len(recs) + len(cves)
	w.recs, w.cves = w.recs[:0], w.cves[:0]
	return nil
}

// packRecordsOwed is selectorPackRecords' row while cve-org owes a look at the changes since a pack's day.
func (s *Store) packRecordsOwed(ctx context.Context) (*recentCursor, error) {
	return s.nvdCursor(ctx, selectorPackRecords)
}

// packRecordsRead ends that debt, unless another load wrote it again meanwhile.
func (s *Service) packRecordsRead(ctx context.Context, was recentCursor) error {
	return writeDB(ctx, s.DB, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM feeds_nvd_cursor WHERE selector = ? AND win_from = ?`, selectorPackRecords, store.FormatTS(was.From))
		return err
	})
}
