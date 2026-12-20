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
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/store"
)

// A new box's first load of NVD's records (the 12 months of nvd-recent, and the pass over NVD's whole set for the older CVEs the
// catalogue keeps) reads the copy of NVD's data that fkie-cad/nvd-json-data-feeds publishes on GitHub (CVE-all.json.xz, 120 MB; 447,733
// records in December 2026) instead of about 330 requests of NVD's API (20 to 75 minutes, HTTP 429 on a shared address). Measured on
// the test box: 57 s to download, about 2 minutes to read. The NVD API then asks only for what changed since the copy's time T (the
// update of nvd-recent, from T minus a day).
//
// The copy is a third party's file, so it is trusted only after: its sha256 matches CVE-all.meta; its record count matches cve_count;
// it agrees with the records the box holds from NVD's own API (the exploited lists') and with 20 random older CVEs asked of the API by
// ID; and it only fills gaps: it never replaces a CVE that already has an NVD record, so the exploited lists' records always come from
// NVD. Anything else (no GitHub, a bad file, a mismatch, a copy older than a week) leaves the load to NVD's API as before, retried
// after a day; it never turns the feed red.
//
// One function, loadMirror, serves the two places that read NVD in bulk: the start of the fill of a new box (recentStart gave a fresh
// fill) and the pass over NVD's whole set (catchUp). Its steps fit the pull's budget and the feed's lock: each is recorded in its own
// row of feeds_nvd_cursor (selectorMirror), so a pull that ends goes on at the next check. Files are kept in mirrorWorkDir.
const (
	selectorMirror = "mirror"

	// nvdDefaultURL is the address of NVD's CVE API 2.0: the copy is used only with it (a customer's own proxy gets no copy).
	nvdDefaultURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	// mirrorBaseURL is where GitHub serves the latest release's files of the repository.
	mirrorBaseURL = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/"
	mirrorXZ      = "CVE-all.json.xz"
	mirrorMetaFor = "CVE-all.meta"

	// mirrorMaxAge: a copy whose time is older than this is not used.
	mirrorMaxAge = 7 * 24 * time.Hour
	// mirrorRetry is how long a failed try waits before the copy is tried again.
	mirrorRetry = 24 * time.Hour
	// mirrorNeed is the least records the copy was compared with NVD on; mirrorSamples random older CVEs are asked of NVD (more, up to
	// mirrorSamplesMax, while too few records are comparable); mirrorMismatchPercent the most of them that may differ.
	mirrorNeed            = 20
	mirrorSamples         = 20
	mirrorSamplesMax      = 30
	mirrorMismatchPercent = 2
	// mirrorStable: a random sample is a record unchanged this long before T, so NVD's answer has not moved on since the copy.
	mirrorStable = 48 * time.Hour
	// mirrorAskPatience is how long the questions to NVD wait for NVD to answer before the copy is given up.
	mirrorAskPatience = 3 * time.Hour
	// mirrorFirstReadBudget is the least time a pull has left for the first read of the file (it cannot be split); mirrorWriteReserve is
	// what a pull keeps after the last batch it writes.
	mirrorFirstReadBudget = 5 * time.Minute
	mirrorWriteReserve    = 20 * time.Second
	// The file's own "timestamp" is when the release was built (daily, about 01:00 UTC); the meta file's lastModifiedDate is the newest
	// lastModified of the records in it (checked on the release of 20 Dec 2026: 2026-12-20T01:00:15 and 2026-12-19T08:38:36, the newest
	// record 08:38:36.990, the meta file's sha256 that of the decompressed JSON). So the timestamp is never before the meta file's time,
	// and it is after it by as long as NVD changed nothing before the build: hours on a weekday, a day or more over a weekend or an NVD
	// outage. The first read checks the meta file's time against the newest record it reads (mirrorNewestSlack: the meta file drops the
	// fraction of a second): a time later than the file's content would make the update from NVD's API skip what changed in between.
	// The timestamp only has to be one such a release can carry (mirrorStampWhy): not more than mirrorStampEarly before the meta file's
	// time (clocks of two machines), not more than mirrorMaxAge after it, and not more than mirrorClockAhead after the box's clock (a box
	// clock that is behind).
	mirrorStampEarly  = time.Hour
	mirrorClockAhead  = 24 * time.Hour
	mirrorNewestSlack = time.Minute
)

// mirrorStamp reads the "timestamp" of the copy (NVD's layout, or RFC 3339); a time with no zone is UTC.
func mirrorStamp(v string) (time.Time, bool) {
	v = strings.TrimSpace(v)
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t.UTC(), true
	}
	return nvdTime(v)
}

// The modes of the selectorMirror row: where the load stands. mirrorDone and mirrorFailed (From: when) hold nothing back.
const (
	mirrorDownload = "mirror-download" // the file (next_index of total bytes); until: the copy's time T
	mirrorCheck    = "mirror-check"    // the first read of the file: decompress, sha256, count, compare with the box's NVD records
	mirrorAsk      = "mirror-ask"      // the random older CVEs asked of NVD
	mirrorWrite    = "mirror-write"    // the records stored (next_index of total records)
	mirrorDone     = "done"
	mirrorFailed   = "failed"
)

func mirrorWorking(c *recentCursor) bool {
	return c != nil && (c.Mode == mirrorDownload || c.Mode == mirrorCheck || c.Mode == mirrorAsk || c.Mode == mirrorWrite)
}

// mirrorSeam holds the addresses the load uses; Service.mirror nil means the real ones (tests point it at their own server).
type mirrorSeam struct{ feedURL, base string }

func (s *Service) mirrorTarget() (feedURL, base string) {
	if s.mirror != nil {
		return s.mirror.feedURL, s.mirror.base
	}
	return nvdDefaultURL, mirrorBaseURL
}

// The mirror row of feeds_nvd_cursor allows only the modes of the other rows (fill, walk, update, done), so its step is in its url:
// "<feed url>#mirror/<step>", then "/2" for the second try of the file (after the file and its meta file disagreed once). mode is
// update while a step is unfinished and done when the load ended or failed (from: when). In memory the step is cursor.Mode.
func mirrorEncode(c recentCursor, feedURL string, second bool) recentCursor {
	c.URL = feedURL + "#mirror/" + c.Mode
	if second {
		c.URL += "/2"
	}
	if mirrorWorking(&c) {
		c.Mode = modeUpdate
	} else {
		c.Mode = modeDone
	}
	return c
}

// mirrorDecode reads the mirror row back; ok false when it is not one of feedURL.
func mirrorDecode(c *recentCursor, feedURL string) (cur recentCursor, second, ok bool) {
	if c == nil {
		return recentCursor{}, false, false
	}
	rest, found := strings.CutPrefix(c.URL, feedURL+"#mirror/")
	if !found {
		return recentCursor{}, false, false
	}
	step, tail, _ := strings.Cut(rest, "/")
	switch step {
	case mirrorDownload, mirrorCheck, mirrorAsk, mirrorWrite, mirrorDone, mirrorFailed:
	default:
		return recentCursor{}, false, false
	}
	cur = *c
	cur.URL, cur.Mode = feedURL, step
	return cur, tail == "2", true
}

// mirrorCursor is where the load from the copy stands at feedURL; nil when it has not started (or is of another address).
func (s *Store) mirrorCursor(ctx context.Context, feedURL string) (cur *recentCursor, second bool, err error) {
	m, err := s.nvdCursor(ctx, selectorMirror)
	if err != nil {
		return nil, false, err
	}
	c, second, ok := mirrorDecode(m, feedURL)
	if !ok {
		return nil, false, nil
	}
	return &c, second, nil
}

// mirrorOwed says a load from the copy is unfinished at url: the next check goes on with it.
func (s *Store) mirrorOwed(ctx context.Context, url string) (bool, error) {
	m, _, err := s.mirrorCursor(ctx, url)
	return mirrorWorking(m), err
}

// mirrorWorkDir is where the copy is kept while it loads, and for a pass over NVD's whole set that follows (mirrorTidy).
func (s *Service) mirrorWorkDir() string {
	d := s.DataDir
	if d == "" {
		d = os.TempDir()
	}
	return filepath.Join(d, "feeds-nvd-mirror")
}

func (s *Service) mirrorPaths() (dir, xzPath, metaPath, statePath string) {
	dir = s.mirrorWorkDir()
	return dir, filepath.Join(dir, mirrorXZ), filepath.Join(dir, mirrorMetaFor), filepath.Join(dir, "state.json")
}

func (s *Service) mirrorClean() { _ = os.RemoveAll(s.mirrorWorkDir()) }

// mirrorState is what the first read and the questions to NVD found, kept next to the file so the steps can span pulls.
type mirrorState struct {
	Modified  time.Time      `json:"modified"` // T
	XZSize    int64          `json:"xz_size"`
	Count     int            `json:"count"`
	Verified  bool           `json:"verified"` // sha256 and count are good
	Accepted  bool           `json:"accepted"` // and the copy agrees with NVD: the file may be written
	Started   time.Time      `json:"started"`  // when the check began
	Compared  int            `json:"compared"`
	Mismatch  int            `json:"mismatch"`
	Samples   []mirrorSample `json:"samples"`
	Reason    string         `json:"reason,omitempty"`
	KEVCompar int            `json:"kev_compared"`
}

// mirrorSample is a random older record of the copy: what NVD must answer for its ID.
type mirrorSample struct {
	ID    string    `json:"id"`
	Mod   time.Time `json:"mod"`
	Key   string    `json:"key"` // affectedKey of the copy's record
	Asked bool      `json:"asked"`
}

func (s *Service) mirrorLoadState() (mirrorState, bool) {
	_, _, _, p := s.mirrorPaths()
	b, err := os.ReadFile(p) //nolint:gosec // the module's own work file
	var st mirrorState
	if err != nil || json.Unmarshal(b, &st) != nil {
		return mirrorState{}, false
	}
	return st, true
}

func (s *Service) mirrorSaveState(st mirrorState) error {
	_, _, _, p := s.mirrorPaths()
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return diskError(err)
	}
	return nil
}

func (s *Service) mirrorLoadMeta() (mirrorMeta, bool) {
	_, _, mp, _ := s.mirrorPaths()
	b, err := os.ReadFile(mp) //nolint:gosec // the module's own work file
	if err != nil {
		return mirrorMeta{}, false
	}
	m, err := parseMirrorMeta(b)
	return m, err == nil
}

// affectedKey is a digest of what a record says about the versions it affects (the entries, their bounds, the operating systems and
// the hardware of their conditions): two records with the same key say the same to the matcher.
func affectedKey(r NVDRecord) string {
	h := sha256.New()
	for i, a := range r.Affected {
		_, _ = fmt.Fprintf(h, "%q %q %q %q %q", a.CPE, a.StartIncl, a.StartExcl, a.EndIncl, a.EndExcl)
		if i < len(r.Platforms) {
			_, _ = fmt.Fprintf(h, " p%q", r.Platforms[i])
		}
		if i < len(r.Hardware) {
			_, _ = fmt.Fprintf(h, " h%q", r.Hardware[i])
		}
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// mirrorKind says how loadMirror ended.
type mirrorKind int

const (
	mirrorFallback mirrorKind = iota // the copy is not used (now): the caller reads NVD's API
	mirrorLater                      // a step ended with its pull's budget: the next check goes on
	mirrorApplied                    // every record of the copy the catalogue keeps is stored
)

type mirrorResult struct {
	kind     mirrorKind
	count    int       // records the copy lists
	modified time.Time // T
}

// errMirrorSHA is a file whose sha256 is not the meta file's.
var errMirrorSHA = errors.New("feeds: the copy's checksum does not match its meta file")

// errMirrorPause ends the write of a pull whose budget is spent; the next check goes on.
var errMirrorPause = errors.New("feeds: the load from the copy goes on at the next check")

// mirrorIntN picks the random older CVEs asked of NVD.
var mirrorIntN = rand.IntN

// loadMirror goes on with (or starts) the load of NVD's records from the copy on GitHub, as far as this pull's budget allows. walk: it
// is the pass over NVD's whole set (the copy then has to be one the update will not leave behind: no older than a day before the
// window's end), else the fill of a new box. show says where it stands for the feed's progress line. The result says what the caller
// does: mirrorApplied (done: the window and the kept CVEs are stored; a fill sets the nvd-recent cursor to done at T), mirrorLater
// (end this pull, a step goes on at the next check) or mirrorFallback (ask NVD's API; why is in rp.mirrorWhy).
func (s *Service) loadMirror(ctx context.Context, rp *recentPull, now time.Time, walk bool, waitTurn func() bool, show func(string)) (mirrorResult, error) {
	feedURL, base := s.mirrorTarget()
	if rp.src.URL != feedURL {
		return mirrorResult{kind: mirrorFallback}, nil
	}
	m, second, err := s.st.mirrorCursor(ctx, feedURL)
	if err != nil {
		return mirrorResult{}, err
	}
	if m == nil {
		s.mirrorClean() // nothing of an earlier load (or of another address) is of use
	}
	save := func(c recentCursor) error {
		wctx := store.Detach(ctx) // a step that ended because the pull did still records where it stands
		return writeDB(wctx, s.DB, func(tx *sql.Tx) error {
			return saveNVDCursor(wctx, tx, selectorMirror, mirrorEncode(c, feedURL, second))
		})
	}
	switch {
	case mirrorWorking(m):
	case m != nil && m.Mode == mirrorFailed && now.Sub(m.From) < mirrorRetry:
		return mirrorResult{kind: mirrorFallback}, nil
	default:
		// the copy never writes a CVE an exploited list names: the CISA list has to be on the box before it is read
		switch ready, err := s.st.kevListReady(ctx); {
		case err != nil:
			return mirrorResult{}, err
		case ready == kevListWaiting && !walk:
			show("Loading NVD's records from its copy on GitHub (fkie-cad/nvd-json-data-feeds): waiting for the CISA exploited list to load first.")
			return mirrorResult{kind: mirrorLater}, nil
		case ready != kevListLoaded:
			rp.mirrorWhy = "the CISA exploited list has not loaded"
			return mirrorResult{kind: mirrorFallback}, nil
		}
		second = false
		c := recentCursor{URL: feedURL, Mode: mirrorDownload, From: now}
		if st, ok := s.mirrorReusable(ctx, now); walk && ok {
			c.Mode, c.Until, c.Total = mirrorWrite, st.Modified, st.Count // the verified file of the fill: only what is still missing is written
		} else {
			s.mirrorClean()
		}
		if err := save(c); err != nil {
			return mirrorResult{}, err
		}
		m = &c
	}
	cur := *m
	failed := func(why string) (mirrorResult, error) {
		s.Log.InfoContext(ctx, "NVD's copy on GitHub is not used; NVD's API is read instead", "reason", why)
		rp.mirrorWhy = why
		s.mirrorClean()
		show("")
		second = false
		return mirrorResult{kind: mirrorFallback}, save(recentCursor{URL: feedURL, Mode: mirrorFailed, From: now})
	}
	later := func() (mirrorResult, error) {
		show(mirrorText(cur, 0, 0)) // where it stands now, until the next check goes on
		return mirrorResult{kind: mirrorLater}, save(cur)
	}
	// the file and its meta file disagree (the file changed while it downloaded, or the checksum is not the meta file's): both are
	// downloaded once more, then the copy is given up
	again := func(why string) (done bool, res mirrorResult, err error) {
		if second {
			res, err = failed(why + " (twice)")
			return true, res, err
		}
		s.Log.InfoContext(ctx, "NVD's copy on GitHub: the file and its meta file disagree; downloading both again", "reason", why)
		s.mirrorClean()
		second = true
		cur = recentCursor{URL: feedURL, Mode: mirrorDownload, From: now}
		return false, mirrorResult{}, save(cur)
	}
	for {
		if ctx.Err() != nil {
			return later()
		}
		switch cur.Mode {
		case mirrorDownload:
			show(mirrorText(cur, 0, 0))
			complete, err := s.mirrorDownload(ctx, rp, &cur, base, now)
			switch {
			case errors.Is(err, ErrFileChanged):
				if end, res, err := again("the file changed while it downloaded"); end || err != nil {
					return res, err
				}
				continue
			case err != nil && ctx.Err() != nil:
				return later()
			case err != nil:
				return failed(mirrorReason(err))
			case !complete:
				return later()
			}
			if err := save(cur); err != nil {
				return mirrorResult{}, err
			}
		case mirrorCheck:
			show(mirrorText(cur, 0, 0))
			if dl, ok := ctx.Deadline(); ok && time.Until(dl) < mirrorFirstReadBudget {
				return later() // the first read cannot be split: it starts with time to end
			}
			st, err := s.mirrorFirstRead(ctx, now)
			switch {
			case errors.Is(err, errMirrorSHA):
				if end, res, err := again("the checksum does not match"); end || err != nil {
					return res, err
				}
				continue
			case errors.Is(err, context.DeadlineExceeded):
				return failed("reading the file took longer than a pull allows")
			case err != nil && ctx.Err() != nil:
				return later()
			case err != nil:
				return failed(mirrorReason(err))
			}
			if err := s.mirrorSaveState(st); err != nil {
				return failed(mirrorReason(err))
			}
			cur.Mode, cur.NextIndex, cur.Total = mirrorAsk, 0, st.Count
			if err := save(cur); err != nil {
				return mirrorResult{}, err
			}
		case mirrorAsk:
			st, ok := s.mirrorLoadState()
			if !ok {
				return failed("its work file is gone")
			}
			res, why, err := s.mirrorAsk(ctx, rp, &st, now, waitTurn, func(asked, of int) { show(mirrorText(cur, asked, of)) })
			if err != nil {
				return mirrorResult{}, err
			}
			switch res {
			case mirrorLater:
				return later()
			case mirrorFallback:
				return failed(why)
			}
			cur.Mode, cur.NextIndex, cur.Total = mirrorWrite, 0, st.Count
			if err := save(cur); err != nil {
				return mirrorResult{}, err
			}
		case mirrorWrite:
			st, ok := s.mirrorLoadState()
			meta, okMeta := s.mirrorLoadMeta()
			if !ok || !okMeta || !st.Accepted {
				return failed("its work file is gone")
			}
			if dl, ok := ctx.Deadline(); ok && time.Until(dl) < 2*mirrorWriteReserve {
				return later()
			}
			end, err := s.mirrorWrite(ctx, rp, &cur, st, meta, walk, now, func() { show(mirrorText(cur, 0, 0)) })
			switch {
			case errors.Is(err, errMirrorPause):
				return later()
			case errors.Is(err, ErrFeedDisabled):
				return mirrorResult{}, err
			case err != nil && ctx.Err() != nil:
				return later()
			case err != nil && isMirrorData(err):
				return failed(mirrorReason(err))
			case err != nil:
				return mirrorResult{}, err
			}
			show("")
			rp.mirrorFrom = st.Modified
			return mirrorResult{kind: mirrorApplied, count: end, modified: st.Modified}, nil
		default:
			return failed("an unknown step")
		}
	}
}

// isMirrorData says err is the copy's content (not the disk, the database or the feed): the load of it is given up.
func isMirrorData(err error) bool {
	var fe *Error
	return errors.As(err, &fe) && (errors.Is(err, ErrBadSample) || errors.Is(err, ErrTooLarge)) || errors.Is(err, errMirrorElement) || errors.Is(err, errMirrorBomb)
}

// mirrorReason is why a try failed, in words for the feed's note and the log.
func mirrorReason(err error) string {
	var se *StatusError
	var fe *Error
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("GitHub answered HTTP %d", se.Code)
	case errors.As(err, &fe):
		return strings.TrimSuffix(fe.Detail, ".")
	case errors.Is(err, errWorkFile):
		return "the box's disk could not hold it"
	}
	return "GitHub could not be reached"
}

// mirrorDownload fetches the meta file (at the start) and goes on with the xz file; it leaves cur at mirrorCheck when the file is whole.
func (s *Service) mirrorDownload(ctx context.Context, rp *recentPull, cur *recentCursor, base string, now time.Time) (complete bool, err error) {
	dir, xzPath, metaPath, _ := s.mirrorPaths()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, diskError(err)
	}
	var meta mirrorMeta
	if cur.NextIndex == 0 && cur.Total == 0 { // a new copy: its meta file first, and nothing of an older one
		_ = os.Remove(xzPath)
		resp, err := s.Fetcher.Fetch(ctx, Request{URL: base + mirrorMetaFor, MaxBytes: mirrorMetaMax, RedirectHosts: recordHosts})
		if err != nil {
			return false, err
		}
		if meta, err = parseMirrorMeta(resp.Body); err != nil {
			return false, err
		}
		if now.Sub(meta.Modified) > mirrorMaxAge {
			return false, fail(ErrBadSample, "its copy is older than %d days (%s)", int(mirrorMaxAge/(24*time.Hour)), orgtime.CalendarDay(meta.Modified))
		}
		// the copy's time is never after now (a clock that is behind, or a meta file that says what is not so yet); what is kept on the disk
		// is the meta file as Vedette reads it, so every later step sees the same T
		meta.Modified = minTime(meta.Modified, now)
		canon := fmt.Sprintf("lastModifiedDate:%s\nsize:%d\nsha256:%s\n", meta.Modified.Format(time.RFC3339), meta.Size, meta.SHA256)
		if err := os.WriteFile(metaPath, []byte(canon), 0o600); err != nil {
			return false, diskError(err)
		}
		cur.Until = meta.Modified
	} else {
		var ok bool
		if meta, ok = s.mirrorLoadMeta(); !ok || !meta.Modified.Equal(cur.Until) {
			return false, fail(ErrBadSample, "its work file is gone")
		}
	}
	before := cur.NextIndex
	done, got, err := s.resumeDownload(ctx, downloadJob{URL: base + mirrorXZ, Max: mirrorMaxXZ, Redirect: recordHosts, Guess: 150 << 20, What: "NVD's copy on GitHub"}, cur, xzPath)
	rp.bytes += int(got)
	switch {
	case errors.Is(err, ErrFileChanged):
		return false, err
	case err != nil && cur.NextIndex > before && ctx.Err() == nil && !errors.Is(err, errWorkFile) && nvdRetryable(err): // a broken connection that had made progress
		return false, nil
	case err != nil:
		return false, err
	case !done:
		return false, nil
	}
	if cur.Total > mirrorMaxXZ {
		return false, fail(ErrTooLarge, "its file is larger than %d MB", mirrorMaxXZ>>20)
	}
	cur.Mode, cur.To = mirrorCheck, now
	return true, s.mirrorSaveState(mirrorState{Modified: meta.Modified, XZSize: int64(cur.Total), Started: now})
}

// mirrorKEVStored is the CVEs of the exploited lists that have an NVD record in the catalogue, with the time it says it changed:
// the records Vedette itself asked NVD's API for.
func (s *Store) mirrorKEVStored(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT c.cve, c.modified FROM feeds_cve c WHERE c.nvd_at IS NOT NULL AND c.modified IS NOT NULL
AND c.cve IN (`+missingKEVSQL+`)`)
	if err != nil {
		return nil, fmt.Errorf("feeds: stored exploited-list records: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]time.Time{}
	for rows.Next() {
		var id, mod string
		if err := rows.Scan(&id, &mod); err != nil {
			return nil, fmt.Errorf("feeds: stored exploited-list records: %w", err)
		}
		if t, err := parseTS(mod); err == nil {
			out[id] = t
		}
	}
	return out, rows.Err()
}

// mirrorFirstRead is the first of the two reads of the file: it decompresses, checks the sha256 and the count against the meta file,
// compares the copy's records of the exploited lists with the box's (they came from NVD's API), and picks the random older CVEs NVD
// is asked about. It writes nothing to the catalogue.
func (s *Service) mirrorFirstRead(ctx context.Context, now time.Time) (mirrorState, error) {
	_, xzPath, _, _ := s.mirrorPaths()
	meta, ok := s.mirrorLoadMeta()
	st, okSt := s.mirrorLoadState()
	if !ok || !okSt || !meta.Modified.Equal(st.Modified) {
		return mirrorState{}, fail(ErrBadSample, "its work file is gone")
	}
	kev, err := s.st.mirrorKEVStored(ctx)
	if err != nil {
		return mirrorState{}, err
	}
	named, err := stringSet(ctx, s.st.db.Reader(), missingKEVSQL) // the exploited lists' CVEs come from NVD's API: never a random sample
	if err != nil {
		return mirrorState{}, err
	}
	stream, err := openMirror(xzPath, meta, true)
	if err != nil {
		return mirrorState{}, err
	}
	defer func() { _ = stream.Close() }()
	var (
		copies = map[string]NVDRecord{}
		res    []mirrorSample
		seen   int
		stable = meta.Modified.Add(-mirrorStable)
		tl     = newTally()
	)
	var (
		stamp  string
		newest time.Time // the latest lastModified of a record of the file
	)
	count, n, err := scanMirror(&ctxReader{ctx: ctx, r: stream.r}, &stamp, func(i int, raw []byte) error {
		var l struct {
			ID           string `json:"id"`
			LastModified string `json:"lastModified"`
		}
		if json.Unmarshal(raw, &l) != nil {
			return nil
		}
		id := strings.ToUpper(strings.TrimSpace(l.ID))
		mod, okMod := nvdTime(l.LastModified)
		if okMod && mod.After(newest) {
			newest = mod
		}
		_, isKEV := kev[id]
		switch {
		case isKEV && okMod:
			var v nvdCVEJSON
			if json.Unmarshal(raw, &v) == nil {
				if rec, ok := parseNVDRecord(&v, i+1, tl); ok {
					copies[id] = rec
				}
			}
		case okMod && !named[id] && !mod.After(stable) && cveRE.MatchString(id) && len(id) <= 32:
			seen++
			slot := len(res)
			if slot >= mirrorSamplesMax {
				if slot = mirrorIntN(seen); slot >= mirrorSamplesMax {
					return nil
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
			sm := mirrorSample{ID: rec.CVE, Mod: rec.LastModified, Key: affectedKey(rec)}
			if slot == len(res) {
				res = append(res, sm)
			} else {
				res[slot] = sm
			}
		}
		return nil
	})
	if err != nil {
		return mirrorState{}, readErr(err, err)
	}
	if _, err := io.Copy(io.Discard, stream.r); err != nil { // whatever follows the object (nothing, if the file is as it should be)
		return mirrorState{}, readErr(err, err)
	}
	if stream.sha() != meta.SHA256 {
		return mirrorState{}, errMirrorSHA
	}
	if count != n || n == 0 {
		return mirrorState{}, fail(ErrBadSample, "its file says it holds %s records and lists %s", grouped(count), grouped(n))
	}
	if meta.Modified.After(newest.Add(mirrorNewestSlack)) {
		return mirrorState{}, fail(ErrBadSample, "its meta file says its newest record is of %s, and the newest record in its file is of %s",
			orgtime.StampZone(meta.Modified, time.UTC), orgtime.StampZone(newest, time.UTC))
	}
	if t, ok := mirrorStamp(stamp); !ok {
		return mirrorState{}, fail(ErrBadSample, "its file has no readable timestamp")
	} else if why := mirrorStampWhy(t, meta.Modified, now); why != "" {
		return mirrorState{}, fail(ErrBadSample, "%s", why)
	}
	st.Verified, st.Count, st.Started, st.Samples = true, n, now, res
	for id, stored := range kev { // the records Vedette asked NVD's API for
		rec, ok := copies[id]
		if !ok || stored.After(meta.Modified) || rec.LastModified.After(stored) {
			continue // not in the copy, or a record that changed since one of the two was read: nothing to compare
		}
		st.Compared++
		st.KEVCompar++
		if rec.LastModified.Before(stored) {
			st.Mismatch++
			continue
		}
		same, err := sameNVDRanges(ctx, s.st.db.Reader(), rec)
		if err != nil {
			return mirrorState{}, err
		}
		if !same {
			st.Mismatch++
		}
	}
	return st, nil
}

// mirrorStampWhy says why a file built at t cannot be of a release whose newest record is of T, as the box judges at now; "" when it can.
func mirrorStampWhy(t, T, now time.Time) string {
	at, of := orgtime.StampZone(t, time.UTC), orgtime.StampZone(T, time.UTC)
	switch {
	case t.Before(T.Add(-mirrorStampEarly)):
		return fmt.Sprintf("its file was built (%s) before the newest record its meta file names (%s)", at, of)
	case t.After(now.Add(mirrorClockAhead)):
		return fmt.Sprintf("its file says it was built in the future (%s)", at)
	case t.Sub(T) > mirrorMaxAge:
		return fmt.Sprintf("its file was built (%s) more than %d days after the newest record its meta file names (%s)", at, int(mirrorMaxAge/(24*time.Hour)), of)
	}
	return ""
}

// ctxReader stops a read when the context ends (a file read on a slow box is long).
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// mirrorAsk asks NVD's API, by ID, for the random older CVEs the first read picked (through the same gate as every NVD request) and
// compares each answer with the copy's record; then it decides whether the copy agrees with NVD (enough records compared, at most
// mirrorMismatchPercent of them different). mirrorLater: NVD did not answer; go on at the next check. why: the reason for mirrorFallback.
func (s *Service) mirrorAsk(ctx context.Context, rp *recentPull, st *mirrorState, now time.Time, waitTurn func() bool, show func(asked, of int)) (mirrorKind, string, error) {
	for i := range st.Samples {
		sm := &st.Samples[i]
		if sm.Asked {
			continue
		}
		if i >= mirrorSamples && st.Compared >= mirrorNeed {
			break
		}
		asked := 0
		for _, x := range st.Samples {
			if x.Asked {
				asked++
			}
		}
		show(asked, min(len(st.Samples), mirrorSamples))
		if !waitTurn() {
			return mirrorLater, "", s.mirrorSaveState(*st)
		}
		u, err := CVEIDURL(rp.src.URL, sm.ID)
		if err != nil {
			return mirrorFallback, mirrorReason(err), nil
		}
		_, d, err := s.nvdParsedPage(ctx, rp.run, u, 0, MaxBodyBytes)
		switch {
		case err != nil && ctx.Err() != nil:
			return mirrorLater, "", s.mirrorSaveState(*st)
		case err != nil && nvdRetryable(err):
			if now.Sub(st.Started) > mirrorAskPatience || s.now().Sub(st.Started) > mirrorAskPatience {
				return mirrorFallback, "NVD did not answer the questions that check the copy", nil
			}
			return mirrorLater, "", s.mirrorSaveState(*st)
		case err != nil: // NVD answered, with nothing Vedette can read: this one cannot be compared
			sm.Asked = true
			continue
		}
		sm.Asked = true
		for _, r := range d.Records {
			if r.CVE != sm.ID {
				continue
			}
			switch {
			case r.LastModified.After(sm.Mod): // NVD changed it since the copy: nothing to compare
			case r.LastModified.Before(sm.Mod):
				st.Compared++
				st.Mismatch++
			default:
				st.Compared++
				if affectedKey(r) != sm.Key {
					st.Mismatch++
				}
			}
		}
		if err := s.mirrorSaveState(*st); err != nil {
			return mirrorFallback, mirrorReason(err), nil
		}
	}
	switch {
	case st.Compared < mirrorNeed:
		return mirrorFallback, fmt.Sprintf("only %d of its records could be compared with NVD's (at least %d are needed)", st.Compared, mirrorNeed), nil
	case st.Mismatch*100 > st.Compared*mirrorMismatchPercent:
		return mirrorFallback, fmt.Sprintf("%d of %d of its records differ from NVD's", st.Mismatch, st.Compared), nil
	}
	st.Accepted = true
	return mirrorApplied, "", s.mirrorSaveState(*st)
}

// mirrorWrite is the second read: it stores the records the retention rule keeps and the box has no NVD record of (gaps only), a
// batch a transaction with the cursor after it, from where the last pull stopped. It returns the records the file lists when all are
// read; for a fill it sets the cursor of nvd-recent to done at T in the transaction that ends the load.
func (s *Service) mirrorWrite(ctx context.Context, rp *recentPull, cur *recentCursor, st mirrorState, meta mirrorMeta, walk bool, now time.Time, progress func()) (int, error) {
	_, xzPath, _, _ := s.mirrorPaths()
	if info, err := os.Stat(xzPath); err != nil || info.Size() != st.XZSize {
		return 0, fail(ErrBadSample, "its work file is gone")
	}
	stream, err := openMirror(xzPath, meta, false)
	if err != nil {
		return 0, err
	}
	defer func() { _ = stream.Close() }()
	rp.gapsOnly = true
	defer func() { rp.gapsOnly = false }()
	feedURL, _ := s.mirrorTarget()
	sum, err := readNVDMirror(&ctxReader{ctx: ctx, r: stream.r}, cur.NextIndex, func(recs []NVDRecord, next int) error {
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < mirrorWriteReserve {
			return errMirrorPause
		}
		nc := *cur
		nc.NextIndex = next
		stale, err := s.storeNVDPage(ctx, rp, recs, selectorMirror, mirrorEncode(nc, feedURL, false), now)
		if err != nil {
			return err
		}
		if stale {
			s.setRecent(nil, time.Time{})
			return ErrFeedDisabled
		}
		rp.add(NVDPage{Stats: Stats{Accepted: len(recs)}}, 0)
		*cur = nc
		progress()
		if s.afterMirrorBatch != nil {
			s.afterMirrorBatch(next)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if sum.Elements != st.Count {
		return 0, fail(ErrBadSample, "its file does not list what it did")
	}
	end := *cur
	end.Mode, end.NextIndex, end.From = mirrorDone, st.Count, now
	err = writeDB(ctx, s.DB, func(tx *sql.Tx) error {
		if !walk { // the window is complete up to T: the next pull is the update from T minus a day
			done := recentCursor{URL: feedURL, Mode: modeDone, From: st.Modified, To: st.Modified, Until: st.Modified}
			if err := saveNVDCursor(ctx, tx, selectorRecent, done); err != nil {
				return err
			}
		}
		return saveNVDCursor(ctx, tx, selectorMirror, mirrorEncode(end, feedURL, false))
	})
	*cur = end
	return st.Count, err
}

// mirrorReusable returns the state of a file kept from an earlier load that the pass over NVD's whole set may write without reading
// it from GitHub again: checked against NVD, whole on the disk, not older than a week, and not older than a day before the end of the
// window (the update of nvd-recent covers what changed after that).
func (s *Service) mirrorReusable(ctx context.Context, now time.Time) (mirrorState, bool) {
	_, xzPath, _, _ := s.mirrorPaths()
	st, ok := s.mirrorLoadState()
	if !ok || !st.Accepted || !st.Verified {
		return mirrorState{}, false
	}
	if _, ok := s.mirrorLoadMeta(); !ok {
		return mirrorState{}, false
	}
	if info, err := os.Stat(xzPath); err != nil || info.Size() != st.XZSize {
		return mirrorState{}, false
	}
	cur, err := s.st.recentCursor(ctx)
	if err != nil || cur == nil || now.Sub(st.Modified) > mirrorMaxAge || st.Modified.Before(cur.Until.Add(-24*time.Hour)) {
		return mirrorState{}, false
	}
	return st, true
}

// mirrorTidy removes the kept file once no pass over NVD's whole set could use it (mirrorReusable says no), or it is not wanted any
// more: the pull that loaded it is over and the load is not unfinished.
func (s *Service) mirrorTidy(ctx context.Context, now time.Time) {
	feedURL, _ := s.mirrorTarget()
	m, _, err := s.st.mirrorCursor(ctx, feedURL)
	if err != nil || mirrorWorking(m) {
		return
	}
	if _, err := os.Stat(s.mirrorWorkDir()); err != nil {
		return
	}
	if _, ok := s.mirrorReusable(ctx, now); !ok {
		s.mirrorClean()
	}
}

// mirrorText is the feed's progress line while the copy loads.
func mirrorText(c recentCursor, asked, of int) string {
	t := "Loading NVD's records from its copy on GitHub (fkie-cad/nvd-json-data-feeds)"
	switch c.Mode {
	case mirrorDownload:
		t += ": downloading"
		if c.Total > 0 {
			t += fmt.Sprintf(", %d of %d MB", c.NextIndex>>20, c.Total>>20)
		}
	case mirrorCheck:
		t += ": checking the copy"
	case mirrorAsk:
		t += ": checking it against NVD"
		if of > 0 {
			t += fmt.Sprintf(", %d of %d records asked", asked, of)
		}
	case mirrorWrite:
		t += ": storing"
		if c.Total > 0 {
			t += fmt.Sprintf(", %s of %s records read", grouped(c.NextIndex), grouped(c.Total))
		}
	}
	return t + "."
}

// mirrorNote is the sentence the feed's note carries after a load from the copy.
func mirrorNote(modified time.Time, loc *time.Location) string {
	return fmt.Sprintf("Loaded from NVD's copy on GitHub (fkie-cad/nvd-json-data-feeds), as of %s; NVD's API was asked only for what changed since.",
		orgtime.StampZone(modified, loc))
}

// What kevListReady found of the CISA exploited list.
const (
	kevListLoaded  = iota // it has had a good pull (or its feed is off: nothing to wait for)
	kevListWaiting        // its feed is on and has not been tried yet: the next check again
	kevListFailing        // its feed is on and its pulls fail: the copy is not read
)

// kevListReady says whether the CISA exploited list is on the box, so the load from the copy can leave its CVEs to NVD's API.
func (s *Store) kevListReady(ctx context.Context) (int, error) {
	r, err := s.source(ctx, kevFeedID)
	if err != nil {
		return 0, err
	}
	var have bool
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM feeds_kev WHERE source_id = ?)`, kevFeedID).Scan(&have); err != nil {
		return 0, fmt.Errorf("feeds: exploited list: %w", err)
	}
	switch {
	case !r.Enabled || r.LastSuccess != nil || have:
		return kevListLoaded, nil
	case r.Failures == 0:
		return kevListWaiting, nil
	}
	return kevListFailing, nil
}
