package feeds

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/coredb"
)

// The check of a CVE pack against NVD. The signature says who published a pack; this bounds what someone holding that key could make a
// box believe: a random sample of the pack's NVD records is asked of NVD's API by ID and compared, as NVD's copy on GitHub is
// (nvd_mirror.go), with the same bounds. It runs after the pack is in use, so no device waits for it: only once the data is loaded and
// nvd-recent has caught up, one request at a time through the shared slot of every NVD request, never while a feed asks NVD or a device's
// older CVEs are asked for.
//
//   - Each part of each pack version is checked once, when it is read: the recent part at the import, the older part at its first load.
//   - The sample is drawn from every NVD line of the file as it is read, half from the records with few affected entries and half from
//     those with many: never from what the box stored for its devices, so a request says nothing about them.
//   - The exploited lists' records nvd-kev's first pull brings are compared too, at no request.
//   - NVD not answering leaves the check owed (tried again every packCheckAgain); the pack stays in use and nvd-recent's note says so.
//   - Only NVD's own answers count: a record it gave, or its plain "0 results" for an ID while it answers for others (count, absent). A
//     refusal, an error or an answer that does not read is a question not asked yet, never evidence against the pack.
//   - It always ends (decide): at the second record that differs, once mirrorNeed were compared, after packCheckQuestions questions, or
//     packCheckEnd after it began while NVD still does not answer. Nothing in a pack can put that off.
//   - More than mirrorMismatchPercent of the records compared different: packReject. What the pack brought counts as not read, the feeds
//     load from their sources again, and the version is never used again.
//
// A sample finds a pack that is wrong in many places. It cannot find a few changed records, or a CVE the pack leaves out.

const (
	// packCheckKey is the core_setting row of the checks (packChecks): kept in the database so it commits with the records it is about.
	packCheckKey = "feeds.cve_pack_check"
	// packCheckKeep is how many checks are remembered, the newest last.
	packCheckKeep = 6
	// packCheckAgain is how long after NVD did not answer the check goes on, packCheckLater after packCheckMisses questions in vain;
	// packCheckAsk bounds one of its requests.
	packCheckAgain  = time.Hour
	packCheckLater  = 6 * time.Hour
	packCheckMisses = 6
	packCheckAsk    = 20 * time.Second
	// packCheckQuestions is the most requests one check makes of NVD, the question about packKnownCVE and the ones in vain included.
	packCheckQuestions = 60
	// packCheckEnd is how long after its first try a check whose questions stay in vain is ended with what it has.
	packCheckEnd = 7 * 24 * time.Hour
	// packCheckUp is how long the box must have run before a check that never got a turn ends for the want of one.
	packCheckUp = 24 * time.Hour
	// packKnownCVE is asked about after a "0 results", unless NVD gave another record within packAlive: with its record NVD shows that it
	// answers, and that it does not know the ID before. The same public ID on every box.
	packKnownCVE = "CVE-2021-44228"
	packAlive    = 10 * time.Minute
	// packSizeSmall is the most affected entries of a record of the sample's first half.
	packSizeSmall = 5
	// selectorPackBad is the last pack version refused by its check: url "cve-pack/bad/<version>", from when, next_index the records that
	// differed of total compared; mode update until what it brought is replaced (packCleanUp).
	selectorPackBad = "cve_pack_bad"
	// packBadWait is how long after a refused pack the older part is not asked for: the whole lists bring the older CVEs meanwhile.
	packBadWait = 24 * time.Hour
	// packBadNote is how long the feeds say it.
	packBadNote = 7 * 24 * time.Hour
)

// packUnread is the read time of a CVE record a refused pack brought: before every archive, so the next whole list replaces it.
var packUnread = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// The verdicts of a check; "" while it is owed.
const (
	packAgrees  = "agrees"
	packDiffers = "differs"
	packTaken   = "refused" // differs, and what the pack brought was taken back (packReject)
)

// packUnclear is a check that ended with nothing against the pack and too little compared: NVD changed the records meanwhile, or did not
// answer this box. The pack stays.
const packUnclear = "unclear"

// packCheck is the check of one part of one pack version.
type packCheck struct {
	Version string    `json:"version"`
	Part    string    `json:"part"`
	AsOf    time.Time `json:"as_of"`   // the pack's NVDAsOf
	Records time.Time `json:"records"` // the pack's RecordsAsOf
	// Loose: another reader read the pack's records, so only what every reader keeps alike is compared (packKey).
	Loose   bool         `json:"loose,omitempty"`
	Drawn   bool         `json:"drawn"` // the part was read to its end: the sample is whole
	Seen    [2]int       `json:"seen"`
	Samples []packSample `json:"samples"`
	KEV     [2]int       `json:"kev"`    // the exploited lists' records: compared, different
	Asked   [2]int       `json:"asked"`  // the sample: compared, different
	Absent  int          `json:"absent"` // the records of the sample NVD does not know
	Began   time.Time    `json:"began"`  // the first try
	Tried   time.Time    `json:"tried"`  // when NVD last did not answer
	Misses  int          `json:"misses"` // the tries in vain
	Total   int          `json:"total"`  // the requests made
	Verdict string       `json:"verdict"`
}

// packSample is one record of the sample; Large says which half it is of.
type packSample struct {
	mirrorSample
	Large bool `json:"large"`
	Tries int  `json:"tries,omitempty"` // the questions about it that brought no record
}

func (c *packCheck) is(version, part string) bool { return c.Version == version && c.Part == part }

func newPackCheck(m PackManifest, part string) *packCheck {
	return &packCheck{Version: m.Version, Part: part, AsOf: m.NVDAsOf, Records: m.RecordsAsOf, Loose: m.NVDReader != nvdReader}
}

// draw offers a record of the file to the sample (a reservoir per half).
func (c *packCheck) draw(r NVDRecord) {
	half := 0
	if len(r.Affected) > packSizeSmall {
		half = 1
	}
	c.Seen[half]++
	var at []int
	for i, s := range c.Samples {
		if s.Large == (half == 1) {
			at = append(at, i)
		}
	}
	slot := len(c.Samples)
	if len(at) >= mirrorSamplesMax {
		n := mirrorIntN(c.Seen[half])
		if n >= len(at) {
			return
		}
		slot = at[n]
	}
	s := packSample{mirrorSample: mirrorSample{ID: r.CVE, Mod: r.LastModified, Key: packKey(r, c.Loose)}, Large: half == 1}
	if slot == len(c.Samples) {
		c.Samples = append(c.Samples, s)
	} else {
		c.Samples[slot] = s
	}
}

// next is the sample to ask about: the halves in turn, so one with too few records leaves its turns to the other, and within a half the one
// asked in vain least often; nil when NVD answered for every one.
func (c *packCheck) next() *packSample {
	var asked [2]int
	var open [2]*packSample
	for i := range c.Samples {
		s := &c.Samples[i]
		half := 0
		if s.Large {
			half = 1
		}
		if s.Asked {
			asked[half]++
		} else if open[half] == nil || s.Tries < open[half].Tries {
			open[half] = s
		}
	}
	if open[0] == nil || open[1] != nil && asked[1] < asked[0] {
		return open[1]
	}
	return open[0]
}

// over says a share of the records compared differ that no honest copy has.
func over(n [2]int) bool { return n[1]*100 > n[0]*mirrorMismatchPercent }

// proof is the sample as evidence: the records compared, those NVD does not know with them, and the ones that differ. A pack holds only
// IDs NVD gave, so one it does not know differs; one of them is left out, as NVD may have withdrawn it since.
func (c *packCheck) proof() [2]int {
	n := c.Asked
	if c.Absent > 1 {
		n[0] += c.Absent - 1
		n[1] += c.Absent - 1
	}
	return n
}

// decide is the verdict once the evidence is in, or the check is over (over: no question may be asked any more); "" before.
//   - Two records of the sample that differ prove more than an honest pack shows, however few were compared: no more is asked.
//   - Else mirrorNeed records are compared, and more than mirrorMismatchPercent of them different refuse the pack. The sample is judged
//     alone too, so the exploited lists' records, which a forger would leave as they are, cannot outweigh it.
//   - A check that is over is decided by what it has: any share of differences past the bound refuses the pack; none, with too little
//     compared, keeps it (packUnclear). A box NVD never answers, or refuses, has learnt nothing against the pack, and must not download
//     both whole lists for that; it is no gain for a forger, whose records do not decide whether NVD answers.
func (c *packCheck) decide(ended bool) string {
	n := c.proof()
	all := [2]int{c.KEV[0] + n[0], c.KEV[1] + n[1]}
	switch {
	case n[1] >= 2:
		return packDiffers
	case !ended && n[0] < mirrorNeed && c.next() != nil:
		return ""
	case over(n) || over(all):
		return packDiffers
	case all[0] < mirrorNeed:
		return packUnclear
	}
	return packAgrees
}

// due says the check may go on at now.
func (c *packCheck) due(now time.Time) bool {
	wait := packCheckAgain
	if c.Misses >= packCheckMisses {
		wait = packCheckLater
	}
	return c.Drawn && c.Verdict == "" && (c.Tried.IsZero() || now.Before(c.Tried) || now.Sub(c.Tried) >= wait)
}

// packKey is affectedKey; loose leaves out what readers of different revisions keep differently (the "running on" conditions).
func packKey(r NVDRecord, loose bool) string {
	if loose {
		r.Platforms, r.Hardware = nil, nil
	}
	return affectedKey(r)
}

// packTimes compares the times two copies of a record changed: the pack's and NVD's now. same: one state of the record, its content
// decides. wrong: the pack states a change NVD does not know, or misses one from well before its own time (mirrorStable). Neither: NVD
// changed it since, nothing to compare.
func packTimes(pack, live, asOf time.Time) (same, wrong bool) {
	switch {
	case live.Equal(pack):
		return true, false
	case live.Before(pack):
		return false, true
	}
	return false, !live.After(asOf.Add(-mirrorStable))
}

func count2(n *[2]int, differs bool) {
	n[0]++
	if differs {
		n[1]++
	}
}

// ---- where the checks are kept ----

func packChecks(ctx context.Context, q coredb.DBTX) ([]packCheck, error) {
	raw, err := coredb.New(q).GetSetting(ctx, packCheckKey)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("feeds: the CVE pack's checks: %w", err)
	}
	var out []packCheck
	if json.Unmarshal([]byte(raw), &out) != nil {
		return nil, nil // a row that does not read: the next pack is checked afresh
	}
	return out, nil
}

// savePackCheck writes one check in place, or after the others.
func savePackCheck(ctx context.Context, tx *sql.Tx, c packCheck, now time.Time) error {
	all, err := packChecks(ctx, tx)
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(all, func(x packCheck) bool { return x.is(c.Version, c.Part) }); i >= 0 {
		all[i] = c
	} else {
		all = append(all, c)
	}
	if len(all) > packCheckKeep {
		all = all[len(all)-packCheckKeep:]
	}
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	if err := coredb.New(tx).UpsertSetting(ctx, coredb.UpsertSettingParams{Key: packCheckKey, Value: string(b), UpdatedAt: store.FormatTS(now), UpdatedBy: "system"}); err != nil {
		return fmt.Errorf("feeds: the CVE pack's checks: %w", err)
	}
	return nil
}

// packCheckOf is the check of a part of m to go on drawing: the one kept, a new one, or nil when it is drawn already.
func (s *Service) packCheckOf(ctx context.Context, m PackManifest, part string) (*packCheck, error) {
	all, err := packChecks(ctx, s.DB.Reader())
	if err != nil {
		return nil, err
	}
	for _, c := range all {
		if c.is(m.Version, part) {
			if c.Drawn {
				return nil, nil
			}
			if part == PackRecent { // an import that goes on draws on from the lines before
				return &c, nil
			}
		}
	}
	return newPackCheck(m, part), nil
}

// packCompareKEV compares, before nvd-kev's first pull after an import is written, the records it brought with the pack's.
func packCompareKEV(ctx context.Context, tx *sql.Tx, recs []NVDRecord, now time.Time) error {
	all, err := packChecks(ctx, tx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(c packCheck) bool { return c.Part == PackRecent && c.Drawn && c.Verdict == "" && !c.Loose })
	if i < 0 {
		return nil
	}
	c := all[i]
	for _, r := range recs {
		var mod string
		err := tx.QueryRowContext(ctx, `SELECT modified FROM feeds_cve WHERE cve = ? AND nvd_at = ? AND modified IS NOT NULL`, r.CVE, store.FormatTS(c.AsOf)).Scan(&mod)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("feeds: the CVE pack's checks: %w", err)
		}
		t, err := parseTS(mod)
		if err != nil {
			continue
		}
		same, wrong := packTimes(t, r.LastModified, c.AsOf)
		if same {
			equal, err := sameNVDRanges(ctx, tx, r)
			if err != nil {
				return err
			}
			wrong = !equal
		}
		if same || wrong {
			count2(&c.KEV, wrong)
		}
	}
	return savePackCheck(ctx, tx, c, now)
}

// packLineBad refuses a pack that holds a record changed after the time the pack is complete up to: such a date would keep NVD's real
// record out (writeNVDRecords keeps the newer one). So does one with a record no builder writes: a rejected CVE leaves the catalogue.
func packLineBad(m PackManifest, l packLine) error {
	switch {
	case l.NVD != nil && l.NVD.LastModified.After(m.NVDAsOf.Add(mirrorNewestSlack)):
		return packBad("%s changed after the pack's own time", l.NVD.CVE)
	case l.NVD != nil && strings.EqualFold(l.NVD.Status, "Rejected"), l.Record != nil && l.Record.State != RecordPublished:
		return packBad("it holds a record that is not published")
	}
	return nil
}

// ---- the questions to NVD ----

// packCheckStep makes one step of the first check that is owed: a verdict to act on, or one question to NVD. more: another step may
// follow now.
func (s *Service) packCheckStep(ctx context.Context) (more bool, err error) {
	all, err := packChecks(ctx, s.DB.Reader())
	if err != nil {
		return false, err
	}
	now := s.now()
	if j := slices.IndexFunc(all, func(c packCheck) bool { return c.Verdict == packDiffers }); j >= 0 {
		return false, s.packReject(ctx, all[j]) // with a feed being pulled: at the next run
	}
	i := slices.IndexFunc(all, func(c packCheck) bool { return c.due(now) })
	if i < 0 {
		return false, nil
	}
	c := all[i]
	save := func() error {
		return writeDB(ctx, s.DB, func(tx *sql.Tx) error { return savePackCheck(ctx, tx, c, now) })
	}
	settle := func(ended bool) (bool, error) {
		if c.Verdict = c.decide(ended); c.Verdict == "" {
			return false, nil
		}
		n := c.proof()
		level := slog.LevelInfo
		if c.Verdict == packUnclear {
			level = slog.LevelWarn
		}
		s.Log.Log(ctx, level, "the check of the CVE pack against NVD ended", "verdict", c.Verdict, "version", c.Version, "part", c.Part,
			"compared", c.KEV[0]+n[0], "differ", c.KEV[1]+n[1], "unknown_to_nvd", c.Absent, "questions", c.Total)
		return true, save()
	}
	if done, err := settle(c.Total >= packCheckQuestions); done || err != nil {
		return done, err
	}
	nvd, ok, err := s.packCheckTurn(ctx)
	if err != nil {
		return false, err
	}
	if c.Began.IsZero() {
		c.Began = now
		if err := save(); err != nil {
			return false, err
		}
	}
	late := now.Sub(c.Began) >= packCheckEnd
	if !ok {
		// no turn for so long, a day of it since the start: this box does not read NVD. A box that was off that long gets its turn first,
		// once the pulls of its start are over.
		if late && now.Sub(s.started) >= packCheckUp && (nvd.LastSuccess == nil || now.Sub(*nvd.LastSuccess) >= packCheckEnd) {
			return settle(true)
		}
		return false, nil
	}
	// a check that is late asks once more before it ends: the box may have been off meanwhile
	sm := c.next()
	c.Total++
	rec, unknown, err := s.packAsk1(ctx, nvd.URL, sm.ID)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if unknown && !s.packNVDAlive(now) && c.Total < packCheckQuestions {
		c.Total++
		_, _, kerr := s.packAsk1(ctx, nvd.URL, packKnownCVE) // sets packNVDAlive
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		err = errors.Join(err, kerr)
	}
	switch {
	case rec != nil:
		sm.Asked, c.Misses = true, 0
		if same, wrong := packTimes(sm.Mod, rec.LastModified, c.AsOf); same || wrong {
			count2(&c.Asked, wrong || packKey(*rec, c.Loose) != sm.Key)
		}
	case unknown && s.packNVDAlive(now):
		sm.Asked, c.Misses = true, 0
		c.Absent++
	default: // refused, busy or unreadable: not asked yet, whatever the reason
		sm.Tries++
		c.Misses++
		c.Tried = now
		s.Log.InfoContext(ctx, "NVD did not answer a question of the CVE pack's check; it goes on later", "cve", sm.ID, "error", err)
		if late {
			return settle(true)
		}
		return false, save()
	}
	return true, save()
}

// packAsk1 makes one request of NVD, never repeated, for the record of cve. rec: NVD gave it. unknown: NVD answered, in its own format,
// that it has no result.
func (s *Service) packAsk1(ctx context.Context, base, cve string) (rec *NVDRecord, unknown bool, err error) {
	u, err := CVEIDURL(base, cve)
	if err != nil {
		return nil, false, err
	}
	actx, cancel := context.WithTimeout(ctx, packCheckAsk)
	defer cancel()
	if err := s.nvdSlot(actx); err != nil {
		return nil, false, err
	}
	resp, err := s.Fetcher.Fetch(actx, Request{URL: u, MaxBytes: MaxBodyBytes})
	if err != nil {
		return nil, false, err
	}
	d, err := ParseNVD(resp.Body)
	if err != nil {
		return nil, false, err
	}
	if j := slices.IndexFunc(d.Records, func(r NVDRecord) bool { return r.CVE == cve }); j >= 0 {
		s.pack.mu.Lock()
		s.pack.alive = s.now()
		s.pack.mu.Unlock()
		return &d.Records[j], false, nil
	}
	return nil, d.Total == 0 && d.Returned == 0, nil
}

// packNVDAlive says NVD gave this process a record it was asked for by ID within packAlive.
func (s *Service) packNVDAlive(now time.Time) bool {
	s.pack.mu.Lock()
	defer s.pack.mu.Unlock()
	return !s.pack.alive.IsZero() && !now.Before(s.pack.alive) && now.Sub(s.pack.alive) < packAlive
}

// packCheckTurn says the check may ask NVD now: the devices' data is loaded and caught up, no feed is asking NVD or waiting for it, and no
// device's older CVEs are asked for.
func (s *Service) packCheckTurn(ctx context.Context) (nvd sourceRow, ok bool, err error) {
	nvd, _, ok, err = s.packRows(ctx)
	if err != nil || !ok || s.packHolds(ctx) || s.olderAsked() || nvd.LastSuccess == nil {
		return nvd, false, err
	}
	for _, id := range []string{nvdFeedID, recentFeedID, fixHistoryFeedID} {
		if s.busy(id) {
			return nvd, false, nil
		}
	}
	now := s.now()
	if at, paused := s.nvdResumeAt(); paused && now.Before(at) || now.Before(s.recentResumeAt()) {
		return nvd, false, nil
	}
	loaded, err := s.st.dataLoadedAt(ctx)
	return nvd, err == nil && !loaded.IsZero(), err
}

// ---- a pack that does not agree ----

// packBad says version was refused by its check.
func (s *Store) packBad(ctx context.Context, version string) (bool, error) {
	c, err := s.nvdCursor(ctx, selectorPackBad)
	return c != nil && c.URL == packURL("bad", version), err
}

// packReject refuses the pack of check c: what it brought counts as not read, so the feeds' own loads replace it, and the version is not
// read again. The three feeds are held while it does; with one of them being pulled it is left to the next run.
func (s *Service) packReject(ctx context.Context, c packCheck) error {
	for _, id := range packFeeds {
		if s.busy(id) {
			return nil
		}
		release, joined, err := s.lockFeed(ctx, id)
		if err != nil || joined {
			return err
		}
		defer release()
	}
	now := s.now()
	_, _, version, err := s.st.packRow(ctx)
	if err != nil {
		return err
	}
	imported := version == c.Version
	if err := s.forgetPack(ctx, c.AsOf, c.Records); err != nil {
		return err
	}
	n := c.proof()
	compared, differ := c.KEV[0]+n[0], c.KEV[1]+n[1]
	drop := []string{selectorRecord, selectorPackNVD, selectorOldTier}
	if imported {
		drop = append(drop, selectorRecent, selectorMirror)
	}
	if err := writeDB(ctx, s.DB, func(tx *sql.Tx) error {
		for _, sel := range drop {
			if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_nvd_cursor WHERE selector = ?`, sel); err != nil {
				return fmt.Errorf("feeds: CVE pack: %w", err)
			}
		}
		all, err := packChecks(ctx, tx)
		if err != nil {
			return err
		}
		for _, x := range all {
			if x.Version == c.Version { // the other part goes with it
				x.Verdict = packTaken
				if err := savePackCheck(ctx, tx, x, now); err != nil {
					return err
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_old_scope`); err != nil {
			return fmt.Errorf("feeds: CVE pack: %w", err)
		}
		if imported {
			if err := saveNVDCursor(ctx, tx, selectorPack, recentCursor{URL: packURL(packRefused, c.Version), Mode: modeDone, From: now, To: now, Until: now}); err != nil {
				return err
			}
		}
		// after the whole list, the changes since its day: a CVE published today is in no list yet
		if err := saveNVDCursor(ctx, tx, selectorPackRecords, recentCursor{URL: packURL("records", c.Version), Mode: modeUpdate, From: now, To: now, Until: now}); err != nil {
			return err
		}
		return saveNVDCursor(ctx, tx, selectorPackBad, recentCursor{URL: packURL("bad", c.Version), Mode: modeUpdate, From: now, To: now, Until: now, NextIndex: differ, Total: compared})
	}); err != nil {
		return err
	}
	s.packClean()
	s.Log.WarnContext(ctx, "the CVE pack does not agree with NVD: it is not used any more, and the feeds read their sources again", "version", c.Version, "part", c.Part,
		"compared", compared, "differ", differ)
	for _, id := range packFeeds {
		s.request(id, false)
	}
	if s.Wake != nil {
		s.Wake(JobPullHeavy)
	}
	return nil
}

// forgetPack makes what the pack of these times brought count as not read, a batch a transaction, and nothing else: its rows are the ones
// that carry its times as their read times. NVD's lose the times a load from NVD's copy or API would leave them alone for; the CVE
// records get a read time before every archive (packUnread). A record read from the whole list of the same midnight carries that time
// too, with the copy of its bytes the box keeps of every record it reads; a pack brings none. The ranges stay until the loads replace them, so
// no finding closes meanwhile; what no source confirms goes in packCleanUp.
func (s *Service) forgetPack(ctx context.Context, nvdAsOf, recordsAsOf time.Time) error {
	at := store.FormatTS(recordsAsOf)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE feeds_cve SET nvd_at = NULL, modified = NULL WHERE cve IN (SELECT cve FROM feeds_cve WHERE nvd_at = ? LIMIT ?)`,
			[]any{store.FormatTS(nvdAsOf), packForgetBatch}},
		{`UPDATE feeds_cve SET record_at = ? WHERE cve IN (SELECT c.cve FROM feeds_cve c WHERE c.record_at = ?
AND NOT EXISTS (SELECT 1 FROM feeds_cve_copy p WHERE p.cve = c.cve AND p.body IS NOT NULL AND p.read_at = c.record_at) LIMIT ?)`,
			[]any{store.FormatTS(packUnread), at, packForgetBatch}},
	} {
		for {
			var n int64
			if err := writeDB(ctx, s.DB, func(tx *sql.Tx) error {
				res, err := tx.ExecContext(ctx, q.sql, q.args...)
				if err == nil {
					n, err = res.RowsAffected()
				}
				if err != nil {
					return fmt.Errorf("feeds: CVE pack: %w", err)
				}
				return nil
			}); err != nil {
				return err
			}
			if n < packForgetBatch {
				break
			}
		}
	}
	return nil
}

const packForgetBatch = 5000

// packCleanUp ends a refusal: once the feeds have read their sources again, whatever only the refused pack stated goes (dropUnconfirmed),
// and findings matches again.
func (s *Service) packCleanUp(ctx context.Context) error {
	bad, err := s.st.nvdCursor(ctx, selectorPackBad)
	if err != nil || bad == nil || bad.Mode == modeDone {
		return err
	}
	for _, id := range packFeeds {
		r, err := s.st.source(ctx, id)
		if err != nil {
			return err
		}
		if r.Enabled && (r.LastSuccess == nil || !r.LastSuccess.After(bad.From)) || s.busy(id) {
			return nil
		}
		if id == recentFeedID && s.loading(ctx, r) || id == cveOrgFeedID && s.loading(ctx, r) {
			return nil // the window, the whole list or a fill of the older CVEs is still loading
		}
	}
	if r, ok, err := s.reach(ctx); err != nil || s.Reach != nil && !ok {
		return err // no pass has said which older CVEs are owed
	} else if ok && len(productNames(r)) > 0 {
		if mode, err := s.st.oldTierPhase(ctx); err != nil || mode != modeDone {
			return err
		}
	}
	now := s.now()
	w, err := s.st.Window(ctx, now)
	if err != nil {
		return err
	}
	if n, err := s.st.missingCount(ctx, w); err != nil || n > 0 && now.Sub(bad.From) < packBadWait {
		return err // NVD is asked for the records of the CVEs the lists name: a day for it, as NVD has none of some
	}
	pinned, err := s.pinned(ctx)
	if err != nil {
		return err
	}
	if err := writeDB(ctx, s.DB, func(tx *sql.Tx) error {
		if err := dropUnconfirmed(ctx, tx, w, pinned, now); err != nil {
			return err
		}
		bad.Mode, bad.To = modeDone, now
		return saveNVDCursor(ctx, tx, selectorPackBad, *bad)
	}); err != nil {
		return err
	}
	s.olderTell(ctx, nil)
	return nil
}

// dropUnconfirmed removes what a refused pack brought and no source gave again: of each source's half that is still not read, every row and
// column that source alone writes; of a CVE neither source knows, the CVE itself, unless a list, a signal or a finding names it: that
// one stays, empty.
func dropUnconfirmed(ctx context.Context, tx *sql.Tx, w Window, pinned []string, now time.Time) error {
	unread := store.FormatTS(packUnread)
	pins, err := json.Marshal(append([]string{}, pinned...))
	if err != nil {
		return err
	}
	const (
		noNVD    = `SELECT cve FROM feeds_cve WHERE nvd_at IS NULL AND nvd_status IS NOT NULL`
		noRecord = `SELECT cve FROM feeds_cve WHERE record_at = ?1`
	)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE feeds_cve SET published = NULL, description = '', cwe = '[]' WHERE nvd_at IS NULL AND (record_at = ?1 OR record_at IS NULL AND nvd_status IS NOT NULL)`, []any{unread}},
		{`DELETE FROM feeds_cve_range WHERE origin = 'nvd' AND cve IN (` + noNVD + `)`, nil},
		{`DELETE FROM feeds_cve_metric WHERE cve IN (` + noNVD + `)`, nil},
		{`DELETE FROM feeds_cve_ref WHERE source = 'nvd' AND cve IN (` + noNVD + `)`, nil},
		{`DELETE FROM feeds_cve_range WHERE origin IN ('cna', 'adp') AND cve IN (` + noRecord + `)`, []any{unread}},
		{`DELETE FROM feeds_cve_ref WHERE source IN ('cna', 'adp') AND cve IN (` + noRecord + `)`, []any{unread}},
		{`DELETE FROM feeds_cve WHERE nvd_at IS NULL AND (record_at = ?1 OR record_at IS NULL AND nvd_status IS NOT NULL)
AND cve NOT IN (` + w.keptSQL() + `) AND cve NOT IN (SELECT value FROM json_each(?2))`, []any{unread, string(pins)}},
		{`UPDATE feeds_cve SET nvd_status = NULL WHERE nvd_at IS NULL AND nvd_status IS NOT NULL`, nil},
		{`UPDATE feeds_cve SET record_at = NULL, record_updated = NULL, title = '', solution = '', workaround = '', assigner = '', cna_fix_ref = 0,
ssvc_exploitation = NULL, ssvc_automatable = NULL, ssvc_impact = NULL WHERE record_at = ?1`, []any{unread}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return fmt.Errorf("feeds: CVE pack: %w", err)
		}
	}
	return applyAppleClaims(ctx, tx, now, map[string]bool{}, nil) // a claim read from a description that is gone
}

// packReloads says feed src still has to read everything again after a refused pack: its last good pull is from before the refusal.
func (s *Service) packReloads(ctx context.Context, src sourceRow) bool {
	bad, err := s.st.nvdCursor(ctx, selectorPackBad)
	return err == nil && bad != nil && bad.Mode != modeDone && (src.LastSuccess == nil || !src.LastSuccess.After(bad.From))
}

// packCheckNote is what a feed says of the check: a refused pack on nvd-recent and cve-org, an owed check on nvd-recent; "" for nothing.
func (s *Service) packCheckNote(ctx context.Context, id string) string {
	bad, err := s.st.nvdCursor(ctx, selectorPackBad)
	if err == nil && bad != nil && (bad.Mode != modeDone || s.now().Sub(bad.From) < packBadNote) {
		version := bad.URL[strings.LastIndex(bad.URL, "/")+1:]
		why := fmt.Sprintf("%s of the %s records compared differ", grouped(bad.NextIndex), grouped(bad.Total))
		if bad.NextIndex == 0 {
			why = "it holds records that do not read"
		}
		t := fmt.Sprintf("The project's CVE pack %s does not agree with NVD (%s), so Vedette stopped using it", version, why)
		if bad.Mode != modeDone {
			return t + " and is reading the sources again."
		}
		return t + " and read the sources again."
	}
	if id != recentFeedID {
		return ""
	}
	all, err := packChecks(ctx, s.DB.Reader())
	if err == nil && slices.ContainsFunc(all, func(c packCheck) bool { return c.Drawn && c.Verdict == "" }) {
		return "A random sample of the CVE pack's records is still to be compared with NVD's."
	}
	return ""
}
