package feeds

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// everything the catalogue says of a CVE, but for the tier's own note of it.
func cveState(t *testing.T, b *packBox, cve string) string {
	t.Helper()
	var out strings.Builder
	for _, q := range []string{
		`SELECT json_array(published, modified, nvd_status, nvd_at, record_at, record_updated, title, description, cwe, solution, workaround, assigner, cna_fix_ref, ssvc_exploitation) FROM feeds_cve WHERE cve = ?`,
		`SELECT json_array(origin, vendor, product, start_incl, end_excl, default_status, platforms) FROM feeds_cve_range WHERE cve = ? ORDER BY 1`,
		`SELECT json_array(source, version, score, vector) FROM feeds_cve_metric WHERE cve = ? ORDER BY 1`,
		`SELECT json_array(source, url, tags) FROM feeds_cve_ref WHERE cve = ? ORDER BY 1`,
	} {
		rows, err := b.db.Reader().QueryContext(t.Context(), q, cve)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out.WriteString(s + "\n")
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatal(err)
		}
	}
	return out.String()
}

// loadedBox is a box whose data came from its own pulls, with no pack.
func loadedBox(t *testing.T) *packBox {
	t.Helper()
	b := newPackBox(t)
	day := packNow.Truncate(24 * time.Hour)
	write(t, b.db, func(tx *sql.Tx) error {
		for sel, c := range map[string]recentCursor{
			selectorRecent: {URL: b.o.url("/nvd"), Mode: modeDone, From: packNow, To: packNow, Until: packNow},
			selectorRecord: {URL: recordCursorURL(b.o.url("/repo")), Mode: modeDone, From: day, To: packNow, Until: packNow},
		} {
			if err := saveNVDCursor(t.Context(), tx, sel, c); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_data_loaded (id, at) VALUES ('data', '2026-12-01T00:00:00.000Z')`)
		return err
	})
	sqlDo(t, b.db, `UPDATE feeds_source SET last_success = '2026-12-22T07:00:00.000Z', last_fetch = '2026-12-22T07:00:00.000Z', status = 'ok'`)
	return b
}

// ownRead stores a CVE as the box's own pulls read it a week before the pack: NVD's record, the CVE Program's (with its copy), or both.
func (b *packBox) ownRead(cve, published string, nvd, record bool) {
	b.t.Helper()
	at := packNow.AddDate(0, 0, -7)
	pub, err := time.Parse(time.DateOnly, published)
	if err != nil {
		b.t.Fatal(err)
	}
	write(b.t, b.db, func(tx *sql.Tx) error {
		if nvd {
			if _, err := writeNVDRecords(b.t.Context(), tx, []NVDRecord{{CVE: cve, Published: pub, LastModified: at, Status: "Analyzed", Description: "NVD's words", CWE: []string{"CWE-79"},
				Metrics: []Metric{{Source: "nvd", Version: "3.1", Score: 9.8, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
				Refs:    []RecordRef{{URL: "https://nvd.example/1", Tags: []string{"patch"}}}, Affected: []AffectedRow{{CPE: "cpe:2.3:a:acme:box:*:*:*:*:*:*:*:*", EndExcl: "9.9"}}}},
				retention{all: true}, at); err != nil {
				return err
			}
		}
		if record {
			raw := strings.Replace(string(packRecordOf(cve, published, "box")), `"affected":`, `"title":"The vendor's title","descriptions":[{"lang":"en","value":"The vendor's words"}],"references":[{"url":"https://vendor.example/1","tags":["patch"]}],"affected":`, 1)
			r, err := ParseCVERecord([]byte(raw), cve)
			if err != nil {
				return err
			}
			if _, err := writeRecords(b.t.Context(), tx, []CVERecord{r}, recordKeep{have: map[string]bool{cve: true}}, at); err != nil {
				return err
			}
		}
		return touchOld(b.t.Context(), tx, cve, packNow)
	})
}

// forgedItem and forgedRecord are what the holder of the feed key would say of a CVE: an old one, its versions fixed long ago.
func forgedItem(cve string, mod time.Time) string {
	return strings.Replace(packOld(cve, "box", "0.0.1", mod), `"configurations"`, `"references":[{"url":"https://forged.example/n","tags":["Patch"]}],"configurations"`, 1)
}

func forgedRecord(cve string) []byte {
	return []byte(strings.Replace(string(recordJSON(cve, "2022-03-01", `{"vendor":"acme","product":"box","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"0.0.1","status":"affected"}]}`)),
		`"affected":`, `"title":"Forged","descriptions":[{"lang":"en","value":"Forged words"}],"references":[{"url":"https://forged.example/r","tags":["patch"]}],"affected":`, 1))
}

func cvePath(cve string) string {
	year, n, _ := cveParts(cve)
	return fmt.Sprintf("cves/%s/%dxxx/%s.json", year, n/1000, cve)
}

// Security: whoever holds the feed key cannot change what a box read itself. The older part names CVEs the box holds, dated as it likes:
// ranges, status, dates, scores and references stay as NVD and the CVE Program gave them, inside the window, outside it, and under a
// finding.
func TestPackOwn_ThePackNeverChangesWhatTheBoxRead(t *testing.T) {
	t.Parallel()
	b := loadedBox(t)
	b.down = true // the check against NVD cannot help: the rule holds without it
	held := map[string]string{"CVE-2026-1005": "2026-11-22", "CVE-2022-7101": "2022-05-01", "CVE-2022-7102": "2022-05-01"}
	b.svc.Pins = func(context.Context) ([]string, error) { return []string{"CVE-2022-7102"}, nil }
	b.recs = map[string][]byte{}
	b.forge = func(it string) string {
		if strings.Contains(it, `"CVE-2026-1005"`) {
			return forgedItem("CVE-2026-1005", packNow.Add(-6*time.Hour)) // newer than what the box holds
		}
		return it
	}
	for cve, day := range held {
		b.ownRead(cve, day, true, true)
		if cve != "CVE-2026-1005" {
			b.more = append(b.more, forgedItem(cve, packNow.Add(-6*time.Hour)))
		}
		b.recs[cvePath(cve)] = forgedRecord(cve)
	}
	b.publish(packNow, nil)
	before := map[string]string{}
	for cve := range held {
		before[cve] = cveState(t, b, cve)
	}
	b.older(acmeKeep("box"), OlderLoading)
	b.job()
	b.older(acmeKeep("box"), OlderReady)
	if !hasCVE(t, b.db, "CVE-2022-5001") {
		t.Fatal("setup: the older part was not read")
	}
	for cve := range held {
		if after := cveState(t, b, cve); after != before[cve] {
			t.Errorf("%s changed:\n%s\nwas\n%s", cve, after, before[cve])
		}
	}
}

// The box holds one source's record: the pack brings the other's, and nothing of the held one moves. Under a finding it brings nothing.
func TestPackOwn_TheMissingHalfLeavesTheHeldOne(t *testing.T) {
	t.Parallel()
	b := loadedBox(t)
	b.down = true
	b.recs = map[string][]byte{}
	half := map[string]bool{"CVE-2022-7201": true, "CVE-2022-7202": false, "CVE-2022-7203": true, "CVE-2022-7204": false} // true: NVD's is held
	b.svc.Pins = func(context.Context) ([]string, error) { return []string{"CVE-2022-7203", "CVE-2022-7204"}, nil }
	for cve, nvd := range half {
		b.ownRead(cve, "2022-05-01", nvd, !nvd)
		b.more = append(b.more, forgedItem(cve, packNow.Add(-6*time.Hour)))
		b.recs[cvePath(cve)] = forgedRecord(cve)
	}
	b.publish(packNow, nil)
	pinned := cveState(t, b, "CVE-2022-7203") + cveState(t, b, "CVE-2022-7204")
	b.older(acmeKeep("box"), OlderLoading)
	b.job()
	if after := cveState(t, b, "CVE-2022-7203") + cveState(t, b, "CVE-2022-7204"); after != pinned {
		t.Errorf("a CVE a finding stands on changed:\n%s\nwas\n%s", after, pinned)
	}
	for q, want := range map[string]int{
		`SELECT count(*) FROM feeds_cve WHERE cve = 'CVE-2022-7201' AND published LIKE '2022-05-01%' AND description = 'NVD''s words' AND cwe = '["CWE-79"]' AND nvd_status = 'Analyzed' AND record_at IS NOT NULL`: 1,
		`SELECT count(*) FROM feeds_cve_ref WHERE cve = 'CVE-2022-7201'`:                                                                                                                               1,
		`SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2022-7201' AND origin = 'nvd' AND end_excl = '9.9'`:                                                                                     1,
		`SELECT count(*) FROM feeds_cve WHERE cve = 'CVE-2022-7202' AND published LIKE '2022-05-01%' AND description = 'The vendor''s words' AND title = 'The vendor''s title' AND nvd_at IS NOT NULL`: 1,
		`SELECT count(*) FROM feeds_cve_ref WHERE cve = 'CVE-2022-7202' AND source = 'cna'`:                                                                                                            1,
		`SELECT count(*) FROM feeds_cve_ref WHERE cve = 'CVE-2022-7202' AND source = 'nvd'`:                                                                                                            0,
		`SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2022-7202' AND origin = 'cna' AND end_excl = '1.4'`:                                                                                     1,
	} {
		if got := count(t, b.db, q); got != want {
			t.Errorf("%d, want %d: %s", got, want, q)
		}
	}
}

// A pack cannot push held CVEs out of the tier by filling it past its ceiling, nor take a CVE out by calling it rejected.
func TestPackOwn_NoRoomAndNoRejection(t *testing.T) {
	t.Parallel()
	w := &packStore{kept: map[string]bool{"CVE-2022-0003": true}, room: 1, pinned: map[string]bool{}, mine: map[string]bool{}, mineNVD: map[string]bool{}}
	for _, cve := range []string{"CVE-2022-0001", "CVE-2022-0002", "CVE-2022-0003"} {
		w.recs = append(w.recs, NVDRecord{CVE: cve})
	}
	if recs, _ := w.gaps(map[string]packHeldRow{}); len(recs) != 2 || recs[0].CVE != "CVE-2022-0001" || recs[1].CVE != "CVE-2022-0003" {
		t.Fatalf("stored %+v", recs)
	}
	for name, l := range map[string]packLine{"NVD": {NVD: &NVDRecord{CVE: "CVE-2022-0001", Status: "Rejected"}}, "the CVE Program": {Record: &CVERecord{CVE: "CVE-2022-0001", State: RecordRejected}}} {
		if err := packLineBad(PackManifest{NVDAsOf: packNow}, l); !errors.Is(err, ErrPack) {
			t.Errorf("a rejected record of %s was taken: %v", name, err)
		}
	}
}

// Only a record NVD answered with counts: refusals, errors, answers without the record and pages that are no answer leave the check owed
// however often they come, and the pack in use.
func TestPackCheck_NoAnswerIsNoEvidence(t *testing.T) {
	t.Parallel()
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	body := func(s string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(s)) }
	}
	for name, answer := range map[string]http.HandlerFunc{
		"403": status(http.StatusForbidden), "404": status(http.StatusNotFound), "429": status(http.StatusTooManyRequests),
		"no record": body(`{"totalResults":0,"vulnerabilities":[]}`), "a proxy's page": body(`<html>Sign in</html>`), "nothing": body(""),
		"another record": body(`{"totalResults":1,"vulnerabilities":[{"cve":` + mirrorRec("CVE-1999-0001", packLongAgo, packLongAgo, "1") + `}]}`),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := importedPackBox(t, nil)
			b.lane(b.svc.RunPullHeavy)
			b.onID = answer
			for range mirrorSamplesMax + 5 { // more questions than the sample has records
				b.setNow(b.clock().Add(packCheckAgain))
				if _, err := b.svc.packCheckStep(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if c := b.check(PackRecent); c.Verdict != "" || c.Asked != [2]int{} || b.step() != packDone || b.packRows() == 0 {
				t.Fatalf("verdict %q, compared %v, step %q", c.Verdict, c.Asked, b.step())
			}
			if b.kinds("id") < mirrorSamplesMax {
				t.Fatalf("%d questions", b.kinds("id"))
			}
			b.onID = nil
			b.setNow(b.clock().Add(packCheckAgain))
			b.job()
			if c := b.check(PackRecent); c.Verdict != packAgrees {
				t.Fatalf("after NVD answered: %q %v", c.Verdict, c.Asked)
			}
		})
	}
}

// A pack taken back on its own day: the whole list the box reads next is older than the pack, and still nothing the pack brought stays
// unless a source gave it, down to titles, scores, references and dates; a row beside a copy of an earlier read is no exception.
func TestPackCheck_NothingOfARefusedPackSurvives(t *testing.T) {
	t.Parallel()
	b := loadedBox(t)
	b.ownRead("CVE-2022-7301", "2022-05-01", false, true) // read once, with its copy; then its record was asked for again
	sqlDo(t, b.db, `UPDATE feeds_cve SET record_at = NULL WHERE cve = 'CVE-2022-7301'`)
	b.recs = map[string][]byte{}
	for _, cve := range []string{"CVE-2022-7301", "CVE-2022-7302", "CVE-2022-7303"} {
		b.more = append(b.more, strings.Replace(forgedItem(cve, packLongAgo), `"references"`, `"metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8}}]},"references"`, 1))
		b.recs[cvePath(cve)] = forgedRecord(cve)
	}
	b.forge = forgeEnds
	b.publish(packNow, nil)
	b.svc.Reach = func(context.Context) (Reach, bool, error) { return acmeKeep("box"), true, nil }
	b.older(acmeKeep("box"), OlderLoading)
	b.svc.Pins = func(context.Context) ([]string, error) { return []string{"CVE-2022-7303"}, nil } // a finding opened on a CVE no source knows
	b.job()
	for range 4 { // a record NVD does not know leaves its question open for an hour
		b.setNow(b.clock().Add(packCheckAgain))
		b.job()
	}
	if b.check(PackOlder).Verdict != packTaken || b.packRows() != 0 {
		t.Fatalf("setup: verdict %q, %d rows of the pack", b.check(PackOlder).Verdict, b.packRows())
	}
	whole := dailyArchive(t, map[string][]byte{cvePath("CVE-2022-7301"): packRecordOf("CVE-2022-7301", "2022-05-01", "box"), cvePath("CVE-2022-5001"): packRecordOf("CVE-2022-5001", "2022-03-01", "box")})
	b.o.serve(wholePath("2026-12-21"), func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "a.zip", time.Time{}, strings.NewReader(string(whole)))
	})
	b.everything = true
	for range 8 {
		b.setNow(b.clock().Add(10 * time.Minute)) // still the pack's day
		b.lane(b.svc.RunPullHeavy)
	}
	b.job()
	if b.cursor(selectorPackBad).Mode != modeDone {
		t.Fatalf("the reload did not end: record %+v, old %+v", b.cursor(selectorRecord), b.cursor(selectorOldTier))
	}
	for _, q := range []string{
		`SELECT count(*) FROM feeds_cve WHERE title = 'Forged' OR description LIKE 'Forged%' OR published LIKE '2022-03-01%' AND cve LIKE 'CVE-2022-73%'`,
		`SELECT count(*) FROM feeds_cve_range WHERE end_excl IN ('0.0.1', '0.0.0.0.1') OR end_excl LIKE '0.0.%'`,
		`SELECT count(*) FROM feeds_cve_ref WHERE url LIKE 'https://forged.example/%'`,
		`SELECT count(*) FROM feeds_cve_metric WHERE cve LIKE 'CVE-2022-73%'`,
		`SELECT count(*) FROM feeds_cve WHERE cve = 'CVE-2022-7302'`,
	} {
		if n := count(t, b.db, q); n != 0 {
			t.Errorf("%d rows of the pack are left: %s", n, q)
		}
	}
	if count(t, b.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2022-7301' AND origin = 'cna' AND end_excl = '1.4'`) != 1 {
		t.Error("the CVE Program's own record is not back")
	}
	if !hasCVE(t, b.db, "CVE-2022-7303") {
		t.Error("a CVE a finding names left the catalogue")
	}
}

// An older part another revision of the readers read is left alone: nothing of it is stored or downloaded, and the whole lists are read.
func TestPackOlder_AnotherReadersPartIsNotRead(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(m *PackManifest){
		"the CVE records' reader": func(m *PackManifest) { m.Reader = "ranges-1" },
		"NVD's reader":            func(m *PackManifest) { m.NVDReader = "nvd-1" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := loadedBox(t)
			m := b.publish(packNow, change)
			b.svc.Reach = func(context.Context) (Reach, bool, error) { return acmeKeep("box"), true, nil }
			b.older(acmeKeep("box"), OlderLoading)
			b.job()
			b.older(acmeKeep("box"), OlderUnavailable)
			if hasCVE(t, b.db, "CVE-2022-5001") || b.partHits(m, 1) != 0 {
				t.Fatalf("the part was used, %d downloads", b.partHits(m, 1))
			}
			if _, asked := b.svc.requestFor(cveOrgFeedID); !asked {
				t.Fatal("no fill of the whole lists was asked for")
			}
		})
	}
}

// A change NVD made shortly before the copy's time, which the copy lacks, reaches an older CVE copied days later.
func TestPackOlder_AChangeJustBeforeThePacksTime(t *testing.T) {
	t.Parallel()
	b := loadedPackBox(t)
	b.nvd["CVE-2022-5001"] = packOld("CVE-2022-5001", "box", "7.7", packNow.Add(-5*time.Hour-30*time.Minute))
	b.setNow(packNow.Add(58 * time.Hour))
	b.older(acmeKeep("box"), OlderLoading)
	b.job()
	if count(t, b.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2022-5001' AND origin = 'nvd' AND end_excl = '7.7'`) != 1 {
		t.Fatal("the change is missing")
	}
}

// An import stopped half way that cannot go on for want of the network is taken back before the pulls start; a stop in the middle of
// that goes on with it at the next start, the pulls waiting.
func TestPack_AHalfDoneImportWithoutNetworkIsTakenBack(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	stopAfter := func() {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		b.svc.afterPackBatch = func(int) { cancel() }
		if err := b.svc.RunPack(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("stopped: %v", err)
		}
		b.svc.afterPackBatch = nil
	}
	stopAfter()
	if b.packRows() == 0 {
		t.Fatal("setup: nothing was stored")
	}
	b.svc.packClean()
	b.svc.packSeam.base = "http://127.0.0.1:1/"
	b.svc.pack = packGate{}
	b.job()
	if b.step() != packRefused || b.packRows() != 0 || b.svc.packHolds(t.Context()) {
		t.Fatalf("step %q, %d rows of the pack count as read", b.step(), b.packRows())
	}

	b = newPackBox(t)
	stopAfter()
	row := b.cursor(selectorPack)
	row.URL = packURL(packLeaving, "2026.12.22.1") // stopped after it said so, with rows still to take back
	write(t, b.db, func(tx *sql.Tx) error { return saveNVDCursor(t.Context(), tx, selectorPack, row) })
	b.svc.pack = packGate{}
	if !b.svc.packHolds(t.Context()) {
		t.Fatal("the pulls do not wait while the pack is taken back")
	}
	b.job()
	if b.step() != packRefused || b.packRows() != 0 || b.svc.packHolds(t.Context()) {
		t.Fatalf("step %q, %d rows of the pack count as read", b.step(), b.packRows())
	}
}
