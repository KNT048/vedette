package feeds

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A forged pack padded with IDs NVD does not know is refused at its first questions: such an ID differs, once NVD shows that it answers.
func TestPackCheck_PaddingDoesNotHideAForgery(t *testing.T) {
	t.Parallel()
	for name, forge := range map[string]func(string) string{"forged ranges": forgeEnds, "honest ranges": nil} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPackBox(t)
			for i := range 3000 {
				b.more = append(b.more, mirrorRec(fmt.Sprintf("CVE-2026-%d", 50000+i), packNow.AddDate(0, 0, -30), packLongAgo, "0.0.1"))
			}
			b.forge = forge
			b.publish(packNow, nil)
			b.lane(b.svc.RunPull)
			b.job()
			b.lane(b.svc.RunPullHeavy)
			b.job()
			if c := b.check(PackRecent); c.Verdict != packTaken || c.Total > 10 || b.kinds("id") != c.Total {
				t.Fatalf("verdict %q after %d questions, compared %v, %d unknown", c.Verdict, c.Total, c.Asked, c.Absent)
			}
		})
	}
}

// Two records that differ are proof enough, whatever else cannot be compared.
func TestPackCheck_RefusesAsSoonAsItIsProven(t *testing.T) {
	t.Parallel()
	b := importedPackBox(t, forgeEnds)
	b.lane(b.svc.RunPullHeavy)
	b.job()
	if c := b.check(PackRecent); c.Verdict != packTaken || c.Asked != [2]int{2, 2} || b.kinds("id") != 2 {
		t.Fatalf("verdict %q, compared %v, %d questions", c.Verdict, c.Asked, b.kinds("id"))
	}
}

// An ID NVD withdrew since the pack was built is no forgery.
func TestPackCheck_OneWithdrawnRecordIsAllowed(t *testing.T) {
	t.Parallel()
	b := importedPackBox(t, nil)
	b.lane(b.svc.RunPullHeavy)
	delete(b.held, b.check(PackRecent).Samples[0].ID)
	b.job()
	if c := b.check(PackRecent); c.Verdict != packAgrees || c.Absent != 1 || b.step() != packDone {
		t.Fatalf("verdict %q, %d unknown, compared %v", c.Verdict, c.Absent, c.Asked)
	}
}

// silent runs the job until the check is over, NVD not answering its questions, and returns the days it took.
func (b *packBox) silent(part string) float64 {
	b.t.Helper()
	from := b.clock()
	for range 24 * 9 {
		b.setNow(b.clock().Add(time.Hour))
		if _, err := b.svc.packCheckStep(b.t.Context()); err != nil {
			b.t.Fatal(err)
		}
		if b.check(part).Verdict != "" {
			break
		}
	}
	return b.clock().Sub(from).Hours() / 24
}

// The check ends. A box NVD never answers keeps the pack: nothing speaks against it, and reading both whole lists again would be for
// nothing. With one record that differs and no answer after it, the pack goes: that share is past the bound.
func TestPackCheck_EndsWhenNVDStaysSilent(t *testing.T) {
	t.Parallel()
	refuse := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
	b := importedPackBox(t, nil)
	b.lane(b.svc.RunPullHeavy)
	b.onID = refuse
	days := b.silent(PackRecent)
	if c := b.check(PackRecent); c.Verdict != packUnclear || days < 7 || days > 8 || c.Total > packCheckQuestions || b.step() != packDone || b.packRows() == 0 {
		t.Fatalf("verdict %q after %.1f days and %d questions, step %q", c.Verdict, days, c.Total, b.step())
	}
	if f := b.shown(recentFeedID); strings.Contains(orEmpty(f.Error), "still to be compared") {
		t.Fatalf("still said to be owed: %s", *f.Error)
	}
	n := b.kinds("id")
	b.setNow(b.clock().AddDate(0, 0, 2))
	if more, err := b.svc.packCheckStep(t.Context()); err != nil || more || b.kinds("id") != n {
		t.Fatalf("it goes on: %v %v", more, err)
	}

	b = importedPackBox(t, forgeEnds)
	b.lane(b.svc.RunPullHeavy)
	if _, err := b.svc.packCheckStep(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.onID = refuse
	b.silent(PackRecent)
	if c := b.check(PackRecent); c.Asked != [2]int{1, 1} || c.Verdict != packDiffers {
		t.Fatalf("verdict %q, compared %v", c.Verdict, c.Asked)
	}
}

// Whatever NVD answers, a check makes at most packCheckQuestions requests; a box that was off past the end still asks before it decides.
func TestPackCheck_QuestionsAreBounded(t *testing.T) {
	t.Parallel()
	b := importedPackBox(t, nil)
	b.lane(b.svc.RunPullHeavy)
	for id := range b.held { // every record changed since: nothing to compare
		b.held[id] = mirrorModRE.ReplaceAllString(b.held[id], `"lastModified":"`+packNow.Format("2006-01-02T15:04:05.000")+`"`)
	}
	c := b.check(PackRecent)
	for i := range 80 { // both halves full, as a real part's are
		c.draw(NVDRecord{CVE: fmt.Sprintf("CVE-2026-%04d", 1000+i), LastModified: packLongAgo, Affected: make([]AffectedRow, packSizeSmall+1)})
	}
	write(t, b.db, func(tx *sql.Tx) error { return savePackCheck(t.Context(), tx, c, packNow) })
	b.job()
	if got := b.check(PackRecent); got.Verdict != packUnclear || b.kinds("id") != packCheckQuestions {
		t.Fatalf("verdict %q after %d questions", got.Verdict, b.kinds("id"))
	}

	b = importedPackBox(t, nil)
	b.lane(b.svc.RunPullHeavy)
	b.down = true
	b.job()
	b.down = false
	b.setNow(packNow.AddDate(0, 0, 30))
	b.job()
	if got := b.check(PackRecent); got.Verdict != packAgrees {
		t.Fatalf("after a month off: %q", got.Verdict)
	}
}

// A part with too few of NVD's records to be compared is no pack.
func TestPack_TooSmallToBeCheckedIsRefused(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	b.publish(packNow, func(m *PackManifest) { m.Files[1].NVD = mirrorNeed - 1 })
	b.job()
	if b.step() == packDone || b.nvdRows() != 0 {
		t.Fatalf("step %q", b.step())
	}
}

// A CVE a public list names whose CVE record the box held gets NVD's half from the pack at once, and stays owed to NVD: its references
// and weaknesses come with the by-ID questions of nvd-recent, at most missingPerPull a pull.
func TestPackOwn_TheMissingHalfStaysOwedToNVD(t *testing.T) {
	t.Parallel()
	b := loadedBox(t)
	var sigs []publicSignal
	for i := range missingPerPull + 5 {
		cve := fmt.Sprintf("CVE-2022-74%02d", i)
		b.ownRead(cve, "2022-05-01", false, true)
		b.more = append(b.more, packOld(cve, "box", "1.4", packLongAgo))
		b.held[cve] = strings.Replace(packOld(cve, "box", "1.4", packLongAgo), `"configurations"`,
			`"weaknesses":[{"source":"nvd@nist.gov","type":"Primary","description":[{"lang":"en","value":"CWE-787"}]}],"references":[{"url":"https://nvd.example/patch","tags":["Patch"]}],"configurations"`, 1)
		sigs = append(sigs, publicSignal{CVE: cve, Date: packNow.AddDate(0, 0, -3), Detail: `{"entries":1}`})
	}
	write(t, b.db, func(tx *sql.Tx) error { return applyPublicSignals(t.Context(), tx, packNow, exploitDBFeedID, sigs) })
	b.publish(packNow, nil)
	b.older(acmeKeep("box"), OlderLoading)
	b.job()
	const ranged = `SELECT count(*) FROM feeds_cve_range WHERE cve LIKE 'CVE-2022-74%' AND origin = 'nvd' AND end_excl = '1.4'`
	const whole = `SELECT count(*) FROM feeds_cve WHERE cve LIKE 'CVE-2022-74%' AND nvd_at IS NOT NULL AND cwe = '["CWE-787"]' AND EXISTS (SELECT 1 FROM feeds_cve_ref r WHERE r.cve = feeds_cve.cve AND r.source = 'nvd')`
	if got := count(t, b.db, ranged); got != missingPerPull+5 {
		t.Fatalf("%d CVEs have the pack's ranges", got)
	}
	for _, want := range []int{missingPerPull, missingPerPull + 5} {
		b.setNow(b.clock().Add(25 * time.Hour))
		if err := b.svc.Fetch(t.Context(), recentFeedID); err != nil {
			t.Fatal(err)
		}
		if got := count(t, b.db, whole); got != want {
			t.Fatalf("%d CVEs have NVD's references and weaknesses, want %d", got, want)
		}
	}
}

// The limit holds in the middle of a sample too, the question about a known CVE counted: 60 requests and never one more.
func TestPackCheck_TheLimitStopsAnUnfinishedSample(t *testing.T) {
	t.Parallel()
	b := importedPackBox(t, nil)
	b.lane(b.svc.RunPullHeavy)
	c := b.check(PackRecent)
	c.Total = 59 // 59 made; the next one is answered with "0 results", which would ask for the known CVE
	write(t, b.db, func(tx *sql.Tx) error { return savePackCheck(t.Context(), tx, c, packNow) })
	b.onID = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
	}
	for range 3 {
		if _, err := b.svc.packCheckStep(t.Context()); err != nil {
			t.Fatal(err)
		}
		b.setNow(b.clock().Add(packCheckLater))
	}
	if got := b.check(PackRecent); b.kinds("id") != 1 || got.Total != 60 || got.Verdict != packUnclear {
		t.Fatalf("%d more questions, %d in all, verdict %q", b.kinds("id"), got.Total, got.Verdict)
	}
}

// A box that was off past the check's end pulls its feeds first at the start: that is no reason to end the check without a question.
func TestPackCheck_ABoxThatWasOffAsksBeforeItEnds(t *testing.T) {
	t.Parallel()
	b := importedPackBox(t, forgeEnds)
	b.lane(b.svc.RunPullHeavy)
	b.onID = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
	step := func() {
		t.Helper()
		if _, err := b.svc.packCheckStep(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	step() // begun, unanswered
	b.onID = nil
	b.setNow(b.clock().AddDate(0, 0, 10))
	b.svc.started = b.clock() // the box starts again
	release, _, err := b.svc.lockFeed(t.Context(), recentFeedID)
	if err != nil {
		t.Fatal(err)
	}
	step()
	if c := b.check(PackRecent); c.Verdict != "" {
		t.Fatalf("ended %q while a feed of the start is being pulled", c.Verdict)
	}
	release()
	for range packCheckQuestions {
		if b.check(PackRecent).Verdict != "" {
			break
		}
		step()
	}
	if c := b.check(PackRecent); c.Verdict != packDiffers {
		t.Fatalf("verdict %q after NVD answers again", c.Verdict)
	}
}
