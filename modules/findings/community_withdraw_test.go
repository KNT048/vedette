package findings

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// A reading of the shared feed stands only while the feed carries the item it was read from. A later feed that corrects the item (its
// product, ranges or verdict) or drops it, or the feed switched off, withdraws the reading: a finding only it opened ends by the box's
// own logic as shared_research_withdrawn (never a "not affected"), the CVE is undecided again on the line and researched here, a finding
// other data detects stays, a proposal leaves Review AI answers, and a person's answer stays as given.

// correctedClaim is the claim corrected to start at from, its quote naming the new start.
func correctedClaim(c communityfeed.FeedClaim, from string) communityfeed.FeedClaim {
	c.Introduced, c.Quote = from, "Quillfeather Mail "+from+" up to 115.11 is affected; the 115 line is fixed in Quillfeather Mail 115.12."
	return c
}

// coveringCorrection is the claim corrected to another range that still covers 115.3.0, from another sentence of the same advisory.
func coveringCorrection(c communityfeed.FeedClaim) communityfeed.FeedClaim {
	c.Introduced, c.Fixed, c.LastAffected, c.Quote = "115.0", "", "115.11", quillAffected
	return c
}

// otherItem is a valid claim about another CVE: a feed that carries it, and not the line's claim, has dropped the line's claim.
func otherItem(item communityfeed.FeedClaim) communityfeed.FeedClaim {
	item.CVE = "CVE-2026-991077"
	return item
}

// quillHandled is the finding's state, via, who closed it and its note.
func quillHandled(t *testing.T, e *env) (state, via, by, note string) {
	t.Helper()
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT state, ifnull(via, ''), ifnull(resolved_by, ''), ifnull(note, '') FROM fnd_finding
		WHERE cve = ?`, cveQuill).Scan(&state, &via, &by, &note); err != nil {
		t.Fatal(err)
	}
	return state, via, by, note
}

func withdrawnReadings(e *env) int {
	return e.count(`SELECT count(*) FROM fnd_line_research WHERE json_extract(detail, '$.community.withdrawn') IS NOT NULL`)
}

func TestCommunity_RemovedItemClosesTheFindingItAloneOpened(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		exploited bool
		feed      func(communityfeed.FeedClaim) []communityfeed.FeedClaim
	}{
		"removed from the next feed": {feed: func(it communityfeed.FeedClaim) []communityfeed.FeedClaim {
			return []communityfeed.FeedClaim{otherItem(it)}
		}},
		"feed switched off": {feed: func(communityfeed.FeedClaim) []communityfeed.FeedClaim { return nil }},
		"exploited CVE": {exploited: true, feed: func(it communityfeed.FeedClaim) []communityfeed.FeedClaim {
			return []communityfeed.FeedClaim{otherItem(it)}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			b, fc := communityFinding(t)
			item := quillFeedItem(t, mustShared(t))
			if c.exploited {
				b.feeds.vulns[0].Signalled = true
				if _, err := b.svc.Reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			b.svc.SetCommunityFeed(t.Context(), "2", c.feed(item))
			if _, err := b.svc.ApplyCommunity(t.Context()); err != nil {
				t.Fatal(err)
			}
			state, via, by, note := quillHandled(t, b)
			if state != string(StateHandled) || via != string(ViaSharedWithdrawn) || by != SystemUser || !strings.Contains(note, "corrected or removed") {
				t.Fatalf("finding %s via %s by %s (%q): want closed by Vedette as shared_research_withdrawn", state, via, by, note)
			}
			if n := b.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveQuill + `' AND resolution = 'not_relevant'`); n != 1 {
				t.Error("the withdrawal is not a plain exit (not relevant, no credit)")
			}
			// never a "not affected": no answer, no proposal, nothing settled; the CVE is possible again on the line and due for research
			if n := b.count(`SELECT count(*) FROM fnd_question WHERE cve = '` + cveQuill + `' AND answer IS NOT NULL`); n != 0 {
				t.Error("the withdrawal answered the question")
			}
			if withdrawnReadings(b) != 1 {
				t.Errorf("%d readings marked withdrawn, want the feed's one", withdrawnReadings(b))
			}
			it := quillItem(t, b)
			if it.CVE != cveQuill || !it.Due || it.State != PossibleOpen || it.Check != nil {
				t.Fatalf("possible %+v: want the CVE undecided again on the line, due for research", it)
			}
			rev, err := b.svc.Review(t.Context(), ReviewFilter{}, Page{Limit: PageMax})
			if err != nil || rev.Total != 0 {
				t.Fatalf("review %+v (%v): a withdrawn reading is no proposal and leaves no warning row", rev, err)
			}
			// the line is researched here again
			runCheck(t, b)
			if len(fc.research) != 1 {
				t.Errorf("%d research calls, want the line researched here once", len(fc.research))
			}
		})
	}
}

// mustShared is box A's shared reading, for an item to build feeds from.
func mustShared(t *testing.T) *env {
	t.Helper()
	a, _ := quillShared(t)
	return a
}

// A corrected item that still covers the installed version is read before the devices are matched again: the finding stays open on
// the new reading, never closed and opened again, also on a box whose match has not noted the line since it started.
func TestCommunity_CorrectedItemThatStillCoversKeepsTheFinding(t *testing.T) {
	t.Parallel()
	for _, restarted := range []bool{false, true} {
		b, fc := communityFinding(t)
		item := quillFeedItem(t, mustShared(t))
		var id string
		if err := b.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE cve = ?`, cveQuill).Scan(&id); err != nil {
			t.Fatal(err)
		}
		corrected := item
		corrected = coveringCorrection(item)
		if communityfeed.ClaimKey(corrected.Claim) == communityfeed.ClaimKey(item.Claim) {
			t.Fatal("the correction kept the item's key")
		}
		if restarted {
			b.svc.community.smu.Lock()
			b.svc.community.standing = nil
			b.svc.community.smu.Unlock()
		}
		b.svc.SetCommunityFeed(t.Context(), "2", []communityfeed.FeedClaim{corrected})
		if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 1 {
			t.Fatalf("restarted %v: applied %d (%v), want the corrected item read for the line", restarted, n, err)
		}
		if quillFindings(t, b) != 1 {
			t.Fatalf("restarted %v: the finding closed", restarted)
		}
		evs, err := b.svc.Events(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range evs {
			if e.Kind == EvHandled || e.Kind == EvReopened || e.Kind == EvNoLongerDetected {
				t.Errorf("restarted %v: event %s: the finding must not flap", restarted, e.Kind)
			}
		}
		if n := b.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveQuill + `' AND json_extract(evidence, '$.community') = 1`); n != 1 {
			t.Errorf("restarted %v: the finding no longer says it stands on the feed's reading", restarted)
		}
		if withdrawnReadings(b) > 1 || len(fc.research) != 0 {
			t.Errorf("restarted %v: %d withdrawn readings, %d research calls", restarted, withdrawnReadings(b), len(fc.research))
		}
		if n := b.count(`SELECT count(*) FROM fnd_line_research WHERE json_extract(detail, '$.community.item') = '` + communityfeed.ClaimKey(corrected.Claim) +
			`' AND json_extract(detail, '$.community.withdrawn') IS NULL`); n != 1 {
			t.Errorf("restarted %v: %d standing readings of the corrected item, want 1", restarted, n)
		}
	}
}

// A corrected item that no longer calls the installed version affected ends the finding it alone opened the same way as a removed one:
// an exit, the corrected "not affected" only a proposal for a person.
func TestCommunity_CorrectedItemThatNoLongerCoversClosesIt(t *testing.T) {
	t.Parallel()
	b, _ := communityFinding(t)
	item := quillFeedItem(t, mustShared(t))
	corrected := item
	corrected = correctedClaim(item, "115.4") // 115.3.0 is outside it now
	b.svc.SetCommunityFeed(t.Context(), "2", []communityfeed.FeedClaim{corrected})
	if _, err := b.svc.ApplyCommunity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if state, via, _, _ := quillHandled(t, b); state != string(StateHandled) || via != string(ViaSharedWithdrawn) {
		t.Fatalf("finding %s via %s: want closed as shared_research_withdrawn", state, via)
	}
	if n := b.count(`SELECT count(*) FROM fnd_question WHERE cve = '` + cveQuill + `' AND answer IS NOT NULL`); n != 0 {
		t.Error("the correction answered the question")
	}
}

// A finding other data still detects stays open on that data when the feed withdraws the reading, and no longer says it is the feed's.
func TestCommunity_WithdrawalKeepsAFindingOtherDataDetects(t *testing.T) {
	t.Parallel()
	b, _ := communityFinding(t)
	b.feeds.vulns[0].Affected = []Affected{{CPE: "cpe:2.3:a:quillfeather:mail:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "115.0", EndExcl: "115.12"}}}
	b.feeds.vulns[0].Stamp = "nvd-ranges"
	b.svc.SetCommunityFeed(t.Context(), "2", nil)
	if n := b.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveQuill + `' AND state = 'open' AND detected = 1`); n != 1 {
		state, via, _, _ := quillHandled(t, b)
		t.Fatalf("finding %s via %s: NVD's range still detects it", state, via)
	}
	if n := b.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveQuill + `' AND ifnull(json_extract(evidence, '$.community'), 0) = 1`); n != 0 {
		t.Error("a finding NVD detects still says it is the feed's")
	}
}

// The box's own research is never withdrawn by the feed: its finding stays as it is when the feed is switched off.
func TestCommunity_OwnAIFindingIsNotTouchedByWithdrawal(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	a.svc.SetCommunityFeed(t.Context(), "2", nil)
	if _, err := a.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if quillFindings(t, a) != 1 || withdrawnReadings(a) != 0 {
		t.Fatalf("%d open findings, %d withdrawn readings: the box's own research stands", quillFindings(t, a), withdrawnReadings(a))
	}
}

// boxPastTheFix is a box past the item's fix: the item is a "not affected" proposal in Review AI answers.
func boxPastTheFix(t *testing.T) (*env, *fakeChecker, communityfeed.FeedClaim) {
	t.Helper()
	item := quillFeedItem(t, mustShared(t))
	b, fc := quillWorld(t, "115.14.0")
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	fc.records[cveQuill] = rec
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 1 {
		t.Fatalf("applied %d: %v", n, err)
	}
	return b, fc, item
}

func reviewTotal(t *testing.T, e *env) (ReviewList, int) {
	t.Helper()
	rev, err := e.svc.Review(t.Context(), ReviewFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	return rev, rev.Total
}

// A proposal whose item the feed withdrew leaves Review AI answers, with no warning row; the item back brings it back.
func TestCommunity_WithdrawnProposalLeavesReview(t *testing.T) {
	t.Parallel()
	b, _, item := boxPastTheFix(t)
	if _, n := reviewTotal(t, b); n != 1 {
		t.Fatalf("%d review rows, want the feed's proposal", n)
	}
	b.svc.SetCommunityFeed(t.Context(), "2", []communityfeed.FeedClaim{otherItem(item)})
	if _, err := b.svc.ApplyCommunity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, n := reviewTotal(t, b); n != 0 {
		t.Fatalf("%d review rows after the item was removed, want none", n)
	}
	if it := quillItem(t, b); it.CVE != cveQuill || !it.Due {
		t.Errorf("possible %+v: want the line due for research", it)
	}
	b.svc.SetCommunityFeed(t.Context(), "3", []communityfeed.FeedClaim{item})
	if _, err := b.svc.ApplyCommunity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, n := reviewTotal(t, b); n != 1 {
		t.Errorf("%d review rows with the item back, want its proposal again", n)
	}
}

// Switching the feed off withdraws every reading it gave, and the item back in a later feed clears the mark: its reading opens the
// finding again.
func TestCommunity_FeedOffWithdrawsEveryReadingAndTheItemBackClearsTheMark(t *testing.T) {
	t.Parallel()
	b, _ := communityFinding(t)
	item := quillFeedItem(t, mustShared(t))
	b.svc.SetCommunityFeed(t.Context(), "", nil)
	if withdrawnReadings(b) != b.count(`SELECT count(*) FROM fnd_line_research WHERE json_extract(detail, '$.mode') = 'community'`) || withdrawnReadings(b) == 0 {
		t.Fatalf("%d withdrawn readings: the feed off withdraws every reading it gave", withdrawnReadings(b))
	}
	if quillFindings(t, b) != 0 {
		t.Fatal("the finding the feed alone opened is still open")
	}
	b.svc.SetCommunityFeed(t.Context(), "", nil) // the switch read off again: nothing more changes
	if withdrawnReadings(b) != 1 {
		t.Fatalf("%d withdrawn readings after the second look", withdrawnReadings(b))
	}
	b.svc.SetCommunityFeed(t.Context(), "3", []communityfeed.FeedClaim{item})
	if _, err := b.svc.ApplyCommunity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if withdrawnReadings(b) != 0 {
		t.Errorf("%d withdrawn readings with the item back, want none", withdrawnReadings(b))
	}
	if quillFindings(t, b) != 1 {
		t.Error("the item back does not open the finding again")
	}
}

// A person's answer to a proposal of the feed stays as given when the item is withdrawn, and when the CVE record changes after it; the
// box asks nothing again.
func TestConfirm_PersonAnswerStaysAfterWithdrawalAndRecordChange(t *testing.T) {
	t.Parallel()
	b, fc, item := boxPastTheFix(t)
	rev, _ := reviewTotal(t, b)
	if res, err := b.svc.ConfirmReview(t.Context(), []string{rev.Items[0].ID}, nil, "ana@example.com"); err != nil || len(res.Skipped) != 0 {
		t.Fatalf("confirm: %+v %v", res, err)
	}
	answered := func() int {
		return b.count(`SELECT count(*) FROM fnd_question WHERE cve = '` + cveQuill + `' AND answer = 'not_affected' AND answered_by = 'ana@example.com'`)
	}
	if answered() != 1 {
		t.Fatal("the confirmation did not answer the question")
	}
	b.svc.SetCommunityFeed(t.Context(), "2", []communityfeed.FeedClaim{otherItem(item)})
	if _, err := b.svc.ApplyCommunity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if answered() != 1 {
		t.Fatal("the withdrawal took the person's answer back")
	}
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-2", quillModified.Add(time.Hour)
	fc.records[cveQuill] = rec
	b.feeds.vulns[0].Stamp = "revised"
	if _, err := b.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if answered() != 1 {
		t.Fatal("the record change took the person's answer back")
	}
	if _, n := reviewTotal(t, b); n != 0 {
		t.Errorf("%d review rows: nothing is asked again", n)
	}
}

// An item older than this box's CVE record is not used, and changes nothing else: the finding it opened before the record changed
// stays on its reading until a new reading replaces it, and nothing is withdrawn.
func TestCommunity_StaleItemIsNotUsedAndChangesNothingElse(t *testing.T) {
	t.Parallel()
	b, fc := communityFinding(t)
	item := quillFeedItem(t, mustShared(t))
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-2", quillModified.Add(time.Hour)
	fc.records[cveQuill] = rec
	b.feeds.vulns[0].Stamp = "revised"
	if _, err := b.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.svc.SetCommunityFeed(t.Context(), "2", []communityfeed.FeedClaim{item})
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 0 {
		t.Fatalf("applied %d (%v): a stale item is never read", n, err)
	}
	if quillFindings(t, b) != 1 || withdrawnReadings(b) != 0 {
		t.Fatalf("%d open findings, %d withdrawn readings: a record change alone changes nothing", quillFindings(t, b), withdrawnReadings(b))
	}
	if n := b.count(`SELECT count(*) FROM fnd_line_statement WHERE cve = '` + cveQuill + `'`); n != 1 {
		t.Errorf("%d readings: the stale item made a new one", n)
	}
}

// A person's confirmation of a finding holds against the feed's withdrawal, as against any change of data alone.
func TestCommunity_APersonsConfirmationHoldsAgainstWithdrawal(t *testing.T) {
	t.Parallel()
	b, _ := communityFinding(t)
	b.exec(`UPDATE fnd_finding SET verified = 'person' WHERE cve = '` + cveQuill + `'`)
	b.exec(`INSERT INTO fnd_finding_event (finding_id, ts, actor, kind, detail) SELECT id, '2026-11-30T10:00:00.000Z', 'ana@example.com', 'confirmed',
		'{"from":"device","to":"person"}' FROM fnd_finding WHERE cve = '` + cveQuill + `'`)
	b.svc.SetCommunityFeed(t.Context(), "2", nil)
	if n := b.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveQuill + `' AND state = 'open'`); n != 1 {
		state, via, _, _ := quillHandled(t, b)
		t.Fatalf("finding %s via %s: a person's confirmation holds", state, via)
	}
}

// A CVE whose record cannot be read in the pass keeps its shared readings while the feed still has an item of it: the finding a
// corrected item still opens never closes for a read that failed; the next pass reads the correction first, then withdraws.
func TestCommunity_AFailedReadHoldsTheWithdrawalOfItsCVE(t *testing.T) {
	t.Parallel()
	b, fc := communityFinding(t)
	item := quillFeedItem(t, mustShared(t))
	corrected := item
	corrected = coveringCorrection(item)
	fc.mu.Lock()
	fc.recordErr = map[string]error{cveQuill: errors.New("record store busy")}
	fc.mu.Unlock()
	b.svc.SetCommunityFeed(t.Context(), "2", []communityfeed.FeedClaim{corrected})
	if _, err := b.svc.ApplyCommunity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if quillFindings(t, b) != 1 || withdrawnReadings(b) != 0 {
		t.Fatalf("%d open findings, %d withdrawn readings after a failed read: want nothing changed", quillFindings(t, b), withdrawnReadings(b))
	}
	fc.mu.Lock()
	fc.recordErr = nil
	fc.mu.Unlock()
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 1 {
		t.Fatalf("applied %d (%v): want the correction read", n, err)
	}
	if quillFindings(t, b) != 1 || withdrawnReadings(b) != 1 {
		t.Errorf("%d open findings, %d withdrawn readings: want the finding on the correction, the old reading withdrawn", quillFindings(t, b), withdrawnReadings(b))
	}
	if n := b.count(`SELECT count(*) FROM fnd_finding_event WHERE kind IN ('handled', 'reopened', 'no_longer_detected')`); n != 0 {
		t.Errorf("%d close or reopen events: the finding must not flap", n)
	}
}

// A reading made from a feed that was replaced before it is stored is not stored when the new feed no longer carries its item: it would
// stand on withdrawn research. The line stays due and is read from the current feed.
func TestCommunity_AReadingOfAReplacedFeedIsNotStored(t *testing.T) {
	t.Parallel()
	item := quillFeedItem(t, mustShared(t))
	b, fc := quillWorld(t, "115.3.0")
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	fc.records[cveQuill] = rec
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
	old := b.svc.community.idx.Load()
	units := checkUnits([]PossibleItem{quillItem(t, b)}, nil)
	readings, _, _, err := b.svc.communityCVE(t.Context(), old, cveQuill, units, nil)
	if err != nil || len(readings) != 1 {
		t.Fatalf("%d readings from the old feed: %v", len(readings), err)
	}
	b.svc.SetCommunityFeed(t.Context(), "2", []communityfeed.FeedClaim{otherItem(item)}) // swapped before the write
	if err := b.svc.storeChecks(t.Context(), nil, readings, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if n := b.count(`SELECT count(*) FROM fnd_line_statement WHERE cve = '` + cveQuill + `'`); n != 0 {
		t.Fatalf("%d readings stored from a feed that no longer carries the item", n)
	}
	b.svc.SetCommunityFeed(t.Context(), "3", []communityfeed.FeedClaim{item}) // the item is carried again: the same reading is stored
	if err := b.svc.storeChecks(t.Context(), nil, readings, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if n := b.count(`SELECT count(*) FROM fnd_line_statement WHERE cve = '` + cveQuill + `'`); n != 1 {
		t.Errorf("%d readings stored under a feed that carries the item, want 1", n)
	}
}

// A reading stored before readings kept their item stands while the feed has an item of the same CVE and product, and goes with the last.
func TestCommunity_AKeylessReadingStandsWhileItsProductHasAnItem(t *testing.T) {
	t.Parallel()
	b, _ := communityFinding(t)
	item := quillFeedItem(t, mustShared(t))
	b.exec(`UPDATE fnd_line_research SET detail = json_remove(detail, '$.community.item', '$.community.feed')`)
	corrected := item
	corrected = coveringCorrection(item)
	b.svc.SetCommunityFeed(t.Context(), "2", []communityfeed.FeedClaim{corrected})
	if _, err := b.svc.ApplyCommunity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if withdrawnReadings(b) != 0 || quillFindings(t, b) != 1 {
		t.Fatalf("%d withdrawn readings, %d open findings: a keyless reading stands while its product has an item", withdrawnReadings(b), quillFindings(t, b))
	}
	b.svc.SetCommunityFeed(t.Context(), "3", []communityfeed.FeedClaim{otherItem(item)})
	if _, err := b.svc.ApplyCommunity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := b.count(`SELECT count(*) FROM fnd_line_research WHERE json_extract(detail, '$.community.item') IS NULL AND json_extract(detail, '$.community.withdrawn') IS NOT NULL`); n != 1 {
		t.Errorf("%d keyless readings withdrawn once the feed has no item of the product, want 1", n)
	}
}

// A reading of the shared feed never overwrites or drops a reading the box made itself, whatever the two state: so its withdrawal never
// takes the box's own reading, or a finding the box's AI opened, with it.
func TestCommunity_ASharedReadingNeverReplacesTheBoxsOwn(t *testing.T) {
	t.Parallel()
	for _, status := range []string{StatementFixed, StatementUnsure, StatementNotAffected} {
		own := LineStatement{CVE: cveQuill, Product: "quillfeather|mail", Line: "115", RecordHash: "r", PageHash: "p", Status: status, FixedIn: "115.12",
			QuoteFound: true, Research: &LineResearch{Detail: ResearchDetail{Mode: "balanced"}}}
		own.Key = own.identity()
		shared := own
		shared.Research = &LineResearch{Detail: ResearchDetail{Mode: ModeCommunity, Community: &CommunityResearch{Item: "i"}}}
		shared.Key = shared.identity()
		if shared.Key == own.Key {
			t.Fatalf("%s: a shared reading has the key of the box's own", status)
		}
		if drop := lineStore([]LineStatement{own}, shared); len(drop) != 0 {
			t.Errorf("%s: storing the shared reading drops %v", status, drop)
		}
	}
}
