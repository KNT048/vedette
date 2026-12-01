package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/communityfeed"
)

// The withdrawal vectors: every withdrawal gets the aggregator's verdict and reason.
func TestDecodeWithdrawal_Vectors(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join("testdata", "withdrawal-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name       string          `json:"name"`
			Expect     string          `json:"expect"`
			Reason     string          `json:"reason"`
			Withdrawal json.RawMessage `json:"withdrawal"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 20 {
		t.Fatalf("only %d vectors", len(file.Vectors))
	}
	for _, v := range file.Vectors {
		_, err := decodeWithdrawal(v.Withdrawal)
		checkVerdict(t, v.Name, v.Expect, v.Reason, err)
	}
}

// withdrawalJSON is one withdrawal of it.
func withdrawalJSON(t *testing.T, it communityfeed.Item, reason, at string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"item": communityfeed.FeedItem{Item: it, Contributors: 2}, "reason": reason, "withdrawn_at": at})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func withdrawalFileJSON(entries ...string) string {
	return `{"schema":"` + WithdrawalSchema + `","withdrawals":[` + strings.Join(entries, ",") + `]}`
}

// A withdrawal file is read from the maintainer's directory only, strictly: a box's submission cannot withdraw anything.
func TestReadSubmissions_WithdrawalsOnlyFromTheMaintainer(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good := withdrawalJSON(t, affectedItem(), "corrected", "2026-11-27")
	writeText(t, filepath.Join(dir, "2026/11/28/c-aaaaaaaaaaaaaaaaaaaaaa-00000001.json"), withdrawalFileJSON(good))
	writeText(t, filepath.Join(dir, "a-extra-field.json"), strings.Replace(withdrawalFileJSON(good), `"withdrawals":`, `"x":1,"withdrawals":`, 1))
	writeText(t, filepath.Join(dir, "b-none.json"), withdrawalFileJSON())
	writeText(t, filepath.Join(dir, "c-one-bad.json"), withdrawalFileJSON(good, withdrawalJSON(t, affectedItem(), "", "2026-11-27")))

	box, err := readSubmissions(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(box.withdrawals) != 0 {
		t.Fatalf("a box's files withdrew %d items", len(box.withdrawals))
	}
	reasons := map[string]string{}
	for _, r := range box.rejected {
		reasons[r.file] = r.reason
	}
	if reasons["2026/11/28/c-aaaaaaaaaaaaaaaaaaaaaa-00000001.json"] != "a withdrawal is read only from the maintainer's own files" {
		t.Errorf("box rejections %v", reasons)
	}

	own, err := readSubmissions(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(own.withdrawals) != 2 || own.badFiles != 2 {
		t.Fatalf("withdrawals %d, bad files %d, rejected %+v", len(own.withdrawals), own.badFiles, own.rejected)
	}
	want := map[string]string{"a-extra-field.json": `unknown field "x"`, "b-none.json": "withdrawals: none", "c-one-bad.json": "reason"}
	for _, r := range own.rejected {
		if want[r.file] != r.reason || (r.file == "c-one-bad.json") != (r.index == 1 && r.withdrawal) {
			t.Errorf("rejected %+v", r)
		}
	}
}

// The maintainer withdraws a published fact and publishes its correction: the item leaves the feed (whatever its evidence), boxes
// that send it again are held back, the correction's opposite verdict on the same line is no conflict, a withdrawal that matches
// nothing is reported, and the maintainer's own item researched on a later day publishes the fact again.
func TestAggregate_Withdrawal(t *testing.T) {
	t.Parallel()
	subs, own, out := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	wrong := affectedItem() // affected 4.3 by its ranges
	kept := communityfeed.FeedItem{Item: affectedItem(), Contributors: 5}
	kept.CVE = "CVE-2014-7186"
	f := communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: "2026.11.20.1", Published: "2026-11-20T00:00:00Z",
		Items: []communityfeed.FeedItem{kept, {Item: wrong, Contributors: 2}}}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	writeText(t, out, string(raw))
	submit(t, subs, "2026/11/28", contribA, wrong)
	submit(t, subs, "2026/11/28", contribB, wrong)

	byFact := wrong // the same fact on other evidence: matched all the same
	byFact.URL, byFact.Quote, byFact.ResearchedAt = "https://vendor.example.com/a", "Another quote.", "2026-11-01"
	other := lineAffected()
	other.CVE = "CVE-2021-44228"
	writeText(t, filepath.Join(own, "withdrawals.json"), withdrawalFileJSON(
		withdrawalJSON(t, byFact, "The advisory was corrected.", "2026-11-27"),
		withdrawalJSON(t, other, "Never published.", "2026-11-27"),
		withdrawalJSON(t, other, "Dated ahead.", "2026-12-01")))
	correction := testItem() // not affected on the same line
	correction.Line = wrong.Line
	submit(t, own, "2026/11/28", contribC, correction)

	a := newTestAggregator(pageWeb())
	a.maintainer = own
	r := aggregateOnce(t, a, subs, out)
	if len(r.rep.withdrawn) != 1 || r.rep.withdrawn[0].item.CVE != wrong.CVE || r.rep.withdrawn[0].item.Contributors != 2 {
		t.Fatalf("withdrawn %+v", r.rep.withdrawn)
	}
	if len(r.feed.Items) != 2 || groupKey(r.feed.Items[0].Item) == groupKey(wrong) || groupKey(r.feed.Items[1].Item) == groupKey(wrong) {
		t.Fatalf("feed %+v", r.feed.Items)
	}
	if len(r.rep.conflicts) != 0 || len(r.rep.added) != 1 || r.rep.added[0].item.Verdict != communityfeed.VerdictNotAffected || len(r.rep.held) != 0 {
		t.Fatalf("conflicts %+v, added %+v, held %+v", r.rep.conflicts, r.rep.added, r.rep.held)
	}
	if r.feed.Version != "2026.11.29.1" {
		t.Errorf("version %s", r.feed.Version)
	}
	results := func(rep *report) []string {
		var s []string
		for _, w := range rep.withdrawals {
			s = append(s, w.result())
		}
		return s
	}
	if got := results(r.rep); len(got) != 2 || got[0] != "removed from the feed; held back from 2 boxes that sent it again" ||
		got[1] != "in force, matched nothing this run" {
		t.Errorf("results %q", got)
	}
	if n := len(r.rep.subs.rejected); n != 1 || r.rep.subs.rejected[0].reason != "withdrawn_at: after the next UTC day" ||
		r.rep.subs.rejected[0].file != "maintainer/withdrawals.json" || r.rep.subs.rejected[0].index != 2 {
		t.Errorf("rejected %+v", r.rep.subs.rejected)
	}
	sum := summaryMarkdown(r.rep)
	for _, want := range []string{"1 new, 0 changed and 1 removed items, 2 in all", "| Removed items (withdrawn by the feed's maintainer) | 1 |",
		"The advisory was corrected.", "| maintainer/withdrawals.json | withdrawal 2 | withdrawn&#95;at&#58; after the next UTC day |"} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q:\n%s", want, sum)
		}
	}

	// the next run: the boxes still send it, the feed does not change; the maintainer's own copy researched on the withdrawal's day
	// is withdrawn too
	sameDay := wrong
	sameDay.ResearchedAt, sameDay.PageFetched = "2026-11-27", "2026-11-27"
	submit(t, own, "2026/11/29", contribC, sameDay)
	r = aggregateOnce(t, a, subs, out)
	if r.raw != nil || len(r.rep.withdrawn) != 0 || len(r.rep.added) != 0 {
		t.Fatalf("feed changed: withdrawn %+v, added %+v", r.rep.withdrawn, r.rep.added)
	}
	if got := results(r.rep); got[0] != "held back from 2 boxes that sent it again" {
		t.Errorf("results %q", got)
	}

	// the maintainer's own item researched on a later day than its withdrawal publishes the fact again
	again := other
	again.ResearchedAt = "2026-11-28"
	submit(t, own, "2026/11/29", contribC, again)
	r = aggregateOnce(t, a, subs, out)
	if len(r.rep.added) != 1 || groupKey(r.rep.added[0].item.Item) != groupKey(other) || r.rep.added[0].why != "the feed's maintainer, quote checked on the page" {
		t.Fatalf("added %+v", r.rep.added)
	}
	if got := results(r.rep); got[1] != "not in force: the maintainer's item researched on 2026-11-28 publishes the fact again" {
		t.Errorf("results %q", got)
	}
}

// A withdrawal file through a symbolic link under maintainer/ is not read; a withdrawal under the relay's submissions with its keys
// in another letter case is refused like any other there.
func TestReadSubmissions_WithdrawalLinksAndLetterCase(t *testing.T) {
	t.Parallel()
	own, outside, box := t.TempDir(), t.TempDir(), t.TempDir()
	body := withdrawalFileJSON(withdrawalJSON(t, affectedItem(), "corrected", "2026-11-27"))
	writeText(t, filepath.Join(outside, "w.json"), body)
	if err := os.Symlink(filepath.Join(outside, "w.json"), filepath.Join(own, "linked.json")); err != nil {
		t.Fatal(err)
	}
	got, err := readSubmissions(own, true)
	if err != nil || got.files != 0 || len(got.withdrawals) != 0 {
		t.Fatalf("a linked file was read: %d files, %d withdrawals, %v", got.files, len(got.withdrawals), err)
	}
	writeText(t, filepath.Join(box, "upper.json"), strings.Replace(body, `"schema":`, `"Schema":`, 1))
	got, err = readSubmissions(box, false)
	if err != nil || len(got.withdrawals) != 0 || got.badFiles != 1 {
		t.Fatalf("withdrawals %d, bad files %d, %v", len(got.withdrawals), got.badFiles, err)
	}
}

// Two withdrawals of one fact: the later applies and the earlier says so. Withdrawn facts of either kind (affected by its ranges,
// not affected on a line) leave the feed; boxes that send one again with a newer CVE record and more contributors neither update nor
// add it. Deleting the withdrawal lets the boxes' agreement add the fact back; a fact no box sends stays out.
func TestAggregate_WithdrawalLifecycle(t *testing.T) {
	t.Parallel()
	subs, own, out := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	wrong, notAffected := affectedItem(), testItem()
	f := communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: "2026.11.20.1", Published: "2026-11-20T00:00:00Z",
		Items: []communityfeed.FeedItem{{Item: wrong, Contributors: 2}, {Item: notAffected, Contributors: 2}}}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	writeText(t, out, string(raw))
	newer := wrong
	newer.RecordModified = "2026-11-25T00:00:00Z"
	submit(t, subs, "2026/11/28", contribA, wrong)
	submit(t, subs, "2026/11/28", contribB, wrong)
	submit(t, subs, "2026/11/28", contribC, newer)
	wfile := filepath.Join(own, "withdrawals.json")
	writeText(t, wfile, withdrawalFileJSON(
		withdrawalJSON(t, wrong, "First reading.", "2026-11-20"),
		withdrawalJSON(t, wrong, "Second reading.", "2026-11-26"),
		withdrawalJSON(t, notAffected, "The tracker was wrong.", "2026-11-26")))
	a := newTestAggregator(pageWeb())
	a.maintainer = own
	r := aggregateOnce(t, a, subs, out)
	if len(r.feed.Items) != 0 || len(r.rep.withdrawn) != 2 || len(r.rep.added) != 0 || len(r.rep.updated) != 0 || len(r.rep.held) != 0 {
		t.Fatalf("feed %+v, withdrawn %d, added %+v, updated %+v, held %+v", r.feed.Items, len(r.rep.withdrawn), r.rep.added, r.rep.updated, r.rep.held)
	}
	var got []string
	for _, w := range r.rep.withdrawals {
		got = append(got, w.result())
	}
	want := []string{"a later withdrawal of the same fact applies", "removed from the feed; held back from 3 boxes that sent it again", "removed from the feed"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("results %q", got)
	}
	if r.rep.withdrawn[0].w.reason != "Second reading." && r.rep.withdrawn[1].w.reason != "Second reading." {
		t.Errorf("the earlier withdrawal applied: %+v", r.rep.withdrawn)
	}

	if err := os.Remove(wfile); err != nil {
		t.Fatal(err)
	}
	r = aggregateOnce(t, a, subs, out)
	if len(r.feed.Items) != 1 || groupKey(r.feed.Items[0].Item) != groupKey(wrong) || r.feed.Items[0].Contributors != 3 ||
		r.feed.Items[0].RecordModified != newer.RecordModified {
		t.Fatalf("feed %+v", r.feed.Items)
	}
}

// The maintainer's own item that publishes a withdrawn fact again is counted from the item as read: a run that cannot read its
// evidence (here the CVE record) leaves the published item in the feed instead of withdrawing it until the next run.
func TestAggregate_RepublishedSurvivesAnUnreadableRecord(t *testing.T) {
	t.Parallel()
	subs, own, out := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	pub := lineAffected()
	pub.CVE = "CVE-2021-44228"
	f := communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: "2026.11.28.1", Published: "2026-11-28T00:00:00Z",
		Items: []communityfeed.FeedItem{{Item: pub, Contributors: 1}}}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	writeText(t, out, string(raw))
	writeText(t, filepath.Join(own, "withdrawals.json"), withdrawalFileJSON(withdrawalJSON(t, pub, "Corrected.", "2026-11-27")))
	again := pub // the same fact, quoted from the CVE record, which this run cannot read
	again.URL, again.Quote, again.ResearchedAt = communityfeed.RecordURL(pub.CVE), "A flaw.", "2026-11-28"
	submit(t, own, "2026/11/28", contribC, again)
	a := newTestAggregator(&fakeWeb{})
	a.maintainer = own
	r := aggregateOnce(t, a, subs, out)
	if len(r.rep.notFound) != 1 {
		t.Fatalf("the record was read: not found %+v", r.rep.notFound)
	}
	if r.raw != nil || len(r.rep.withdrawn) != 0 || len(r.feed.Items) != 1 {
		t.Fatalf("the published item left the feed: withdrawn %+v", r.rep.withdrawn)
	}
	if got := r.rep.withdrawals[0].result(); got != "not in force: the maintainer's item researched on 2026-11-28 publishes the fact again" {
		t.Errorf("result %q", got)
	}
}
