package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/knt048/vedette/cmd/vedette-feed/evidence"
	"github.com/knt048/vedette/core/communityfeed"
)

// submitQuestions writes one submission file of contributor on day with questions only.
func submitQuestions(t *testing.T, dir, day, contributor string, qs ...communityfeed.Question) {
	t.Helper()
	b, err := json.Marshal(qs)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("%s/%s-q%07x.json", day, contributor, len(qs)*7919+len(b))
	writeText(t, filepath.Join(dir, filepath.FromSlash(name)),
		`{"schema":"vedette.research.v1","contributor":"`+contributor+`","box_version":"0.1.12","items":[],"questions":`+string(b)+`}`)
}

func question(cve, cpe, line, cause, recordModified, askedAt string) communityfeed.Question {
	return communityfeed.Question{CVE: cve, Product: communityfeed.Product{CPE: cpe}, Line: line, LineRule: 1, Cause: cause,
		RecordModified: recordModified, AskedAt: askedAt}
}

// recordUpdated is a published CVE record updated at updated.
func recordUpdated(cve, updated string) string {
	return `{"cveMetadata":{"cveId":"` + cve + `","state":"PUBLISHED","assignerShortName":"mitre","dateUpdated":"` + updated + `"},` +
		`"containers":{"cna":{"providerMetadata":{"shortName":"mitre"},"descriptions":[{"lang":"en","value":"A flaw."}],"references":[]}}}`
}

// The questions boxes could not settle are grouped by CVE, product, line and line rule with their distinct boxes and causes; one the
// feed answers, or whose CVE record changed after the boxes read it, is dropped; the exploited ones come first, then the most asked.
func TestAggregate_OpenQuestions(t *testing.T) {
	t.Parallel()
	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	const (
		panos = "cpe:2.3:o:paloaltonetworks:pan-os"
		other = "cpe:2.3:a:example:widget"
		at    = "2026-11-20T10:15:00Z"
	)
	feed, err := encodeFeed(communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: "2026.11.28.1",
		Items: []communityfeed.FeedItem{feedItem(testItem(), 2)}})
	if err != nil {
		t.Fatal(err)
	}
	writeText(t, out, string(feed))
	answered := question("CVE-2014-6278", "cpe:2.3:a:gnu:bash", "5.3", communityfeed.CauseAIUnsure, at, "2026-11-27")
	answered.Product.Purl = "pkg:generic/bash"
	submitQuestions(t, dir, "2026/11/27", contribA,
		question("CVE-2024-3400", panos, "10.2", communityfeed.CauseVendorSilent, at, "2026-11-27"),
		question("CVE-2023-1111", other, "1.0", communityfeed.CauseAIUnsure, at, "2026-11-27"),
		question("CVE-2022-2222", other, "1.0", communityfeed.CauseAIUnsure, at, "2026-11-27"),
		question("CVE-2022-3333", other, "2.0", communityfeed.CausePendingNVD, at, "2026-11-26"),
		answered)
	submitQuestions(t, dir, "2026/11/28", contribB,
		question("CVE-2024-3400", panos, "10.2", communityfeed.CauseAIUnsure, "2026-11-21T00:00:00Z", "2026-11-28"),
		question("CVE-2023-1111", other, "1.0", communityfeed.CauseAIUnsure, at, "2026-11-28"))
	submitQuestions(t, dir, "2026/11/28", contribC, question("CVE-2023-1111", other, "1.0", communityfeed.CauseVendorSilent, at, "2026-11-28"))
	// a question about the box is never read
	writeText(t, filepath.Join(dir, "2026/11/28/bad.json"), `{"schema":"vedette.research.v1","contributor":"`+contribC+
		`","box_version":"0.1.12","items":[],"questions":[{"cve":"CVE-2023-1111","product":{"cpe":"`+other+
		`"},"line":"1.0","line_rule":1,"cause":"ai_budget","record_modified":"`+at+`","asked_at":"2026-11-28"}]}`)

	web := &fakeWeb{pages: map[string]string{
		evidence.RecordURL("CVE-2022-2222"): recordUpdated("CVE-2022-2222", "2026-11-25T08:00:00.000Z"),
		evidence.RecordURL("CVE-2022-3333"): recordUpdated("CVE-2022-3333", "2026-11-20T10:15:00.900Z"), // the same second
		evidence.RecordURL("CVE-2024-3400"): recordUpdated("CVE-2024-3400", "2026-11-21T00:00:00"),
	}}
	a := newTestAggregator(web)
	a.kev = func(context.Context) (map[string]bool, string, error) {
		return map[string]bool{"CVE-2024-3400": true}, "2026.11.30", nil
	}
	r := aggregateOnce(t, a, dir, out)
	q := r.rep.questions
	if q.asked != 8 || q.answered != 1 || q.changed != 1 || rejectedQuestions(r.rep.subs.rejected) != 1 {
		t.Errorf("asked %d, answered %d, changed %d, rejected %d", q.asked, q.answered, q.changed, rejectedQuestions(r.rep.subs.rejected))
	}
	var got []string
	for _, o := range q.file.Questions {
		got = append(got, fmt.Sprintf("%s %s %d %v", o.CVE, o.Line, o.Contributors, o.Exploited))
	}
	want := []string{"CVE-2024-3400 10.2 2 true", "CVE-2023-1111 1.0 3 false", "CVE-2022-3333 2.0 1 false"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("questions = %v, want %v", got, want)
	}
	first := q.file.Questions[0]
	if !maps.Equal(first.Causes, map[string]int{"vendor_silent": 1, "ai_unsure": 1}) || first.RecordModified != "2026-11-21T00:00:00Z" ||
		first.LastAsked != "2026-11-28" || q.file.KEVVersion != "2026.11.30" {
		t.Errorf("first = %+v, kev %q", first, q.file.KEVVersion)
	}

	// the file is the same on a second run, and the command writes it
	again, err := encodeQuestions(aggregateOnce(t, a, dir, out).rep.questions.file)
	if err != nil {
		t.Fatal(err)
	}
	qpath, summary := filepath.Join(t.TempDir(), "questions.json"), filepath.Join(t.TempDir(), "summary.md")
	var stdout, stderr bytes.Buffer
	args := []string{"aggregate", "--submissions", dir, "--out", out, "--questions", qpath, "--summary", summary}
	if err := run(context.Background(), args, &stdout, &stderr, a); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Clean(qpath))
	if err != nil || !bytes.Equal(data, again) || !strings.Contains(stdout.String(), "3 open questions") {
		t.Fatalf("questions file %s (want %s), stdout %q, %v", data, again, stdout.String(), err)
	}
}

// Without the KEV catalog nothing is marked exploited, and the summary says why.
func TestAggregate_OpenQuestionsWithoutKEV(t *testing.T) {
	t.Parallel()
	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	submitQuestions(t, dir, "2026/11/28", contribA, question("CVE-2024-3400", "cpe:2.3:o:paloaltonetworks:pan-os", "10.2",
		communityfeed.CauseVendorSilent, "2026-11-20T10:15:00Z", "2026-11-28"))
	a := newTestAggregator(&fakeWeb{})
	a.kev = func(context.Context) (map[string]bool, string, error) {
		return nil, "", fmt.Errorf("the KEV catalog answered 503")
	}
	r := aggregateOnce(t, a, dir, out)
	if len(r.rep.questions.file.Questions) != 1 || r.rep.questions.file.Questions[0].Exploited || r.rep.questions.file.KEVVersion != "" {
		t.Fatalf("questions = %+v", r.rep.questions.file)
	}
	if s := summaryMarkdown(r.rep); !strings.Contains(s, "not marked exploited: the KEV catalog answered 503") {
		t.Errorf("summary does not say KEV failed:\n%s", s)
	}
}

func TestParseKEV(t *testing.T) {
	t.Parallel()
	got, version, err := parseKEV([]byte(`{"catalogVersion":"2026.11.30","vulnerabilities":[{"cveID":"CVE-2024-3400"},{"cveID":"not a cve"}]}`))
	if err != nil || version != "2026.11.30" || !maps.Equal(got, map[string]bool{"CVE-2024-3400": true}) {
		t.Errorf("parseKEV = %v, %q, %v", got, version, err)
	}
	if _, _, err := parseKEV([]byte(`{"vulnerabilities":[]}`)); err == nil {
		t.Error("an empty catalog read")
	}
}

// The maintainer's own files: an item whose quote a person read on a page no program reads is accepted from there without a fetch,
// and refused from a box's submission; an item there with a checked quote is accepted as the maintainer's without a second box.
func TestAggregate_MaintainerItems(t *testing.T) {
	t.Parallel()
	subs, own, out := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	byEye := lineAffected()
	byEye.CVE, byEye.URL, byEye.QuoteCheck = "CVE-2014-7169", "https://portal.vendor.example.com/advisory/42", communityfeed.QuotePerson
	submit(t, subs, "2026/11/28", contribA, byEye)
	submit(t, own, "2026/11/29", contribC, byEye, testItem()) // a not affected reading, one sender
	web := pageWeb()
	a := newTestAggregator(web)
	a.maintainer = own
	r := aggregateOnce(t, a, subs, out)
	if len(r.rep.subs.rejected) != 1 || r.rep.subs.rejected[0].reason != "quote_check" || r.rep.subs.rejected[0].file == "" ||
		strings.HasPrefix(r.rep.subs.rejected[0].file, "maintainer/") {
		t.Errorf("rejected = %+v, want the box's person item", r.rep.subs.rejected)
	}
	if len(r.feed.Items) != 2 {
		t.Fatalf("feed = %+v, held %+v", r.feed.Items, r.rep.held)
	}
	why := map[string]string{}
	for _, e := range r.rep.added {
		why[e.item.CVE] = e.why
	}
	if why["CVE-2014-7169"] != "the feed's maintainer, quote read on the page by eye" ||
		why["CVE-2014-6278"] != "the feed's maintainer, quote checked on the page" {
		t.Errorf("accepted by = %v", why)
	}
	if web.hits[byEye.URL] != 0 {
		t.Errorf("the page read by eye was fetched %d times", web.hits[byEye.URL])
	}

	// no maintainer directory yet: nothing of it is read, nothing fails
	a.maintainer = filepath.Join(own, "missing")
	if _, _, err := a.aggregate(context.Background(), subs, filepath.Join(t.TempDir(), "research.json")); err != nil {
		t.Fatal(err)
	}
}
