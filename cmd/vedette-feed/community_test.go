package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/knt048/vedette/cmd/vedette-feed/evidence"
	"github.com/knt048/vedette/core/communityfeed"
)

type communityVector struct {
	Name   string          `json:"name"`
	Path   string          `json:"path"`
	Expect string          `json:"expect"`
	Reason string          `json:"reason"`
	Index  int             `json:"index"`
	File   json.RawMessage `json:"file"`
}

func communityVectors(t *testing.T) []communityVector {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "community-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []communityVector `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 20 {
		t.Fatalf("only %d vectors", len(file.Vectors))
	}
	return file.Vectors
}

// The community vectors: each file, at its path under community/, gets the aggregator's verdict and reason.
func TestReadCommunity_Vectors(t *testing.T) {
	t.Parallel()
	for _, v := range communityVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeText(t, filepath.Join(dir, filepath.FromSlash(v.Path)), string(v.File))
			got, err := readCommunity(dir, testNow)
			if err != nil {
				t.Fatal(err)
			}
			if got.files != 1 {
				t.Fatalf("files = %d, want 1", got.files)
			}
			var items struct {
				Items []json.RawMessage `json:"items"`
			}
			_ = json.Unmarshal(v.File, &items)
			switch v.Expect {
			case "accept":
				if len(got.rejected) != 0 || len(got.items) != len(items.Items) {
					t.Fatalf("rejected %+v, items %d of %d", got.rejected, len(got.items), len(items.Items))
				}
				for _, it := range got.items {
					if !it.community || it.maintainer || it.contributor != communityContributor || it.month != "2026-11" ||
						it.file != communityPrefix+v.Path {
						t.Errorf("item read as %+v", it)
					}
				}
			case "reject":
				if len(got.rejected) != 1 || got.rejected[0].index != v.Index || got.rejected[0].reason != v.Reason ||
					got.rejected[0].file != communityPrefix+v.Path {
					t.Fatalf("rejected = %+v, want index %d reason %q", got.rejected, v.Index, v.Reason)
				}
				if v.Index < 0 && (got.badFiles != 1 || len(got.items) != 0) {
					t.Errorf("a refused file gave %d items, %d bad files", len(got.items), got.badFiles)
				}
				if v.Index >= 0 && len(got.items) != len(items.Items)-1 {
					t.Errorf("items = %d, want the others of the file", len(got.items))
				}
			default:
				t.Fatalf("expect %q", v.Expect)
			}
		})
	}
}

// A community file is capped like a submission, and a missing community directory reads as none.
func TestReadCommunity_SizeCapAndNoDirectory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	vec := communityVectors(t)[0]
	writeText(t, filepath.Join(dir, "CVE-2024-3400", "big.json"), string(vec.File)+strings.Repeat(" ", maxSubmissionFile))
	writeText(t, filepath.Join(dir, "README.md"), "# Community answers")
	got, err := readCommunity(dir, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if got.files != 1 || len(got.rejected) != 1 || !strings.HasPrefix(got.rejected[0].reason, "larger than") {
		t.Errorf("files %d, rejected %+v", got.files, got.rejected)
	}
	a := newTestAggregator(&fakeWeb{})
	a.community = filepath.Join(dir, "missing")
	if _, _, err := a.aggregate(context.Background(), t.TempDir(), filepath.Join(t.TempDir(), "research.json")); err != nil {
		t.Fatal(err)
	}
}

// panosAnswer is a community answer for CVE-2024-3400: PAN-OS affected by ranges, quoted from page.
func panosAnswer(page string) communityfeed.Item {
	return communityfeed.Item{
		CVE: "CVE-2024-3400", Product: communityfeed.Product{CPE: "cpe:2.3:o:paloaltonetworks:pan-os"}, Verdict: communityfeed.VerdictAffected,
		Basis: communityfeed.BasisStated, URL: page, Quote: "This issue is fixed in PAN-OS 10.2.9 and all later PAN-OS versions.",
		QuoteCheck: communityfeed.QuoteLive, Model: "none", ResearchedAt: "2026-11-28", PageFetched: "2026-11-28",
		Ranges: []communityfeed.Range{{Introduced: "10.2", Fixed: "10.2.9"}}, AppliesTo: communityfeed.AppliesRanges,
		Reason: communityfeed.ReasonStatedRange, RecordModified: "2026-11-20T10:15:00Z", LineRule: communityfeed.LineRule,
		Scheme: communityfeed.SchemeDotted,
	}
}

func writeCommunity(t *testing.T, dir, name string, items ...communityfeed.Item) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"schema": CommunitySchema, "items": items})
	if err != nil {
		t.Fatal(err)
	}
	writeText(t, filepath.Join(dir, filepath.FromSlash(name)), string(b))
}

func resultsOf(rs []communityResult) map[string]string {
	out := map[string]string{}
	for _, r := range rs {
		out[r.file+"#"+itoa(r.index)] = r.result
	}
	return out
}

// Community answers are checked like a box's research: an answer quoted on the vendor's own page naming the CVE is accepted and
// closes every question of its product; one on a page the record references waits for a box (every community file together counts
// as one contributor) and is accepted once a box agrees; a quote not on its page and a quote a person read are not; the summary
// lists each.
func TestAggregate_CommunityAnswers(t *testing.T) {
	t.Parallel()
	subs, com, out := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	const (
		vendor  = "https://security.paloaltonetworks.com/CVE-2024-3400"
		missing = "https://security.paloaltonetworks.com/PAN-SA-2024-0005"
	)
	bashAnswer := testItem() // bash affected by ranges, on a page the records of pageWeb reference (not the vendor's)
	bashAnswer.Verdict, bashAnswer.Basis, bashAnswer.AppliesTo, bashAnswer.Reason, bashAnswer.Line = communityfeed.VerdictAffected, communityfeed.BasisStated,
		communityfeed.AppliesRanges, communityfeed.ReasonStatedRange, ""
	writeCommunity(t, com, "CVE-2024-3400/vendor.json", panosAnswer(vendor))
	writeCommunity(t, com, "CVE-2014-6278/a.json", bashAnswer)
	writeCommunity(t, com, "CVE-2014-6278/b.json", bashAnswer) // a second file: still the one community contributor
	notThere := panosAnswer(missing)
	person := panosAnswer(vendor)
	person.QuoteCheck = communityfeed.QuotePerson
	writeCommunity(t, com, "CVE-2024-3400/z.json", notThere, person)

	submitQuestions(t, subs, "2026/11/28", contribA,
		question("CVE-2024-3400", "cpe:2.3:o:paloaltonetworks:pan-os", "10.2", communityfeed.CauseVendorSilent, "2026-11-20T10:15:00Z", "2026-11-28"),
		question("CVE-2024-3400", "cpe:2.3:o:paloaltonetworks:pan-os", "11.1", communityfeed.CausePageUnreadable, "2026-11-20T10:15:00Z", "2026-11-28"),
		question("CVE-2024-3400", "cpe:2.3:a:paloaltonetworks:cloud_ngfw", "", communityfeed.CauseVendorSilent, "2026-11-20T10:15:00Z", "2026-11-28"))
	web := pageWeb()
	web.pages[vendor] = "CVE-2024-3400 PAN-OS: OS Command Injection\n" + panosAnswer(vendor).Quote
	web.pages[missing] = "CVE-2024-3400\nAnother text."
	web.pages[evidence.RecordURL("CVE-2024-3400")] = recordJSON("CVE-2024-3400", vendor)
	a := newTestAggregator(web)
	a.community = com
	r := aggregateOnce(t, a, subs, out)

	got := resultsOf(r.rep.community)
	want := map[string]string{
		"community/CVE-2024-3400/vendor.json#0": "accepted: a checked quote on ",
		"community/CVE-2014-6278/a.json#0":      "held: needs two boxes",
		"community/CVE-2014-6278/b.json#0":      "held: needs two boxes",
		"community/CVE-2024-3400/z.json#0":      "quote not found: not on the page",
		"community/CVE-2024-3400/z.json#1":      "refused: quote_check",
	}
	for k, v := range want {
		if !strings.HasPrefix(got[k], v) {
			t.Errorf("%s: %q, want %q…", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("results = %v", got)
	}
	if len(r.feed.Items) != 1 || r.feed.Items[0].CVE != "CVE-2024-3400" || r.feed.Items[0].Contributors != 1 {
		t.Fatalf("feed = %+v", r.feed.Items)
	}
	// the ranges answer settles every line of PAN-OS; the other product is still asked
	if qs := r.rep.questions.file.Questions; len(qs) != 1 || qs[0].Product.CPE != "cpe:2.3:a:paloaltonetworks:cloud_ngfw" || r.rep.questions.answered != 2 {
		t.Errorf("questions = %+v, answered %d", qs, r.rep.questions.answered)
	}
	s := summaryMarkdown(r.rep)
	if !strings.Contains(s, "## Community answers") || !strings.Contains(s, "| Community items accepted this run | 1 |") ||
		!strings.Contains(s, "community/CVE-2024-3400/z.json") {
		t.Errorf("summary:\n%s", s)
	}

	// a box that sends the same reading on the referenced page is the second contributor: the bash answer is accepted
	submit(t, subs, "2026/11/29", contribB, bashAnswer)
	r = aggregateOnce(t, a, subs, out)
	got = resultsOf(r.rep.community)
	if !strings.HasPrefix(got["community/CVE-2014-6278/a.json#0"], "accepted: 2 boxes agree") ||
		!strings.HasPrefix(got["community/CVE-2024-3400/vendor.json#0"], "already in the feed") {
		t.Errorf("results = %v", got)
	}
}

// check-community fails on a file that must change and passes on one that is accepted or waits by the rules; it never writes a feed.
func TestRun_CheckCommunity(t *testing.T) {
	t.Parallel()
	const vendor = "https://security.paloaltonetworks.com/CVE-2024-3400"
	web := pageWeb()
	web.pages[vendor] = "CVE-2024-3400\n" + panosAnswer(vendor).Quote
	web.pages[evidence.RecordURL("CVE-2024-3400")] = recordJSON("CVE-2024-3400", vendor)

	good := t.TempDir()
	writeCommunity(t, good, "CVE-2024-3400/vendor.json", panosAnswer(vendor))
	feed := filepath.Join(t.TempDir(), "research.json")
	summary := filepath.Join(t.TempDir(), "summary.md")
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"check-community", "--community", good, "--feed", feed, "--summary", summary}, &stdout, &stderr,
		newTestAggregator(web)); err != nil {
		t.Fatalf("%v: %s", err, stdout.String())
	}
	if !strings.Contains(stdout.String(), "community/CVE-2024-3400/vendor.json, item 0: accepted: ") {
		t.Errorf("stdout = %s", stdout.String())
	}
	if _, err := os.Stat(feed); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("check-community wrote the feed: %v", err)
	}
	if data, err := os.ReadFile(filepath.Clean(summary)); err != nil || !bytes.Contains(data, []byte("## Community answers")) {
		t.Errorf("summary %s, %v", data, err)
	}

	bad := t.TempDir()
	tmpl := panosAnswer(vendor)
	tmpl.URL = fillURL
	writeCommunity(t, bad, "CVE-2024-3400/template.json", tmpl)
	stdout.Reset()
	err := run(context.Background(), []string{"check-community", "--community", bad}, &stdout, &stderr, newTestAggregator(web))
	if !errors.Is(err, errCommunity) || !strings.Contains(stdout.String(), "item 0: refused: url") || !strings.Contains(stdout.String(), "1 need changes") {
		t.Errorf("err %v, stdout %s", err, stdout.String())
	}
	if err := run(context.Background(), []string{"check-community"}, &stdout, &stderr, newTestAggregator(web)); !errors.Is(err, errUsage) {
		t.Errorf("no directory: %v", err)
	}
}
