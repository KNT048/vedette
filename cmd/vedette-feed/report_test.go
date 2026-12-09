package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/knt048/vedette/cmd/vedette-feed/evidence"
	"github.com/knt048/vedette/core/communityfeed"
)

// The report says what kind of page each new claim's evidence is on: the vendor's site, the CVE record of a third party's CNA, a page
// the record references, a page and quote the reviewed feed already holds for another fact, or any other page; with the text around
// the quote as the run read it and the start of the record's text.
func TestReport_PageClasses(t *testing.T) {
	t.Parallel()
	gnuRecord := `{"cveMetadata":{"cveId":"CVE-2014-6278","state":"PUBLISHED","assignerShortName":"gnu"},
		"containers":{"cna":{"providerMetadata":{"shortName":"gnu"},"descriptions":[{"lang":"en","value":"GNU Bash through 4.3 bash43-026 has a flaw."}],
		"references":[{"url":"https://github.com/bminor/bash/commit/1"}]}}}`
	mitreRecord := `{"cveMetadata":{"cveId":"CVE-2014-6278","state":"PUBLISHED","assignerShortName":"mitre"},
		"containers":{"cna":{"providerMetadata":{"shortName":"mitre"},"descriptions":[{"lang":"en","value":"GNU Bash before 4.3p30 has a flaw."}],
		"references":[{"url":"https://github.com/bminor/bash/commit/1"}]}}}`
	cases := []struct {
		name, url, quote, record, page string
	}{
		{"the vendor's site", "https://ftp.gnu.org/gnu/bash/bash-4.3-patches/bash43-030", "", gnuRecord, pageVendor},
		{"a third party CNA's record", communityfeed.RecordURL("CVE-2014-6278"), "GNU Bash before 4.3p30 has a flaw.", mitreRecord, pageRecord},
		{"the referenced project", "https://github.com/bminor/bash/blob/master/CHANGES", "", mitreRecord, pageProject},
		{"a page the record does not reference", "https://blog.other.example/bash", "", mitreRecord, pageOther},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
			it := affectedItem()
			it.URL = c.url
			if c.quote != "" {
				it.Quote = c.quote
			}
			submit(t, dir, "2026/11/28", contribA, it)
			web := &fakeWeb{pages: map[string]string{evidence.RecordURL(it.CVE): c.record}}
			if it.URL != communityfeed.RecordURL(it.CVE) {
				web.pages[c.url] = "Header text\n\nCVE-2014-6278:   " + it.Quote + "\nFooter text"
			}
			r := aggregateOnce(t, newTestAggregator(web), dir, out)
			rep := decodeReport(t, r.rep)
			if len(rep.Added) != 1 || rep.Added[0].Page != c.page {
				t.Fatalf("added %+v, want one on a %q page", rep.Added, c.page)
			}
			a := rep.Added[0]
			if !strings.Contains(a.Context, it.Quote) || !strings.Contains(a.RecordText, "has a flaw") {
				t.Errorf("context %q, record text %q", a.Context, a.RecordText)
			}
			if c.page != pageRecord && (a.NamesCVE != "yes" || !strings.Contains(a.Context, "CVE-2014-6278: "+it.Quote)) {
				t.Errorf("names the CVE %q, context %q", a.NamesCVE, a.Context)
			}
		})
	}
}

// A new fact quoted with the page and quote of a reviewed claim is not read again: the report marks it known.
func TestReport_KnownPageAndQuote(t *testing.T) {
	t.Parallel()
	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	submit(t, dir, "2026/11/28", contribA, affectedItem())
	aggregateOnce(t, newTestAggregator(pageWeb()), dir, out)
	again := affectedItem()
	again.CVE = "CVE-2014-7169"
	submit(t, dir, "2026/11/28", contribB, again)
	r := aggregateOnce(t, newTestAggregator(pageWeb()), dir, out)
	rep := decodeReport(t, r.rep)
	if len(rep.Added) != 1 || rep.Added[0].Claim.CVE != again.CVE || rep.Added[0].Page != pageKnown || rep.Added[0].Context != "" {
		t.Fatalf("added %+v", rep.Added)
	}
}

// A second box on the same page changes the published claim's contributors; a withdrawal removes a reviewed claim; both are in the
// report with the versions.
func TestReport_UpdatedAndWithdrawn(t *testing.T) {
	t.Parallel()
	dir, own, out := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	gone := affectedItem()
	gone.CVE = "CVE-2014-7169"
	submit(t, dir, "2026/11/28", contribA, affectedItem(), gone)
	first := aggregateOnce(t, newTestAggregator(pageWeb()), dir, out)
	submit(t, dir, "2026/11/28", contribB, affectedItem())
	writeText(t, filepath.Join(own, "withdrawals.json"), withdrawalFileJSON(withdrawalJSON(t, gone, "Corrected.", "2026-11-28")))
	a := newTestAggregator(pageWeb())
	a.maintainer = own
	r := aggregateOnce(t, a, dir, out)
	rep := decodeReport(t, r.rep)
	if rep.OldVersion != first.feed.Version || rep.NewVersion != r.feed.Version || rep.OldVersion == rep.NewVersion {
		t.Errorf("versions %q to %q", rep.OldVersion, rep.NewVersion)
	}
	if len(rep.Added) != 0 || len(rep.Updated) != 1 || rep.Updated[0].Old.Contributors != 1 || rep.Updated[0].New.Contributors != 2 ||
		!strings.Contains(rep.Updated[0].What, "contributors 1 to 2") || rep.Updated[0].Page != pageKnown {
		t.Errorf("updated %+v", rep.Updated)
	}
	if len(rep.Withdrawn) != 1 || rep.Withdrawn[0].Claim.CVE != gone.CVE || rep.Withdrawn[0].File != "maintainer/withdrawals.json" {
		t.Errorf("withdrawn %+v", rep.Withdrawn)
	}
}

func TestContextAround(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a ", 3000)
	cases := []struct {
		name, text, quote string
		check             func(string) bool
	}{
		{"found: whitespace and case folded", long + "The Fix\n\tis in  4.3 " + long, "the fix is in 4.3",
			func(s string) bool {
				return strings.Contains(s, "The Fix is in 4.3") && len(s) <= 2*contextBytes+len("The Fix is in 4.3")
			}},
		{"not found: the start", "x" + long, "missing", func(s string) bool { return len(s) == leadBytes && strings.HasPrefix(s, "xa a") }},
		{"cut at a character boundary", strings.Repeat("é", 3000) + "Q" + strings.Repeat("é", 3000), "q",
			func(s string) bool {
				return strings.Contains(s, "Q") && !strings.ContainsRune(s, '�') && len(s) <= 2*contextBytes+1
			}},
		{"short text whole", "CVE-2026-1: fixed in 1.2", "fixed in 1.2", func(s string) bool { return s == "CVE-2026-1: fixed in 1.2" }},
	}
	for _, c := range cases {
		if got := contextAround(c.text, c.quote); !c.check(got) {
			t.Errorf("%s: %q", c.name, prefix(got, 120))
		}
	}
}

func TestRun_WritesTheReport(t *testing.T) {
	t.Parallel()
	dir, outDir := t.TempDir(), t.TempDir()
	out, summary, reportPath := filepath.Join(outDir, "research.json"), filepath.Join(outDir, "summary.md"), filepath.Join(outDir, "report.json")
	submit(t, dir, "2026/11/28", contribA, affectedItem())
	var stdout, stderr bytes.Buffer
	args := []string{"aggregate", "--submissions", dir, "--out", out, "--summary", summary, "--report", reportPath}
	if err := run(context.Background(), args, &stdout, &stderr, newTestAggregator(pageWeb())); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Clean(reportPath))
	if err != nil {
		t.Fatal(err)
	}
	var rep reportFile
	if err := json.Unmarshal(data, &rep); err != nil || rep.Schema != ReportSchema || len(rep.Added) != 1 || rep.Updated == nil || rep.Withdrawn == nil {
		t.Fatalf("report %s: %v", data, err)
	}
}

func decodeReport(t *testing.T, r *report) reportFile {
	t.Helper()
	data, err := reportJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	var out reportFile
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
