package main

import (
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/inventory"
)

// The CVE JSON 5 shapes a record may take (cve-schema docs/versions.md), each run through the real reader (feeds.ParseCVERecord, stored
// as the record pull stores it) and the real matcher (the match pass of a device per version): a version inside the stated range, below
// it, above it and on its bounds. Each row states what the standard says of each version: affected ("open": a finding), not affected
// ("na": the matcher decides it not affected with a proof the closing gate reads), or not stated ("undecided": the record says nothing
// of it, or only a third party says it is not affected; the pair is a question, or nothing opens without a proof, by the rules of
// what the match no longer opens). "notopen" is either of the last two, where the standard leaves the reading to the product's own
// rules (a range's end read as a fix of a partial list, pastRecordFix). Unless a row says otherwise, the CNA is the product's vendor
// ("acme" for Acme's Gateway) and NVD has no rows.

// cve5Probe is a version a device runs and what the record says of it; os is the system the device's own agent reports ("" for a line
// a person added, whose system is not known).
type cve5Probe struct{ version, want, os string }

// cve5Case is one record shape: the CNA's affected list and the ADP containers (JSON, comma-joined), NVD's rows, the exploited-list entry
// when the CVE is listed, the device's product and the versions probed.
type cve5Case struct {
	name, assigner  string
	cna, adp        string
	desc            string // the CNA's description, when the shape reads it
	raw             []byte // a whole record (a real one, from testdata) in place of cna and adp
	nvd             []cve5NVD
	kev             [2]string
	vendor, product string
	probes          []cve5Probe
}

type cve5NVD struct{ cpe, startIncl, endExcl string }

// runCVE5 stores c's record (and NVD rows, list entry) on a fresh stack, adds one device per probe and runs the match pass.
func runCVE5(t *testing.T, cve string, c cve5Case) {
	t.Helper()
	s := newStack(t)
	ctx := t.Context()
	raw := c.raw
	if raw == nil {
		adp := ""
		if c.adp != "" {
			adp = `,"adp":[` + c.adp + `]`
		}
		desc := ""
		if c.desc != "" {
			desc = `"descriptions":[{"lang":"en","value":"` + c.desc + `"}],`
		}
		raw = []byte(`{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"` + cve + `","state":"PUBLISHED","assignerShortName":"` +
			c.assigner + `"},"containers":{"cna":{` + desc + `"affected":[` + c.cna + `]}` + adp + `}}`)
	}
	rec, err := feeds.ParseCVERecord(raw, cve)
	if err != nil {
		t.Fatal(err)
	}
	err = s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if c.kev[0] != "" {
			if err := seedKEVRow(ctx, tx, cve, c.kev[0], c.kev[1], c.kev[1]+" flaw", time.Now().AddDate(0, 0, -3), false, false); err != nil {
				return err
			}
		}
		if err := seedNVD(ctx, tx, cve, time.Now().AddDate(0, -1, 0), 7.5); err != nil {
			return err
		}
		for _, n := range c.nvd {
			if err := seedRange(ctx, tx, cve, n.cpe, n.startIncl, "", "", n.endExcl); err != nil {
				return err
			}
		}
		return storeRecordRanges(ctx, tx, cve, rec.Assigner, rec.Ranges)
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, len(c.probes))
	for i, p := range c.probes {
		r, err := s.d.Inventory.AddDevice(ctx, "it@acme.example", inventory.AddInput{Vendor: c.vendor, Product: c.product, Version: p.version,
			Name: fmt.Sprintf("dev-%d", i), IP: fmt.Sprintf("192.0.2.%d", 10+i)})
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = r.ID
	}
	if _, err := s.d.Findings.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	feed, inv := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}, findingsInventory{s.d.Inventory}
	for i, p := range c.probes {
		got := ""
		switch {
		case p.os != "":
			got = matchOnSystem(t, feed, inv, ids[i], cve, c.kev[0] != "", p.os)
		case slices.Contains(openFindings(t, s, ids[i]), cve):
			got = "open"
		case s.count(`SELECT count(*) FROM fnd_question WHERE asset_id = ? AND cve = ?`, ids[i], cve) > 0:
			got = "question"
		default: // decided with a proof, or nothing opened without one: the match of the pair, as the closing gate reads it
			got = "silent"
			if provedNotAffected(t, feed, inv, ids[i], cve, c.kev[0] != "") {
				got = "na"
			}
		}
		ok := got == p.want || p.want == "undecided" && (got == "question" || got == "silent") || p.want == "notopen" && got != "open"
		if !ok {
			var asked string
			_ = s.d.DB.Reader().QueryRowContext(ctx, `SELECT kind || ' ' || ifnull(detail, '') FROM fnd_question WHERE asset_id = ? AND cve = ?`, ids[i], cve).Scan(&asked)
			t.Errorf("%s %s%s: %s, want %s (rows %s) %s", c.product, p.version, onSystem(p.os), got, p.want, rowsText(rec.Ranges), asked)
		}
	}
}

func onSystem(os string) string {
	if os == "" {
		return ""
	}
	return " on " + os
}

// matchOnSystem is what the match of device id gives cve when the device's own agent reports system os and the line (its first) is the
// agent's: "open" (a match), "na" (not affected with a proof) or "silent" (neither: nothing opens, or a question).
func matchOnSystem(t *testing.T, feed findingsFeeds, inv findingsInventory, id, cve string, listed bool, os string) string {
	t.Helper()
	ctx := t.Context()
	a, ok, err := inv.MatchInput(ctx, id)
	if err != nil || !ok || len(a.Software) == 0 {
		t.Fatalf("match input %s: %v %v", id, ok, err)
	}
	a.OS, a.AgentOS = os, os
	a.Software = slices.Clone(a.Software)
	a.Software[0].Source = "agent"
	var vulns []findings.Vuln
	if listed {
		vulns, err = feed.Vulns(ctx)
	} else {
		vulns, err = feed.MatchSet(ctx, findings.NewMatchScope([]findings.Asset{a}, nil))
	}
	if err != nil {
		t.Fatal(err)
	}
	vulns = slices.DeleteFunc(slices.Clone(vulns), func(v findings.Vuln) bool { return v.CVE != cve })
	res := findings.MatchAsset(a, vulns, map[string]bool{cve: true}, time.Now())
	has := func(ms []findings.Match) bool {
		return slices.ContainsFunc(ms, func(m findings.Match) bool { return m.CVE == cve })
	}
	switch {
	case has(res.New) || has(res.Existing):
		return "open"
	case has(res.NotAffected):
		return "na"
	}
	return "silent"
}

// provedNotAffected says the match of device id decides cve not affected with a proof (MatchResult.NotAffected, for a CVE the device has),
// read from the entries the match pass reads: the exploited list's (listed) or the catalogue's.
func provedNotAffected(t *testing.T, feed findingsFeeds, inv findingsInventory, id, cve string, listed bool) bool {
	t.Helper()
	ctx := t.Context()
	a, ok, err := inv.MatchInput(ctx, id)
	if err != nil || !ok {
		t.Fatalf("match input %s: %v %v", id, ok, err)
	}
	var vulns []findings.Vuln
	if listed {
		vulns, err = feed.Vulns(ctx)
	} else {
		vulns, err = feed.MatchSet(ctx, findings.NewMatchScope([]findings.Asset{a}, nil))
	}
	if err != nil {
		t.Fatal(err)
	}
	vulns = slices.DeleteFunc(slices.Clone(vulns), func(v findings.Vuln) bool { return v.CVE != cve })
	res := findings.MatchAsset(a, vulns, map[string]bool{cve: true}, time.Now())
	return slices.ContainsFunc(res.NotAffected, func(m findings.Match) bool { return m.CVE == cve })
}

// probes are versions and what the record says of each, on a line a person added (no system known).
func probes(pairs ...string) []cve5Probe { return probesOn("", pairs...) }

// probesOn are probes on a device whose own agent reports system os.
func probesOn(os string, pairs ...string) []cve5Probe {
	out := make([]cve5Probe, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, cve5Probe{pairs[i], pairs[i+1], os})
	}
	return out
}

func TestCVE5Matrix_ReaderAndMatcher(t *testing.T) {
	t.Parallel()
	const acme = `"vendor":"Acme","product":"Gateway"`
	cases := []cve5Case{
		// defaultStatus affected: every version not in an unaffected range is affected (complementEntry)
		{name: "default affected, unaffected below and from a version on", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"affected","versions":[{"version":"0","lessThan":"2.0","status":"unaffected","versionType":"semver"},{"version":"3.0","lessThanOrEqual":"*","status":"unaffected","versionType":"semver"}]}`,
			probes: probes("1.5", "na", "2.0", "open", "2.9", "open", "3.0", "na", "4.1", "na")},
		{name: "default affected, the flaw goes and comes back (two points where it came in)", assigner: "acme",
			cna: `{` + acme + `,"defaultStatus":"affected","versions":[{"version":"1.0","status":"affected"},{"version":"5.0","status":"affected"},` +
				`{"version":"0","lessThan":"1.0","status":"unaffected","versionType":"semver"},{"version":"3.0","lessThan":"5.0","status":"unaffected","versionType":"semver"},` +
				`{"version":"5.2","lessThanOrEqual":"*","status":"unaffected","versionType":"semver"}]}`,
			probes: probes("0.9", "na", "1.0", "open", "2.5", "open", "3.0", "na", "4.5", "na", "5.0", "open", "5.1", "open", "5.2", "na", "6.0", "na")},
		{name: "default affected, a line's wildcard ends the range at the line's end", assigner: "acme",
			cna: `{` + acme + `,"defaultStatus":"affected","versions":[{"version":"0","lessThan":"1.2","status":"unaffected","versionType":"semver"},` +
				`{"version":"1.2.4","lessThanOrEqual":"1.2.*","status":"unaffected","versionType":"semver"},{"version":"1.4","lessThanOrEqual":"*","status":"unaffected","versionType":"semver"}]}`,
			probes: probes("1.1.9", "na", "1.2.0", "open", "1.2.3", "open", "1.2.4", "na", "1.2.9", "na", "1.3.1", "open", "1.4", "na")},
		{name: "default affected, lessThan a line's wildcard and lessThan * (Jenkins, maven)", assigner: "acme",
			cna: `{` + acme + `,"defaultStatus":"affected","versions":[{"version":"2.568.3","lessThan":"2.568.*","status":"unaffected","versionType":"maven"},` +
				`{"version":"2.580","lessThan":"*","status":"unaffected","versionType":"maven"}]}`,
			probes: probes("2.500", "open", "2.568.2", "open", "2.568.3", "na", "2.568.9", "na", "2.570", "open", "2.580", "na", "2.600", "na")},
		{name: "default affected from a third-party CNA: its affected stretch opens, its unaffected decides nothing", assigner: "VulnCheck",
			cna:    `{` + acme + `,"defaultStatus":"affected","versions":[{"version":"0","lessThan":"2.0","status":"unaffected","versionType":"semver"},{"version":"3.0","lessThanOrEqual":"*","status":"unaffected","versionType":"semver"}]}`,
			probes: probes("1.5", "undecided", "2.5", "open", "3.5", "notopen")},
		// the standard's letter: 1.5 and 2.5 affected, 2.0 not; vendors write their fixed release so (AMD, Ivanti)
		{name: "default affected, an unaffected version alone: the vendor's fix", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"affected","versions":[{"version":"2.0","status":"unaffected"}]}`,
			probes: probes("1.5", "open", "2.0", "na", "2.5", "na")},
		// the standard: 1.5 not affected, 2.5 affected; the stretch after an included end starts after a version, which the rows of a
		// CNA's versions cannot write: not read, as before (5 entries in the corpus)
		{name: "default affected, an included end of one version: as before", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"affected","versions":[{"version":"0","lessThanOrEqual":"1.9","status":"unaffected"}]}`,
			probes: probes("1.5", "undecided", "2.5", "undecided")},
		{name: "default affected, every version unaffected", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"affected","versions":[{"version":"0","lessThanOrEqual":"*","status":"unaffected"}]}`,
			probes: probes("1.0", "na", "9.9", "na")},
		// only the releases the maker's product is fixed from, up to every later one: affected before them
		{name: "no defaultStatus, unaffected ranges only (Mozilla)", assigner: "acme",
			cna:    `{` + acme + `,"versions":[{"version":"1.5","lessThanOrEqual":"*","status":"unaffected","versionType":"semver"},{"version":"1.2.3","lessThanOrEqual":"1.2.*","status":"unaffected","versionType":"semver"}]}`,
			probes: probes("1.0", "open", "1.2.2", "open", "1.2.3", "na", "1.2.9", "na", "1.3.0", "open", "1.5", "na", "2.0", "na")},
		{name: "no defaultStatus, unaffected ranges only, NVD's range beside", assigner: "acme",
			cna:    `{` + acme + `,"versions":[{"version":"1.5","lessThanOrEqual":"*","status":"unaffected","versionType":"semver"}]}`,
			nvd:    []cve5NVD{{cpe: "cpe:2.3:a:acme:gateway:*:*:*:*:*:*:*:*", startIncl: "1.0", endExcl: "1.4"}},
			probes: probes("1.2", "open", "1.4.5", "open", "1.6", "na")}, // the maker's fix is 1.5
		{name: "no defaultStatus, unaffected ranges only, from a third party: not read", assigner: "VulnCheck",
			cna:    `{` + acme + `,"versions":[{"version":"1.5","lessThanOrEqual":"*","status":"unaffected","versionType":"semver"}]}`,
			probes: probes("1.6", "undecided")},
		{name: "unaffected ranges beside NVD's row of an edition the device does not state: that row may hold it, so the affected side wins", assigner: "acme",
			cna:    `{` + acme + `,"versions":[{"version":"0","lessThan":"3.0","status":"unaffected","versionType":"semver"}]}`,
			nvd:    []cve5NVD{{cpe: "cpe:2.3:a:acme:gateway:*:*:*:*:pro:*:*:*", startIncl: "1.0", endExcl: "2.0"}},
			probes: probes("1.5", "undecided", "2.5", "na")},
		{name: "unaffected ranges beside NVD's exact release, from the vendor", assigner: "acme",
			cna:    `{` + acme + `,"versions":[{"version":"2.0","lessThanOrEqual":"*","status":"unaffected","versionType":"semver"}]}`,
			nvd:    []cve5NVD{{cpe: "cpe:2.3:a:acme:gateway:1.0:*:*:*:*:*:*:*"}},
			probes: probes("2.5", "na")},
		{name: "unaffected ranges beside NVD's exact release, from a third party: not read", assigner: "VulnCheck",
			cna:    `{` + acme + `,"versions":[{"version":"2.0","lessThanOrEqual":"*","status":"unaffected","versionType":"semver"}]}`,
			nvd:    []cve5NVD{{cpe: "cpe:2.3:a:acme:gateway:1.0:*:*:*:*:*:*:*"}},
			probes: probes("2.5", "undecided")},
		// by the letter no version is affected at all; the makers who write this list the releases that hold the fix (CERT@VDE's
		// "2.1.1340 to 2.1.1387 unaffected") and mark the rest wrongly, so a release outside the ranges gets no "not affected" from it
		{name: "defaultStatus unaffected and only unaffected ranges", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"2.0","status":"unaffected"}]}`,
			probes: probes("1.0", "na", "3.0", "silent")},
		{name: "an affected range in one entry wins over another entry's unaffected range", assigner: "acme",
			cna: `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"1.4","lessThan":"1.6","status":"affected","versionType":"semver"}]},` +
				`{` + acme + `,"versions":[{"version":"0","lessThan":"2.0","status":"unaffected","versionType":"semver"}]}`,
			probes: probes("1.3", "na", "1.5", "open", "1.6", "na", "2.1", "undecided")},
		// the vendor's affected range in one entry that may hold the version (on Windows only, and the line's system is not known) keeps
		// the vendor's unaffected range in another entry from deciding it (statedUnaffected); on another system, or past every affected
		// range, the unaffected range decides
		{name: "an affected range that may hold the version keeps another entry's unaffected range from deciding", assigner: "acme",
			cna: `{` + acme + `,"platforms":["Windows"],"defaultStatus":"unaffected","versions":[{"version":"1.4","lessThan":"1.6","status":"affected","versionType":"semver"}]},` +
				`{` + acme + `,"versions":[{"version":"0","lessThan":"2.0","status":"unaffected","versionType":"semver"}]}`,
			probes: slices.Concat(probes("1.5", "undecided", "1.8", "na"), probesOn("Microsoft Windows 11 Pro", "1.5", "open"), probesOn("Ubuntu 24.04 LTS", "1.5", "na"))},
		// defaultStatus and status words
		{name: "defaultStatus unaffected, an included end", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"2.0","lessThanOrEqual":"2.5","status":"affected","versionType":"semver"}]}`,
			probes: probes("1.9", "na", "2.0", "open", "2.5", "open", "2.6", "na")},
		{name: "defaultStatus unknown beside an affected range", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"unknown","versions":[{"version":"2.0","lessThan":"2.5","status":"affected","versionType":"semver"}]}`,
			probes: probes("1.9", "undecided", "2.1", "open", "2.6", "notopen")},
		{name: "no defaultStatus beside an affected range", assigner: "acme",
			cna:    `{` + acme + `,"versions":[{"version":"2.0","lessThan":"2.5","status":"affected","versionType":"semver"}]}`,
			probes: probes("1.9", "undecided", "2.1", "open", "2.6", "notopen")},
		{name: "status unknown in the list", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"1.0","lessThan":"2.0","status":"affected"},{"version":"2.0","lessThan":"3.0","status":"unknown"}]}`,
			probes: probes("1.5", "open", "2.5", "undecided", "3.5", "notopen")},
		{name: "a version with both lessThan and lessThanOrEqual is not read", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"1.0","lessThan":"2.0","lessThanOrEqual":"2.0","status":"affected"}]}`,
			probes: probes("1.5", "undecided", "2.5", "undecided")},
		// a list of exact releases with the fix above them (BusyBox's records): a release the CNA lists is affected by the CNA's word, the
		// vendor's or a third party's (its tested build), when the fix on its train is stated; with no fix stated, or from an ADP, it stays
		// a question
		{name: "exact releases with the fix above them, from the vendor", assigner: "acme",
			cna:    `{` + acme + `,"versions":[{"version":"1.36.0","status":"affected"},{"version":"1.36.1","status":"affected"},{"version":"1.36.2","status":"unaffected"}]}`,
			probes: probes("1.35.0", "undecided", "1.36.0", "open", "1.36.1", "open", "1.36.2", "na")},
		{name: "exact releases with the fix above them, from a third party", assigner: "VulnCheck",
			cna:    `{` + acme + `,"versions":[{"version":"1.36.0","status":"affected"},{"version":"1.36.1","status":"affected"},{"version":"1.36.2","status":"unaffected"}]}`,
			probes: probes("1.35.0", "undecided", "1.36.0", "open", "1.36.1", "open", "1.36.2", "na")},
		{name: "exact releases with no fix stated, from a third party", assigner: "VulnCheck",
			cna:    `{` + acme + `,"versions":[{"version":"1.36.0","status":"affected"},{"version":"1.36.1","status":"affected"}]}`,
			probes: probes("1.36.0", "undecided", "1.36.1", "undecided")},
		{name: "an ADP's exact releases with the fix above them", assigner: "mitre",
			cna: `{"vendor":"n/a","product":"n/a","versions":[{"version":"n/a","status":"affected"}]}`,
			adp: `{"providerMetadata":{"shortName":"CISA-ADP"},"affected":[{"vendor":"acme","product":"gateway","cpes":["cpe:2.3:a:acme:gateway:*:*:*:*:*:*:*:*"],` +
				`"versions":[{"version":"1.36.0","status":"affected"},{"version":"1.36.2","status":"unaffected"}]}]}`,
			probes: probes("1.36.0", "undecided")},
		// a range that ends where it starts (Chrome, Tanium, Elastic)
		{name: "version equal to lessThan, alone: every version before it", assigner: "acme",
			cna:    `{` + acme + `,"versions":[{"version":"148.0.7778.216","lessThan":"148.0.7778.216","status":"affected","versionType":"custom"}]}`,
			probes: probes("147.0.1", "open", "148.0.7778.200", "open", "148.0.7778.216", "notopen", "158.0.8127.108", "notopen")},
		{name: "version equal to lessThan, one per train: each train before its own fix", assigner: "acme",
			cna: `{` + acme + `,"versions":[{"version":"5.29.251","lessThan":"5.29.251","status":"affected","versionType":"custom"},` +
				`{"version":"5.37.156","lessThan":"5.37.156","status":"affected","versionType":"custom"}]}`,
			probes: probes("5.29.200", "open", "5.29.251", "notopen", "5.33.0", "open", "5.37.100", "open", "5.37.156", "notopen")},
		// two items newest first may be two products' releases: trainEnds keeps them unread, in the order written
		{name: "version equal to lessThan, two trains newest first: not read", assigner: "acme",
			cna: `{` + acme + `,"versions":[{"version":"5.37.156","lessThan":"5.37.156","status":"affected","versionType":"custom"},` +
				`{"version":"5.29.251","lessThan":"5.29.251","status":"affected","versionType":"custom"}]}`,
			probes: probes("5.29.200", "undecided", "5.33.0", "undecided", "5.37.100", "undecided")},
		// Elastic's Kibana record (CVE-2025-68422): "9.2.0" lessThan "9.2.0" beside its ranges, which NVD reads as exactly 9.2.0. Passed
		// over, it leaves the list short of an affected statement: the list proves nothing, 9.2.0 above all
		{name: "version equal to lessThan beside other ranges: passed over, the list is not the vendor's whole word", assigner: "acme",
			cna: `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"7.0.0","lessThanOrEqual":"7.17.29","status":"affected","versionType":"semver"},` +
				`{"version":"8.0.0","lessThanOrEqual":"8.19.6","status":"affected","versionType":"semver"},{"version":"9.0.0","lessThanOrEqual":"9.1.6","status":"affected","versionType":"semver"},` +
				`{"version":"9.2.0","lessThan":"9.2.0","status":"affected","versionType":"semver"}]}`,
			probes: probes("6.9", "undecided", "7.17.20", "open", "8.0.0", "open", "9.1.5", "open", "9.2.0", "undecided", "9.2.1", "undecided")},
		// the vendor's own single "X lessThan X" beside defaultStatus unaffected (Elastic's form, which means that one release): read as
		// the versions before X it would prove X itself not affected (X past the end of a partial list is its fix); not read
		{name: "version equal to lessThan alone, defaultStatus unaffected: that release, not read", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"9.2.0","lessThan":"9.2.0","status":"affected","versionType":"semver"}]}`,
			probes: probes("9.1.0", "undecided", "9.2.0", "undecided", "9.3.0", "undecided")},
		// where the CNA writes ranges in the same record, its single "X lessThan X" is that release (Microsoft's, Elastic's): not read
		{name: "version equal to lessThan alone beside another entry's ranges: not read", assigner: "acme",
			cna: `{` + acme + `,"versions":[{"version":"9.2.0","lessThan":"9.2.0","status":"affected","versionType":"semver"}]},` +
				`{"vendor":"Acme","product":"Console","defaultStatus":"unaffected","versions":[{"version":"1.0","lessThan":"1.4","status":"affected","versionType":"semver"}]}`,
			probes: probes("9.1.0", "undecided", "9.2.0", "undecided")},
		// NVD has analysed the CVE: its rows decide, the CNA's form is not read ("24.12.0" lessThan "24.12.0" with NVD's [24.0.0,
		// 24.12.0), as Node.js's record and NVD read it: 22.x is not called affected)
		{name: "version equal to lessThan alone, NVD's rows beside: NVD decides", assigner: "acme",
			cna:    `{` + acme + `,"versions":[{"version":"24.12.0","lessThan":"24.12.0","status":"affected","versionType":"semver"}]}`,
			nvd:    []cve5NVD{{cpe: "cpe:2.3:a:acme:gateway:*:*:*:*:*:*:*:*", startIncl: "24.0.0", endExcl: "24.12.0"}},
			probes: probes("22.19.0", "notopen", "24.5.0", "open", "24.12.0", "notopen")},
		{name: "version equal to lessThan alone, NVD's rows beside, an exploited CVE: NVD decides", assigner: "acme", kev: [2]string{"Acme", "Gateway"},
			cna:    `{` + acme + `,"versions":[{"version":"24.12.0","lessThan":"24.12.0","status":"affected","versionType":"semver"}]}`,
			nvd:    []cve5NVD{{cpe: "cpe:2.3:a:acme:gateway:*:*:*:*:*:*:*:*", startIncl: "24.0.0", endExcl: "24.12.0"}},
			probes: probes("22.19.0", "notopen", "24.5.0", "open", "24.12.0", "notopen")},
		// the systems the description names (Chrome's "Google Chrome on Android prior to …") are the rows' systems
		{name: "version equal to lessThan alone, on the one system the description names", assigner: "acme",
			desc: "Use after free in Acme Gateway on on Android prior to 3.0 allowed a remote attacker to execute code.",
			cna:  `{` + acme + `,"versions":[{"version":"3.0","lessThan":"3.0","status":"affected","versionType":"custom"}]}`,
			probes: slices.Concat(probesOn("Android 15", "2.5", "open", "3.0", "notopen"), probesOn("Microsoft Windows 11 Pro", "2.5", "notopen"),
				probesOn("macOS 15.2", "2.5", "notopen"), probes("2.5", "undecided"))},
		{name: "version equal to lessThan alone, on the two systems the description names", assigner: "acme",
			desc: "Inappropriate implementation in Acme Gateway on Mac and Windows prior to 3.0 allowed a remote attacker to spoof the UI.",
			cna:  `{` + acme + `,"versions":[{"version":"3.0","lessThan":"3.0","status":"affected","versionType":"custom"}]}`,
			probes: slices.Concat(probesOn("Microsoft Windows 11 Pro", "2.5", "open"), probesOn("macOS 15.2", "2.5", "open"),
				probesOn("Ubuntu 24.04 LTS", "2.5", "notopen"))},
		{name: "version equal to lessThan alone, the description names no system: every system", assigner: "acme",
			desc:   "Use after free in Acme Gateway prior to 3.0 allowed a remote attacker to execute code.",
			cna:    `{` + acme + `,"versions":[{"version":"3.0","lessThan":"3.0","status":"affected","versionType":"custom"}]}`,
			probes: slices.Concat(probesOn("Microsoft Windows 11 Pro", "2.5", "open"), probesOn("Ubuntu 24.04 LTS", "2.5", "open"), probes("2.5", "open"))},
		// a system Vedette has no word for: which devices it means is not known, so the entry is not read (as before)
		{name: "version equal to lessThan alone, on a system outside the vocabulary: not read", assigner: "acme",
			desc:   "Out of bounds read in Acme Gateway on ChromeOS prior to 3.0 allowed a remote attacker to read memory.",
			cna:    `{` + acme + `,"versions":[{"version":"3.0","lessThan":"3.0","status":"affected","versionType":"custom"}]}`,
			probes: slices.Concat(probesOn("Microsoft Windows 11 Pro", "2.5", "undecided"), probes("2.5", "undecided"))},
		// changes, git, platforms, modules, CPEs and ADPs
		{name: "changes at the end of the range: the fix", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"1.0","lessThan":"2.0","status":"affected","changes":[{"at":"2.0","status":"unaffected"}]}]}`,
			probes: probes("1.5", "open", "2.0", "na")},
		// the standard: 1.2 and 2.5 affected, 1.7 not: every change to unaffected is followed by one back to affected (changeRows)
		{name: "changes inside the range: the stretches they alternate between", assigner: "acme",
			cna: `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"1.0","lessThan":"3.0","status":"affected","versionType":"semver",` +
				`"changes":[{"at":"1.5","status":"unaffected"},{"at":"2.0","status":"affected"}]}]}`,
			probes: probes("1.2", "open", "1.7", "na", "2.5", "open", "3.0", "na")},
		// a WordPress add-on's record (Patchstack's, most of this shape) names its product in words a device's software can share
		// ("Brave"): its changes are not read until its identity is the add-on's (wordpressEntry)
		{name: "changes inside the range of a WordPress add-on's record: not read, as before", assigner: "Patchstack",
			cna: `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"1.0","lessThan":"3.0","status":"affected","versionType":"semver",` +
				`"changes":[{"at":"1.5","status":"unaffected"},{"at":"2.0","status":"affected"}]}]}`,
			probes: probes("1.2", "undecided", "1.7", "undecided", "2.5", "undecided")},
		// a change past the end of a range says nothing the range does not: the range is read, whoever wrote it
		{name: "a WordPress add-on's fix after its last affected version: the range stands", assigner: "Patchstack",
			cna:    `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"n/a","lessThanOrEqual":"6.5.5","status":"affected","changes":[{"at":"6.5.6","status":"unaffected"}]}]}`,
			probes: probes("6.5.5", "open", "6.5.6", "undecided")},
		// a fix inside the range the range does not leave: a fix per release line (EEF's, Hitachi's), where the schema's letter says
		// every later version is unaffected; a hotfix closes the release it is of (Palo Alto's)
		{name: "a change at a hotfix build: it closes its own release, and the range goes on to its end", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"10.2.0","lessThan":"10.2.9","status":"affected","changes":[{"at":"10.2.5-h6","status":"unaffected"}]}]}`,
			probes: probes("10.2.1", "open", "10.2.5-h5", "open", "10.2.5-h7", "na", "10.2.6", "open", "10.2.9", "na")},
		{name: "a fix per line from version 0: each closes its own line", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"1.15.5","status":"affected","changes":[{"at":"1.14.10","status":"unaffected"}]}]}`,
			probes: probes("1.14.2", "open", "1.14.10", "na", "1.15.2", "open", "1.15.5", "na", "1.16.0", "na")},
		{name: "fixes per line to every later version: each closes its own line, and none proves a later one fixed", assigner: "acme",
			cna: `{` + acme + `,"versions":[{"version":"17.0","lessThan":"*","status":"affected","changes":[{"at":"25.3.2.20","status":"unaffected"},` +
				`{"at":"26.2.5.11","status":"unaffected"},{"at":"27.3.3","status":"unaffected"}]}]}`,
			probes: probes("25.3.2.10", "open", "26.2.5.10", "open", "27.3.3", "na", "28.0", "undecided")},
		// "through 3.8.14", unaffected from 3.8.15: the fix after the last affected version, read as an unaffected version alone
		{name: "a fix after the last affected version", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"0","lessThanOrEqual":"3.8.14","status":"affected","changes":[{"at":"3.8.15","status":"unaffected"}]}]}`,
			probes: probes("3.8.14", "open", "3.8.15", "na", "3.9.0", "na")},
		{name: "a third party's fix after the last affected version", assigner: "certpl",
			cna:    `{` + acme + `,"versions":[{"version":"0","lessThanOrEqual":"3.8.14","status":"affected","changes":[{"at":"3.8.15","status":"unaffected"}]}]}`,
			probes: probes("3.8.14", "open", "3.8.15", "na", "4.0.0", "undecided")},
		{name: "a change to a status the reader does not read: not read", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"1.0","lessThan":"3.0","status":"affected","changes":[{"at":"1.5","status":"unknown"}]}]}`,
			probes: probes("1.2", "undecided", "2.5", "undecided")},
		{name: "git commits only: NVD's rows decide", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"unaffected","versions":[{"version":"1da177e4c3f4","lessThan":"6b2c1e3fa9d1","status":"affected","versionType":"git"}]}`,
			nvd:    []cve5NVD{{cpe: "cpe:2.3:a:acme:gateway:*:*:*:*:*:*:*:*", startIncl: "1.0", endExcl: "2.0"}},
			probes: probes("1.5", "open", "2.5", "na")},
		{name: "modules and processors limit nothing", assigner: "acme",
			cna:    `{` + acme + `,"defaultStatus":"unaffected","modules":["Login"],"platforms":["x64-based Systems"],"versions":[{"version":"1.0","lessThan":"1.5","status":"affected"}]}`,
			probes: probes("1.2", "open", "1.5", "na")},
		{name: "an ADP's CPE and range where the CNA names nothing", assigner: "acme",
			cna: `{"vendor":"n/a","product":"n/a","versions":[{"version":"n/a","status":"affected"}]}`,
			adp: `{"providerMetadata":{"shortName":"CISA-ADP"},"affected":[{"vendor":"acme","product":"gateway","cpes":["cpe:2.3:a:acme:gateway:*:*:*:*:*:*:*:*"],` +
				`"defaultStatus":"unknown","versions":[{"version":"0","lessThan":"2.0","status":"affected","versionType":"custom"}]}]}`,
			probes: probes("1.5", "open", "2.0", "notopen")},
		{name: "an ADP's defaultStatus unaffected is no vendor's word", assigner: "mitre",
			cna: `{"vendor":"n/a","product":"n/a","versions":[{"version":"n/a","status":"affected"}]}`,
			adp: `{"providerMetadata":{"shortName":"CISA-ADP"},"affected":[{"vendor":"acme","product":"gateway","cpes":["cpe:2.3:a:acme:gateway:*:*:*:*:*:*:*:*"],` +
				`"defaultStatus":"unaffected","versions":[{"version":"1.0","lessThan":"2.0","status":"affected","versionType":"custom"}]}]}`,
			probes: probes("1.5", "open", "0.5", "undecided")},
		// a package of a collection in place of vendor and product
		{name: "a package of its own repository is its project", assigner: "redhat",
			cna:    `{"packageName":"openssl","collectionURL":"https://github.com/openssl/openssl","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"3.5.4","status":"affected","versionType":"semver"}]}`,
			vendor: "OpenSSL", product: "OpenSSL", probes: probes("3.5.1", "open", "3.5.4", "notopen")},
		{name: "a package of an ecosystem's collection names no product the reader can tell", assigner: "redhat",
			cna:    `{"packageName":"openssl","collectionURL":"https://pypi.org","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"3.5.4","status":"affected","versionType":"semver"}]}`,
			vendor: "OpenSSL", product: "OpenSSL", probes: probes("3.5.1", "undecided")},
		// the Linux kernel, read in its version scheme (linux-kernel)
		{name: "kernel: the stable branch's backport wins over the mainline entry's unaffected range", assigner: "Linux",
			cna: `{"vendor":"Linux","product":"Linux","defaultStatus":"unaffected","versions":[{"version":"d3776b1bf9c1","lessThan":"0ac836741b78","status":"affected","versionType":"git"},` +
				`{"version":"6.18.40","lessThan":"6.18.64","status":"affected","versionType":"semver"},{"version":"7.1.5","lessThan":"7.2","status":"affected","versionType":"semver"}]},` +
				`{"vendor":"Linux","product":"Linux","defaultStatus":"affected","versions":[{"version":"7.2","status":"affected"},{"version":"0","lessThan":"7.2","status":"unaffected","versionType":"semver"},` +
				`{"version":"6.18.64","lessThanOrEqual":"6.18.*","status":"unaffected","versionType":"semver"},{"version":"7.3.4","lessThanOrEqual":"7.3.*","status":"unaffected","versionType":"semver"},` +
				`{"version":"7.4-rc1","lessThanOrEqual":"*","status":"unaffected","versionType":"original_commit_for_fix"}]}`,
			vendor: "Linux", product: "Kernel",
			probes: probes("6.12.5", "na", "6.18.30", "na", "6.18.63", "open", "6.18.64", "na", "7.1.6", "open", "7.2.1", "open", "7.3.4", "na")},
	}
	for i, c := range cases {
		if c.vendor == "" {
			c.vendor, c.product = "Acme", "Gateway"
		}
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			runCVE5(t, fmt.Sprintf("CVE-2026-%d", 71000+i), c)
		})
	}
}

// Real records, cut to what the reader reads (testdata/cve5, as a box stored them), each with NVD's rows of the time.
func TestCVE5Golden_RealRecords(t *testing.T) {
	t.Parallel()
	read := func(cve string) []byte {
		b, err := fs.ReadFile(os.DirFS(filepath.Join("testdata", "cve5")), cve+".json")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pr := probes
	cases := []struct {
		cve string
		c   cve5Case
	}{
		// "0" lessThan "6.19" unaffected in the entry whose unlisted versions are affected: 6.18.63 is not affected
		{"CVE-2025-71303", cve5Case{nvd: []cve5NVD{{cpe: "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", startIncl: "6.19", endExcl: "6.19.4"}},
			vendor: "Linux", product: "Kernel", probes: pr("6.18.63", "na", "6.19.2", "open", "6.19.5", "na", "7.0.3", "na")}},
		// affected from 2.6.12, not from 6.9 to before 7.1, affected again from 7.1: never from version 0 up to 7.1.5
		{"CVE-2026-72198", cve5Case{vendor: "Linux", product: "Kernel", probes: pr("5.0.3", "open", "6.1.192", "na", "6.18.63", "na", "7.1.2", "open", "7.1.5", "na", "7.2.1", "na")}},
		// the stable branch's entry lists 6.18.40 to before 6.18.64 affected (a backport): 6.18.63 stays affected
		{"CVE-2026-138825", cve5Case{vendor: "Linux", product: "Kernel", probes: pr("6.18.63", "open", "6.18.64", "na", "6.18.30", "na")}},
		// Chrome's "148.0.7778.216" lessThan "148.0.7778.216" ("Google Chrome on Android prior to …"), and NVD's row of that one release:
		// NVD has analysed the CVE, so its row decides and the CNA's form is not read (the release before it is no finding)
		{"CVE-2026-10014", cve5Case{nvd: []cve5NVD{{cpe: "cpe:2.3:a:google:chrome:148.0.7778.216:*:*:*:*:*:*:*"}},
			vendor: "Google", product: "Chrome", probes: slices.Concat(probes("148.0.7778.200", "notopen", "158.0.8127.108", "notopen"),
				probesOn("Microsoft Windows 11 Pro", "148.0.7778.200", "notopen"))}},
		// no NVD row: "159.0.8154.58" lessThan "159.0.8154.58" is every version before it, on every system ("Google Chrome prior to …")
		{"CVE-2026-148123", cve5Case{vendor: "Google", product: "Chrome",
			probes: slices.Concat(probesOn("Microsoft Windows 11 Pro", "158.0.8127.108", "open", "159.0.8154.58", "notopen"), probesOn("macOS 15.2", "158.0.8127.108", "open"))}},
		// "Google Chrome on on Windows prior to …": Windows only
		{"CVE-2026-148108", cve5Case{vendor: "Google", product: "Chrome",
			probes: slices.Concat(probesOn("Microsoft Windows 11 Pro", "158.0.8127.108", "open"), probesOn("macOS 15.2", "158.0.8127.108", "notopen"))}},
		// "Use after free in WebView in Google Chrome on on Android prior to …": Android only, never Chrome on Windows
		{"CVE-2026-147875", cve5Case{vendor: "Google", product: "Chrome",
			probes: slices.Concat(probesOn("Microsoft Windows 11 Pro", "158.0.8127.108", "notopen"), probesOn("Android 15", "158.0.8127.108", "open"))}},
		// "Incorrect authorization in WebView in Google Chrome prior to …": no system after the name, but WebView is Android's
		{"CVE-2026-147949", cve5Case{vendor: "Google", product: "Chrome",
			probes: slices.Concat(probesOn("Microsoft Windows 11 Pro", "158.0.8127.108", "notopen"), probesOn("Android 15", "158.0.8127.108", "open"))}},
		// "Use after free in Linux Toolkit Theming in Google Chrome prior to …": the Linux builds' component
		{"CVE-2026-141700", cve5Case{vendor: "Google", product: "Chrome",
			probes: slices.Concat(probesOn("Microsoft Windows 11 Pro", "158.0.8127.100", "notopen"), probesOn("Ubuntu 24.04 LTS", "158.0.8127.100", "open"))}},
		// "Google Chrome on ChromeOS prior to …": a system Vedette has no word for, so the entry is not read
		{"CVE-2026-12026", cve5Case{vendor: "Google", product: "Chrome", probes: probesOn("Microsoft Windows 11 Pro", "149.0.7827.100", "notopen")}},
		// Elastic's "9.2.0" lessThan "9.2.0" beside Kibana's ranges: passed over, the list no longer proves 9.2.0 (or anything) not affected
		{"CVE-2025-68422", cve5Case{vendor: "Elastic", product: "Kibana",
			probes: probes("8.19.6", "open", "9.1.5", "open", "9.2.0", "undecided", "9.2.1", "undecided")}},
		// and with NVD's rows of the time (NVD reads the item as exactly 9.2.0: one release, which a line a person added is asked about,
		// as for any CVE NVD lists by exact releases): never proved not affected
		{"CVE-2025-68422/nvd", cve5Case{nvd: []cve5NVD{{cpe: "cpe:2.3:a:elastic:kibana:*:*:*:*:*:*:*:*", startIncl: "9.0.0", endExcl: "9.1.7"},
			{cpe: "cpe:2.3:a:elastic:kibana:9.2.0:*:*:*:*:*:*:*"}},
			vendor: "Elastic", product: "Kibana", probes: probes("9.1.5", "open", "9.2.0", "undecided", "9.2.1", "notopen")}},
		// Microsoft's "Windows 11 Version 25H2" is windows_11_25h2: the record's builds reach the Windows matcher (an exploited CVE)
		{"CVE-2026-105519", cve5Case{kev: [2]string{"Microsoft", "Windows"}, vendor: "Microsoft", product: "Windows 11 25H2",
			probes: pr("10.0.26200.10075", "open", "10.0.26200.10251", "notopen")}},
		// a package of its own repository (util-linux), beside Red Hat's entries per RHEL release
		{"CVE-2026-3184", cve5Case{nvd: []cve5NVD{{cpe: "cpe:2.3:a:kernel:util-linux:-:*:*:*:*:*:*:*"}},
			vendor: "kernel.org", product: "util-linux", probes: pr("2.41.6", "open", "2.42", "notopen")}},
		// Mozilla states Firefox from 140.12 on unaffected; NVD's rows name the ESR edition only
		{"CVE-2026-12329", cve5Case{nvd: []cve5NVD{{cpe: "cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*", startIncl: "140.0", endExcl: "140.12.0"}},
			vendor: "Mozilla", product: "Firefox", probes: pr("160.0", "na")}},
		// Mozilla states only the releases it is fixed from (115.34.1 on, 140.9.1 on, 149.0.2 on) and NVD the last affected builds one by one
		// (149.0.1 of the plain edition): each build is judged by the fix of its own edition and line
		{"CVE-2026-5731", cve5Case{nvd: []cve5NVD{{cpe: "cpe:2.3:a:mozilla:firefox:115.34.0:*:*:*:esr:*:*:*"}, {cpe: "cpe:2.3:a:mozilla:firefox:140.9.0:*:*:*:esr:*:*:*"},
			{cpe: "cpe:2.3:a:mozilla:firefox:149.0.1:*:*:*:-:*:*:*"}},
			vendor: "Mozilla", product: "Firefox", probes: probes("148.0", "open", "149.0.1", "open", "149.0.2", "na", "160.0", "na", "115.34.0", "open", "115.34.1", "na", "140.9.1", "na")}},
		// Jenkins: affected except 2.568.3 to the end of the 2.568 LTS line and 2.580 on (complementEntry), beside NVD's rows
		{"CVE-2026-84645", cve5Case{nvd: []cve5NVD{{cpe: "cpe:2.3:a:jenkins:jenkins:*:*:*:*:lts:*:*:*", endExcl: "2.568.3"}, {cpe: "cpe:2.3:a:jenkins:jenkins:*:*:*:*:-:*:*:*", endExcl: "2.580"}},
			// 2.568.3 is the LTS line's own fix, as the vendor states too: NVD's row of the weekly line ("-": before 2.580) is not its
			vendor: "Jenkins", product: "Jenkins", probes: probes("2.568.2", "open", "2.568.3", "na", "2.575", "open", "2.579", "open", "2.580", "na", "2.590", "na")}},
		// the Apache Software Foundation's complete list on an exploited CVE: 2.4.62 is past it and NVD's range
		{"CVE-2024-38474", cve5Case{nvd: []cve5NVD{{cpe: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", startIncl: "2.4.0", endExcl: "2.4.60"},
			{cpe: "cpe:2.3:o:netapp:clustered_data_ontap:9.0:*:*:*:*:*:*:*"}},
			kev: [2]string{"Apache", "HTTP Server"}, vendor: "Apache", product: "HTTP Server", probes: pr("2.4.59", "open", "2.4.62", "na")}},
	}
	for _, x := range cases {
		cve, _, _ := strings.Cut(x.cve, "/")
		t.Run(x.cve, func(t *testing.T) {
			t.Parallel()
			c := x.c
			c.raw = read(cve)
			runCVE5(t, cve, c)
		})
		// the same shape on a synthetic vendor: the reading is the standard's, not the product's
		if x.cve == "CVE-2026-72198" {
			t.Run(x.cve+"/acme", func(t *testing.T) {
				t.Parallel()
				c := cve5Case{assigner: "acme", vendor: "Acme", product: "Gateway",
					cna: strings.NewReplacer(`"Linux"`, `"Acme"`).Replace(`{"vendor":"Linux","product":"Gateway","defaultStatus":"affected","versions":[{"version":"2.6.12","status":"affected"},{"version":"7.1","status":"affected"},` +
						`{"version":"0","lessThan":"2.6.12","status":"unaffected","versionType":"semver"},{"version":"6.1.191","lessThanOrEqual":"6.1.*","status":"unaffected","versionType":"semver"},` +
						`{"version":"6.9","lessThan":"7.1","status":"unaffected","versionType":"semver"},{"version":"7.1.5","lessThanOrEqual":"7.1.*","status":"unaffected","versionType":"semver"},` +
						`{"version":"7.2","lessThanOrEqual":"*","status":"unaffected","versionType":"original_commit_for_fix"}]}`),
					probes: pr("5.0.3", "open", "6.1.192", "na", "6.18.63", "na", "7.1.2", "open", "7.1.5", "na")}
				runCVE5(t, "CVE-2026-72990", c)
			})
		}
	}
}

// The closing gate reads the vendor's stated unaffected range: a finding the reader before opened (Kernel 6.18.63 against
// CVE-2026-72198's rows "from version 0 before 7.1.5") closes once the record is read as the standard says, by the vendor's own word,
// not held for a person.
func TestCVE5Golden_TheVendorsUnaffectedRangeClosesAWrongFinding(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-72198"
	s := newStack(t)
	ctx := t.Context()
	old := []feeds.Range{ // what the reader before stored (an entry with two points where the flaw came in: every fix read from 0)
		{CVE: cve, Origin: feeds.OriginCNA, Vendor: "linux", Product: "linux", EndExcl: "6.1.191", Fixed: "6.1.191", VersionType: "vendor:semver", DefaultStatus: feeds.DefaultAffected},
		{CVE: cve, Origin: feeds.OriginCNA, Vendor: "linux", Product: "linux", EndExcl: "7.1.5", Fixed: "7.1.5", VersionType: "vendor:semver", DefaultStatus: feeds.DefaultAffected},
		{CVE: cve, Origin: feeds.OriginCNA, Vendor: "linux", Product: "linux", EndExcl: "7.2", Fixed: "7.2", VersionType: "vendor:semver", DefaultStatus: feeds.DefaultAffected},
	}
	err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if err := seedNVD(ctx, tx, cve, time.Now().AddDate(0, -1, 0), 7.5); err != nil {
			return err
		}
		return storeRecordRanges(ctx, tx, cve, "Linux", old)
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.d.Inventory.AddDevice(ctx, "it@acme.example", inventory.AddInput{Vendor: "Linux", Product: "Kernel", Version: "6.18.63", Name: "dev", IP: "192.0.2.40"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.d.Findings.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(openFindings(t, s, r.ID), cve) {
		t.Fatal("the reader before opens a finding")
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "cve5", cve+".json"))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := feeds.ParseCVERecord(raw, cve)
	if err != nil {
		t.Fatal(err)
	}
	err = s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_cve_range WHERE cve = ?`, cve); err != nil {
			return err
		}
		return storeRecordRanges(ctx, tx, cve, rec.Assigner, rec.Ranges)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.d.Findings.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var state, resolution string
	if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT state, ifnull(resolution, '') FROM fnd_finding WHERE asset_id = ? AND cve = ?`, r.ID, cve).Scan(&state, &resolution); err != nil {
		t.Fatal(err)
	}
	if state == "open" || s.count(`SELECT count(*) FROM fnd_question WHERE asset_id = ? AND cve = ?`, r.ID, cve) > 0 {
		t.Fatalf("finding %s %s after the record is read as the standard says, want closed by the gate (rows %s)", state, resolution, rowsText(rec.Ranges))
	}
	t.Logf("closed: %s %s", state, resolution)
}

// An exploited CVE's record rows reach a line named only by NVD's CPE (a scanned service: "cpe:2.3:a:apache:http_server:2.4.62") as
// its own product's: the exploited-list view names a product the catalogue knows by its NVD name (feeds KEVRecordRows), so the
// vendor's complete list proves 2.4.62 not affected instead of leaving it undecided ("cannot compare").
func TestCVE5Golden_ExploitedListRowsReachALineNamedByItsCPE(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2024-38474"
	s := newStack(t)
	ctx := t.Context()
	raw, err := os.ReadFile(filepath.Join("testdata", "cve5", cve+".json"))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := feeds.ParseCVERecord(raw, cve)
	if err != nil {
		t.Fatal(err)
	}
	err = s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if err := seedKEVRow(ctx, tx, cve, "Apache", "HTTP Server", "Apache HTTP Server flaw", time.Now().AddDate(0, 0, -3), false, false); err != nil {
			return err
		}
		if err := seedNVD(ctx, tx, cve, time.Now().AddDate(0, -1, 0), 7.5); err != nil {
			return err
		}
		if err := seedRange(ctx, tx, cve, "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "2.4.0", "", "", "2.4.60"); err != nil {
			return err
		}
		if err := seedRange(ctx, tx, cve, "cpe:2.3:o:netapp:clustered_data_ontap:9.0:*:*:*:*:*:*:*", "", "", "", ""); err != nil {
			return err
		}
		return storeRecordRanges(ctx, tx, cve, rec.Assigner, rec.Ranges)
	})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	feed := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
	vulns, err := feed.Vulns(ctx)
	if err != nil {
		t.Fatal(err)
	}
	vulns = slices.DeleteFunc(vulns, func(v findings.Vuln) bool { return v.CVE != cve })
	if len(vulns) != 1 {
		t.Fatalf("entries %d", len(vulns))
	}
	a := findings.Asset{ID: "scan-192.0.2.7", Name: "192.0.2.7", Software: []findings.Software{{ID: "192.0.2.7:8080", Display: "Apache httpd", Version: "2.4.62",
		CPE: "cpe:2.3:a:apache:http_server:2.4.62:*:*:*:*:*:*:*", KevKeys: []string{"apache|http server"}, Source: "scan"}}}
	res := findings.MatchAsset(a, vulns, map[string]bool{cve: true}, time.Now())
	if !slices.ContainsFunc(res.NotAffected, func(m findings.Match) bool { return m.CVE == cve }) {
		t.Fatalf("Apache httpd 2.4.62: not proved not affected (unlisted %d, unchecked %d, rows %+v)", len(res.Unlisted), len(res.Unchecked), vulns[0].Affected)
	}
}

// The closing gate reads a range the vendor states unaffected for a product without a version scheme (the generic comparison's
// stated-unaffected proof): a finding an earlier reading opened (Acme Gateway 2.5 inside "before 3.0") closes once the vendor's own
// record states 2.0 on unaffected. The same statement from a third-party CNA or an ADP proves nothing: the finding is held, not closed.
func TestCVE5Gate_TheVendorsStatedRangeCloses(t *testing.T) {
	t.Parallel()
	const stated = `{"vendor":"Acme","product":"Gateway","versions":[{"version":"2.0","lessThanOrEqual":"*","status":"unaffected","versionType":"semver"}]}`
	for _, c := range []struct {
		name, assigner, cna, adp string
		closed                   bool
	}{
		{name: "the vendor's own record", assigner: "acme", cna: stated, closed: true},
		{name: "a third-party CNA", assigner: "VulnCheck", cna: stated},
		{name: "an ADP", assigner: "mitre", cna: `{"vendor":"n/a","product":"n/a","versions":[{"version":"n/a","status":"affected"}]}`,
			adp: `{"providerMetadata":{"shortName":"CISA-ADP"},"affected":[` + stated + `]}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			const cve = "CVE-2026-72995"
			s := newStack(t)
			ctx := t.Context()
			old := []feeds.Range{{CVE: cve, Origin: feeds.OriginCNA, Vendor: "acme", Product: "gateway", EndExcl: "3.0", DefaultStatus: feeds.DefaultUnaffected}}
			err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
				if err := seedNVD(ctx, tx, cve, time.Now().AddDate(0, -1, 0), 7.5); err != nil {
					return err
				}
				return storeRecordRanges(ctx, tx, cve, "acme", old)
			})
			if err != nil {
				t.Fatal(err)
			}
			r, err := s.d.Inventory.AddDevice(ctx, "it@acme.example", inventory.AddInput{Vendor: "Acme", Product: "Gateway", Version: "2.5", Name: "dev", IP: "192.0.2.41"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.d.Findings.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(openFindings(t, s, r.ID), cve) {
				t.Fatal("the earlier reading opens a finding")
			}
			adp := ""
			if c.adp != "" {
				adp = `,"adp":[` + c.adp + `]`
			}
			rec, err := feeds.ParseCVERecord([]byte(`{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"`+cve+`","state":"PUBLISHED","assignerShortName":"`+
				c.assigner+`"},"containers":{"cna":{"affected":[`+c.cna+`]}`+adp+`}}`), cve)
			if err != nil {
				t.Fatal(err)
			}
			err = s.d.DB.Write(ctx, func(tx *sql.Tx) error {
				if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_cve_range WHERE cve = ?`, cve); err != nil {
					return err
				}
				return storeRecordRanges(ctx, tx, cve, rec.Assigner, rec.Ranges)
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.d.Findings.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			var state, resolution string
			if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT state, ifnull(resolution, '') FROM fnd_finding WHERE asset_id = ? AND cve = ?`, r.ID, cve).Scan(&state, &resolution); err != nil {
				t.Fatal(err)
			}
			if closed := state == "handled" && resolution == "not_relevant"; closed != c.closed {
				t.Fatalf("finding %s %s, want closed by the gate %v (rows %s)", state, resolution, c.closed, rowsText(rec.Ranges))
			}
			if !c.closed && state != "open" {
				t.Fatalf("finding %s %s: held open without a proof, never closed", state, resolution)
			}
		})
	}
}
