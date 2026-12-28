package main

import (
	"database/sql"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/inventory"
)

// What a version's answer becomes when the CVE record's reader keeps a statement it cannot read to the product it speaks of, and reads
// "defaultStatus: affected" beside affected ranges that end at a version as the CNA writes it, end to end on the binary's wiring (record
// parsed by feeds, stored, read by the match pass). Each case is the shape of a real record (named), cut to the fields that decide it:
// open (a finding), question (possible), none (decided not affected), ruled out (later than every version the record states affected,
// its fix stated: no question and no proof, ruledOutPastEveryAffected).
func TestRecordReader_EndToEnd(t *testing.T) {
	t.Parallel()
	type nvdRow struct{ cpe, startIncl, endExcl string }
	redHat := `{"providerMetadata":{"shortName":"redhat-SADP"},"affected":[{"vendor":"Red Hat","product":"Red Hat Enterprise Linux 9",` +
		`"cpes":["cpe:/a:redhat:enterprise_linux:9::appstream"],"defaultStatus":"affected",` +
		`"versions":[{"version":"0:6.2.22-1.el9_8","lessThan":"*","versionType":"rpm","status":"unaffected"}]}]}`
	hpe := `{"vendor":"Hewlett Packard Enterprise (HPE)","product":"AOS-CX","defaultStatus":"affected","versions":[` +
		`{"version":"10.17.0000","lessThanOrEqual":"10.17.1021","status":"affected","versionType":"semver"},` +
		`{"version":"10.16.0000","lessThanOrEqual":"10.16.1051","status":"affected","versionType":"semver"}]}`
	php := `{"vendor":"PHP Group","product":"PHP","defaultStatus":"affected","versions":[` +
		`{"version":"8.2.*","lessThan":"8.2.31","status":"affected","versionType":"semver"},` +
		`{"version":"8.3.*","lessThan":"8.3.31","status":"affected","versionType":"semver"}]}`
	lines := `{"vendor":"Acme","product":"Gateway","defaultStatus":"affected","versions":[` +
		`{"version":"6.0","lessThan":"6.0.5","status":"affected","versionType":"semver"},{"version":"6.5","lessThan":"6.5.23","status":"affected","versionType":"semver"}]}`
	perLine := `{"vendor":"Acme","product":"Gateway","defaultStatus":"affected","versions":[{"version":"6.0","lessThan":"6.0.5","status":"affected","versionType":"semver"}]},` +
		`{"vendor":"Acme","product":"Gateway","defaultStatus":"affected","versions":[{"version":"6.5","lessThan":"6.5.23","status":"affected","versionType":"semver"}]}`
	calico := `{"vendor":"Tigera","product":"Calico Enterprise","defaultStatus":"affected","versions":[` +
		`{"version":"0","lessThan":"3.21.7","status":"affected","versionType":"semver"},{"version":"3.22.0","lessThan":"3.22.3","status":"affected","versionType":"semver"}]}`
	flashCNA := `{"vendor":"n/a","product":"n/a","versions":[{"version":"n/a","status":"affected"}]}`
	flashCISA := `{"providerMetadata":{"shortName":"CISA-ADP"},"affected":[{"vendor":"adobe","product":"flash_player",` +
		`"cpes":["cpe:2.3:a:adobe:flash_player:*:*:*:*:*:*:*:*"],"defaultStatus":"unknown",` +
		`"versions":[{"version":"0","lessThan":"10.2.154.27","status":"affected","versionType":"custom"}]}]}`
	phpNVD := []nvdRow{{cpe: "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", startIncl: "8.2.0", endExcl: "8.2.31"}, {cpe: "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", startIncl: "8.3.0", endExcl: "8.3.31"}}
	cases := []struct {
		name            string
		assigner        string
		cna, adp        string // the CNA's affected list; the ADP containers
		nvd             []nvdRow
		vendor, product string
		version         string
		want            string
	}{
		{
			name: "redis CVE-2026-25243: Red Hat's entries written with CPE 2.2 leave the CNA's range whole, past its fix", assigner: "GitHub_M",
			cna: `{"vendor":"redis","product":"redis","versions":[{"version":"< 8.6.3","status":"affected"}]}`, adp: redHat,
			nvd:    []nvdRow{{cpe: "cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*", endExcl: "8.6.3"}},
			vendor: "Redis", product: "Redis", version: "8.6.3", want: "none",
		},
		{
			name: "redis CVE-2026-25243: inside the range", assigner: "GitHub_M",
			cna: `{"vendor":"redis","product":"redis","versions":[{"version":"< 8.6.3","status":"affected"}]}`, adp: redHat,
			nvd:    []nvdRow{{cpe: "cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*", endExcl: "8.6.3"}},
			vendor: "Redis", product: "Redis", version: "8.6.2", want: "open",
		},
		{
			name: "Flash Player CVE-2011-0611: an old placeholder entry leaves CISA's range whole, past its end", assigner: "adobe",
			cna: flashCNA, adp: flashCISA, vendor: "Adobe", product: "Flash Player", version: "10.2.154.27", want: "none",
		},
		{
			name: "Flash Player CVE-2011-0611: inside CISA's range", assigner: "adobe",
			cna: flashCNA, adp: flashCISA, vendor: "Adobe", product: "Flash Player", version: "10.2.152.26", want: "open",
		},
		{
			name: "Adobe Experience Manager CVE-2025-64537: defaultStatus affected beside a range that ends, past the end", assigner: "adobe",
			cna:    `{"vendor":"Adobe","product":"Adobe Experience Manager","defaultStatus":"affected","versions":[{"version":"0","lessThanOrEqual":"6.5.23","status":"affected","versionType":"semver"}]}`,
			nvd:    []nvdRow{{cpe: "cpe:2.3:a:adobe:experience_manager:*:*:*:*:*:*:*:*", endExcl: "6.5.24"}},
			vendor: "Adobe", product: "Experience Manager", version: "6.5.24", want: "none",
		},
		{
			name: "Adobe Experience Manager CVE-2025-64537: the last affected release", assigner: "adobe",
			cna:    `{"vendor":"Adobe","product":"Adobe Experience Manager","defaultStatus":"affected","versions":[{"version":"0","lessThanOrEqual":"6.5.23","status":"affected","versionType":"semver"}]}`,
			nvd:    []nvdRow{{cpe: "cpe:2.3:a:adobe:experience_manager:*:*:*:*:*:*:*:*", endExcl: "6.5.24"}},
			vendor: "Adobe", product: "Experience Manager", version: "6.5.23", want: "open",
		},
		{
			name: "HPE AOS-CX CVE-2026-73768: an older line than every listed one stays affected", assigner: "hpe",
			cna: hpe, vendor: "Hewlett Packard Enterprise (HPE)", product: "AOS-CX", version: "10.13.1000", want: "open",
		},
		{
			name: "HPE AOS-CX CVE-2026-73768: inside a listed line", assigner: "hpe",
			cna: hpe, vendor: "Hewlett Packard Enterprise (HPE)", product: "AOS-CX", version: "10.16.1040", want: "open",
		},
		{
			name: "HPE AOS-CX CVE-2026-73768: between two listed lines, past the older one's last affected build", assigner: "hpe",
			cna: hpe, vendor: "Hewlett Packard Enterprise (HPE)", product: "AOS-CX", version: "10.16.1060", want: "question",
		},
		{
			name: "HPE AOS-CX CVE-2026-73768: past the newest line's last affected build", assigner: "hpe",
			cna: hpe, vendor: "Hewlett Packard Enterprise (HPE)", product: "AOS-CX", version: "10.17.1025", want: "question",
		},
		{
			name: "HPE AOS-CX CVE-2026-73768: a newer line than every listed one", assigner: "hpe",
			cna: hpe, vendor: "Hewlett Packard Enterprise (HPE)", product: "AOS-CX", version: "10.19.0002", want: "question",
		},
		{
			name: "two lines before their fixes, no NVD rows: above every line, past both fixes", assigner: "VulnCheck",
			cna: lines, vendor: "Acme", product: "Gateway", version: "7.0.1", want: "ruled out",
		},
		{
			name: "two lines before their fixes, no NVD rows: an older line, in the maker's record", assigner: "acme",
			cna: lines, vendor: "Acme", product: "Gateway", version: "5.4.0", want: "open",
		},
		{
			name: "two lines before their fixes, no NVD rows: an older line, in a third party's record", assigner: "VulnCheck",
			cna: lines, vendor: "Acme", product: "Gateway", version: "5.4.0", want: "question",
		},
		{
			name: "two lines before their fixes, no NVD rows: the lowest line's first release", assigner: "VulnCheck",
			cna: lines, vendor: "Acme", product: "Gateway", version: "6.0", want: "open",
		},
		{
			name: "two lines before their fixes, no NVD rows: inside the lowest line", assigner: "VulnCheck",
			cna: lines, vendor: "Acme", product: "Gateway", version: "6.0.2", want: "open",
		},
		{
			name: "one entry per line: the newer line's entry does not call the older line's fix affected", assigner: "VulnCheck",
			cna: perLine, vendor: "Acme", product: "Gateway", version: "6.0.5", want: "none",
		},
		{
			name: "one entry per line: an older line than both, in the maker's record", assigner: "acme",
			cna: perLine, vendor: "Acme", product: "Gateway", version: "5.4.0", want: "open",
		},
		{
			name: "one entry per line: an older line than both, in a third party's record", assigner: "VulnCheck",
			cna: perLine, vendor: "Acme", product: "Gateway", version: "5.4.0", want: "question",
		},
		{
			name: "Calico Enterprise CVE-2026-41185: a list from 0 and a later line, above every line, read as the list without the default", assigner: "tigera",
			cna: calico, vendor: "Tigera", product: "Calico Enterprise", version: "3.23.0", want: "none",
		},
		{
			name: "Calico Enterprise CVE-2026-41185: inside the later line", assigner: "tigera",
			cna: calico, vendor: "Tigera", product: "Calico Enterprise", version: "3.22.1", want: "open",
		},
		{
			name: "Danfoss CVE-2026-127057: an end that names no version keeps every version affected", assigner: "VulnCheck",
			cna:    `{"vendor":"Danfoss","product":"AK-SM 800","defaultStatus":"affected","versions":[{"version":"0","lessThanOrEqual":"latest","status":"affected","versionType":"custom"}]}`,
			vendor: "Danfoss", product: "AK-SM 800", version: "4.2", want: "open",
		},
		{
			name: "PHP CVE-2025-14179: a wildcard start of the end's own line, the line's fix", assigner: "php",
			cna: php, nvd: phpNVD, vendor: "PHP", product: "PHP", version: "8.2.31", want: "none",
		},
		{
			name: "PHP CVE-2025-14179: inside the next line", assigner: "php",
			cna: php, nvd: phpNVD, vendor: "PHP", product: "PHP", version: "8.3.30", want: "open",
		},
		{
			name: "Monsta FTP CVE-2026-60105: no NVD rows, defaultStatus affected before a fix, at the fix", assigner: "VulnCheck",
			cna:    `{"vendor":"Monsta Limited of New Zealand","product":"Monsta FTP","defaultStatus":"affected","versions":[{"version":"0","lessThan":"2.14.5","status":"affected","versionType":"semver"}]}`,
			vendor: "Monsta Limited of New Zealand", product: "Monsta FTP", version: "2.14.5", want: "none",
		},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s := newStack(t)
			ctx := t.Context()
			cve := fmt.Sprintf("CVE-2026-%d", 70300+i)
			adp := ""
			if c.adp != "" {
				adp = `,"adp":[` + c.adp + `]`
			}
			raw := []byte(`{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"` + cve + `","state":"PUBLISHED","assignerShortName":"` +
				c.assigner + `"},"containers":{"cna":{"affected":[` + c.cna + `]}` + adp + `}}`)
			rec, err := feeds.ParseCVERecord(raw, cve)
			if err != nil {
				t.Fatal(err)
			}
			err = s.d.DB.Write(ctx, func(tx *sql.Tx) error {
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
			r, err := s.d.Inventory.AddDevice(ctx, "it@acme.example", inventory.AddInput{Vendor: c.vendor, Product: c.product, Version: c.version, Name: "dev", IP: "192.0.2.41"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.d.Findings.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			got := "none"
			switch {
			case slices.Contains(openFindings(t, s, r.ID), cve):
				got = "open"
			case s.count(`SELECT count(*) FROM fnd_question WHERE asset_id = ? AND cve = ?`, r.ID, cve) > 0:
				got = "question"
			case ruledOutPastEveryAffected(t, s):
				got = "ruled out"
			}
			if got != c.want {
				t.Errorf("%s %s: %s, want %s (rows %s)", c.product, c.version, got, c.want, rowsText(rec.Ranges))
			}
		})
	}
}

// ruledOutPastEveryAffected says the stack's last pass ruled its one pair out as later than every version the CVE states affected, a fix
// stated (findings INV-14y): the coverage counts it unproved with that rule's cause, and decides nothing "not affected".
func ruledOutPastEveryAffected(t *testing.T, s *stack) bool {
	t.Helper()
	cov, _, err := s.d.Findings.Coverage(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range cov.Decided {
		if d.NotAffected != 0 {
			return false
		}
	}
	for _, c := range cov.Possible {
		if c.Cause == findings.CoverageUnproved && slices.ContainsFunc(c.Details, func(d findings.CoverageDetail) bool {
			return d.Detail == string(findings.CauseLineAfterFix) && d.Count > 0
		}) {
			return true
		}
	}
	return false
}
