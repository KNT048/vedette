package feeds

import (
	"database/sql"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/store"
)

// One read of each chunk's range rows gives every CVE what the readers it replaced gave, each from its own read: the rows the match
// reads, the vendor's word on the unlisted versions, the rows a version scheme reads and the record stamp. The fixtures hold NVD's rows
// with the CNA's beside them, the record's alone, an ADP's beside NVD's and alone, rows of a CNA that is the vendor by name, by the CNA
// list and by neither, rows kept in the vendor's notation (in another case too), unaffected and lost rows, model-limited rows,
// platforms stored as NULL, [] and an array of no strings, rows that differ only in their stored defaultStatus or platforms, DSM's
// description rows and NVD's rows in DSM's notation, ESXi's words with NVD's rows that agree and that do not, records without ranges,
// a rejected CVE, and more CVEs than one chunk, read in any order with repeats.
func TestMatchReads_SameAsTheSeparateReaders(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	named := seedMatchReads(t, db)
	all := sortedStrings(t, db, `SELECT cve FROM feeds_cve ORDER BY cve`)
	if len(all) <= 2*matchChunk {
		t.Fatalf("%d CVEs: the fixtures do not cross the chunks", len(all))
	}
	asked := append(slices.Clone(all), "CVE-2099-0001") // a CVE the catalogue does not hold
	n := compareMatchReads(t, s, asked)
	if n.ranges == 0 || n.unlisted == 0 || n.lists == 0 || n.schemed == 0 || n.stamps != len(all) {
		t.Errorf("the fixtures reach too little: %+v", n)
	}
	got, err := s.MatchReads(t.Context(), asked)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["CVE-2099-0001"]; ok {
		t.Error("a CVE the catalogue does not hold is read")
	}
	for _, cve := range []string{named.noRanges, named.rejected} {
		if g, ok := got[cve]; !ok || g.Stamp == "" || g.Ranges != nil || g.Schemed != nil {
			t.Errorf("%s, a record without ranges: %+v %v", cve, g, ok)
		}
	}
	// the fixtures reach what they are for: the CNA list names the vendor, a third party's "unaffected" is read as unknown, ESXi's
	// words are read and dropped, DSM's description gives rows, NVD's DSM rows are read in the scheme
	if r := got[named.byList].Ranges; len(r) != 1 || !r[0].VendorCNA || !r[0].VendorList {
		t.Errorf("%s, the CNA list's vendor: %+v", named.byList, r)
	}
	if r := got[named.thirdParty].Ranges; len(r) != 1 || r[0].VendorCNA || r[0].DefaultStatus != DefaultUnknown {
		t.Errorf("%s, a third party's list: %+v", named.thirdParty, r)
	}
	if len(got["CVE-2022-31705"].Schemed) <= len(got["CVE-2022-31706"].Schemed) {
		t.Errorf("ESXi's words: %d rows read, %d where NVD disagrees", len(got["CVE-2022-31705"].Schemed), len(got["CVE-2022-31706"].Schemed))
	}
	if !slices.ContainsFunc(got["CVE-2026-76954"].Schemed, func(r Range) bool { return r.EndExcl == "7.2.1-69057-13" }) {
		t.Errorf("DSM's description gives no row: %+v", got["CVE-2026-76954"].Schemed)
	}
	if !slices.ContainsFunc(got[named.nvdDSM].Schemed, func(r Range) bool { return r.Origin == OriginNVD }) {
		t.Errorf("NVD's DSM row is not read in the scheme: %+v", got[named.nvdDSM].Schemed)
	}
	// each CVE once, whatever the order and repeats of the CVEs asked
	shuffled := slices.Concat(all[len(all)/2:], all[:len(all)/2], all[:3], all[len(all)-3:])
	again, err := s.MatchReads(t.Context(), shuffled)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again, got) {
		t.Error("the CVEs read in another order, with repeats, read otherwise")
	}
	stamps, err := s.RecordStamps(t.Context(), shuffled)
	if err != nil || len(stamps) != len(all) {
		t.Fatalf("RecordStamps: %d %v", len(stamps), err)
	}
}

// matchReadCounts is what compareMatchReads compared.
type matchReadCounts struct {
	cves, ranges, unlisted, lists, schemed, stamps int
}

// A maker files its desktop app under the name of its server (content/programs "~"): the match reads the record's rows under the app's own name
// where the CVE's words name the app first, with their versions and the vendor's word as they are; any other record of the name, and a row that
// states its CPE, stay under the name they have.
func TestMatchReads_ASharedNameIsReadAsTheProductTheWordsName(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	const app, server, mobile, scored = "CVE-2026-31001", "CVE-2026-31002", "CVE-2026-31003", "CVE-2026-31004"
	rec := func(cve, text string, rows ...Range) CVERecord {
		for i := range rows {
			rows[i].CVE, rows[i].DefaultStatus = cve, DefaultUnaffected
		}
		return CVERecord{CVE: cve, State: RecordPublished, Assigner: "Mattermost", Published: epoch0.AddDate(0, -1, 0), Description: text, Ranges: rows}
	}
	recs := []CVERecord{
		rec(app, "Mattermost Desktop App versions <=6.3 6.3.2.0 fail to bound the widget's size, which lets a server end the app.",
			Range{Origin: OriginCNA, Vendor: "mattermost", Product: "mattermost", EndIncl: "6.3.2", VersionType: "semver"},
			Range{Origin: OriginADP, Part: "a", Vendor: "mattermost", Product: "mattermost", CPE: "cpe:2.3:a:mattermost:mattermost:*:*:*:*:*:*:*:*", EndIncl: "6.3.2"}),
		rec(server, "Mattermost versions 10.5.x <= 10.5.1 fail to check a message, which lets an attacker crash the Mattermost Desktop App.",
			Range{Origin: OriginCNA, Vendor: "mattermost", Product: "mattermost", StartIncl: "10.5.0", EndIncl: "10.5.1", VersionType: "semver"}),
		rec(mobile, "Mattermost Mobile Apps versions <=2.37 fail to verify a server.",
			Range{Origin: OriginCNA, Vendor: "mattermost", Product: "mattermost", EndIncl: "2.37", VersionType: "semver"}),
		rec(scored, "Mattermost Desktop App versions <=5.10.0 fail to stop a script.",
			Range{Origin: OriginCNA, Vendor: "mattermost", Product: "mattermost", EndIncl: "5.10.0", VersionType: "semver"},
			Range{Origin: OriginADP, Part: "a", Vendor: "mattermost", Product: "mattermost", CPE: "cpe:2.3:a:mattermost:mattermost:*:*:*:*:*:*:*:*", EndIncl: "5.10.0"}),
	}
	write(t, db, func(tx *sql.Tx) error {
		k, err := recordKeepOf(t.Context(), tx, epoch0, nil)
		if err != nil {
			return err
		}
		if _, err = writeRecords(t.Context(), tx, recs, k, epoch0); err != nil {
			return err
		}
		_, err = tx.ExecContext(t.Context(), `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl, fixed, version_type, default_status)
			VALUES (?, 'nvd', 'a', 'mattermost', 'mattermost_desktop', 'cpe:2.3:a:mattermost:mattermost_desktop:*:*:*:*:*:*:*:*', '', '', '', '5.10.1', '', '', '')`, scored)
		return err
	})
	got, err := s.MatchReads(t.Context(), []string{app, server, mobile, scored})
	if err != nil {
		t.Fatal(err)
	}
	names := func(cve string) (out []string) {
		for _, r := range got[cve].Ranges {
			out = append(out, r.Origin+" "+r.Vendor+":"+r.Product+" "+r.EndIncl)
		}
		slices.Sort(out)
		return out
	}
	for cve, want := range map[string]string{app: "cna mattermost:mattermostdesktop 6.3.2", server: "cna mattermost:mattermost 10.5.1", mobile: "cna mattermost:mattermost 2.37"} {
		if n := names(cve); !slices.Contains(n, want) {
			t.Errorf("%s is read as %q, want %q", cve, n, want)
		}
	}
	// what another container says of the record under the shared name's CPE is of the app too, and beside NVD's word on the app it adds no server
	for cve, n := range map[string]int{app: 2, scored: 2} {
		rows := got[cve].Ranges
		if len(rows) != n || slices.ContainsFunc(rows, func(r Range) bool {
			row, ok := r.RecordRow()
			return !ok || r.Product == "mattermost" || strings.Contains(row.CPE, ":mattermost:mattermost:")
		}) {
			t.Errorf("%s is read as %d rows, want %d of the app alone: %+v", cve, len(rows), n, rows)
		}
	}
	if n := got[app].Unlisted; !slices.ContainsFunc(n, func(c string) bool { return strings.Contains(c, ":mattermost:mattermostdesktop:") }) {
		t.Errorf("the vendor's word on the versions it does not list is not the app's: %q", n)
	}
	var stored string
	if err := db.Reader().QueryRowContext(t.Context(), `SELECT product FROM feeds_cve_range WHERE cve = ? AND origin = 'cna'`, app).Scan(&stored); err != nil || stored != "mattermost" {
		t.Errorf("the stored row is %q (%v), want the record's own name", stored, err)
	}
}

// compareMatchReads compares, for cves (each once), MatchReads and RecordStamps with the readers they replaced, value by value and in
// order; a CVE MatchReads leaves out has nothing in any of them.
func compareMatchReads(t testing.TB, s *Store, cves []string) matchReadCounts {
	t.Helper()
	ctx := t.Context()
	got, err := s.MatchReads(ctx, cves)
	if err != nil {
		t.Fatal(err)
	}
	stamps, err := s.RecordStamps(ctx, cves)
	if err != nil {
		t.Fatal(err)
	}
	ranges, err := s.refRangesOf(ctx, cves)
	if err != nil {
		t.Fatal(err)
	}
	names, lists, err := s.refUnlistedUnaffected(ctx, cves)
	if err != nil {
		t.Fatal(err)
	}
	schemed, err := s.refSchemeRangesOf(ctx, cves)
	if err != nil {
		t.Fatal(err)
	}
	wantStamps, err := s.refRecordStamps(ctx, cves)
	if err != nil {
		t.Fatal(err)
	}
	byCVE := func(rows []Range) map[string][]Range {
		out := map[string][]Range{}
		for _, r := range rows {
			out[r.CVE] = append(out[r.CVE], r)
		}
		return out
	}
	wantRanges, wantSchemed := byCVE(ranges), byCVE(schemed)
	var n matchReadCounts
	fails := 0
	differ := func(cve, what string, g, w any) {
		if fails++; fails <= 20 {
			t.Errorf("%s: %s differ:\n got  %+v\n want %+v", cve, what, g, w)
		}
	}
	for _, cve := range cves {
		g, ok := got[cve]
		if !ok && (len(wantRanges[cve]) > 0 || len(names[cve]) > 0 || len(lists[cve]) > 0 || len(wantSchemed[cve]) > 0 || wantStamps[cve] != "") {
			differ(cve, "presence", nil, "a read")
		}
		if !reflect.DeepEqual(g.Ranges, wantRanges[cve]) {
			differ(cve, "ranges", g.Ranges, wantRanges[cve])
		}
		if !reflect.DeepEqual(g.Unlisted, names[cve]) {
			differ(cve, "unlisted names", g.Unlisted, names[cve])
		}
		if !reflect.DeepEqual(g.Lists, lists[cve]) {
			differ(cve, "unlisted lists", g.Lists, lists[cve])
		}
		if !reflect.DeepEqual(g.Schemed, wantSchemed[cve]) {
			differ(cve, "scheme rows", g.Schemed, wantSchemed[cve])
		}
		if g.Stamp != wantStamps[cve] || stamps[cve] != wantStamps[cve] {
			differ(cve, "stamps", g.Stamp+" "+stamps[cve], wantStamps[cve])
		}
		n.cves++
		n.ranges += len(g.Ranges)
		n.unlisted += len(g.Unlisted)
		n.lists += len(g.Lists)
		n.schemed += len(g.Schemed)
		if g.Stamp != "" {
			n.stamps++
		}
	}
	if len(got) > len(cves) || len(stamps) != len(wantStamps) {
		differ("all", "CVEs read", fmt.Sprintf("%d reads, %d stamps", len(got), len(stamps)), fmt.Sprintf("at most %d reads, %d stamps", len(cves), len(wantStamps)))
	}
	if fails > 20 {
		t.Errorf("%d differences in all", fails)
	}
	return n
}

// matchReadCVEs names the fixtures' CVEs of a kind (seedMatchReads).
type matchReadCVEs struct {
	noRanges, rejected, byList, thirdParty, nvdDSM string
}

// seedMatchReads writes the fixtures of TestMatchReads_SameAsTheSeparateReaders.
func seedMatchReads(t *testing.T, db *store.DB) matchReadCVEs {
	t.Helper()
	ctx := t.Context()
	named := matchReadCVEs{noRanges: "CVE-2026-30001", rejected: "CVE-2026-30002", byList: "CVE-2026-30003", thirdParty: "CVE-2026-30004", nvdDSM: "CVE-2026-30005"}
	nvd := []NVDRecord{
		{CVE: "CVE-2026-0201", Published: epoch0.AddDate(0, -2, 0), LastModified: epoch0, Status: "Analyzed",
			Affected: []AffectedRow{{CPE: "cpe:2.3:a:acme:box:*:*:*:*:*:*:*:*", EndExcl: "2.0"}}},
		{CVE: "CVE-2026-0202", Published: epoch0.AddDate(0, -1, 0), LastModified: epoch0, Status: "Received", Affected: []AffectedRow{}},
		{CVE: "CVE-2026-0203", Published: epoch0.AddDate(0, -1, 0), LastModified: epoch0, Status: "Received", Affected: []AffectedRow{}},
	}
	recs := []CVERecord{
		{CVE: "CVE-2026-0201", State: RecordPublished, Assigner: "acme", Ranges: []Range{{CVE: "CVE-2026-0201", Origin: OriginCNA, Vendor: "acme", Product: "box", EndExcl: "1.9", DefaultStatus: DefaultUnaffected}}},
		{CVE: "CVE-2026-0202", State: RecordPublished, Assigner: "paloalto", Ranges: []Range{{CVE: "CVE-2026-0202", Origin: OriginCNA, Vendor: "paloalto", Product: "panos", StartIncl: "11.1.0", EndExcl: "11.1.5", DefaultStatus: DefaultUnaffected}}},
		{CVE: "CVE-2026-0203", State: RecordPublished, Assigner: "vmware", Ranges: []Range{{CVE: "CVE-2026-0203", Origin: OriginCNA, Vendor: "vmware", Product: "esxi", StartIncl: "8.0", EndExcl: "ESXi80U3d-24585383", Fixed: "ESXi80U3d-24585383", VersionType: VendorNotation + "custom", DefaultStatus: DefaultUnaffected}}},
	}
	// DSM: fixed releases in the description only, lines stated as rows, a line stated not affected
	for _, d := range [][2]string{{"CVE-2026-124993", laterLinesOnly}, {"CVE-2026-76954", sameBatch}, {"CVE-2024-5401", earlierBatch}, {"CVE-2025-13392", statedNot}, {"CVE-2025-15716", statedNotTwo}} {
		var ranges []Range
		if d[0] == "CVE-2025-13392" {
			ranges = []Range{
				{CVE: d[0], Origin: OriginCNA, Vendor: "synology", Product: "diskstationmanagerdsm", StartIncl: "7.3.1", EndExcl: "7.3.1-86003-1", VersionType: "custom", DefaultStatus: DefaultUnknown},
				{CVE: d[0], Origin: OriginCNA, Vendor: "synology", Product: "diskstationmanagerdsm", StartIncl: "7.2.2", EndExcl: "7.2.2-72806-5", VersionType: "custom", DefaultStatus: DefaultUnknown},
			}
		}
		n, c := dsmRecord(d[0], d[1], ranges...)
		nvd, recs = append(nvd, n), append(recs, c)
	}
	// ESXi's words: NVD's exact releases agree (31705), and NVD lists 8.0 Update 3, which the words say is not affected (31706)
	for cve, exact := range map[string][]string{"CVE-2022-31705": esxiSnapshotNVD, "CVE-2022-31706": append(slices.Clone(esxiSnapshotNVD), "8.0:update_3")} {
		n := NVDRecord{CVE: cve, Published: epoch0.AddDate(0, -1, 0), LastModified: epoch0, Status: "Analyzed", Description: "A flaw."}
		for _, e := range exact {
			v, u, _ := strings.Cut(e, ":")
			n.Affected = append(n.Affected, AffectedRow{CPE: "cpe:2.3:o:vmware:esxi:" + v + ":" + u + ":*:*:*:*:*:*"})
		}
		rec, err := ParseCVERecord(vmwareRecordJSON(cve, affected31705), cve)
		if err != nil {
			t.Fatal(err)
		}
		nvd, recs = append(nvd, n), append(recs, rec)
	}
	write(t, db, func(tx *sql.Tx) error {
		if err := storeRecords(ctx, tx, nvd, epoch0); err != nil {
			return err
		}
		k, err := recordKeepOf(ctx, tx, epoch0, nil)
		if err != nil {
			return err
		}
		_, err = writeRecords(ctx, tx, recs, k, epoch0)
		return err
	})
	// rows written as stored, in an order unlike the stamp's, and more CVEs than one chunk holds
	at := "2026-12-01T00:00:00.000Z"
	write(t, db, func(tx *sql.Tx) error {
		exec := func(q string, args ...any) error {
			if _, err := tx.ExecContext(ctx, q, args...); err != nil {
				return fmt.Errorf("%s: %w", q, err)
			}
			return nil
		}
		// the CNA list: assigner "widgetcna" is Acme Widgets, a vendor whose name is not the assigner's
		if err := exec(`INSERT INTO feeds_cna (short_name, source_id, organization, may_be_vendor) VALUES ('widgetcna', 'cve-cna-list', 'Acme Widgets Inc.', 1)`); err != nil {
			return err
		}
		if err := exec(`UPDATE feeds_source SET enabled = 1, last_success = ?, last_fetch = ? WHERE id = 'cve-cna-list'`, at, at); err != nil {
			return err
		}
		cve := func(id, status, assigner, desc string) error {
			return exec(`INSERT INTO feeds_cve (cve, modified, nvd_status, description, assigner, updated_at) VALUES (?, ?, nullif(?, ''), ?, ?, ?)`, id, at, status, desc, assigner, at)
		}
		type row struct{ origin, part, vendor, product, cpe, si, se, ei, ee, fixed, vt, def string }
		rng := func(id string, platforms any, r row) error {
			return exec(`INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl, fixed, version_type, default_status, platforms)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, r.origin, r.part, r.vendor, r.product, r.cpe, r.si, r.se, r.ei, r.ee, r.fixed, r.vt, r.def, platforms)
		}
		for _, c := range []struct{ id, status, assigner string }{{named.noRanges, "Analyzed", "acme"}, {named.rejected, "Rejected", ""},
			{named.byList, "", "WidgetCNA"}, {named.thirdParty, "", "othercna"}, {named.nvdDSM, "Analyzed", "synology"}} {
			if err := cve(c.id, c.status, c.assigner, "A flaw."); err != nil {
				return err
			}
		}
		if err := rng(named.byList, nil, row{origin: "cna", vendor: "acme widgets", product: "gizmo", ee: "3.0", def: "unaffected"}); err != nil {
			return err
		}
		if err := rng(named.thirdParty, nil, row{origin: "cna", vendor: "acme", product: "box", ee: "1.5", def: "unaffected"}); err != nil {
			return err
		}
		if err := rng(named.nvdDSM, nil, row{origin: "nvd", part: "o", vendor: "synology", product: "diskstation_manager", cpe: "cpe:2.3:o:synology:diskstation_manager:*:*:*:*:*:*:*:*",
			si: "7.2.1", ee: "7.2.1-69057-6"}); err != nil {
			return err
		}
		vendors := []row{
			{origin: "nvd", part: "a", vendor: "acme", product: "box", cpe: "cpe:2.3:a:acme:box:*:*:*:*:*:*:*:*", ee: "2.0"},
			{origin: "cna", vendor: "acme", product: "box", ee: "1.9", def: "unaffected"},
			{origin: "cna", vendor: "acme", product: "box", si: "2.0", ee: "2.4", def: "affected"},
			{origin: "adp", vendor: "acme", product: "box", ee: "1.8", def: "unknown"},
			{origin: "cna", vendor: "juniper", product: "junos", si: "21.2", ee: "21.2R3-S8", vt: "vendor:junos", def: "unaffected"},
			{origin: "cna", vendor: "juniper", product: "junos", si: "0", ee: "22.4R1", vt: "vendor:unaffected", def: "unaffected"},
			{origin: "cna", vendor: "acme", product: "box", si: "3.0", ei: "3.0.2", vt: LostNotation},
			{origin: "cna", vendor: "acme", product: "box", ee: "4.0", vt: "VENDOR:custom", def: "unaffected"},
			{origin: "nvd", part: "a", vendor: "acme", product: "box", cpe: "cpe:2.3:a:acme:box:*:*:*:*:*:*:*:*", si: "5.0", ee: "5.1", vt: "Vendor:custom"},
			{origin: "cna", vendor: "paloalto", product: "pan-os", si: "11.1", ee: "11.1.5", def: "unaffected"},
			{origin: "cna", vendor: "vmware", product: "esxi", si: "8.0", ee: "ESXi80U3d-24585383", vt: "vendor:custom", def: "unaffected"},
			{origin: "cna", vendor: "acme", product: "box", def: "affected"},
			{origin: "nvd", part: "o", vendor: "vmware", product: "esxi", cpe: "cpe:2.3:o:vmware:esxi:*:*:*:*:*:*:*:*", si: "7.0", ee: "7.0.3", vt: "Vendor:custom"},
		}
		platforms := []any{nil, "[]", `["juniper:ex4000-48t"]`, `["a", 1]`, `["microsoft:windows"]`}
		for i := range 1300 {
			id := fmt.Sprintf("CVE-2025-%05d", 10000+i)
			assigner := []string{"acme", "juniper", "paloalto", "vmware", "othercna", ""}[i%6]
			if err := cve(id, []string{"Analyzed", "Received", "", "Modified"}[i%4], assigner, fmt.Sprintf("Flaw %d.", i)); err != nil {
				return err
			}
			if i%5 == 0 {
				if err := exec(`INSERT INTO feeds_cve_ref (cve, url, tags, source) VALUES (?, ?, '["patch"]', 'cna'), (?, ?, '[]', 'nvd')`,
					id, fmt.Sprintf("https://example.com/b/%d", i), id, fmt.Sprintf("https://example.com/a/%d", i)); err != nil {
					return err
				}
			}
			for j := range i % 7 { // none to six rows, written last-first: never in the stamp's order
				r := vendors[(i+len(vendors)-j)%len(vendors)]
				if j == 3 { // the same row again with another stored defaultStatus
					r.def = "unknown"
				}
				if err := rng(id, platforms[(i+j)%len(platforms)], r); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return named
}

// sortedStrings is the strings of a one-column query, in its order.
func sortedStrings(t *testing.T, db *store.DB, q string) []string {
	t.Helper()
	rows, err := db.Reader().QueryContext(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
