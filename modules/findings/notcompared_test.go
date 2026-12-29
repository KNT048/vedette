package findings

import (
	"database/sql"
	"slices"
	"testing"

	"github.com/knt048/vedette/core/api/oas"
)

// A line's CVEs that nothing could be compared with are listed for it, the newest first; decided pairs, pairs a person is asked
// about and older CVEs outside the window are not among them.
func TestNotCompared(t *testing.T) {
	t.Parallel()
	e := readEnv(t, "3.1", readVuln())
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
		for _, r := range [][4]string{
			{"flow", "CVE-2026-9999", "", CoverageOtherRecordUnread}, {"flow", "CVE-2026-10001", "", CoverageOtherDropped},
			{"other", "CVE-2025-1111", "", CoverageOtherDistroSilent}, {"flow", "CVE-2026-2222", "nvd", CoverageOtherRecordUnread},
			{"flow", "CVE-2020-3333", "", CoverageOutsideWindow}, {"flow", "CVE-2026-4444", "", "needs_reading"},
			{"tool", cveRead, "", CoverageOtherRecordUnread},     // the device has a finding of it on another line
			{"", "CVE-2026-5555", "", CoverageOtherRecordUnread}, // the stated operating system
		} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO fnd_verdict (asset_id, software_id, cve, decided_by, cause, updated_at)
VALUES ('a-1', ?, ?, ?, ?, '2026-12-29T00:00:00.000Z')`, r[0], r[1], r[2], r[3]); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.NotCompared(t.Context(), "a-1")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range got {
		lines = append(lines, l.Software)
	}
	if len(got) != 3 || got[0].Software != "flow" || got[0].Count != 2 || !slices.Equal(got[0].CVEs, []string{"CVE-2026-10001", "CVE-2026-9999"}) ||
		!slices.Contains(lines, "os:a-1") || !slices.Contains(lines, "other") {
		t.Errorf("%+v", got)
	}
	// through the handler, as the page reads it
	out, err := (&FindingHandlers{svc: e.svc}).FindingsGetFindingsDevicesIDNotCompared(t.Context(), oas.FindingsGetFindingsDevicesIDNotComparedParams{ID: "a-1"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(out.Items, func(i oas.FindingsGetFindingsDevicesIDNotComparedOKItemsItem) bool { return i.Software == "os:a-1" }) {
		t.Errorf("%+v", out.Items)
	}
}

// A CVE decided on one line of a product is not unknown on the product's other line; one decided on another product stays listed.
func TestMarkAnswered(t *testing.T) {
	t.Parallel()
	line := func(id, product string) Software {
		return Software{ID: id, Display: product, Vendor: "Quill", Product: product, Version: "3.1", Source: "agent"}
	}
	a := Asset{ID: "a-1", Name: "dev", Software: []Software{line("one", "Agent Flow"), line("two", "Agent Flow"), line("ink", "Ink")}}
	v := Vuln{CVE: cveRead, NVDAnswered: true, Published: t0, Affected: []Affected{
		{CPE: "cpe:2.3:a:quill:agentflow:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "3.0"}},
		{CPE: "cpe:2.3:a:quill:ink:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "3.0"}}}}
	dm := newDevMatch(a, []Vuln{v}, t0)
	unread := pairState{cause: CoverageOtherRecordUnread}
	state := map[string]pairState{lineKey(cveRead, "one"): {by: RangeNVD}, lineKey(cveRead, "two"): unread, lineKey(cveRead, "ink"): unread}
	markAnswered(dm, state)
	if state[lineKey(cveRead, "two")].detail != answeredElsewhere || state[lineKey(cveRead, "ink")].detail != "" {
		t.Errorf("%+v", state)
	}
}
