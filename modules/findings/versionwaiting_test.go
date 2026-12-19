package findings

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/productid"
)

// A line without a version is one "add its version" item: nothing about it is told as a notice, not even an exploited CVE whose rows
// list every version as affected (INV-4f).

func TestVersionWaiting_AVersionlessLineIsNeverTold(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.inv.match["a-1"] = nas("")
	v := everyQNAP()
	v.DateAdded = t0.Add(-48 * time.Hour) // recent news on an exploited list (Vendor and Product set)
	e.feeds.vulns = []Vuln{v}
	if res, err := e.svc.Reconcile(t.Context()); err != nil || res.Created != 0 {
		t.Fatalf("%+v %v: want no finding", res, err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_question WHERE asset_id = 'a-1'`); n != 1 {
		t.Fatalf("%d questions, want the CVE asked about on the line", n)
	}
	for _, p := range e.pub.take() {
		if strings.HasPrefix(p.Name, "findings.question.") {
			t.Fatalf("published %s %+v: a line without a version is never told", p.Name, p.Payload)
		}
	}
}

// waitingNAS is a NAS whose Photo Station line has no version (one CVE its version decides, one whose rows list every version) and whose
// QTS line has a version outside the one QTS CVE's range: the device was checked, and one line waits for its version.
func waitingNAS(e *env) {
	e.approvedDevice("a-1", Asset{Name: "nas01", Software: []Software{
		{ID: "s-1", Display: "Photo Station", Vendor: "QNAP", Product: "Photo Station", KevKeys: []string{"qnap|photo station"}},
		{ID: "s-2", Display: "QTS", Vendor: "QNAP", Product: "QTS", Version: "5.2.0", KevKeys: []string{"qnap|qts"}},
	}})
	ranged := qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.0", EndExcl: "6.1.2"}})
	ranged.CVE = "CVE-2026-0002"
	qts := Vuln{CVE: "CVE-2026-0003", Vendor: "QNAP", Product: "QTS", Affected: []Affected{{CPE: "cpe:2.3:o:qnap:qts:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "5.0.1"}}}}
	e.feeds.vulns = []Vuln{everyQNAP(), ranged, qts}
	if _, err := e.svc.OnMatchChanged(e.t.Context(), "a-1"); err != nil {
		e.t.Fatal(err)
	}
}

// The line is one item with the count of CVEs its version decides and the exploited every-version CVE named; none of its CVEs is a
// possible row or counted as one, on the list, its counts or the audit.
func TestVersionWaiting_OneItemPerLineNeverAPossibleCVE(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	waitingNAS(e)
	l, err := e.svc.Possible(t.Context(), PossibleFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Items) != 0 || l.Total != 0 || l.Counts.Possible != 0 || l.Counts.Causes[CauseVersionNeeded] != 0 {
		t.Fatalf("rows %+v counts %+v: want no possible CVE", l.Items, l.Counts)
	}
	w := l.Counts.VersionWaiting
	if len(w) != 1 || w[0].Device.ID != "a-1" || w[0].Software == nil || w[0].Software.ID != "s-1" || w[0].Count != 2 || w[0].Exploited != 2 ||
		!slices.Equal(w[0].EveryVersion, []string{"CVE-2022-27593"}) {
		t.Fatalf("version waiting %+v, want one item for the line, 2 CVEs, the every-version one named", w)
	}
	audit, err := e.svc.PossibleAudit(t.Context())
	if err != nil || len(audit) != 0 {
		t.Fatalf("audit %+v %v, want nothing", audit, err)
	}
	dc, err := e.svc.deviceCounts(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := dc["a-1"]; c == nil || c.Possible != 0 || c.VersionWaiting != 1 {
		t.Fatalf("device counts %+v, want no possible CVE and one line waiting", c)
	}
}

// A device with a line waiting for its version is never checked and clean: it cannot be checked (version unknown) on its badge and on
// Home, even though another line was checked.
func TestVersionWaiting_ADeviceWithAWaitingLineIsNeverClean(t *testing.T) {
	t.Parallel()
	h := newHTTPEnv(t)
	e := h.env
	waitingNAS(e)
	ck := e.checks()["a-1"]
	if ck.State != CheckCannotCheck || ck.Reason == nil || *ck.Reason != ReasonVersionUnknown {
		t.Fatalf("check %+v, want cannot_check, version_unknown", ck)
	}
	badges, _, err := e.svc.DeviceBadges(t.Context(), []string{"a-1"})
	if err != nil || badges["a-1"].Code != CodeCannotCheck {
		t.Fatalf("badge %+v %v, want cannot_check", badges["a-1"], err)
	}
	o := overviewJSON(t, h).Devices
	if o.Check.CannotCheck != 1 || o.Check.Checked != 0 || o.ByStatus.CannotCheck != 1 || o.ByStatus.Possible != 0 {
		t.Fatalf("Home check %+v by status %+v, want the device counted as cannot check", o.Check, o.ByStatus)
	}
	// hidden by a person, the marker stays hidden on the next match; the version added, the device is checked
	if err := e.svc.MuteCheck(t.Context(), "ana@example.com", "a-1", true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; !ck.Muted || ck.State != CheckCannotCheck {
		t.Fatalf("after a match with nothing new: %+v, want still muted", ck)
	}
	e.inv.mu.Lock()
	a := e.inv.match["a-1"]
	a.Software[0].Version = "6.2.0"
	e.inv.mu.Unlock()
	e.approvedDevice("a-1", a)
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckChecked || ck.Muted {
		t.Fatalf("after the version was added: %+v, want checked", ck)
	}
}

// A CVE on no exploited list whose NVD rows bound the line's product is asked about on its own (no_range_data, undecided no_version:
// no "add the version" item lists it). It too waits only for the line's version: it joins the line's one item and is no possible CVE.
func TestVersionWaiting_ACatalogueCVEThatWaitsForTheVersionJoinsTheItem(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	waitingNAS(e)
	catalogue := Vuln{CVE: "CVE-2026-0004", Published: t0.AddDate(0, -2, 0), Affected: []Affected{{CPE: qnapCPE, Range: VersionRange{StartIncl: "5.0", EndExcl: "5.4"}}}}
	e.feeds.vulns = append(e.feeds.vulns, catalogue)
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_question WHERE asset_id = 'a-1' AND cve = 'CVE-2026-0004' AND kind = 'no_range_data'
		AND json_extract(detail, '$.undecided.reason') = 'no_version'`); n != 1 {
		t.Fatalf("%d questions, want the catalogue CVE asked about on its own (no_range_data, no_version)", n)
	}
	l, err := e.svc.Possible(t.Context(), PossibleFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Items) != 0 || l.Counts.Possible != 0 {
		t.Fatalf("rows %+v counts %+v: want no possible CVE", l.Items, l.Counts)
	}
	if w := l.Counts.VersionWaiting; len(w) != 1 || w[0].Count != 3 {
		t.Fatalf("version waiting %+v, want one item for the line with its 3 CVEs", w)
	}
	dc, err := e.svc.deviceCounts(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := dc["a-1"]; c == nil || c.Possible != 0 || c.VersionWaiting != 1 {
		t.Fatalf("device counts %+v, want no possible CVE and one line waiting", c)
	}
}

// A CVE whose ranges are stated only in the product's own notation (Synology's DSM builds, read in its version scheme: Vuln.Schemed) is
// decided by a version of the line as any other: on a line with no version it joins the line's one "add its version" item, whether
// an exploited list names it or only the catalogue, and is never asked about on its own.
func TestVersionWaiting_RangesInTheProductsNotationWaitForTheVersion(t *testing.T) {
	t.Parallel()
	dsmKey := productid.Key("Synology", "DiskStation Manager")
	nasLine := Asset{ID: "nas-01", Name: "nas-01", Software: []Software{{ID: "s-nas", Display: "Synology DiskStation Manager", Vendor: "Synology",
		Product: "DiskStation Manager", Source: "manual", KevKeys: []string{"synology|diskstation manager"}}}}
	kev := Vuln{CVE: "CVE-2026-13639", Vendor: "Synology", Product: "DiskStation Manager", NVDAnswered: true, Origin: RangeCNA, Published: t0.AddDate(0, -1, 0),
		Schemed: schemedRows(t, "synology-dsm", dsmKey, [3]string{"7.2.1", "7.2.1-69057-12", ""}, [3]string{"7.2.2", "7.2.2-72806-9", ""})}
	catalogue := Vuln{CVE: "CVE-2026-13623", NVDAnswered: true, Origin: RangeCNA, Published: t0.AddDate(0, -1, 0),
		Schemed: schemedRows(t, "synology-dsm", dsmKey, [3]string{"7.2.2", "7.2.2-72806-6", ""})}
	res := MatchAsset(nasLine, []Vuln{kev, catalogue}, nil, t0)
	var waiting []string
	for _, n := range res.NeedVersion {
		waiting = append(waiting, n.CVEs...)
	}
	slices.Sort(waiting)
	if !slices.Equal(waiting, []string{catalogue.CVE, kev.CVE}) || len(res.Unchecked) != 0 || len(res.New) != 0 {
		t.Fatalf("need version %v, unchecked %+v, new %+v: want both CVEs in the line's version item and nothing else", waiting, res.Unchecked, res.New)
	}
}
