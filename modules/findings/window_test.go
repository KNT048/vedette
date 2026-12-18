package findings

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// cveOldQuill is a made-up CVE of a made-up product: Acme Quillpad before 2.5.0, published two years before the tests' day, on no
// exploited list. quillOld is its catalogue entry, outside the reporting window when outside is set.
const cveOldQuill = "CVE-2024-71001"

func quillOld(outside bool) Vuln {
	return Vuln{CVE: cveOldQuill, NVDAnswered: true, Origin: RangeNVD, Published: t0.AddDate(-2, 0, 0), OutsideWindow: outside,
		Affected: []Affected{{CPE: "cpe:2.3:a:acme:quillpad:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.5.0"}}}}
}

// quillDevice is device id running Acme Quillpad at version (none when ""), as its agent reads it.
func quillDevice(id, version string) Asset {
	cpe := "cpe:2.3:a:acme:quillpad:*:*:*:*:*:*:*:*"
	if version != "" {
		cpe = "cpe:2.3:a:acme:quillpad:" + version + ":*:*:*:*:*:*:*"
	}
	return Asset{ID: id, Name: "app-" + id, Software: []Software{{ID: "s-" + id, Display: "Quillpad", Vendor: "Acme", Product: "Quillpad",
		Version: version, CPE: cpe, Source: "agent"}}}
}

// oldQuillWorld is the made-up world of the window tests: device a-1 runs Quillpad 2.4.0, inside the CVE's range, and the CVE is a
// catalogue CVE inside the window; match is the pass over every device (pass) or the match of a-1 alone.
func oldQuillWorld(t *testing.T, pass bool) (e *env, match func()) {
	t.Helper()
	e = newEnv(t)
	e.inv.match = map[string]Asset{"a-1": quillDevice("a-1", "2.4.0")}
	e.inv.assets = map[string]AssetView{"a-1": {ID: "a-1", Hostname: ptr("app01"), IP: "192.0.2.11", Kind: "server"}}
	e.feeds.vulns = []Vuln{quillOld(false)}
	e.feeds.unlisted = map[string]bool{cveOldQuill: true}
	match = func() {
		t.Helper()
		var err error
		if pass {
			_, err = e.svc.Reconcile(t.Context())
		} else {
			_, err = e.svc.OnMatchChanged(t.Context(), "a-1")
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return e, match
}

// A CVE that grows older than the reporting window never closes a finding the match still detects: its finding stays open, and leaves
// only the way any finding does (the device moved past the fix, the software went). Both match paths: the pass over every device and
// the match of one device.
func TestWindow_AFindingLeavesOnlyByTheMatch(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		change func(e *env)
		state  State
		via    Via
	}{
		{"still affected", func(*env) {}, StateOpen, ""},
		{"updated past the fix", func(e *env) { e.device(quillDevice("a-1", "2.6.0")) }, StateHandled, ViaVersionMoved},
		{"software removed", func(e *env) { e.device(Asset{ID: "a-1", Name: "app-a-1"}) }, StateHandled, ViaSoftwareRemoved},
	} {
		for _, pass := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/pass=%v", c.name, pass), func(t *testing.T) {
				t.Parallel()
				e, match := oldQuillWorld(t, pass)
				match()
				if f := e.only(t); f.State != StateOpen || !f.Detected {
					t.Fatalf("seeded: %+v", f)
				}
				e.advance(time.Hour)
				e.feeds.vulns = []Vuln{quillOld(true)} // the CVE turned 366 days old, with no evidence of exploitation
				c.change(e)
				match()
				f := e.only(t)
				if f.State != c.state || f.Via != c.via || f.Detected != (c.state == StateOpen) {
					t.Fatalf("want %s %q, got %s %q detected=%v", c.state, c.via, f.State, f.Via, f.Detected)
				}
				if n := e.count(`SELECT count(*) FROM fnd_finding WHERE via = 'outside_window'`); n != 0 {
					t.Fatalf("%d findings closed by the window", n)
				}
			})
		}
	}
}

// A finding an earlier release closed only because its CVE grew older than the window (via outside_window) is judged by the match
// again: still affected, it opens again at the next match, and its event and audit row say why; past the fix, it stays closed.
func TestWindow_AFindingTheWindowClosedOpensAgain(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		version string
		reopens bool
	}{
		{"still affected", "2.4.0", true},
		{"updated past the fix", "2.6.0", false},
	} {
		for _, pass := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/pass=%v", c.name, pass), func(t *testing.T) {
				t.Parallel()
				e, match := oldQuillWorld(t, pass)
				match()
				id := e.only(t).ID
				e.advance(time.Hour)
				if err := e.db.Write(t.Context(), func(tx *sql.Tx) error { // the close an earlier release made
					_, err := tx.ExecContext(t.Context(), `UPDATE fnd_finding SET state = 'handled', resolution = 'not_relevant', via = 'outside_window',
resolved_by = ?, resolved_at = ?, detected = 0 WHERE id = ?`, SystemUser, store.FormatTS(*e.clock), id)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				e.advance(time.Hour)
				e.feeds.vulns = []Vuln{quillOld(true)}
				e.device(quillDevice("a-1", c.version))
				match()
				f := e.only(t)
				if c.reopens != (f.State == StateOpen && f.Detected) || !c.reopens && f.Via != ViaOutsideWindow {
					t.Fatalf("want reopened %v, got %+v", c.reopens, f)
				}
				evs, err := e.svc.Events(t.Context(), id)
				if err != nil {
					t.Fatal(err)
				}
				note := ""
				for _, ev := range evs {
					if ev.Kind == EvReopened && ev.Detail.Why == WhyDetectedAgain {
						note = ev.Detail.Note
					}
				}
				if c.reopens != strings.Contains(note, "older than the reporting window") {
					t.Fatalf("reopen note %q", note)
				}
				if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.status' AND detail LIKE '%reopened%older than the reporting window%'`); n != map[bool]int{true: 1}[c.reopens] {
					t.Fatalf("%d audit rows of the reopen", n)
				}
			})
		}
	}
}

// The findings a CVE holds keep it judged on their own devices only: a device that runs the same affected version but has no finding
// of the CVE gets none, and a device without a version is asked nothing about it.
func TestWindow_AnOldCVEOpensNothingNew(t *testing.T) {
	t.Parallel()
	e, match := oldQuillWorld(t, true)
	match()
	e.advance(time.Hour)
	e.feeds.vulns = []Vuln{quillOld(true)}
	e.device(quillDevice("a-2", "2.4.0"))
	e.device(quillDevice("a-3", ""))
	e.inv.assets["a-2"] = AssetView{ID: "a-2", Hostname: ptr("app02"), IP: "192.0.2.12", Kind: "server"}
	e.inv.assets["a-3"] = AssetView{ID: "a-3", Hostname: ptr("app03"), IP: "192.0.2.13", Kind: "server"}
	match()
	if f := e.only(t); f.State != StateOpen {
		t.Fatalf("a-1's finding: %+v", f)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id <> 'a-1'`); n != 0 {
		t.Fatalf("%d findings of the old CVE on devices that had none", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_question WHERE asset_id <> 'a-1'`); n != 0 {
		t.Fatalf("%d questions about the old CVE on devices that had no finding of it", n)
	}
}

// The hold is per line: a device that holds a finding of an old CVE on one line gains another line of the product after the CVE left
// the window (a second install, a new line, a merged device). That line gets no finding and no question of the old CVE, whatever its
// version; the held line is still judged. Both match paths.
func TestWindow_AnOldCVEOpensNothingOnAnotherLine(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"2.3.0", ""} {
		for _, pass := range []bool{true, false} {
			t.Run(fmt.Sprintf("version=%q/pass=%v", version, pass), func(t *testing.T) {
				t.Parallel()
				e, match := oldQuillWorld(t, pass)
				match()
				e.advance(time.Hour)
				e.feeds.vulns = []Vuln{quillOld(true)}
				a := quillDevice("a-1", "2.4.0")
				sib := quillDevice("a-1", version).Software[0]
				sib.ID = "s-a-1b"
				a.Software = append(a.Software, sib)
				e.device(a)
				match()
				if f := e.only(t); f.SoftwareID != "s-a-1" || f.State != StateOpen || !f.Detected {
					t.Fatalf("the held line's finding: %+v", f)
				}
				if n := e.count(`SELECT count(*) FROM fnd_question WHERE asset_id = 'a-1'`); n != 0 {
					t.Fatalf("%d questions about the old CVE", n)
				}
			})
		}
	}
}

// A finding a person had handled that the earlier releases' window close touched (it left it handled but no longer detected, with a
// no_longer_detected event via outside_window) is judged again: a "patched" mark a newer reading of the device contradicts opens again.
func TestWindow_APersonsMarkTheWindowTouchedIsJudgedAgain(t *testing.T) {
	t.Parallel()
	for _, pass := range []bool{true, false} {
		t.Run(fmt.Sprintf("pass=%v", pass), func(t *testing.T) {
			t.Parallel()
			e, match := oldQuillWorld(t, pass)
			match()
			id := e.only(t).ID
			e.advance(time.Hour)
			marked := *e.clock
			if err := e.db.Write(t.Context(), func(tx *sql.Tx) error { // a person's "patched", then the earlier releases' window close
				if _, err := tx.ExecContext(t.Context(), `UPDATE fnd_finding SET state = 'handled', resolution = 'patched', via = 'person',
resolved_by = 'qa@example.com', resolved_at = ?, detected = 0 WHERE id = ?`, store.FormatTS(marked), id); err != nil {
					return err
				}
				_, err := tx.ExecContext(t.Context(), `INSERT INTO fnd_finding_event (finding_id, ts, actor, kind, detail)
VALUES (?, ?, 'system', 'no_longer_detected', '{"via":"outside_window"}')`, id, store.FormatTS(marked.Add(time.Minute)))
				return err
			}); err != nil {
				t.Fatal(err)
			}
			e.advance(time.Hour)
			e.feeds.vulns = []Vuln{quillOld(true)}
			a := quillDevice("a-1", "2.4.0")
			a.Software[0].SeenAt = *e.clock // a reading newer than the mark still shows the affected version
			e.device(a)
			match()
			if f := e.only(t); f.State != StateOpen || !f.Detected {
				t.Fatalf("the person's mark the window touched: %+v", f)
			}
		})
	}
}

// A finding a person confirmed stays open outside the window: a flaw proved on the device is reported whatever its age.
func TestWindow_AConfirmedFindingStaysOpen(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.feeds.vulns = []Vuln{qnapRanged}
	id := e.seed()
	e.advance(time.Hour)
	if _, err := e.svc.ConfirmFromScan(t.Context(), "a-1", qnapRanged.CVE, scanEv("t1")); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Hour)
	old := qnapRanged
	old.OutsideWindow = true
	e.feeds.vulns = []Vuln{old}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f := e.only(t); f.ID != id || f.State != StateOpen {
		t.Fatalf("confirmed by a safe check, outside the window: %+v", f)
	}
}

// A CVE outside the window is no question either: the device without a version is asked nothing about it, and the coverage counts it
// apart from the pairs.
func TestWindow_NoQuestionAndCountedApart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.inv.match["a-1"] = nas("")
	e.feeds.vulns = []Vuln{qnapRanged}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_question`); n == 0 {
		t.Fatal("no question about a device without a version: the test asks nothing")
	}
	old := qnapRanged
	old.OutsideWindow = true
	e.feeds.vulns = []Vuln{old, qnapVuln2()}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_question WHERE cve = 'CVE-2022-27593' OR detail LIKE '%CVE-2022-27593%'`); n != 0 {
		t.Fatalf("%d questions about a CVE outside the window", n)
	}
	c, ok, err := e.svc.Coverage(t.Context())
	if err != nil || !ok || c.OutsideWindow != 1 {
		t.Fatalf("coverage %+v %v %v", c, ok, err)
	}
}

// qnapVuln2 is another CVE of the product inside the window, so the pass has something to match.
func qnapVuln2() Vuln {
	v := qnapRanged
	v.CVE = "CVE-2022-27594"
	return v
}

// inWindow is a match set as a device that holds no finding of a CVE outside the reporting window reads it (matchSet.reads): the
// entries outside the window set aside.
func inWindow(vulns []Vuln) []Vuln {
	return slices.DeleteFunc(slices.Clone(vulns), func(v Vuln) bool { return v.OutsideWindow })
}
