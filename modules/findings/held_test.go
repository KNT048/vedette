package findings

import (
	"database/sql"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/productid"
)

// A finding the data no longer detects closes only when the data proves it gone; otherwise it is held open, listed and detected, with
// the closing gate's cause and one held event. Acme Widget Server is a product no audit names, so only the rows below decide.
func TestReconcile_AFindingNothingProvesGoneIsHeld(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-1001"
	const cpe = "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*"
	widget := func(rows ...VersionRange) Vuln {
		v := Vuln{CVE: cve, NVDAnswered: true}
		for _, r := range rows {
			v.Affected = append(v.Affected, Affected{CPE: cpe, Range: r})
		}
		return v
	}
	exploited := func(v Vuln) Vuln {
		v.Vendor, v.Product, v.Source = "Acme", "Widget Server", "cisa-kev"
		return v
	}
	type world struct {
		e   *env
		dev Asset
	}
	newWorld := func(t *testing.T, version string) *world {
		e := newEnv(t)
		e.inv.assets["a-1"] = AssetView{ID: "a-1", Name: "app-01", Hostname: ptr("app-01"), IP: "192.0.2.21", Kind: "server", Approved: true}
		return &world{e: e, dev: Asset{ID: "a-1", Name: "app-01", Software: []Software{{ID: "s-1", Display: "Acme Widget Server",
			Vendor: "Acme", Product: "Widget Server", Version: version, Source: "agent"}}}}
	}
	pass := func(t *testing.T, w *world, v Vuln) Finding {
		t.Helper()
		w.e.advance(time.Hour)
		w.dev.Software[0].SeenAt = *w.e.clock
		if _, err := w.e.svc.UpsertFromMatch(t.Context(), w.dev, []Vuln{v}); err != nil {
			t.Fatal(err)
		}
		return w.e.only(t)
	}
	listed := func(t *testing.T, w *world) int {
		t.Helper()
		cards, err := w.e.svc.ByDevice(t.Context(), ListFilter{}, Page{Limit: PageMax})
		if err != nil {
			t.Fatal(err)
		}
		return cards.Findings
	}
	// the rows of two release lines, 2.4 and 3.1, each with its fix: 3.2.5 is outside every row, and no row states a fix on 3.2
	otherLines := []VersionRange{{StartIncl: "2.0", EndExcl: "2.4.5"}, {StartIncl: "3.0", EndExcl: "3.1.4"}}
	heldBy := func(t *testing.T, v Vuln) *world {
		t.Helper()
		w := newWorld(t, "3.2.5")
		if f := pass(t, w, v); f.State != StateOpen || !f.Detected || f.held() != "" {
			t.Fatalf("setup: %+v", f)
		}
		v.Affected = widget(otherLines...).Affected
		f := pass(t, w, v)
		if f.State != StateOpen || !f.Detected || f.held() == "" || w.e.heldEvents(t, f.ID) != 1 || listed(t, w) != 1 {
			t.Fatalf("outside every row, no fix stated on its line: %s detected %v held %q, %d held events, %d listed; want held open, "+
				"listed, with the gate's cause and one held event", f.State, f.Detected, f.held(), w.e.heldEvents(t, f.ID), listed(t, w))
		}
		t.Logf("held by %s", f.held())
		if f := pass(t, w, v); f.State != StateOpen || f.held() == "" || w.e.heldEvents(t, f.ID) != 1 {
			t.Fatalf("the next pass on the same data: %s held %q, %d held events; want still held, no new event", f.State, f.held(), w.e.heldEvents(t, f.ID))
		}
		return w
	}

	t.Run("a range change that proves nothing, then one that states the fix", func(t *testing.T) {
		t.Parallel()
		w := heldBy(t, widget(VersionRange{StartIncl: "3.0", EndExcl: "3.3"}))
		f := pass(t, w, widget(append(otherLines, VersionRange{StartIncl: "3.2.0", EndExcl: "3.2.3"})...)) // fixed in 3.2.3 on its line
		if f.State != StateHandled || f.Resolution != ResolutionNotRelevant || f.Via != ViaDataCorrected || f.ResolvedBy != SystemUser || f.Detected {
			t.Fatalf("a fix stated below the version on its line: %+v, want closed by Vedette as data corrected", f)
		}
		if !strings.Contains(f.Note, "outside every version range NVD lists for "+cve) {
			t.Errorf("closing note %q, want the proof's sentence", f.Note)
		}
		if f.held() != "" || listed(t, w) != 0 {
			t.Errorf("closed, yet held %q and %d listed", f.held(), listed(t, w))
		}
	})
	t.Run("an upgrade past a stated fix", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, "3.2.1")
		v := widget(VersionRange{StartIncl: "3.0", EndExcl: "3.2.3"})
		if f := pass(t, w, v); f.State != StateOpen {
			t.Fatalf("setup: %+v", f)
		}
		w.dev.Software[0].Version = "3.2.3"
		f := pass(t, w, v)
		if f.State != StateHandled || f.Resolution != ResolutionPatched || f.Via != ViaVersionMoved || f.FromVersion != "3.2.1" || f.ToVersion != "3.2.3" ||
			w.e.heldEvents(t, f.ID) != 0 {
			t.Fatalf("upgraded to the stated fix: %+v, want patched via version_moved 3.2.1 → 3.2.3", f)
		}
	})
	t.Run("an exploited CVE is held the same way", func(t *testing.T) {
		t.Parallel()
		heldBy(t, exploited(widget(VersionRange{StartIncl: "3.0", EndExcl: "3.3"})))
	})
}

// widgetCVE is the CVE of the held tests, on Acme Widget Server (widgetCPE), a product no audit names.
const widgetCVE = "CVE-2026-1001"

// heldVuln is widgetCVE with NVD's rows for Acme Widget Server; exploited, as an exploited list names it.
func heldVuln(exploited bool, rows ...VersionRange) Vuln {
	v := Vuln{CVE: widgetCVE, NVDAnswered: true}
	for _, r := range rows {
		v.Affected = append(v.Affected, Affected{CPE: widgetCPE, Range: r})
	}
	if exploited {
		v.Vendor, v.Product, v.Source = "Acme", "Widget Server", "cisa-kev"
	}
	return v
}

// widgetWorld is one server running Acme Widget Server 3.2.5, read by its agent.
func widgetWorld(t *testing.T) (*env, *Asset) {
	t.Helper()
	e := newEnv(t)
	e.inv.assets["a-1"] = AssetView{ID: "a-1", Name: "app-01", Hostname: ptr("app-01"), IP: "192.0.2.21", Kind: "server", Approved: true}
	return e, &Asset{ID: "a-1", Name: "app-01", Software: []Software{{ID: "s-1", Display: "Acme Widget Server", Vendor: "Acme",
		Product: "Widget Server", Version: "3.2.5", Source: "agent"}}}
}

// widgetPass is one match pass of device a against vulns, an hour after the last.
func widgetPass(t *testing.T, e *env, a *Asset, vulns ...Vuln) Finding {
	t.Helper()
	e.advance(time.Hour)
	for i := range a.Software {
		a.Software[i].SeenAt = *e.clock
	}
	if _, err := e.svc.UpsertFromMatch(t.Context(), *a, vulns); err != nil {
		t.Fatal(err)
	}
	return e.only(t)
}

// widgetOtherLines are rows of the 2.4 and 3.1 lines, each with its fix: 3.2.5 is outside every row, and no row states a fix on 3.2.
var widgetOtherLines = []VersionRange{{StartIncl: "2.0", EndExcl: "2.4.5"}, {StartIncl: "3.0", EndExcl: "3.1.4"}}

// A held finding whose CVE the pass no longer reads (it left the catalogue) stays held, and still ends when its software goes from the
// device: removal is a fact about the device, not data about the CVE. On an exploited CVE too.
func TestHeld_RemovedSoftwareEndsAHeldFindingWhoseCVELeftTheSet(t *testing.T) {
	t.Parallel()
	for _, exploited := range []bool{false, true} {
		e, a := widgetWorld(t)
		widgetPass(t, e, a, heldVuln(exploited, VersionRange{StartIncl: "3.0", EndExcl: "3.3"}))
		if f := widgetPass(t, e, a, heldVuln(exploited, widgetOtherLines...)); f.held() == "" {
			t.Fatalf("exploited %v, setup: %+v, want held", exploited, f)
		}
		if f := widgetPass(t, e, a); f.State != StateOpen || f.held() == "" {
			t.Fatalf("exploited %v, the CVE left the set: %s held %q, want still held", exploited, f.State, f.held())
		}
		a.Software = nil
		f := widgetPass(t, e, a)
		if f.State != StateHandled || f.Resolution != ResolutionPatched || f.Via != ViaSoftwareRemoved || f.held() != "" {
			t.Fatalf("exploited %v, the software removed: %s %s/%s held %q, want patched via software_removed", exploited, f.State, f.Resolution, f.Via, f.held())
		}
	}
}

// A person may mark a held finding patched without "anyway": the data no longer shows the affected version, so there is nothing that
// still contradicts them.
func TestHeld_MarkPatchedNeedsNoConfirmation(t *testing.T) {
	t.Parallel()
	e, a := widgetWorld(t)
	widgetPass(t, e, a, heldVuln(true, VersionRange{StartIncl: "3.0", EndExcl: "3.3"}))
	f := widgetPass(t, e, a, heldVuln(true, widgetOtherLines...))
	if f.held() == "" {
		t.Fatalf("setup: %+v", f)
	}
	if n, _, err := e.svc.Handle(t.Context(), []string{f.ID}, ResolutionPatched, "", time.Time{}, "anna@example.com"); err != nil || n != 1 {
		t.Fatalf("mark patched on a held finding: %d handled, %v; want handled with no still_reported", n, err)
	}
	if f := e.only(t); f.State != StateHandled || f.Via != ViaPerson || f.held() != "" {
		t.Fatalf("%+v", f)
	}
}

// A finding the AI's reading opened goes away without the closing gate only on a person's word about that reading. Upgraded past the
// fix the AI read, the data proves nothing (the record's row names no version): held, never closed on the AI's bounds. Rejected by a
// person, it closes. On an exploited CVE too.
func TestHeld_AnAIReadFindingClosesOnlyOnAPersonsWord(t *testing.T) {
	t.Parallel()
	for _, exploited := range []bool{false, true} {
		world := func(t *testing.T) *env {
			e, fc := quillWorld(t, "115.9.0")
			if exploited {
				e.feeds.vulns[0].Vendor, e.feeds.vulns[0].Product, e.feeds.vulns[0].Source = "Quillfeather", "Mail", "cisa-kev"
				delete(e.feeds.unlisted, cveQuill)
				if _, err := e.svc.Reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			fc.answers = map[string]ResearchAnswer{cveQuill + "|115.9.0": quillResearch(StatementAffected, QuoteTool, quillAffected, quillSAText)}
			fc.pages["elsewhere"] = []FetchedPage{{URL: quillSA, Status: "ok", Text: quillSAText}}
			runCheck(t, e)
			if quillFindings(t, e) != 1 {
				t.Fatalf("exploited %v: the affected reading opened no finding", exploited)
			}
			return e
		}
		quill := func(t *testing.T, e *env) Finding {
			t.Helper()
			fs, err := e.svc.Findings(t.Context(), "pc-01")
			if err != nil || len(fs) != 1 {
				t.Fatalf("%v %v", fs, err)
			}
			return fs[0]
		}
		t.Run(map[bool]string{false: "upgrade", true: "upgrade, exploited"}[exploited], func(t *testing.T) {
			t.Parallel()
			e := world(t)
			a := e.inv.match["pc-01"]
			a.Software[0].Version = "115.12.0" // the fix the AI read
			e.inv.match["pc-01"] = a
			if _, err := e.svc.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			if f := quill(t, e); f.State != StateOpen || !f.Detected || f.held() == "" {
				t.Fatalf("upgraded past the AI's fix: %s %s/%s held %q, want held open", f.State, f.Resolution, f.Via, f.held())
			}
		})
		t.Run(map[bool]string{false: "rejected", true: "rejected, exploited"}[exploited], func(t *testing.T) {
			t.Parallel()
			e := world(t)
			v, err := e.svc.View(t.Context(), quill(t, e).ID)
			if err != nil || v.JSON().AICheck == nil {
				t.Fatalf("%v %+v", err, v)
			}
			if err := e.svc.RejectProposal(t.Context(), v.JSON().AICheck.Key, "ana@example.com"); err != nil {
				t.Fatal(err)
			}
			if f := quill(t, e); f.State != StateHandled || f.held() != "" {
				t.Fatalf("a person rejected the reading: %s held %q, want closed", f.State, f.held())
			}
		})
	}
}

// A finding Vedette closed as data_corrected before closes went through the closing gate is asked of the gate once (migration 0009
// marks it): opened again, held, when the gate does not prove it gone; left closed when it does or when its line is gone; a pass that
// does not read its CVE leaves the mark for one that does. On an exploited CVE too.
func TestHeld_AnOlderDataCloseIsAskedOfTheGateOnce(t *testing.T) {
	t.Parallel()
	up, err := fs.ReadFile(Migrations, "0009_findings_recheck_data_closes.sql")
	if err != nil {
		t.Fatal(err)
	}
	// legacy is the finding as an older build left it: closed by Vedette as data_corrected, not detected, then marked by the migration
	legacy := func(t *testing.T, e *env) {
		t.Helper()
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(t.Context(), `UPDATE fnd_finding SET state = 'handled', resolution = 'not_relevant', via = 'data_corrected',
				resolved_by = 'system', resolved_at = '2026-11-01T00:00:00.000Z', detected = 0`); err != nil {
				return err
			}
			_, err := tx.ExecContext(t.Context(), string(up))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if f := e.only(t); !f.recheck() {
			t.Fatalf("the migration did not mark the close: %+v", f.Evidence)
		}
	}
	for _, exploited := range []bool{false, true} {
		t.Run(map[bool]string{false: "not exploited", true: "exploited"}[exploited], func(t *testing.T) {
			t.Parallel()
			nothing := heldVuln(exploited, widgetOtherLines...)                               // states no fix on the 3.2 line
			proves := heldVuln(exploited, VersionRange{StartIncl: "3.2.0", EndExcl: "3.2.3"}) // fixed in 3.2.3 on its line
			setup := func(t *testing.T) (*env, *Asset) {
				e, a := widgetWorld(t)
				widgetPass(t, e, a, heldVuln(exploited, VersionRange{StartIncl: "3.0", EndExcl: "3.3"}))
				legacy(t, e)
				return e, a
			}
			t.Run("nothing proves it gone", func(t *testing.T) {
				e, a := setup(t)
				f := widgetPass(t, e, a, nothing)
				if f.State != StateOpen || !f.Detected || f.held() == "" || f.recheck() || e.heldEvents(t, f.ID) != 1 {
					t.Fatalf("%s detected %v held %q recheck %v, %d held events; want held open, the mark gone", f.State, f.Detected, f.held(), f.recheck(),
						e.heldEvents(t, f.ID))
				}
				if f := widgetPass(t, e, a, nothing); f.State != StateOpen || e.heldEvents(t, f.ID) != 1 {
					t.Fatalf("the next pass: %s, %d held events", f.State, e.heldEvents(t, f.ID))
				}
			})
			t.Run("the gate proves it gone", func(t *testing.T) {
				e, a := setup(t)
				f := widgetPass(t, e, a, proves)
				if f.State != StateHandled || f.Via != ViaDataCorrected || f.recheck() || e.heldEvents(t, f.ID) != 0 {
					t.Fatalf("%s %s recheck %v: want still closed, the mark gone", f.State, f.Via, f.recheck())
				}
			})
			t.Run("a pass that does not read the CVE", func(t *testing.T) {
				e, a := setup(t)
				if f := widgetPass(t, e, a); f.State != StateHandled || !f.recheck() {
					t.Fatalf("%s recheck %v: want closed and still marked", f.State, f.recheck())
				}
				if f := widgetPass(t, e, a, nothing); f.State != StateOpen || f.held() == "" {
					t.Fatalf("the pass that reads it: %s held %q, want held open", f.State, f.held())
				}
			})
			t.Run("the line is gone", func(t *testing.T) {
				e, a := setup(t)
				a.Software = nil
				if f := widgetPass(t, e, a, nothing); f.State != StateHandled || f.recheck() {
					t.Fatalf("%s recheck %v: want closed, the mark gone", f.State, f.recheck())
				}
			})
			t.Run("a person reopens it first", func(t *testing.T) {
				e, a := setup(t)
				if _, err := e.svc.Reopen(t.Context(), e.only(t).ID, "", "anna@example.com"); err != nil {
					t.Fatal(err)
				}
				if f := e.only(t); f.State != StateOpen || !f.Detected || f.held() == "" {
					t.Fatalf("reopened: %s detected %v held %q, want held open, not closed again", f.State, f.Detected, f.held())
				}
				if f := widgetPass(t, e, a, proves); f.State != StateHandled || f.Via != ViaDataCorrected {
					t.Fatalf("the gate proves it: %s %s, want closed", f.State, f.Via)
				}
			})
		})
	}
}

// The held cause is the finding's own line on its page and its list rows, and Home counts held findings by cause. Every cause the gate
// can give is one the API names, with its words in the web's locale (common.json held.cause).
func TestHeld_TheCauseIsShownAndCountedOnHome(t *testing.T) {
	t.Parallel()
	e, a := widgetWorld(t)
	widgetPass(t, e, a, heldVuln(true, VersionRange{StartIncl: "3.0", EndExcl: "3.3"}))
	f := widgetPass(t, e, a, heldVuln(true, widgetOtherLines...))
	if f.held() == "" {
		t.Fatalf("setup: %+v", f)
	}
	v, err := e.svc.View(t.Context(), f.ID)
	if err != nil {
		t.Fatal(err)
	}
	h := v.JSON().Held
	if h == nil || h.Cause != string(f.held()) || h.At == "" {
		t.Fatalf("view held %+v, want the cause %s and when", h, f.held())
	}
	if r := cveRow(v); r.Held == nil || r.Held.Cause != h.Cause {
		t.Errorf("list row held %+v, want the view's", r.Held)
	}
	if b, _ := json.Marshal(v.JSON()); strings.Contains(string(b), `"recheck"`) {
		t.Errorf("the view sends the stored mark: %s", b)
	}
	o, err := NewFindingHandlers(t.Context(), e.svc, e.inv, e.feeds, nil).Overview(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Held) != 1 || o.Held[0].Cause != h.Cause || o.Held[0].Count != 1 {
		t.Fatalf("Home held %+v, want 1 by %s", o.Held, h.Cause)
	}
	if _, _, err := e.svc.Handle(t.Context(), []string{f.ID}, ResolutionNotRelevant, "not exposed here", time.Time{}, "anna@example.com"); err != nil {
		t.Fatal(err)
	}
	if v, _ := e.svc.View(t.Context(), f.ID); v.JSON().Held != nil {
		t.Errorf("a handled finding says it is held: %+v", v.JSON().Held)
	}

	all := slices.Collect(maps.Keys(gateCauseRank))
	all = append(all, CauseIdentityRule)
	for _, c := range all {
		if !slices.Contains(HeldCauses, c) {
			t.Errorf("the gate's cause %s is not one the API names (HeldCauses)", c)
		}
	}
	b, err := os.ReadFile("../../web/src/locales/en/common.json")
	if err != nil {
		t.Fatal(err)
	}
	var loc struct {
		Held struct {
			Cause map[string]string `json:"cause"`
		} `json:"held"`
	}
	if err := json.Unmarshal(b, &loc); err != nil {
		t.Fatal(err)
	}
	for _, c := range HeldCauses {
		if loc.Held.Cause[string(c)] == "" {
			t.Errorf("held cause %s has no words in common.json held.cause", c)
		}
	}
}

// A network OS the device states with no software line (an SNMP- or LLDP-stated Junos) is a line of the match like any other (its
// line is ""): a close Vedette made on data alone before the gate decided closes is asked of the gate once, as on a software line,
// and held open when nothing proves it gone. Exploited or not.
func TestHeld_AnOlderDataCloseOfAStatedNetworkOSIsAskedOfTheGate(t *testing.T) {
	t.Parallel()
	up, err := fs.ReadFile(Migrations, "0009_findings_recheck_data_closes.sql")
	if err != nil {
		t.Fatal(err)
	}
	junos := func(exploited bool, r VersionRange) Vuln {
		v := Vuln{CVE: "CVE-2099-3001", NVDAnswered: true, Affected: []Affected{{CPE: "cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*", Range: r}}}
		if exploited {
			v.Vendor, v.Product, v.Source = "Juniper", "Junos OS", "cisa-kev"
		}
		return v
	}
	for _, exploited := range []bool{false, true} {
		t.Run(map[bool]string{false: "not exploited", true: "exploited"}[exploited], func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			a := labEX4200()
			a.ID = "a-1"
			e.inv.assets[a.ID] = AssetView{ID: a.ID, Name: a.Name, Kind: "switch", Approved: true}
			pass := func(vulns ...Vuln) Finding {
				t.Helper()
				e.advance(time.Hour)
				if _, err := e.svc.UpsertFromMatch(t.Context(), a, vulns); err != nil {
					t.Fatal(err)
				}
				return e.only(t)
			}
			if f := pass(junos(exploited, VersionRange{EndExcl: "21.2"})); f.SoftwareID != "" || f.State != StateOpen || !f.Detected {
				t.Fatalf("setup: line %q %s detected %v, want an open finding on the stated OS", f.SoftwareID, f.State, f.Detected)
			}
			if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
				if _, err := tx.ExecContext(t.Context(), `UPDATE fnd_finding SET state = 'handled', resolution = 'not_relevant', via = 'data_corrected',
					resolved_by = 'system', resolved_at = '2026-11-01T00:00:00.000Z', detected = 0`); err != nil {
					return err
				}
				_, err := tx.ExecContext(t.Context(), string(up))
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if f := e.only(t); !f.recheck() {
				t.Fatalf("the migration did not mark the close: %+v", f.Evidence)
			}
			// rows of later releases only: nothing states 15.1R7.9 fixed or unaffected
			f := pass(junos(exploited, VersionRange{StartIncl: "21.2", EndExcl: "21.4"}))
			if f.State != StateOpen || !f.Detected || f.held() == "" || f.recheck() {
				t.Fatalf("%s detected %v held %q recheck %v: want held open, the mark gone", f.State, f.Detected, f.held(), f.recheck())
			}
		})
	}
}

// A finding a wrong name opened ends by itself once the reviewed table says the list's product is another one than the program, whoever makes
// it, and its closing note says so. A finding of a product the table has no word on is held as before.
func TestHeld_AWrongMatchTheReviewedTableNamesEndsByItself(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ list, product, publisher, name string }{
		{"goharbor", "harbor", "harbor", "Harbor"},
		{"gruntjs", "grunt", "Grunt", "Grunt"},
		{"openwebui", "open_webui", "Open WebUI Inc.", "Open WebUI"},
	} {
		for _, exploited := range []bool{false, true} {
			row := func(vendor, product string) Vuln {
				v := Vuln{CVE: widgetCVE, NVDAnswered: true, Affected: []Affected{{CPE: "cpe:2.3:a:" + vendor + ":" + product + ":*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "6.5.0"}}}}
				if exploited {
					v.Vendor, v.Product, v.Source = vendor, product, "cisa-kev"
				}
				return v
			}
			e, a := widgetWorld(t)
			line := &a.Software[0]         // read as the product of that name, as before the table named the program
			pass := func(v Vuln) Finding { // as a pass matches the device: what it reads of the set is what may concern the device
				e.advance(time.Hour)
				line.SeenAt = *e.clock
				vs := []Vuln{v}
				if _, err := e.svc.upsert(t.Context(), *a, newMatchSet(vs).forDevice(*a), cveSet(vs), nil, readOnce); err != nil {
					t.Fatal(err)
				}
				return e.only(t)
			}
			line.Display, line.Vendor, line.Product, line.Version, line.Source, line.KevKeys = c.name, c.list, c.product, "0.4.3", "manual", []string{productid.Key(c.list, c.product)}
			if f := pass(row(c.list, c.product)); f.State != StateOpen || f.held() != "" {
				t.Fatalf("%s, exploited %v, setup: %+v, want open", c.name, exploited, f)
			}
			line.Vendor, line.Product, line.Source, line.KevKeys = c.publisher, c.name, "agent", []string{productid.Key(c.publisher, c.name)}
			if f := pass(row("acme", "message_relay")); !exploited && (f.State != StateOpen || f.held() == "") {
				t.Fatalf("%s, a product the table has no word on: %s held %q, want held", c.name, f.State, f.held())
			}
			f := pass(row(c.list, c.product))
			if f.State != StateHandled || f.Resolution != ResolutionNotRelevant || f.Via != ViaDataCorrected || f.held() != "" || f.Detected {
				t.Fatalf("%s, exploited %v: %s %s/%s held %q, want not relevant, the match corrected", c.name, exploited, f.State, f.Resolution, f.Via, f.held())
			}
			if want := "is another product than " + c.name + ", or counts its versions another way."; !strings.HasPrefix(f.Note, "This match was wrong and Vedette took it back: ") || !strings.HasSuffix(f.Note, want) {
				t.Errorf("closing note %q, want it to end with %q", f.Note, want)
			}
		}
	}
}
