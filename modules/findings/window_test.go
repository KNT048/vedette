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

// oldSaid is everything match result res says about cve, by kind, apart from a finding (New, Existing): a question, a version item, a
// proof, a name-only or aged match, a listing apart. An old CVE read on a line that holds no finding of it says none of these.
func oldSaid(res MatchResult, cve string) []string {
	var out []string
	for _, u := range res.Unchecked {
		if u.CVE == cve {
			out = append(out, "unchecked "+string(u.Reason))
		}
	}
	for _, n := range res.NeedVersion {
		if slices.Contains(n.CVEs, cve) {
			out = append(out, "need_version")
		}
	}
	for _, n := range res.NotComparable {
		if n.CVE == cve {
			out = append(out, "not_comparable")
		}
	}
	for _, u := range res.Silenced {
		if u.CVE == cve {
			out = append(out, "silenced")
		}
	}
	for kind, ms := range map[string][]Match{"not_affected": res.NotAffected, "unlisted": res.Unlisted, "other_platform": res.OtherPlatform,
		"aged": res.Aged, "name_only": res.NameOnly, "asked": res.Asked} {
		for _, m := range ms {
			if m.CVE == cve {
				out = append(out, kind)
			}
		}
	}
	slices.Sort(out)
	return out
}

// An old CVE (outside the reporting window) on a software line that holds no finding of it opens only a sure finding: the line's version
// compared inside a range of the product, by the same evidence bar as any finding (the agent's version, the device's SNMP answer, the
// distribution's word on its package), and nothing else: no question, no version item, no product-only finding, no proof. Made-up products; each case is matched inside the
// window too, which shows what the old CVE no longer says.
func TestWindow_AnOldCVEOpensOnlyASureFinding(t *testing.T) {
	t.Parallel()
	quill := func(mod func(*Vuln)) Vuln {
		v := quillOld(false)
		if mod != nil {
			mod(&v)
		}
		return v
	}
	keyed := func(v *Vuln) { v.Vendor, v.Product = "Acme", "Quillpad" } // an exploited-list key reaches the line by its name
	quillKeyed := func(version string) Asset {
		a := quillDevice("a-2", version)
		a.Software[0].KevKeys = []string{"acme|quillpad"}
		return a
	}
	ssl := silPkg("s-rssl", "OpenSSL", "OpenSSL", "3.0.7", "1:3.0.7-27.el9", "openssl", "openssl|openssl")
	ssl.PkgOrigin = PkgOriginDistribution
	rocky := Asset{ID: "a-2", Name: "host-02", OS: silRocky, AgentOS: silRocky, Software: []Software{ssl}}
	widgetSW := func(confirmed bool) Asset {
		s := Software{ID: "s-w", Display: "Widget Studio Player 3.2.1 (x64)", Vendor: "Acme Software, Inc.", Product: "Widget Studio Player 3.2.1 (x64)", Version: "3.2.1",
			Source: "agent", AIProduct: &AIProduct{Vendor: "acme", Product: "widget_studio", Title: "Acme Widget Studio", Publisher: "acme", Name: "widget studio"}}
		if confirmed {
			s.AIProduct.Confirmed = &IdentityConfirmation{By: "qa@example.com", At: t0.Add(-time.Hour)}
		}
		return Asset{ID: "a-2", Name: "pc-02", OS: "Microsoft Windows 11 Pro", Software: []Software{s}}
	}
	widget := Vuln{CVE: "CVE-2024-71003", NVDAnswered: true, Origin: RangeNVD, Published: t0.AddDate(-2, 0, 0),
		Affected: []Affected{uncAff("cpe:2.3:a:acme:widget_studio:*:*:*:*:*:*:*:*", "3.3.0")}}
	for _, c := range []struct {
		name     string
		a        Asset
		v        Vuln
		finding  bool // outside the window: a finding
		inWindow bool // inside it, the same pair says something: a finding or something else (else the case shows nothing)
	}{
		{"the agent's version inside a bounded range", quillDevice("a-2", "2.4.0"), quill(nil), true, true},
		{"the device's SNMP answer inside a bounded range", func() Asset { a := quillDevice("a-2", "2.4.0"); a.Software[0].Source = "snmp"; return a }(), quill(nil), true, true},
		// a banner's version is never compared for a CVE on no exploited list (trustedReading): asked about inside the window, nothing
		// outside it
		{"a banner's version inside a bounded range", func() Asset { a := quillDevice("a-2", "2.4.0"); a.Software[0].Source = "nmap"; return a }(), quill(nil), false, true},
		{"past the fix", quillDevice("a-2", "2.6.0"), quill(nil), false, false},
		{"no version", quillDevice("a-2", ""), quill(keyed), false, true},
		{"the product alone, with a scan template", quillKeyed(""), quill(func(v *Vuln) { keyed(v); v.HasTemplate = true }), false, true},
		{"every version, by the CVE record", quillDevice("a-2", "2.4.0"), quill(func(v *Vuln) {
			v.Affected = []Affected{{CPE: "cpe:2.3:a:acme:quillpad:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "0"}}}
		}), false, true},
		{"every version, keyed", quillKeyed("2.4.0"), quill(func(v *Vuln) {
			keyed(v)
			v.Affected = []Affected{{CPE: "cpe:2.3:a:acme:quillpad:*:*:*:*:*:*:*:*"}}
		}), false, true},
		{"a distribution's package, the upstream range only", rocky, oldSSL(false), false, true},
		{"a distribution's package, the distribution's row", rocky, oldSSL(false, silRow(DistroRHEL, "9", "openssl", "fixed", "1:3.0.7-30.el9")), true, true},
		{"the AI's choice of product", widgetSW(false), widget, false, true},
		{"a person confirmed the product", widgetSW(true), widget, true, true},
		{"published more than ten years ago", quillDevice("a-2", "2.4.0"), quill(func(v *Vuln) { v.Published = t0.AddDate(-EvidenceAge, 0, -1) }), false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			in := MatchAsset(c.a, []Vuln{c.v}, nil, t0)
			if said := len(in.New) > 0 || len(oldSaid(in, c.v.CVE)) > 0; said != c.inWindow {
				t.Fatalf("inside the window: new %+v, said %v", in.New, oldSaid(in, c.v.CVE))
			}
			old := c.v
			old.OutsideWindow = true
			out := MatchAsset(c.a, []Vuln{old}, nil, t0)
			if (len(out.New) == 1) != c.finding || len(out.New) > 1 {
				t.Errorf("outside the window: new %+v, want a finding %v", out.New, c.finding)
			}
			if said := oldSaid(out, c.v.CVE); len(said) > 0 {
				t.Errorf("outside the window, on a line with no finding of it: %v", said)
			}
		})
	}
}

// Both match paths (the pass over every device and the match of one device) open the old CVE's sure finding on a device that has none
// of it, and ask nothing of a device without a version; the device that held its finding keeps it.
func TestWindow_AnOldCVEOpensASureFindingOnEveryPath(t *testing.T) {
	t.Parallel()
	for _, pass := range []bool{true, false} {
		t.Run(fmt.Sprintf("pass=%v", pass), func(t *testing.T) {
			t.Parallel()
			e, match := oldQuillWorld(t, true)
			match()
			e.advance(time.Hour)
			e.feeds.vulns = []Vuln{quillOld(true)}
			e.device(quillDevice("a-2", "2.4.0"))
			e.device(quillDevice("a-3", ""))
			e.inv.assets["a-2"] = AssetView{ID: "a-2", Hostname: ptr("app02"), IP: "192.0.2.12", Kind: "server"}
			e.inv.assets["a-3"] = AssetView{ID: "a-3", Hostname: ptr("app03"), IP: "192.0.2.13", Kind: "server"}
			if pass {
				match()
			} else {
				for _, id := range []string{"a-2", "a-3"} {
					if _, err := e.svc.OnMatchChanged(t.Context(), id); err != nil {
						t.Fatal(err)
					}
				}
			}
			if n := e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'a-1' AND state = 'open'`); n != 1 {
				t.Fatalf("a-1's finding: %d open", n)
			}
			if n := e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'a-2' AND state = 'open' AND detected = 1 AND basis = 'device_version'`); n != 1 {
				t.Fatalf("%d sure findings of the old CVE on a-2", n)
			}
			if n := e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'a-3'`); n != 0 {
				t.Fatalf("%d findings of the old CVE on a device without a version", n)
			}
			if n := e.count(`SELECT count(*) FROM fnd_question WHERE asset_id <> 'a-1'`); n != 0 {
				t.Fatalf("%d questions about the old CVE on devices that had no finding of it", n)
			}
		})
	}
}

// The hold is per line: a device that holds a finding of an old CVE on one line gains another line of the product after the CVE left
// the window (a second install, a new line, a merged device). That line is read as any line with no finding of it: its own sure finding
// when its version is affected, else nothing, never a question; the held line is still judged. Both match paths.
func TestWindow_AnOldCVEOnAnotherLine(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"2.3.0", "2.6.0", ""} {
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
				if n := e.count(`SELECT count(*) FROM fnd_finding WHERE software_id = 's-a-1' AND state = 'open' AND detected = 1`); n != 1 {
					t.Fatalf("the held line's finding: %d open", n)
				}
				want := map[string]int{"2.3.0": 1}[version]
				if n := e.count(`SELECT count(*) FROM fnd_finding WHERE software_id = 's-a-1b' AND state = 'open' AND detected = 1`); n != want {
					t.Fatalf("the other line: %d findings, want %d", n, want)
				}
				if n := e.count(`SELECT count(*) FROM fnd_question WHERE asset_id = 'a-1'`); n != 0 {
					t.Fatalf("%d questions about the old CVE", n)
				}
			})
		}
	}
}

// Of an old CVE's matches on a device's other lines, only the sure ones become the finding's other lines (otherLines) or anything at
// all: a line of the product the key names without a version, whose version is asked for inside the window, says nothing outside it.
func TestWindow_OtherLinesTakeOnlySureLines(t *testing.T) {
	t.Parallel()
	v := quillOld(false)
	v.Vendor, v.Product = "Acme", "Quillpad"
	a := quillDevice("a-2", "2.4.0")
	sib := quillDevice("a-2", "").Software[0]
	sib.ID, sib.KevKeys = "s-a-2b", []string{"acme|quillpad"}
	a.Software = append(a.Software, sib)
	in := MatchAsset(a, []Vuln{v}, nil, t0)
	if len(in.New) != 1 || len(oldSaid(in, v.CVE)) == 0 {
		t.Fatalf("inside the window: new %+v, said %v: want the finding and the other line's version asked for", in.New, oldSaid(in, v.CVE))
	}
	v.OutsideWindow = true
	out := MatchAsset(a, []Vuln{v}, nil, t0)
	if len(out.New) != 1 || out.New[0].SoftwareID != "s-a-2" || len(out.New[0].Lines) != 0 {
		t.Fatalf("outside the window: new %+v", out.New)
	}
	if said := oldSaid(out, v.CVE); len(said) > 0 {
		t.Fatalf("outside the window: %v", said)
	}
}

// A line that holds a finding of an old CVE is judged in full, its question too (window-undecided needs it): when the distribution's data
// stops naming the CVE, the held line's finding is asked about (distro_not_listed) and held, while another device with the same package
// and no finding of it is asked nothing. Both match paths.
func TestWindow_AHeldLineKeepsItsQuestion(t *testing.T) {
	t.Parallel()
	for _, pass := range []bool{true, false} {
		t.Run(fmt.Sprintf("pass=%v", pass), func(t *testing.T) {
			t.Parallel()
			e, match := sslWorld(t, pass)
			match()
			if f := e.only(t); f.State != StateOpen || !f.Detected {
				t.Fatalf("seeded: %+v", f)
			}
			e.advance(time.Hour)
			two := e.inv.match["a-1"]
			two.ID, two.Name = "a-2", "host-02"
			e.device(two)
			e.inv.assets["a-2"] = AssetView{ID: "a-2", Hostname: ptr("host-02"), IP: "192.0.2.32", Kind: "server", Approved: true}
			e.feeds.vulns = []Vuln{oldSSL(true)} // Red Hat lists nothing for the CVE now: the pair is undecided
			match()
			if !pass {
				if _, err := e.svc.OnMatchChanged(t.Context(), "a-2"); err != nil {
					t.Fatal(err)
				}
			}
			if n := e.count(`SELECT count(*) FROM fnd_question WHERE asset_id = 'a-1' AND (cve = '` + cveOldSSL + `' OR detail LIKE '%` + cveOldSSL + `%')`); n == 0 {
				t.Fatal("the held line was asked nothing")
			}
			if f := e.only(t); f.State != StateOpen {
				t.Fatalf("the held line's finding: %+v", f)
			}
			if n := e.count(`SELECT count(*) FROM fnd_question WHERE asset_id = 'a-2'`); n != 0 {
				t.Fatalf("%d questions on a device with no finding of the old CVE", n)
			}
			if n := e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'a-2'`); n != 0 {
				t.Fatalf("%d findings on a-2", n)
			}
		})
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

// cveOldSSL is a made-up CVE of OpenSSL 3.0 to 3.5, published two years before the tests' day, on no exploited list.
const cveOldSSL = "CVE-2024-71002"

// oldSSL is cveOldSSL's catalogue entry as a box with Red Hat's data on reads it, outside the reporting window when outside is set,
// with the distribution rows rows (none: Red Hat lists nothing for the CVE, so the match asks distro_not_listed of a Red Hat build).
func oldSSL(outside bool, rows ...DistroFix) Vuln {
	return Vuln{CVE: cveOldSSL, NVDAnswered: true, Origin: RangeNVD, Published: t0.AddDate(-2, 0, 0), OutsideWindow: outside, Distro: rows,
		DistroOn: map[string]bool{DistroRHEL: true},
		Affected: []Affected{{CPE: "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "3.0", EndExcl: "3.6"}}}}
}

// sslWorld is device a-1 on Rocky Linux 9 with Red Hat's OpenSSL build 3.0.7 (line s-rssl), cveOldSSL inside the window with Red Hat's
// row fixing it in a later build. match is the pass over every device (pass) or the match of a-1 alone.
func sslWorld(t *testing.T, pass bool) (e *env, match func()) {
	t.Helper()
	e = newEnv(t)
	ssl := silPkg("s-rssl", "OpenSSL", "OpenSSL", "3.0.7", "1:3.0.7-27.el9", "openssl", "openssl|openssl")
	ssl.PkgOrigin = PkgOriginDistribution
	e.inv.match = map[string]Asset{"a-1": {ID: "a-1", Name: "host-01", OS: silRocky, AgentOS: silRocky, Software: []Software{ssl}}}
	e.inv.assets = map[string]AssetView{"a-1": {ID: "a-1", Hostname: ptr("host-01"), IP: "192.0.2.31", Kind: "server", Approved: true}}
	e.feeds.vulns = []Vuln{oldSSL(false, silRow(DistroRHEL, "9", "openssl", "fixed", "1:3.0.7-30.el9"))}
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

// windowRHELWorld is sslWorld with a-1's finding of cveOldSSL open as affected, then closed as outside_window the way an earlier
// release closed it (or by a person's mark that close left no longer detected, when person is set).
func windowRHELWorld(t *testing.T, pass, person bool) (e *env, id string, match func()) {
	t.Helper()
	e, match = sslWorld(t, pass)
	match()
	f := e.only(t)
	if f.State != StateOpen || !f.Detected {
		t.Fatalf("seeded: %+v", f)
	}
	id = f.ID
	e.advance(time.Hour)
	at := store.FormatTS(*e.clock)
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
		if person { // a person's "not relevant", then the earlier releases' window close of it
			if _, err := tx.ExecContext(t.Context(), `UPDATE fnd_finding SET state = 'handled', resolution = 'not_relevant', via = 'person',
resolved_by = 'qa@example.com', resolved_at = ?, detected = 0 WHERE id = ?`, at, id); err != nil {
				return err
			}
			_, err := tx.ExecContext(t.Context(), `INSERT INTO fnd_finding_event (finding_id, ts, actor, kind, detail)
VALUES (?, ?, 'system', 'no_longer_detected', '{"via":"outside_window"}')`, id, at)
			return err
		}
		_, err := tx.ExecContext(t.Context(), `UPDATE fnd_finding SET state = 'handled', resolution = 'not_relevant', via = 'outside_window',
resolved_by = ?, resolved_at = ?, detected = 0 WHERE id = ?`, SystemUser, at, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Hour)
	return e, id, match
}

// A finding an earlier release closed only because its CVE grew older than the reporting window, whose pair the match now asks a
// question about (Red Hat lists nothing for the CVE: distro_not_listed), is undecided: it opens again held, never stays "not relevant"
// beside an open question, and its history says why. Without a question it stays as it is; a person's close is never touched. A
// person's own "not affected" answer to the pair's question closes it as their answer, whether they gave it before this build's first
// match or after it reopened; an answer Ignore questions wrote or one taken from the AI's proposal is no such answer (the question is
// not open, so the close stays as it is). After their "affected" answer it stays open. Both match paths.
func TestWindow_AWindowCloseBesideAnOpenQuestionIsUndecided(t *testing.T) {
	t.Parallel()
	answer := func(answer string) func(*env, Finding) {
		return func(e *env, f Finding) {
			qs, err := questionsOf(e.t.Context(), e.db.Reader(), "a-1")
			if err != nil {
				e.t.Fatal(err)
			}
			i := slices.IndexFunc(qs, func(q Question) bool { return q.CVE == cveOldSSL && q.SoftwareID == "s-rssl" && q.Answer == "" })
			if i < 0 {
				e.t.Fatalf("no open question of the pair: %+v", qs)
			}
			got, err := e.svc.AnswerQuestion(e.t.Context(), qs[i].ID, answer, "The build has the flaw: checked the changelog.", "qa@example.com")
			if err != nil || answer == AnswerAffected && got != f.ID {
				e.t.Fatalf("answering %s: %q %v", answer, got, err)
			}
		}
	}
	for _, c := range []struct {
		name     string
		person   bool   // the close is a person's
		after    Vuln   // the catalogue entry at the match
		answered string // how the pair's question was answered "not affected" before the match (answered_how; "" not answered)
		state    State  // the finding after the match
		via      Via    // its way when handled
		held     bool   // open, held by the closing gate's cause, with the window's reason in its history
		then     func(*env, Finding)
		thenVia  Via // after then and one more match: handled this way ("" open and confirmed)
	}{
		{name: "an open question", after: oldSSL(true), state: StateOpen, held: true},
		{name: "no question, the distribution's fix installed", after: oldSSL(true, silRow(DistroRHEL, "9", "openssl", "fixed", "1:3.0.7-20.el9")),
			state: StateHandled, via: ViaOutsideWindow},
		{name: "a person's close", person: true, after: oldSSL(true), state: StateHandled, via: ViaPerson},
		{name: "answered not affected before the match", after: oldSSL(true), answered: AnsweredByPerson, state: StateHandled, via: ViaPerson},
		{name: "ignored before the match", after: oldSSL(true), answered: AnsweredIgnored, state: StateHandled, via: ViaOutsideWindow},
		{name: "the AI's proposal taken before the match", after: oldSSL(true), answered: AnsweredProposal, state: StateHandled, via: ViaOutsideWindow},
		{name: "then answered not affected", after: oldSSL(true), state: StateOpen, held: true, then: answer(AnswerNotAffected), thenVia: ViaPerson},
		{name: "then answered affected", after: oldSSL(true), state: StateOpen, held: true, then: answer(AnswerAffected)},
	} {
		for _, pass := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/pass=%v", c.name, pass), func(t *testing.T) {
				t.Parallel()
				e, id, match := windowRHELWorld(t, pass, c.person)
				if c.answered != "" {
					if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
						_, err := tx.ExecContext(t.Context(), `INSERT INTO fnd_question (id, asset_id, software_id, cve, kind, cves, asked_at, answer,
answered_by, answered_at, answered_how) VALUES ('q-answered', 'a-1', 's-rssl', ?, 'no_range_data', 1, ?, 'not_affected', 'qa@example.com', ?, ?)`,
							cveOldSSL, store.FormatTS(*e.clock), store.FormatTS(*e.clock), c.answered)
						return err
					}); err != nil {
						t.Fatal(err)
					}
				}
				e.feeds.vulns = []Vuln{c.after}
				match()
				f := e.only(t)
				t.Logf("after the match: %s %s %s detected=%v held=%q", f.State, f.Resolution, f.Via, f.Detected, f.held())
				if f.ID != id || f.State != c.state || f.State == StateHandled && f.Via != c.via || c.held != (f.held() != "") ||
					f.State == StateOpen && !f.Detected {
					t.Fatalf("want %s %q held=%v, got %+v", c.state, c.via, c.held, f)
				}
				if c.answered == AnsweredByPerson && f.ResolvedBy != "qa@example.com" {
					t.Fatalf("the answer's close is not the person's: %+v", f)
				}
				open := e.count(`SELECT count(*) FROM fnd_question WHERE asset_id = 'a-1' AND cve = '` + cveOldSSL + `' AND answer IS NULL
AND json_extract(detail, '$.undecided.reason') = '` + DistroNotListed + `'`)
				if c.held {
					if open == 0 {
						t.Fatal("held with no open question beside it: the case asks nothing")
					}
					evs, err := e.svc.Events(t.Context(), id)
					if err != nil {
						t.Fatal(err)
					}
					i := slices.IndexFunc(evs, func(ev Event) bool { return ev.Kind == EvReopened && ev.Detail.Why == WhyUndecided })
					if i < 0 || !strings.Contains(evs[i].Detail.Note, "older than the reporting window") || e.heldEvents(t, id) != 1 {
						t.Fatalf("the history does not say why it came back: %+v", evs)
					}
				}
				if c.then == nil {
					return
				}
				c.then(e, f)
				e.advance(time.Hour)
				match()
				g := e.only(t)
				switch {
				case c.thenVia == "" && (g.State != StateOpen || !g.Detected || !g.Confirmed()):
					t.Fatalf("after the person's answer: want open and confirmed, got %+v", g)
				case c.thenVia != "" && (g.State != StateHandled || g.Via != c.thenVia || g.ResolvedBy != "qa@example.com"):
					t.Fatalf("after the person's answer: want handled %s by them, got %+v", c.thenVia, g)
				}
			})
		}
	}
}

// The reopen of a window close beside an open question is no news: no status change goes out (no response rule or notice runs on it),
// while its history and the audit log say it came back and why. The closed row here is urgent enough to be announced (layer 4).
func TestWindow_TheUndecidedReopenIsRecordedNotAnnounced(t *testing.T) {
	t.Parallel()
	for _, pass := range []bool{true, false} {
		t.Run(fmt.Sprintf("pass=%v", pass), func(t *testing.T) {
			t.Parallel()
			e, id, match := windowRHELWorld(t, pass, false)
			if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
				_, err := tx.ExecContext(t.Context(), `UPDATE fnd_finding SET urgency = 4 WHERE id = ?`, id)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			e.feeds.vulns = []Vuln{oldSSL(true)}
			e.pub.take()
			match()
			if f := e.only(t); f.State != StateOpen || f.held() == "" {
				t.Fatalf("not reopened held: %+v", f)
			}
			for _, p := range e.pub.take() {
				if p.Name == EventStatusChanged {
					t.Fatalf("the undecided reopen was announced: %+v", p.Payload)
				}
			}
			if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.status' AND target = '` + id + `'
AND detail LIKE '%reopened%older than the reporting window%'`); n != 1 {
				t.Fatalf("%d audit rows of the reopen", n)
			}
			r, err := e.svc.Get(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(r.History, func(h HistoryEntry) bool {
				return h.Action == "reopened" && strings.Contains(h.Note, "older than the reporting window")
			}) {
				t.Fatalf("the history does not say it came back: %+v", r.History)
			}
		})
	}
}

// A person's reopen of what the earlier releases' window close left (its own outside_window close, or a person's mark it left no longer
// detected) opens it held for the closing gate at the next match: the reopen never closes it again as outside_window.
func TestWindow_APersonsReopenOfAWindowCloseIsHeld(t *testing.T) {
	t.Parallel()
	base := Finding{ID: "f-1", AssetID: "a-1", CVE: cveOldQuill, SoftwareID: "s-1", Basis: DetectDeviceVersion, Verified: VerifiedNo,
		RangeOrigin: RangeNVD, MatchedVersion: "2.4.0", Fix: Fix{Kind: FixUnknown}, FixKey: "acme|quillpad|unknown|", Urgency: 5, UrgencyAt: t0,
		FirstSeen: t0, LastSeen: t0, UpdatedAt: t0, State: StateHandled, Resolution: ResolutionNotRelevant, ResolvedAt: t0}
	window, person := base, base
	window.Via, window.ResolvedBy = ViaOutsideWindow, SystemUser
	person.Via, person.ResolvedBy = ViaPerson, "qa@example.com"
	for _, c := range []struct {
		name string
		f    Finding
		via  Via // lastGone: how the data last said it went away
	}{
		{"its own outside_window close", window, ViaOutsideWindow},
		{"a person's mark the window close left no longer detected", person, ViaOutsideWindow},
	} {
		g, evs, err := Transition(c.f, Trigger{Kind: TrReopen, At: t0.Add(time.Hour), Actor: "qa@example.com", Via: c.via})
		if err != nil {
			t.Fatal(err)
		}
		if g.State != StateOpen || !g.Detected || g.held() != CauseNoProof || !slices.ContainsFunc(evs, func(e Event) bool { return e.Kind == EvHeld }) {
			t.Errorf("%s: want open, held by %s; got %s %s detected=%v held=%q", c.name, CauseNoProof, g.State, g.Via, g.Detected, g.held())
		}
	}
}
