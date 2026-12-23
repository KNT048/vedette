package reports

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// The network of the brief tests: a firewall and a hypervisor with exploited flaws an update fixes, a switch whose named update is on
// another release line, a PC, a device not added, a server on Windows 10 with fixes only in extended support, and devices nobody can check.
func briefEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	ref := func(id, name string, added bool) DeviceRef { return DeviceRef{ID: id, Name: name, Added: added} }
	fw, esx, sw, pc, lap := ref("a-fw", "edge-fw", true), ref("a-esx", "VMware ESXi 01", true), ref("a-sw", "core-switch", true), ref("a-pc", "pc-07", true), ref("a-lap", "laptop-12", false)
	view := func(id string, d DeviceRef, product string, urgency int, first string) FindingView {
		return FindingView{ID: id, CVE: "CVE-2026-" + strings.TrimPrefix(id, "f"), Device: d, Product: product, Version: "1.0", Status: layerCode(urgency), Urgency: urgency,
			Severity: sev("critical", 9.8), Verification: byDevice, FirstSeen: at(first), Events: []FindingEvent{created(first)}}
	}
	old, recent := "2026-10-01T09:00:00Z", "2026-11-09T09:00:00Z"
	e.views.vs = []FindingView{view("f1001", fw, "FortiGate", 2, old), view("f1002", fw, "FortiGate", 2, recent), view("f2001", esx, "VMware ESXi", 2, old),
		view("f3001", sw, "Junos OS", 2, old), view("f3002", sw, "Junos OS", 2, old), view("f4001", pc, "7-Zip", 2, recent), view("f4002", pc, "Nmap", 3, recent),
		view("f5001", lap, "7-Zip", 2, recent), view("f6001", pc, "Chrome", 5, recent)}
	none := fix("unknown", "Junos OS", "")
	e.views.first = []FirstStep{
		{DeviceID: fw.ID, Product: "FortiGate", Version: "7.2.5", Fix: fix("update", "FortiGate", "7.6.7"), Infra: true,
			Findings: []StepFinding{{ID: "f1001", Due: "2026-01-30", Ransomware: true, Published: "2026-01-20"}, {ID: "f1002", Published: "2026-11-06"}}},
		{DeviceID: esx.ID, Product: "VMware ESXi", Version: "8.0.3", Fix: fix("update", "VMware ESXi", "8.0 U3m"), Infra: true, Findings: []StepFinding{{ID: "f2001", Due: "2026-12-01"}}},
		{DeviceID: sw.ID, Product: "Junos OS", Version: "15.1R7.9", Fix: fix("update", "Junos OS", "23.2R2"), Infra: true, LineChange: true, Findings: []StepFinding{{ID: "f3001", Rest: &none}, {ID: "f3002"}}},
		{DeviceID: pc.ID, Product: "7-Zip", Fix: fix("update", "7-Zip", "24.09"), Computer: true, Findings: []StepFinding{{ID: "f4001", Published: "2025-02-01"}}},
		{DeviceID: lap.ID, Product: "7-Zip", Fix: fix("update", "7-Zip", "24.09"), Computer: true, Findings: []StepFinding{{ID: "f5001", Published: "2025-02-01"}}},
		{DeviceID: pc.ID, Product: "Nmap", Fix: fix("none_yet", "Nmap", ""), Computer: true, Findings: []StepFinding{{ID: "f4002"}}},
		{DeviceID: pc.ID, Product: "Chrome", Fix: fix("update", "Chrome", "159"), Computer: true, Findings: []StepFinding{{ID: "f6001", Published: "2026-11-08"}}},
	}
	e.inv.devs = []Device{{ID: fw.ID, Name: fw.Name, Approved: true, Checked: true}, {ID: esx.ID, Name: esx.Name, Approved: true, Checked: true}, {ID: sw.ID, Name: sw.Name, Approved: true, Checked: true},
		{ID: pc.ID, Name: pc.Name, Approved: true, Checked: true, Agent: true}, {ID: "a-box", Name: "vedette", Approved: true, Box: true},
		{ID: "a-tv", Name: "tv", Approved: true, CheckMuted: true}, {ID: "a-ap", Name: "ap-1", Approved: true, CannotCheck: true}, {ID: lap.ID, Name: lap.Name, Checked: true}}
	return e
}

func (e *env) brief(t *testing.T) (*Brief, Document) {
	t.Helper()
	doc, err := e.svc.Document(e.ctx())
	mustNoErr(t, err)
	if doc.Brief == nil || doc.Plan == nil {
		t.Fatal("the document has no management page or work plan")
	}
	return doc.Brief, doc
}

// INV-16: the figures of the management page are those of the sections: devices as the Devices page counts them, a device not added
// apart, only a date already past is overdue, a hidden "can't check" marker still counts as not checked, the box checks itself.
func TestBriefFigures(t *testing.T) {
	t.Parallel()
	b, doc := briefEnv(t).brief(t)
	if b.Level != LevelAct || b.Devices != 7 || b.AtRisk != 4 || b.AtRiskOther != 1 || b.Exploited != 7 || b.Overdue != 1 || b.Checked != 5 || b.Unchecked != 2 {
		t.Errorf("figures = %+v", b)
	}
	if b.PlanSteps != 5 || b.PlanPCs != 2 || b.NextSteps != 1 || b.OpenNow != doc.Open.Total || b.NoExploit != 1 {
		t.Errorf("plan figures = %+v", b)
	}
	// f1002 (6 Nov) and f6001 (8 Nov) were published in the period; f4002's date is not known and is not claimed
	if b.NewOpen != 5 || b.Published == nil || *b.Published != 2 {
		t.Errorf("new open %d, published %v", b.NewOpen, b.Published)
	}
	p := doc.Plan
	if p.FirstSteps != 5 || p.Exploited != 7 || p.FirstFindings != 7 || p.Open != 9 || p.NextSteps != 1 || p.NextNoFix != 1 || len(p.First) != 5 || p.First[0].Steps[0].Due != "2026-01-30" {
		t.Errorf("plan = %+v", p)
	}
}

// INV-16: what is asked of management. A release on another line is never a maintenance window: the device may not run it.
func TestBriefDecisions(t *testing.T) {
	t.Parallel()
	b, _ := briefEnv(t).brief(t)
	var keys []string
	for _, d := range b.Decisions {
		keys = append(keys, d.Key)
	}
	if !slices.Equal(keys, []string{"maintenance", "replace:a-sw", "coverage"}) {
		t.Fatalf("decisions = %v", keys)
	}
	if ask, why := b.Decisions[0].Words(); ask != "Approve a maintenance window for FortiGate (edge-fw) and VMware ESXi 01." ||
		why != "They carry 3 flaws with known attacks, 1 used in ransomware attacks. Updating can interrupt the network or the services on it, so it needs an agreed time." {
		t.Errorf("maintenance = %q / %q", ask, why)
	}
	if ask, why := b.Decisions[1].Words(); ask != "Replace core-switch, or isolate it from the network." ||
		why != "It has 2 flaws with known attacks, and the update named for it (23.2R2) is on another release line than 15.1R7.9: this device may not run it. 1 of them has no known fixed release." {
		t.Errorf("replace = %q / %q", ask, why)
	}
	if _, why := b.Decisions[2].Words(); why != "1 device has it. This report cannot say whether the 2 devices Vedette can't check are safe." {
		t.Errorf("coverage = %q", why)
	}
}

// Extended support is money, an end of life is a replacement on any device, and few unchecked devices ask for nothing.
func TestDecisionsOfPaidAndEndOfLife(t *testing.T) {
	t.Parallel()
	mk := func(id string, f Fix) openStep {
		r := row{f: FindingView{ID: id, Urgency: 2, Device: DeviceRef{ID: "a-" + id, Name: id, Added: true}}}
		return openSteps([]row{r}, []FirstStep{{Product: f.Product, Fix: f, Findings: []StepFinding{{ID: id}}}})[0]
	}
	esu := fix("os_update", "Windows 10 22H2", "19045.6000")
	esu.Channel = "esu"
	nas := mk("nas", fix("end_of_life", "QTS 4", ""))
	nas.st.Infra = true
	flash := fix("end_of_life", "Flash Player", "")
	ds, more := decisionsOf([]openStep{mk("pc", esu), nas, mk("pc-1", flash), mk("pc-2", flash)}, []DeviceRef{{ID: "x"}}, 50, 3, nil)
	if len(ds) != 3 || more != 0 || ds[0].Kind != DecideReplace || !ds[0].EndOfLife || ds[1].Kind != DecideRetire || ds[1].Findings != 2 || ds[2].Kind != DecidePaid {
		t.Fatalf("decisions = %+v", ds)
	}
	// an application at its end of life never costs a person their PC
	if ask, _ := ds[1].Words(); ask != "Remove or replace Flash Player on pc-1 and pc-2." {
		t.Errorf("ask = %q", ask)
	}

	// more devices to replace than fit are counted, never drop another kind of decision, and one left out makes room for the next
	var many []openStep
	for _, id := range []string{"n1", "n2", "n3", "n4", "n5"} {
		o := mk(id, fix("end_of_life", "QTS 4", ""))
		o.st.Infra = true
		many = append(many, o, o)
	}
	ds, more = decisionsOf(append(many, mk("pc", esu)), []DeviceRef{{ID: "x"}}, 5, 3, []string{"replace:a-n1"})
	if len(ds) != 6 || more != 1 || !ds[0].Hidden || ds[1].Findings != 2 || ds[4].Kind != DecidePaid || ds[5].Kind != DecideCoverage {
		t.Errorf("%d more, decisions = %+v", more, ds)
	}
}

// What the plan removes counts only what an update is known to fix: the switch's release removes nothing.
func TestBriefStepsRemoveOnlyWhatIsFixed(t *testing.T) {
	t.Parallel()
	b, _ := briefEnv(t).brief(t)
	var got []int
	for _, s := range b.Steps {
		got = append(got, s.Left)
	}
	if !slices.Equal(got, []int{7, 5, 3, 2}) || b.Steps[2].Device == nil || b.Steps[2].Device.ID != "a-fw" {
		t.Errorf("steps = %+v", b.Steps)
	}
}

// One update is one update however many flaws it closed, and software that went away is none.
func TestBriefUpdatesSeen(t *testing.T) {
	t.Parallel()
	h := func(product, via, to string) row {
		x := &Handled{Resolution: "patched", Via: via, By: "system"}
		if to != "" {
			x.ToVersion = &to
		}
		return row{f: FindingView{Product: product, Device: devWS}, h: history{handled: x}}
	}
	var b Brief
	b.updatesOf([]row{h("Chrome", "version_moved", "159"), h("Chrome", "version_moved", "159"), h("WinRAR", "version_moved", "7"), h("FortiGate", "software_removed", "")})
	if b.Updates != 2 || b.UpdatesTop == nil || b.UpdatesTop.Product != "Chrome" || b.UpdatesTop.Findings != 2 {
		t.Errorf("updates = %d, top %+v", b.Updates, b.UpdatesTop)
	}
}

// A laptop that touched the decoy in eight alerts is one event; a closed alert and an admin page behind the firewall are none.
func TestBriefUnexplained(t *testing.T) {
	t.Parallel()
	e := briefEnv(t)
	e.det.counts = []DetectionCount{{Kind: "trap", N: 8, LastAt: t0}}
	g := DetectionGroup{Kind: "trap", Title: "touched the decoy", Severity: "critical", DeviceID: "a-lap", Incidents: 8, Open: 8, OpenCritical: 8, Hits: 22, FirstAt: t0.Add(-time.Hour), LastAt: t0.Add(-time.Minute)}
	closed := g
	closed.DeviceID, closed.Open, closed.OpenCritical = "a-pc", 0, 0
	mixed := closed // a critical alert somebody closed, and a high one still open
	mixed.Open = 1
	e.det.groups = nil
	for range maxAlertGroups { // closed alerts, newer than the open one, never push it out
		e.det.groups = append(e.det.groups, closed)
	}
	e.det.groups = append(e.det.groups, mixed, g)
	e.exp.ts = []ExposureTarget{{TargetID: "t", Value: "198.51.100.7", LastScanAt: sp("2026-11-04T09:00:00.000Z"),
		TopIssues: []ExposureIssue{{AdminPage: true, Engine: "surface", Severity: "high", Title: "Admin page of FortiGate open to the Internet"}, {Engine: "surface", Severity: "high", Title: "Certificate of www has expired"}}}}
	b, doc := e.brief(t)
	var got []string
	for _, u := range b.Unexplained {
		got = append(got, u.Line(time.UTC))
	}
	want := []string{"Admin page of FortiGate open to the Internet (198.51.100.7), last checked 4 Nov 2026. Confirm it is closed.",
		"laptop-12 touched a decoy 22 times, last on 11 Nov 2026. Nobody should: it was a test, or someone is exploring the network."}
	if !slices.Equal(got, want) {
		t.Errorf("unexplained = %q", got)
	}
	if n := len(doc.Detections.Groups); n != maxAlertGroups || doc.Detections.Groups[0].Open == 0 || doc.Detections.Groups[1].Open == 0 {
		t.Errorf("groups = %+v", doc.Detections.Groups)
	}
}

// A flaw a measure blocks is still there: the page says so beside its headline.
func TestBriefSaysWhatIsOnlyMitigated(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.inv.devs = []Device{{ID: devWeb.ID, Name: devWeb.Name, Approved: true, Checked: true}}
	m := handledEv("2026-10-06T12:00:00Z", "mitigated", "person", "it@acme.example", nil, nil, nil, nil)
	e.views.vs = []FindingView{{ID: "f", CVE: "CVE-2021-44228", Device: devWeb, Product: "Log4j", Status: "mitigated", Urgency: 2, Handled: m.Handled, FirstSeen: at("2026-10-01T12:00:00Z"),
		Events: []FindingEvent{created("2026-10-01T12:00:00Z"), m}}}
	if b, _ := e.brief(t); b.Mitigated != 1 || b.Lead() != "1 more flaw with known attacks is blocked by a measure, not fixed." {
		t.Errorf("mitigated %d, lead %q", b.Mitigated, b.Lead())
	}
}

// A decision left out while the report goes does not keep its note for the next one; a note written meanwhile stays.
func TestNoteWrittenDuringASendStays(t *testing.T) {
	t.Parallel()
	e := briefEnv(t)
	_, err := e.svc.SaveDefinition(e.ctx(), "admin@acme.example", DefinitionInput{Name: "R", Options: DefaultOptions, Recipients: []string{"it@acme.example"}})
	mustNoErr(t, err)
	send := func(during Draft) string {
		t.Helper()
		_, err := e.svc.SaveDraft(e.ctx(), "op@acme.example", Draft{Note: "first"})
		mustNoErr(t, err)
		e.mail.during = func() { _, err := e.svc.SaveDraft(e.ctx(), "op@acme.example", during); mustNoErr(t, err) }
		_, err = e.svc.SendNow(e.ctx(), "op@acme.example")
		mustNoErr(t, err)
		d, err := e.svc.Draft(e.ctx())
		mustNoErr(t, err)
		return d.Note
	}
	if n := send(Draft{Note: "first", Hidden: []string{"coverage"}}); n != "" {
		t.Errorf("a choice made during the send kept the note %q", n)
	}
	if n := send(Draft{Note: "second"}); n != "second" {
		t.Errorf("the note written during the send is %q", n)
	}
}

// A report never says all is well about a network it could not look at.
func TestBriefLevels(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.inv.devs = []Device{{ID: "a", Name: "tv", Approved: true, CannotCheck: true}}
	if b, _ := e.brief(t); b.Level != LevelUnknown {
		t.Errorf("nothing checked: %s", b.Level)
	}
	e.inv.devs = []Device{{ID: "a", Name: "pc", Approved: true, Checked: true}}
	if b, _ := e.brief(t); b.Level != LevelClear {
		t.Errorf("checked, nothing open: %s", b.Level)
	}
}

// The draft: an operator's note and the decisions left out. Both show in the document; the sent one drops what was left out and the
// note is cleared once it went, not when the send failed. The people who get the management page get it, the others the full report.
func TestDraftAndManagementRecipients(t *testing.T) {
	t.Parallel()
	e := briefEnv(t)
	def := defaultDefinition()
	_, err := e.svc.SaveDefinition(e.ctx(), "admin@acme.example", DefinitionInput{Name: def.Name, Options: def.Options, Recipients: []string{"it@acme.example", "Boss@acme.example"}, BriefRecipients: []string{"boss@acme.example"}})
	mustNoErr(t, err)
	d, err := e.svc.SaveDraft(e.ctx(), "op@acme.example", Draft{Note: "  The switch is ordered.  ", Hidden: []string{"replace:a-sw", "replace:a-sw"}})
	mustNoErr(t, err)
	if d.Note != "The switch is ordered." || len(d.Hidden) != 1 {
		t.Fatalf("draft = %+v", d)
	}
	b, _ := e.brief(t)
	if b.Note != d.Note || len(b.Decisions) != 3 || !b.Decisions[1].Hidden || !strings.Contains(b.Lead(), "2 decisions are needed") {
		t.Errorf("brief = %+v, lead %q", b.Decisions, b.Lead())
	}

	e.mail.ready, e.mail.err = true, errors.New("refused")
	it, err := e.svc.SendNow(e.ctx(), "op@acme.example")
	mustNoErr(t, err)
	if d, _ = e.svc.Draft(e.ctx()); it.Status != "failed" || d.Note == "" {
		t.Errorf("failed send: %s, note %q", it.Status, d.Note)
	}
	e.mail.err = nil
	it, err = e.svc.SendNow(e.ctx(), "op@acme.example")
	mustNoErr(t, err)
	if len(e.mail.sent) != 2 || !slices.Equal(e.mail.sent[0].to, []string{"it@acme.example"}) || e.mail.sent[0].m.Management ||
		!slices.Equal(e.mail.sent[1].to, []string{"boss@acme.example"}) || !e.mail.sent[1].m.Management || e.mail.sent[1].m.Document == nil {
		t.Fatalf("sent = %+v", e.mail.sent)
	}
	sent, err := e.svc.Sent(e.ctx(), it.ID)
	mustNoErr(t, err)
	if len(sent.Document.Brief.Decisions) != 2 || sent.Document.Brief.Note != "The switch is ordered." {
		t.Errorf("sent brief = %+v", sent.Document.Brief)
	}
	if d, _ = e.svc.Draft(e.ctx()); d.Note != "" || len(d.Hidden) != 1 {
		t.Errorf("after the send the draft is %+v, want the note cleared and the choice kept", d)
	}
}

func TestDraftAndManagementRecipientsRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, d := range []Draft{{Note: strings.Repeat("x", maxNote+1)}, {Note: "a\x00b"}, {Hidden: []string{""}}} {
		if _, err := e.svc.SaveDraft(e.ctx(), "op@acme.example", d); apiCode(err) == "" {
			t.Errorf("draft %.20q accepted", d.Note)
		}
	}
	in := DefinitionInput{Name: "R", Options: DefaultOptions, Recipients: []string{"it@acme.example"}, BriefRecipients: []string{"boss@acme.example"}}
	if _, err := checkDefinition(in); err == nil || err.Code != "invalid_recipients" {
		t.Errorf("a stranger gets the management page: %v", err)
	}
	in.BriefRecipients, in.Options.Sections.Summary = in.Recipients, false
	if _, err := checkDefinition(in); err == nil || err.Code != "no_management_page" {
		t.Errorf("a page that is off: %v", err)
	}
}

// The day findings began reaches the document through the service, not only through buildDocument (it was once lost there).
func TestServiceSaysTheBoxBeganInsideThePeriod(t *testing.T) {
	t.Parallel()
	e := briefEnv(t)
	mustNoErr(t, e.db.Write(e.ctx(), func(tx *sql.Tx) error { // goose's table of the findings module, made two days before the report
		_, err := tx.ExecContext(e.ctx(), `CREATE TABLE IF NOT EXISTS core_migration_findings (id INTEGER PRIMARY KEY, version_id INTEGER, is_applied INTEGER, tstamp TEXT)`)
		if err == nil {
			_, err = tx.ExecContext(e.ctx(), `DELETE FROM core_migration_findings`)
		}
		if err == nil {
			_, err = tx.ExecContext(e.ctx(), `INSERT INTO core_migration_findings (version_id, is_applied, tstamp) VALUES (1, 1, '2026-11-09 08:00:00')`)
		}
		return err
	}))
	if b, doc := e.brief(t); b.KeptSince == nil || doc.Summary.KeptSince == nil {
		t.Errorf("kept_since is missing: %v, %v", b.KeptSince, doc.Summary.KeptSince)
	}
}

// INV-16: the lead never says the updates cover everything when the plan itself leaves flaws they are not known to fix.
func TestLeadSaysWhatThePlanLeaves(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		steps, pcs int
		left       []int
		want       string
	}{
		{1, 0, []int{7, 0}, "1 update covers it."},
		{5, 2, []int{7, 3, 0}, "5 updates cover it, 2 of them on PCs."},
		{1, 0, []int{7, 2}, "1 update fixes 5 of the 7 flaws with known attacks."},
		{14, 6, []int{35, 21, 9}, "14 updates, 6 of them on PCs, fix 26 of the 35 flaws with known attacks."},
		{2, 0, []int{3, 3}, "No update is known to fix these flaws yet."},
	} {
		b := Brief{PlanSteps: c.steps, PlanPCs: c.pcs}
		for _, n := range c.left {
			b.Steps = append(b.Steps, BriefStep{Left: n})
		}
		if got := b.Lead(); got != c.want {
			t.Errorf("lead = %q, want %q", got, c.want)
		}
	}
}
