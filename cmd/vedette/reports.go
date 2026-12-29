package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/content/devicetypes"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/inventory"
	"github.com/knt048/vedette/modules/notify"
	"github.com/knt048/vedette/modules/reports"
)

var (
	reportsMu       sync.Mutex
	reportsServices = map[*store.DB]*reports.Service{}
)

// reportsService builds the reports service once per database, so the handlers, the send job and the schedule share it (and its
// one-send-at-a-time lock); its schedule owner registers with core/schedule then. It reads every other module through the adapters
// below (reports FORBID-4).
func reportsService(d deps) *reports.Service {
	reportsMu.Lock()
	defer reportsMu.Unlock()
	if s := reportsServices[d.DB]; s != nil {
		return s
	}
	cfg := reports.Config{DB: d.DB, Audit: d.Audit, Inventory: reportsInventory{d.Inventory, d.Findings}, Findings: reportsFindings{d.Findings},
		Views: reportsViews{d.Findings}, KEV: reportsKEV{&d}, Exposure: reportsExposure{&d}, Detections: reportsDetections{&d}, Feeds: reportsFeeds{&d},
		AI: reportsAI{d.AI}, OrgName: d.Core.OrgName, Zone: orgZone(&d), Log: d.Log, Clock: d.Clock}
	if sch := d.Schedules; sch != nil {
		cfg.Every = func(ctx context.Context) string {
			v, err := sch.Get(ctx, reports.ScheduleKey(reports.DefinitionID))
			if err != nil || !v.Enabled {
				return ""
			}
			return string(v.Rule.Freq)
		}
	}
	cfg.Mail = &reportsMailer{svc: newNotify(&d)}
	if d.Reg != nil { // a nil *modreg.Registry inside the interface would not compare equal to nil
		cfg.Modules = d.Reg
	}
	svc, err := reports.NewService(cfg)
	if err != nil { // only a missing dependency: a programming error in serve
		panic("vedette: " + err.Error())
	}
	if d.Schedules != nil {
		if err := d.Schedules.Register(svc.ScheduleOwner()); err != nil {
			panic("vedette: " + err.Error()) // the owner is a constant of the package: registered once per database
		}
	}
	reportsServices[d.DB] = svc
	return svc
}

// reportsJobs is the Jobs func of the reports entry in wiredModules.
func reportsJobs(d deps) []jobs.Job { return reports.Jobs(reportsService(d)) }

// ---- inventory -> reports ----

type reportsInventory struct {
	inv *inventory.Service
	fnd *findings.Service // nil: no device is marked as one Vedette can't check
}

// Devices lists the devices a person did not ignore, as the Devices page counts them (the box included), each marked when Vedette
// can't check it yet (findings' check state, the one Home counts; a failed read leaves every device unmarked).
func (a reportsInventory) Devices(ctx context.Context) ([]reports.Device, error) {
	devs, err := a.inv.AllDevices(ctx)
	if err != nil {
		return nil, err
	}
	var checks map[string]findings.DeviceCheck
	if a.fnd != nil {
		checks, _ = a.fnd.DeviceChecks(ctx)
	}
	out := make([]reports.Device, 0, len(devs))
	for _, d := range devs {
		if d.IgnoredAt != nil {
			continue // A device a person ignored is in no count of the Devices page, so in none of a report
		}
		r := reports.Device{ID: d.ID, Name: deviceLabel(d), IP: d.IP, Kind: d.Kind, Approved: d.Approved, Brief: d.State == inventory.DeviceSeen, Fragile: d.Fragile, Box: d.IsBox}
		if ck, ok := checks[d.ID]; ok && ck.State == findings.CheckCannotCheck && !ck.Muted {
			r.CannotCheck = true
		} else if ok {
			r.CheckMuted, r.Checked = ck.State == findings.CheckCannotCheck, ck.State == findings.CheckChecked
		}
		if d.OS != nil {
			r.OS = d.OS.Value
		}
		for _, o := range []*inventory.Observed{d.Vendor, d.Model, d.OS} {
			if o != nil {
				r.Sources = append(r.Sources, o.Source)
			}
		}
		for _, s := range d.Services {
			r.Ports = append(r.Ports, s.Port)
		}
		for _, sw := range d.Software { // an agent (osquery, Wazuh, the box's own host agent) reports the software of the device
			if sw.Source == "agent" {
				r.Agent = true
				break
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// ---- findings -> reports ----

// reportsFindings is the PDPL assessment's read of findings: the open findings as findings.View reads them (a device a person ignored
// is left out with its findings, as on every list), the public targets' of External exposure with them (one read, WithPublic: the
// open count Home shows), in the assessment's own status words: "confirmed" when a scan or a person confirmed it, "suspected"
// otherwise; the severity is the CVSS band of the CVE as every page shows it ("medium" while it has no score).
type reportsFindings struct{ svc *findings.Service }

func (a reportsFindings) All(ctx context.Context) ([]reports.Finding, error) {
	vs, err := a.svc.Views(a.svc.WithPublic(ctx), findings.ViewFilter{OpenOnly: true})
	if err != nil {
		return nil, err
	}
	out := make([]reports.Finding, len(vs))
	for i, v := range vs {
		f := v.Finding
		status, severity := "suspected", "medium"
		if f.Confirmed() {
			status = "confirmed"
		}
		if v.Severity != nil {
			if severity = findings.SeverityBand(*v.Severity); severity == "none" { // a score of 0: the assessment's lowest word
				severity = "info"
			}
		}
		out[i] = reports.Finding{ID: f.ID, AssetID: f.AssetID, CVE: f.CVE, Status: status, Severity: severity, FirstSeen: f.FirstSeen,
			Agent: f.Evidence != nil && f.Evidence.Agent}
		if v.Device.Public != nil { // the inventory holds no device of a public target: the report names it by its address
			out[i].DeviceName = v.Device.Name
		}
	}
	return out, nil
}

// reportsViews reads findings.View for the periodic report: the same status, severity, verification, fix and handled line as every
// findings page, and the state events of each finding (fnd_finding_event) that say how it was handled in the period. findings.Views
// leaves out the findings of a device a person ignored, as every list does. The public targets' findings of External exposure are in,
// as Home counts them, from the one read Read gives the document (findings.Service.WithPublic): its rows, fixes and reasons agree.
type reportsViews struct{ svc *findings.Service }

// Read gives ctx the document's one read of External exposure's public issues.
func (a reportsViews) Read(ctx context.Context) context.Context { return a.svc.WithPublic(ctx) }

func (a reportsViews) Views(ctx context.Context) ([]reports.FindingView, error) {
	vs, err := a.svc.Views(ctx, findings.ViewFilter{})
	if err != nil {
		return nil, err
	}
	// an open finding is listed under its block's fix, as By device and By fix list it: the report names the same fix
	listed, err := a.svc.ListedFixes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]reports.FindingView, 0, len(vs))
	for _, v := range vs {
		r := reportView(v)
		if l, ok := listed[v.Finding.ID]; ok && v.Finding.State == findings.StateOpen {
			r.Fix, r.Rest = listedFix(r.Fix, l)
		}
		out = append(out, r)
	}
	return out, nil
}

// First is Home's "Fix first" for the report's "Do these first" (findings.Service.FirstSteps, the code Home's list is made by): the same
// steps in the same order, each with its findings in Home's order and the own fix of those its release is not known to fix.
func (a reportsViews) First(ctx context.Context, n int, keep func(deviceID string) bool, open func(findingID string) bool) ([]reports.FirstStep, error) {
	items, err := a.svc.FirstSteps(ctx, n, keep, open)
	if err != nil {
		return nil, err
	}
	out := make([]reports.FirstStep, 0, len(items))
	for _, it := range items {
		b := it.Block
		st := reports.FirstStep{DeviceID: it.Device.ID, LineChange: b.LineChange,
			Fix: reports.Fix{Key: b.Fix.Key, Kind: b.Fix.Kind, Product: b.Fix.Product, Version: b.Fix.Version, Ref: b.Fix.Ref, URL: b.Fix.URL, Channel: b.Fix.Channel}}
		st.Computer = devicetypes.ActsAs(it.Device.Kind) == "pc"
		st.Infra = !st.Computer && infraStep(b.Fix.Key, b.Fix.Kind, it.Device.Kind)
		if b.Software != nil {
			st.Product = b.Software.Name
			if b.Software.Version != nil {
				st.Version = *b.Software.Version
			}
		}
		for _, f := range b.Findings {
			sf := reports.StepFinding{ID: f.ID, Ransomware: f.Ransomware}
			if f.Published != nil {
				sf.Published = *f.Published
			}
			for _, r := range f.Urgency.Reasons {
				if r.Due != nil && (sf.Due == "" || *r.Due < sf.Due) {
					sf.Due = *r.Due
				}
			}
			if r := f.RestFix; r != nil {
				sf.Rest = &reports.Fix{Key: r.Key, Kind: r.Kind, Product: r.Product, Version: r.Version, Ref: r.Ref, URL: r.URL, Channel: r.Channel}
			}
			st.Findings = append(st.Findings, sf)
		}
		out = append(out, st)
	}
	return out, nil
}

// infraStep says whether a step updates something other people work through: the system of a network device, a hypervisor or storage
// (the class of its product), or the operating system of a server.
func infraStep(fixKey, fixKind, deviceKind string) bool {
	switch findings.ClassOf(findings.Finding{FixKey: fixKey}) {
	case productid.ClassFirewall, productid.ClassVPN, productid.ClassRouter, productid.ClassNetwork, productid.ClassNAS, productid.ClassHypervisor:
		return true
	}
	return devicetypes.ActsAs(deviceKind) == "server" && (fixKind == "os_update" || fixKind == "feature_update")
}

// listedFix is the fix the Findings lists name for an open finding: its step's release (By device's and Home's one update of the
// software line; its block combines the fixes of one family, so an update to a build and the cumulative update to a later build are
// one OS update), keeping the product and advisory of the finding's own fix. When the step's release is not the finding's block's,
// the block's own fix comes back as the second value (the step's rest), so the report says what the step does not fix.
func listedFix(own reports.Fix, l findings.ListedFix) (reports.Fix, *reports.Fix) {
	named := func(key string, fx findings.Fix) reports.Fix {
		kind := own.Kind
		if fx.Kind != "" {
			kind = string(fx.Kind)
		}
		// The finding's advisory link belongs to its own block (one family of fixes): a step from another block names a release that
		// advisory may not cover, so it carries no link; the rest line keeps it.
		url := own.URL
		if key != l.Key {
			url = nil
		}
		return reports.Fix{Key: key, Kind: kind, Product: own.Product, Version: optionalText(fx.Version), Ref: optionalText(fx.Ref), URL: url,
			Channel: string(fx.Chan())}
	}
	step := named(l.Step, l.StepFix)
	if l.Key == l.Step {
		return step, nil
	}
	rest := named(l.Key, l.Fix)
	return step, &rest
}

// reportView maps one view through its API shape (View.JSON), so the report and the findings pages cannot disagree.
func reportView(v findings.View) reports.FindingView {
	j := v.JSON()
	r := reports.FindingView{ID: j.ID, CVE: j.CVE, Device: reports.DeviceRef{ID: j.Device.ID, Name: j.Device.Name, Added: j.Device.Added},
		Status: j.Status, Urgency: v.Finding.Urgency, FirstSeen: v.Finding.FirstSeen,
		Verification: reports.Verification{Verified: j.Verification.Verified, Basis: j.Verification.Basis, By: j.Verification.By, At: j.Verification.At,
			ReadByAI: j.Verification.ReadByAI},
		Fix: reports.Fix{Key: j.Fix.Key, Kind: j.Fix.Kind, Product: j.Fix.Product, Version: j.Fix.Version, Ref: j.Fix.Ref, URL: j.Fix.URL, Channel: j.Fix.Channel}}
	if j.Software != nil {
		r.Product = j.Software.Name
		if j.Software.Version != nil {
			r.Version = *j.Software.Version
		}
	}
	if c := j.Severity; c != nil {
		r.Severity = &reports.CveSeverity{Band: c.Band, Score: c.Score, Version: c.Version, Vector: c.Vector}
	}
	if h := j.Handled; h != nil {
		r.Handled = &reports.Handled{Resolution: h.Resolution, Via: h.Via, By: h.By, At: h.At, Note: h.Note, AcceptedUntil: h.AcceptedUntil,
			FromVersion: h.FromVersion, ToVersion: h.ToVersion}
	}
	for _, e := range v.Events {
		ev := reports.FindingEvent{At: e.TS, Kind: string(e.Kind)}
		switch e.Kind {
		case findings.EvCreated, findings.EvReopened, findings.EvAcceptanceExpire:
		case findings.EvHandled:
			if !e.Detail.Resolution.Valid() {
				continue
			}
			via := e.Detail.Via
			if !via.Valid() {
				via = findings.ViaPerson
			}
			ev.Handled = &reports.Handled{Resolution: string(e.Detail.Resolution), Via: string(via), By: e.Actor, At: store.FormatTS(e.TS),
				Note: optionalText(e.Detail.Note), FromVersion: optionalText(e.Detail.FromVersion), ToVersion: optionalText(e.Detail.ToVersion)}
			if _, err := time.Parse(time.DateOnly, e.Detail.AcceptedUntil); err == nil {
				ev.Handled.AcceptedUntil = optionalText(e.Detail.AcceptedUntil)
			}
		default:
			continue
		}
		r.Events = append(r.Events, ev)
	}
	return r
}

func optionalText(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Reasons reads the urgency reasons of the findings the report lists, from the finding's own read (findings.Service.View), so the
// reasons line is the finding page's.
func (a reportsViews) Reasons(ctx context.Context, ids []string) (map[string][]reports.Reason, error) {
	out := make(map[string][]reports.Reason, len(ids))
	for _, id := range ids {
		v, err := a.svc.View(ctx, id)
		if err != nil {
			return out, err
		}
		rs := []reports.Reason{}
		for _, x := range v.JSON().Urgency.Reasons {
			if x.Layer < 1 || x.Layer > 4 {
				continue
			}
			rs = append(rs, reports.Reason{Layer: x.Layer, Source: x.Source, Name: x.Name, Date: x.Date, URL: x.URL, Detail: x.Detail, Due: x.Due})
		}
		out[id] = rs
	}
	return out, nil
}

// ---- feeds -> reports ----

type reportsKEV struct{ d *deps }

// Entries is CISA's list only (VulnCheck KEV stays on the box: a report is a document that may be shared).
func (a reportsKEV) Entries(ctx context.Context) ([]reports.KEVEntry, error) {
	if a.d.Reg != nil && !a.d.Reg.Enabled("feeds") {
		return nil, nil
	}
	fs, err := feedsService(*a.d)
	if err != nil {
		return nil, err
	}
	rows, err := fs.Store().KevVulns(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]reports.KEVEntry, 0, len(rows))
	for _, v := range rows {
		if v.SourceID == "cisa-kev" {
			out = append(out, reports.KEVEntry{CVE: v.CVE, Vendor: v.Vendor, Product: v.Product, Display: feeds.DisplayOf(v.Vendor, v.Product)})
		}
	}
	return out, nil
}

// reportsFeeds is the health of the enabled vulnerability feeds, read through the feeds module's own API answers (GET /feeds/sources
// for the feeds and their schedule, GET /feeds/status for each one's last good pull), so Coverage and Settings, Feeds agree.
type reportsFeeds struct{ d *deps }

func (a reportsFeeds) Health(ctx context.Context) ([]reports.FeedHealth, error) {
	h := feedsHandlers(*a.d)
	srcs, err := h.FeedsGetFeedsSources(ctx)
	if err != nil {
		return nil, err
	}
	st, err := h.FeedsGetFeedsStatus(ctx)
	if err != nil {
		return nil, err
	}
	return feedHealthOf(srcs, st, clockOf(a.d))
}

// feedHealthOf is the health of the enabled vulnerability feeds from the feeds module's answers: GET /feeds/sources (srcs) and GET
// /feeds/status (st), at now. A feed in state not_needed is the feeds module's answer at its last check of what the devices run, the
// one the Feeds page shows: a device of that system added since reads so until the next check.
func feedHealthOf(srcs, st json.Marshaler, now time.Time) ([]reports.FeedHealth, error) {
	var list struct {
		Items []struct {
			ID            string `json:"id"`
			Name          string `json:"name"`
			Kind          string `json:"kind"`
			Enabled       bool   `json:"enabled"`
			IntervalHours int    `json:"interval_hours"`
			State         string `json:"state"`
		} `json:"items"`
	}
	var status struct {
		Sources []struct {
			Name      string    `json:"name"`
			FetchedAt time.Time `json:"fetched_at"`
		} `json:"sources"`
	}
	if err := reencode(srcs, &list); err != nil {
		return nil, err
	}
	if err := reencode(st, &status); err != nil {
		return nil, err
	}
	ok := map[string]time.Time{}
	for _, s := range status.Sources {
		ok[s.Name] = s.FetchedAt
	}
	var out []reports.FeedHealth
	for _, f := range list.Items {
		if !f.Enabled || f.Kind != string(feeds.KindVulnerabilities) || !feedSlug.MatchString(f.ID) {
			continue
		}
		last := ok[f.Name]
		out = append(out, reports.FeedHealth{ID: f.ID, Name: f.Name, LastOK: last, Stale: feeds.IsStale(now, last, f.IntervalHours),
			NotNeeded: f.State == feeds.StateNotNeeded})
	}
	return out, nil
}

// feedSlug is the shape of a feed id the report's contract accepts.
var feedSlug = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

// clipRunesN cuts s to at most n characters (a banner a service sent is not bounded).
func clipRunesN(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// reencode reads a generated API answer as the plain struct it is written into.
func reencode(v json.Marshaler, into any) error {
	b, err := v.MarshalJSON()
	if err != nil {
		return err
	}
	return json.Unmarshal(b, into)
}

// ---- exposure -> reports ----

type reportsExposure struct{ d *deps }

// exposureAdminPage starts the key of an issue that is an admin page open to the Internet (exposure keyAdminPage); the same engine
// also reports certificates and script findings.
const exposureAdminPage = "admin_page:"

// Targets is every enabled target with its open services, the services closed in the period, and its open issues by engine and
// severity: "what changed" is the rows' first_seen, last_seen and state (exposure 3.6), never a diff of two scans.
func (a reportsExposure) Targets(ctx context.Context, from, to time.Time) ([]reports.ExposureTarget, error) {
	svc := exposureService(*a.d)
	tree, err := svc.Tree(ctx)
	if err != nil {
		return nil, err
	}
	in := func(s string) bool {
		t, err := time.Parse(time.RFC3339Nano, s)
		return err == nil && t.After(from) && !t.After(to)
	}
	values := map[string]string{}
	for _, n := range tree.Items {
		values[n.ID] = n.Value
	}
	out := []reports.ExposureTarget{}
	for _, n := range tree.Items {
		if !n.Enabled {
			continue
		}
		t := reports.ExposureTarget{TargetID: n.ID, Kind: string(n.Kind), Value: n.Value, Proof: n.Proof.State, Services: []reports.ExposureService{}, Issues: []reports.ExposureIssues{}}
		if n.ParentID != nil {
			if v, ok := values[*n.ParentID]; ok {
				t.Parent = &v
			}
		}
		if s := n.LastScan; s != nil {
			t.LastScanAt = cmp.Or(s.EndedAt, s.StartedAt)
		}
		services, err := svc.Services(ctx, n.ID)
		if err != nil {
			return nil, err
		}
		for _, s := range services {
			if (s.Proto != "tcp" && s.Proto != "udp") || s.Port < 1 || s.Port > 65535 {
				continue
			}
			x := reports.ExposureService{IP: s.IP, Port: s.Port, Proto: s.Proto, Name: optionalText(clipRunesN(s.Name, 80)), Product: optionalText(clipRunesN(s.Product, 200)),
				Version: optionalText(clipRunesN(s.Version, 80))}
			switch {
			case s.State == "open" && in(s.FirstSeen):
				x.Change = optionalText("new")
			case s.State == "closed" && in(s.LastSeen):
				x.Change = optionalText("closed")
			case s.State != "open":
				continue // closed before the period
			}
			if s.Cert != nil {
				if _, err := time.Parse(time.RFC3339Nano, s.Cert.ExpiresAt); err == nil {
					x.CertExpiresAt = optionalText(s.Cert.ExpiresAt)
				}
			}
			t.Services = append(t.Services, x)
		}
		issues, err := svc.Issues(ctx, n.ID)
		if err != nil {
			return nil, err
		}
		type key struct{ engine, severity string }
		at := map[key]int{}
		for _, is := range issues {
			if is.State != "open" || !is.Engine.Valid() {
				continue
			}
			k := key{string(is.Engine), is.Severity}
			i, ok := at[k]
			if !ok {
				i = len(t.Issues)
				at[k] = i
				t.Issues = append(t.Issues, reports.ExposureIssues{Engine: k.engine, Severity: k.severity})
			}
			t.Issues[i].Open++
			if is.Severity == "critical" || is.Severity == "high" {
				t.TopIssues = append(t.TopIssues, reports.ExposureIssue{AdminPage: strings.HasPrefix(is.Key, exposureAdminPage), Engine: k.engine, Severity: is.Severity, Title: clipRunesN(is.Title, 200)})
			}
			if in(is.FirstSeen) {
				t.Issues[i].New++
			}
		}
		slices.SortStableFunc(t.TopIssues, func(a, b reports.ExposureIssue) int { // an admin page first, then critical before high
			if a.AdminPage != b.AdminPage {
				if a.AdminPage {
					return -1
				}
				return 1
			}
			return cmp.Compare(a.Severity, b.Severity)
		})
		t.TopIssues = t.TopIssues[:min(len(t.TopIssues), 5)]
		out = append(out, t)
	}
	return out, nil
}

// ---- notify -> reports ----

type reportsDetections struct{ d *deps }

// Period counts the incidents of notify with activity in the period, every kind whole, and names the top few by severity.
func (a reportsDetections) Period(ctx context.Context, from, to time.Time, top int) ([]reports.DetectionCount, []reports.Detection, []reports.DetectionGroup, error) {
	p, err := newNotify(a.d).IncidentsIn(ctx, from, to, top)
	if err != nil {
		return nil, nil, nil, err
	}
	var counts []reports.DetectionCount
	for _, k := range p.Kinds {
		counts = append(counts, reports.DetectionCount{Kind: string(k.Kind), N: k.Incidents, LastAt: k.LastSeenAt})
	}
	var tops []reports.Detection
	for _, x := range p.Top {
		tops = append(tops, reports.Detection{Kind: string(x.Kind), Title: x.Title, Severity: string(x.Severity), DeviceID: x.DeviceID, DeviceName: x.DeviceName, Devices: x.Devices, At: x.LastSeen})
	}
	var groups []reports.DetectionGroup
	for _, g := range p.Groups {
		groups = append(groups, reports.DetectionGroup{Kind: string(g.Kind), Title: g.Title, Severity: string(g.Severity), DeviceID: g.DeviceID, DeviceName: g.DeviceName,
			Incidents: g.Incidents, Open: g.Open, OpenCritical: g.OpenCritical, Hits: g.Hits, FirstAt: g.FirstSeen, LastAt: g.LastSeen})
	}
	return counts, tops, groups, nil
}

// reportsMailer mails a report through notify's email channel: the document the send keeps, its sections as HTML with a plain-text
// alternative (reportMailDoc), or its management page alone (reportManagementDoc). The digest is the text of a mail without a document.
type reportsMailer struct{ svc *notify.Service }

func (m *reportsMailer) Ready(ctx context.Context) (bool, string) { return m.svc.EmailReady(ctx) }

func (m *reportsMailer) Send(ctx context.Context, to []string, r reports.Mail) error {
	mail := notify.ReportMail{Title: r.Title, What: r.What, Action: r.Action, Items: r.Items, Path: r.Path}
	if r.Document != nil {
		if mail.Doc = reportMailDoc(*r.Document); r.Management {
			mail.Doc = reportManagementDoc(*r.Document)
		}
	}
	return m.svc.SendReport(ctx, to, mail)
}

// ---- ai -> reports ----

type reportsAI struct{ svc *ai.Service }

func (a reportsAI) Available(job string) bool { return a.svc.Available(ai.Job(job)) }

const reportsAISchema = `{"type":"object","properties":{"paragraphs":{"type":"array","items":{"type":"string"}}},"required":["paragraphs"],"additionalProperties":false}`

var errReportsAIBad = errors.New("reports: the AI answer is not the expected shape")

// parseParagraphs reads the answer: one object with 1 to 4 paragraphs, each cleaned and bounded. Anything else is refused.
func parseParagraphs(text string) ([]string, error) {
	var b struct {
		Paragraphs []string `json:"paragraphs"`
	}
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(text)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil || dec.More() {
		return nil, errReportsAIBad
	}
	var out []string
	for _, p := range b.Paragraphs {
		p = strings.Join(strings.Fields(p), " ")
		if utf8.RuneCountInString(p) > 1200 {
			p = string([]rune(p)[:1200])
		}
		if p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 || len(out) > 4 {
		return nil, errReportsAIBad
	}
	return out, nil
}

// reportsAITasks are the instructions of the reports' AI jobs, by job: constants of the reports module, never text handed over at run
// time, so what a report sends can only ever be data.
var reportsAITasks = map[string]ai.Instruction{"pdpl-assessment": reports.PdplTask}

func (a reportsAI) Summarize(ctx context.Context, actor, job, task string, data []reports.Block) (reports.Summary, error) {
	instr, ok := reportsAITasks[job]
	if !ok || string(instr) != task {
		return reports.Summary{}, fmt.Errorf("reports: no instruction for the AI job %q", job)
	}
	blocks := make([]ai.DataBlock, len(data))
	for i, b := range data {
		blocks[i] = ai.Untrusted(ai.SourceCustomer, b.Source, b.Text) // the self-assessment: what a person typed and the box counted
	}
	var paragraphs []string
	res, err := a.svc.RunJob(ctx, ai.JobSpec{
		Job: ai.Job(job), Actor: actor, Task: instr, Question: "Write the commentary.", Data: blocks,
		Schema: &provider.Schema{Name: "report_commentary", JSON: json.RawMessage(reportsAISchema)},
		// at most 4 paragraphs, about 1,200 tokens; the rest is room for what the model thinks first (a cut answer is asked again once)
		MaxTokens: 4000, Summary: fmt.Sprintf("Commentary on the %s", strings.ReplaceAll(job, "-", " ")),
		Check: func(text string) error {
			var perr error
			paragraphs, perr = parseParagraphs(text)
			return perr
		},
	})
	if err != nil {
		return reports.Summary{}, err
	}
	return reports.Summary{Paragraphs: paragraphs, Model: res.Model, Profile: res.Profile, TokensIn: res.TokensIn, TokensOut: res.TokensOut}, nil
}
