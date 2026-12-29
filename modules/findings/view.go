package findings

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
)

// View is the read model of a finding: the stored row with what every place shows next to it (the device, the software line, the
// CVE's severity) and, for the finding's own page, the urgency reasons and the history. Lists, the finding page, the device page, Home,
// reports, notices and the AI read it; none of them reads the columns of fnd_finding.
type View struct {
	Finding  Finding
	Device   AssetView // the device as the Devices page names it
	Line     *Line     // the software line; nil when the finding is on no line or the line is gone
	Severity *CVSS     // the CVE's CVSS base score; nil when not scored yet
	// SafeCheck: a safe vulnerability check exists for the CVE (ServiceConfig.SafeCheck) and the device has an address to run it on.
	SafeCheck bool
	// older: an older CVE with no evidence of exploitation; rank: the row's EPSS and publication day (listFacts); set on the lists'
	// rows only.
	older bool
	rank  rowRank

	// Only on the finding's own read (Service.View):
	Reasons []ViewReason // every layer of 1..4 that applies at or below the stored layer, most urgent first
	Events  []Event      // oldest first
	Same    []View       // the other findings of this CVE on this device (another software line)
	// AICheck is the AI's check a person confirmed as affected (range origin ai_confirmed), or the AI's reading of the vendor's statement
	// that opened the finding (range origin ai_read, Check.Reading set): the pages it read, its quote and model; nil for any other origin.
	AICheck *Check
	// Identity is the AI's identification of the software a finding rests on (Evidence.Identity), with the AI's reason and model when
	// the choice is still stored; nil for any other finding.
	Identity *IdentityView
	public   *publicUnit // a public target's finding (publicset.go): the issues behind it; nil for a LAN finding
}

// IdentityView is the identification shown on a finding opened through it.
type IdentityView struct {
	IdentityNote
	Reason, Model string
}

// ViewReason is one urgency layer that applies, with its source as people name it.
type ViewReason struct {
	Reason
	Name   string // "CISA KEV", "Rapid7"; for layer 1 "Intrusion alert", for layer 4 "CVSS 9.8"
	Detail string // a short fact: the attacker for layer 1; "" when none
	Due    string // layer 2 on CISA's list: the day the list asks for the fix (YYYY-MM-DD); "" otherwise
}

// SourceNames are the names of the signal sources by id (feeds), read for the reasons of a finding.
type SourceNames func(ctx context.Context) (map[string]string, error)

// View reads one finding as every place shows it: its device, line, severity, the reasons of its urgency, its history and the other
// findings of its CVE on the device.
func (s *Service) View(ctx context.Context, id string) (View, error) {
	if isPublic(id) { // a public target's finding: from the answer's read of External exposure, never from fnd_finding
		return s.publicView(ctx, id)
	}
	q := s.cfg.DB.Reader()
	f, err := loadFinding(ctx, q, id)
	if err != nil {
		return View{}, err
	}
	same, err := selectFindings(ctx, q, `asset_id = ? AND cve = ? AND id <> ? ORDER BY id`, f.AssetID, f.CVE, f.ID)
	if err != nil {
		return View{}, err
	}
	vs, err := s.views(ctx, append([]Finding{f}, same...))
	if err != nil {
		return View{}, err
	}
	v := vs[0]
	v.Same = vs[1:]
	evs, err := eventsOf(ctx, q, `finding_id = ?`, f.ID)
	if err != nil {
		return View{}, fmt.Errorf("findings: reading the history: %w", err)
	}
	v.Events = evs[f.ID]
	if v.Reasons, err = s.reasons(ctx, f); err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: the reasons of a finding could not be read", "finding", f.ID, "error", err)
		v.Reasons = nil // the status stands on the stored layer; only its reasons line is missing
	}
	if f.RangeOrigin == RangeAIConfirmed {
		if v.AICheck, err = confirmedAICheck(ctx, q, f); err != nil {
			s.cfg.Log.WarnContext(ctx, "findings: the AI check of a finding could not be read", "finding", f.ID, "error", err)
			v.AICheck = nil // the finding stands; only its "AI checked" line is missing
		}
	}
	if f.Evidence != nil && f.Evidence.Identity != nil {
		iv := &IdentityView{IdentityNote: *f.Evidence.Identity}
		switch {
		case iv.Method == IdentityMetadata: // no AI took part: the reason is which of the package's fields pointed at the vendor
			iv.Reason = iv.Basis
		case iv.Shared: // another box's AI or the feed run chose it: no reason or model travels with it
		default:
			if iv.Reason, iv.Model, err = identityReason(ctx, q, iv.IdentityNote); err != nil {
				s.cfg.Log.WarnContext(ctx, "findings: the AI's identification of a finding could not be read", "finding", f.ID, "error", err)
			}
		}
		v.Identity = iv
	}
	if f.RangeOrigin == RangeAIRead {
		if v.AICheck, err = aiReadCheck(ctx, q, f); err != nil {
			s.cfg.Log.WarnContext(ctx, "findings: the AI reading of a finding could not be read", "finding", f.ID, "error", err)
			v.AICheck = nil // the finding stands; only its "Read by AI" line is missing
		}
	}
	return v, nil
}

// aiReadCheck is the AI's reading of the vendor's statement a finding of range origin ai_read rests on: the newest reading of its CVE and
// product (the start of its fix key) that places the version the match compared inside the affected releases; nil when none is stored.
func aiReadCheck(ctx context.Context, q querier, f Finding) (*Check, error) {
	sts, err := statementsOf(ctx, q, []string{f.CVE})
	if err != nil {
		return nil, err
	}
	for _, st := range sts {
		if st.RejectedBy != "" || st.withdrawn() || !strings.HasPrefix(f.FixKey, st.Product+"|") {
			continue
		}
		id := CheckID{Product: st.Product, Version: f.MatchedVersion, Line: releaseLine(st.Product, f.MatchedVersion, "")}
		if st.Line != id.Line && !st.coversLine(id) {
			id.Line = st.Line // the reading of the line the match keyed: its bounds decide the version as they did in the match
		}
		if st.verdictFor(id) == VerdictAffected {
			c := st.asCheck(id)
			return &c, nil
		}
	}
	return nil, nil
}

// confirmedAICheck is the AI check behind a finding a person confirmed from an AI proposal: the check of the question of the same
// (device, CVE, line) answered affected, when the AI decided it; nil when none is stored.
func confirmedAICheck(ctx context.Context, q querier, f Finding) (*Check, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+questionColumns+` FROM fnd_question WHERE asset_id = ? AND cve = ? AND ifnull(software_id, '') = ?
		AND answer = ? ORDER BY answered_at DESC, rowid DESC`, f.AssetID, f.CVE, f.SoftwareID, AnswerAffected)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the confirmed question: %w", err)
	}
	var qs []Question
	for rows.Next() {
		x, err := scanQuestion(rows)
		if err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("findings: reading the confirmed question: %w", err)
		}
		qs = append(qs, x)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("findings: reading the confirmed question: %w", err)
	}
	checks, err := checksFor(ctx, q, qs)
	if err != nil {
		return nil, err
	}
	for _, x := range qs {
		if c, ok := checks[x.CheckKey]; ok && x.CheckKey != "" && c.DecidedBy == DecidedAI {
			return &c, nil
		}
	}
	return nil, nil
}

// views adds the device, the line and the severity to findings, with one read of each source.
func (s *Service) views(ctx context.Context, fs []Finding) ([]View, error) {
	assets, lines, cves := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, f := range fs {
		assets[f.AssetID], cves[f.CVE] = true, true
		if f.SoftwareID != "" {
			lines[f.SoftwareID] = true
		}
	}
	ref, err := s.refs(ctx, keys(assets), keys(lines), keys(cves))
	if err != nil {
		return nil, err
	}
	out := make([]View, len(fs))
	for i, f := range fs {
		out[i] = ref.view(f)
		// a public target is outside the network: no safe check of the box reaches it
		out[i].SafeCheck = s.cfg.SafeCheck != nil && s.cfg.SafeCheck(f.CVE) && out[i].Device.HasIP() && out[i].Device.Public == nil
	}
	return out, nil
}

// refs is what the views of a set of findings name: devices, lines and CVE scores.
type refs struct {
	assets map[string]AssetView
	lines  map[string]Line
	scores map[string]CVSS
}

func (s *Service) refs(ctx context.Context, assets, lines, cves []string) (refs, error) {
	var r refs
	var err error
	if r.assets, err = s.assetsOf(ctx, assets); err != nil {
		return r, fmt.Errorf("findings: reading devices: %w", err)
	}
	r.lines = map[string]Line{}
	lan := slices.DeleteFunc(slices.Clone(lines), isPublic)
	if len(lan) > 0 {
		if r.lines, err = s.cfg.Inventory.Lines(ctx, lan); err != nil {
			return r, fmt.Errorf("findings: reading software lines: %w", err)
		}
	}
	if len(lan) < len(lines) { // External exposure is read only for a public target's line: a LAN finding never depends on it
		ps, err := s.public(ctx)
		if err != nil {
			return r, err
		}
		for _, id := range lines {
			if l, ok := ps.lines[id]; ok {
				r.lines[id] = l
			}
		}
	}
	r.scores = map[string]CVSS{}
	if len(cves) > 0 {
		if r.scores, err = s.cfg.Feeds.CVSS(ctx, cves); err != nil {
			return r, fmt.Errorf("findings: reading CVSS scores: %w", err)
		}
	}
	return r, nil
}

// assetsOf is the devices of ids as the lists name them: inventory's, and the public targets of ctx's read (publicset.go).
func (s *Service) assetsOf(ctx context.Context, ids []string) (map[string]AssetView, error) {
	lan := slices.DeleteFunc(slices.Clone(ids), isPublic)
	out, err := s.cfg.Inventory.Assets(ctx, lan)
	if err != nil || len(lan) == len(ids) {
		return out, err
	}
	ps, err := s.public(ctx)
	if err != nil {
		return nil, err
	}
	all := make(map[string]AssetView, len(ids))
	for id, a := range out {
		all[id] = a
	}
	out = all
	for _, id := range ids {
		if a, ok := ps.assets[id]; ok {
			out[id] = a
		}
	}
	return out, nil
}

func (r refs) view(f Finding) View {
	v := View{Finding: f, Device: r.device(f.AssetID)}
	if l, ok := r.lines[f.SoftwareID]; ok && f.SoftwareID != "" {
		v.Line = &l
	}
	if c, ok := r.scores[f.CVE]; ok {
		v.Severity = &c
	}
	return v
}

// device is the device of id as the lists name it; a device inventory no longer has keeps its id as its only name.
func (r refs) device(id string) AssetView {
	a, ok := r.assets[id]
	if !ok {
		a = AssetView{ID: id, Name: "Unknown device", IP: NoIP, Kind: "unknown", Approved: true}
	}
	return shownAsset(a)
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// reasons are the layers 1..4 that apply to f now, read with the urgency pass's own inputs, kept to those at or below the stored layer
// (a more urgent one the pass has not rated yet is not said: the stored layer is the only urgency).
func (s *Service) reasons(ctx context.Context, f Finding) ([]ViewReason, error) {
	m, err := s.reasonsOf(ctx, []Finding{f})
	return m[f.ID], err
}

// reasonsOf are the reasons of each of fs by finding id, with one read of each input: the finding page and every list row say the same
// reasons line from it.
func (s *Service) reasonsOf(ctx context.Context, fs []Finding) (map[string][]ViewReason, error) {
	out := map[string][]ViewReason{}
	if !s.rates() || len(fs) == 0 {
		return out, nil
	}
	now := s.now()
	in, err := s.urgencyInputs(ctx, fs, now)
	if err != nil {
		return nil, err
	}
	var names map[string]string
	if s.cfg.Urgency.Names != nil {
		if names, err = s.cfg.Urgency.Names(ctx); err != nil {
			return nil, err
		}
	}
	cves := make([]string, 0, len(fs))
	for _, f := range fs {
		if f.Urgency < UrgencyUpdate {
			cves = append(cves, f.CVE)
		}
	}
	slices.Sort(cves)
	kev := map[string]KevInfo{}
	if len(cves) > 0 {
		if k, err := s.cfg.Feeds.KevInfo(ctx, slices.Compact(cves)); err == nil {
			kev = k
		}
	}
	for _, f := range fs {
		if f.Urgency >= UrgencyUpdate {
			continue // an update that is only recommended has no reason to tell
		}
		r := in.rate(f, now)
		var due string
		if d := kev[f.CVE].DueDate; d != nil {
			due = *d
		}
		var rs []ViewReason
		for _, x := range r.Reasons {
			if x.Layer < f.Urgency || x.Layer >= UrgencyUpdate {
				continue
			}
			vr := ViewReason{Reason: x}
			switch x.Layer {
			case UrgencyUnderAttack:
				vr.Name, vr.Source = "Intrusion alert", "ids"
			case UrgencyCriticalEdge:
				vr.Source, vr.Name = "cvss", "CVSS"
				if c := in.facts[f.CVE].CVSS; c != nil {
					vr.Name = fmt.Sprintf("CVSS %.1f", c.Score)
				}
			default:
				if vr.Name = names[x.Source]; vr.Name == "" {
					continue // a source the box no longer has: never shown by its id
				}
				if x.Source == "cisa-kev" {
					vr.Due = due
				}
			}
			rs = append(rs, vr)
		}
		out[f.ID] = rs
	}
	return out, nil
}

// listViews are the views of list rows: the device, line and severity, the reasons of their urgency and the history a confirmation is
// read from (who and when), so a row says the same status, reasons line and confirmation line as the finding's own page.
func (s *Service) listViews(ctx context.Context, fs []Finding) ([]View, error) {
	vs, err := s.views(ctx, fs)
	if err != nil {
		return nil, err
	}
	confirmed := []string{}
	for _, f := range fs {
		if f.Confirmed() {
			confirmed = append(confirmed, f.ID)
		}
	}
	if len(confirmed) > 0 {
		ids, _ := json.Marshal(confirmed)
		evs, err := eventsOf(ctx, s.rd(ctx), `f.id IN (SELECT value FROM json_each(?)) AND e.kind IN ('created', 'confirmed')`, string(ids))
		if err != nil {
			return nil, fmt.Errorf("findings: reading the confirmations: %w", err)
		}
		for i := range vs {
			vs[i].Events = evs[vs[i].Finding.ID]
		}
	}
	rs, err := s.reasonsOf(ctx, fs)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: the reasons of list rows could not be read", "error", err)
		return vs, nil // the statuses stand on the stored layers; only their reasons lines are missing
	}
	for i := range vs {
		vs[i].Reasons = rs[vs[i].Finding.ID]
	}
	return vs, nil
}

// ---- the API shape of the view (contract.ts, "The findings model") ----

type deviceRefJS struct {
	ID      string       `json:"id"`
	Name    string       `json:"name"`
	IP      *string      `json:"ip"`
	Kind    string       `json:"kind"`
	Added   bool         `json:"added"`
	Ignored bool         `json:"ignored"`
	Public  *publicRefJS `json:"public"`
}

// publicRefJS is contract.ts DeviceRef.public: the External exposure target a device row is.
type publicRefJS struct {
	TargetID string  `json:"target_id"`
	Kind     string  `json:"kind"`
	Parent   *string `json:"parent"`
}

func deviceRef(a AssetView) deviceRefJS {
	a = shownAsset(a)
	d := deviceRefJS{ID: a.ID, Name: a.Name, Kind: a.Kind, Added: a.Approved, Ignored: a.Ignored}
	if a.HasIP() {
		ip := a.IP
		d.IP = &ip
	}
	if t := a.Public; t != nil {
		d.Public = &publicRefJS{TargetID: t.ID, Kind: t.Kind, Parent: optional(t.ParentValue)}
	}
	return d
}

type softwareRefJS struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Version *string `json:"version"`
}

// softwareRef is the line of v: its name, and the version the match compared (else the line's version now); nil without a line.
func softwareRef(v View) *softwareRefJS {
	if v.Line == nil {
		return nil
	}
	s := &softwareRefJS{ID: v.Line.ID, Name: cmp.Or(v.Line.Display, v.Line.ProductKey)}
	if ver := cmp.Or(v.Finding.MatchedVersion, v.Line.Version); ver != "" {
		s.Version = &ver
	}
	return s
}

type cveSeverityJS struct {
	Band    string  `json:"band"`
	Score   float64 `json:"score"`
	Version string  `json:"version"`
	Vector  string  `json:"vector"`
}

// severityJS is the CVE's score as the API shows it; nil for no score or a score without the version and vector it is read with.
func severityJS(c *CVSS) *cveSeverityJS {
	if c == nil || c.Vector == "" || len(c.Vector) > 200 || c.Score < 0 || c.Score > 10 {
		return nil
	}
	switch c.Version {
	case "4.0", "3.1", "3.0", "2.0":
	default:
		return nil
	}
	return &cveSeverityJS{Band: SeverityBand(*c), Score: c.Score, Version: c.Version, Vector: c.Vector}
}

type fixJS struct {
	Key     string  `json:"key"`
	Kind    string  `json:"kind"`
	Product string  `json:"product"`
	Version *string `json:"version"`
	Ref     *string `json:"ref"`
	Channel string  `json:"channel"` // FixChannel: where the fix is published (public, ubuntu_pro, esu)
	URL     *string `json:"url"`
}

// knownFixKinds are the fix kinds the API names; a stored kind it does not know reads as unknown.
var knownFixKinds = []FixKind{FixUpdate, FixDistroUpdate, FixOSUpdate, FixFeatureUpdate, FixRestart, FixNoneYet, FixEndOfLife, FixUnknown}

// fixOf is a fix as the API shows it: key is the group it is listed under (a finding's own fix key, or a block's combined one).
func fixOf(key string, fx Fix, product string) fixJS {
	k := fx.Kind
	if !slices.Contains(knownFixKinds, k) {
		k = FixUnknown
	}
	out := fixJS{Key: clipBytes(key, 400), Kind: string(k), Product: product, Channel: string(fx.Chan())}
	if fx.Version != "" {
		v := fx.Version
		out.Version = &v
	}
	if fx.Ref != "" {
		r := fx.Ref
		out.Ref = &r
	}
	return out
}

// productName is the product a finding's fix is for, as people name it: the catalogue's name, else the line's, else the product key.
func productName(f Finding, l *Line) string {
	if p, ok := ProductOf(f); ok && p.Display != "" {
		return p.Display
	}
	if l != nil && l.Display != "" {
		return l.Display
	}
	return productPart(f)
}

// productPart is the product key at the head of a finding's fix key (FixKey: '<product key>|<kind>|<version>').
func productPart(f Finding) string {
	tail := "|" + string(f.Fix.Kind) + "|" + foldCase(f.Fix.Version) // FixKey folds the version's case
	if c := f.Fix.Chan(); c != ChannelPublic {
		tail += "|" + string(c)
	}
	if f.Fix.Kind != "" && strings.HasSuffix(f.FixKey, tail) {
		return strings.TrimSuffix(f.FixKey, tail)
	}
	v, rest, _ := strings.Cut(f.FixKey, "|")
	p, _, _ := strings.Cut(rest, "|")
	return v + "|" + p
}

type cveRowJS struct {
	ID           string         `json:"id"`
	CVE          string         `json:"cve"`
	Status       string         `json:"status"`
	Severity     *cveSeverityJS `json:"severity"`
	Verified     string         `json:"verified"`
	Check        bool           `json:"safe_check"`
	Urgency      urgencyJS      `json:"urgency"`
	Verification verificationJS `json:"verification"`
	Held         *heldJS        `json:"held"`
	AI           bool           `json:"ai"`
	Community    bool           `json:"community"`
	// OtherHardware: the vendor lists the CVE only on other hardware than the device's model (Evidence.Hardware); nil otherwise
	OtherHardware *otherHardwareJS `json:"other_hardware"`
	// Ransomware: the exploited list says ransomware campaigns use the CVE (KevInfo.Ransomware), set by markRansomware
	Ransomware bool `json:"ransomware"`
	// RestFix is the CVE's own fix when the step it is listed under names a release not known to fix it (the step's rest); nil otherwise
	RestFix *fixJS `json:"rest_fix"`
	// Older: an older CVE with no evidence of exploitation (View.older, listFacts): the row's "Older CVE" tag
	Older bool `json:"older"`
	// EPSS and Published (YYYY-MM-DD) order the rows of a layer (rowRank), also where the page puts several blocks' rows together; nil
	// when not known.
	EPSS      *float64 `json:"epss"`
	Published *string  `json:"published"`
}

// otherHardwareJS is contract.ts OtherHardware.
type otherHardwareJS struct {
	Vendor string   `json:"vendor"`
	Listed []string `json:"listed"`
	Model  string   `json:"model"`
	Kept   string   `json:"kept"`
}

// otherHardwareOf is an open finding's hardware note (Evidence.Hardware) as the API names it: the vendor's own record lists the CVE
// only on other hardware than the model the device states, and why Vedette keeps it open. The urgency pass may rate the finding after
// the match wrote its note: one exploited or under attack here says exploited, one with a public exploit that only the model kept open
// says exploit_signal, so the lists never offer either in bulk; a note that says the device may be affected (shared_hardware,
// nvd_may_cover) stays, as no offer is made for it whatever the urgency. nil for a handled finding and any other.
func otherHardwareOf(f Finding) *otherHardwareJS {
	if f.State != StateOpen || f.Evidence == nil || f.Evidence.Hardware == nil {
		return nil
	}
	n := f.Evidence.Hardware
	kept := n.Kept
	switch {
	case kept == KeptShared || kept == KeptNVDMayCover:
	case f.Exploited():
		kept = KeptExploited
	case f.Urgency == UrgencyPublicExploit && slices.Contains([]string{KeptUnverified, KeptSameSeries, KeptNVDUnread}, kept):
		kept = KeptExploitSignal
	}
	return &otherHardwareJS{Vendor: n.Vendor, Listed: slices.Clone(n.Listed), Model: n.Model, Kept: kept}
}

// foundByAI reports whether a finding rests on the AI's reading of the vendor's statement (range origin ai_read): the finding the lists mark
// "Found by your AI" with its source and "Not right?". A finding a person confirmed from an AI proposal is that person's decision, not
// marked here.
func foundByAI(f Finding) bool { return f.RangeOrigin == RangeAIRead }

// foundByCommunity reports whether a finding foundByAI rests on a reading of the shared research feed (Evidence.Community): the lists mark
// it "From the community", never "Found by your AI"; every rule of an AI reading still applies to it.
func foundByCommunity(f Finding) bool {
	return foundByAI(f) && f.Evidence != nil && f.Evidence.Community
}

// cveRow is one CVE of a list with the status lines its finding's page shows: the reasons of its urgency and how it is known.
func cveRow(v View) cveRowJS {
	r := cveRowJS{ID: v.Finding.ID, CVE: v.Finding.CVE, Status: v.Status(), Severity: severityJS(v.Severity), Verified: string(v.Finding.Verified),
		Check: v.SafeCheck, Urgency: urgencyOf(v), Verification: verificationOf(v.Finding, v.Events), Held: heldOf(v.Finding, v.Events), AI: foundByAI(v.Finding),
		Community: foundByCommunity(v.Finding), OtherHardware: otherHardwareOf(v.Finding), Older: v.older, EPSS: v.rank.epss}
	if p := v.rank.published; !p.IsZero() {
		day := p.UTC().Format(time.DateOnly)
		r.Published = &day
	}
	return r
}

// listFacts reads, once per list, what orders and marks its rows from the urgency's inputs: each row's EPSS and its CVE's publication
// day (View.rank, rowRank), and whether it is an older CVE with no evidence of exploitation (View.older: published more than OlderAfter
// ago, rated at a layer that needs no evidence, 4 or 5). The lists tag such a row and count them per fix, so a person sees why it
// comes last; evidence first, age second. Without the inputs nothing is read: the rows keep the order of their layer and severity.
func (s *Service) listFacts(ctx context.Context, vs []View) {
	if s.cfg.Urgency.Facts == nil || len(vs) == 0 {
		return
	}
	cves := make([]string, 0, len(vs))
	for _, v := range vs {
		cves = append(cves, v.Finding.CVE)
	}
	facts, err := s.cfg.Urgency.Facts(ctx, uniqueIDs(cves))
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: the EPSS and publication days of list rows could not be read; the rows keep their layer's order", "error", err)
		return
	}
	cut := s.now().Add(-OlderAfter)
	for i := range vs {
		c := facts[vs[i].Finding.CVE]
		vs[i].rank = rankOf(c)
		vs[i].older = vs[i].Finding.Urgency >= UrgencyCriticalEdge && !c.Published.IsZero() && c.Published.Before(cut)
	}
}

type reasonJS struct {
	Layer  int     `json:"layer"`
	Source string  `json:"source"`
	Name   string  `json:"name"`
	Date   string  `json:"date"`
	URL    *string `json:"url"`
	Detail *string `json:"detail"`
	Due    *string `json:"due"`
}

var sourceRE = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

type urgencyJS struct {
	Layer    int        `json:"layer"`
	Since    string     `json:"since"`
	Reasons  []reasonJS `json:"reasons"`
	Internet *string    `json:"internet"`
}

func urgencyOf(v View) urgencyJS {
	f := v.Finding
	u := urgencyJS{Layer: f.Urgency, Since: store.FormatTS(cmp.Or(f.UrgencyAt, f.FirstSeen)), Reasons: []reasonJS{}, Internet: publicInternet(f)}
	for _, r := range v.Reasons {
		src, ok := shownSource(r)
		if !ok {
			continue
		}
		x := reasonJS{Layer: r.Layer, Source: src, Name: r.Name, Date: r.Since.UTC().Format(time.DateOnly)}
		if web(r.URL) {
			u := r.URL
			x.URL = &u
		}
		if r.Detail != "" {
			d := clipBytes(r.Detail, 120)
			x.Detail = &d
		}
		if _, err := time.Parse(time.DateOnly, r.Due); err == nil {
			d := r.Due
			x.Due = &d
		}
		u.Reasons = append(u.Reasons, x)
	}
	return u
}

// shownSource is the source id a reason is shown with, and whether a row's reasons line shows it at all (a source id the API accepts,
// and a date).
func shownSource(r ViewReason) (string, bool) {
	src := strings.ToLower(strings.ReplaceAll(r.Source, "_", "-"))
	return src, sourceRE.MatchString(src) && !r.Since.IsZero()
}

// web reports whether s is an http(s) address with a host.
func web(s string) bool {
	u, err := url.Parse(strings.TrimSpace(s))
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

type verificationJS struct {
	Verified string  `json:"verified"`
	Basis    string  `json:"basis"`
	By       *string `json:"by"`
	Entered  bool    `json:"entered"` // verified person: Vedette confirmed it on the version By entered (Finding.byEntry)
	At       *string `json:"at"`
	// ReadByAI: the affected versions the match compared were read by AI from the CVE's own text or the maker's page it names (range
	// origin RangeReading), whoever confirmed the finding.
	ReadByAI bool `json:"read_by_ai,omitempty"`
}

// knownBases are the bases the API names; a stored basis it does not know reads as banner_version (not confirmed by itself).
var knownBases = DetectionBases

func verificationOf(f Finding, evs []Event) verificationJS {
	b := f.Basis
	if !slices.Contains(knownBases, b) {
		b = DetectBannerVersion
	}
	out := verificationJS{Verified: string(f.Verified), Basis: string(b), Entered: f.Verified == VerifiedPerson && f.byEntry, ReadByAI: f.ReadByAI()}
	if !f.Confirmed() {
		return out
	}
	for i := len(evs) - 1; i >= 0; i-- { // the confirmation that holds: the newest
		if e := evs[i]; e.Kind == EvConfirmed || e.Kind == EvCreated && f.Verified != VerifiedPerson {
			at := store.FormatTS(e.TS)
			out.At = &at
			if f.Verified == VerifiedPerson {
				by := e.Actor
				if e.Actor == SystemUser && e.Detail.By != "" { // the version a person entered confirmed it (entryConfirms)
					by = e.Detail.By
				}
				out.By = &by
			}
			break
		}
	}
	if out.At == nil {
		at := store.FormatTS(f.FirstSeen)
		out.At = &at
	}
	return out
}

type handledJS struct {
	Resolution    string  `json:"resolution"`
	Via           string  `json:"via"`
	By            string  `json:"by"`
	At            string  `json:"at"`
	Note          *string `json:"note"`
	AcceptedUntil *string `json:"accepted_until"`
	FromVersion   *string `json:"from_version"`
	ToVersion     *string `json:"to_version"`
	// mitigated only: the day the measure is due for review, whether that day came, and the newest network reading after the mark
	// that still reached the flaw (contract.ts Handled)
	ReviewAt       *string           `json:"review_at"`
	ReviewDue      bool              `json:"review_due"`
	MitigationSeen *mitigationSeenJS `json:"mitigation_seen"`
	// WatchedPorts: mitigated only, the ports its check watches ([] none named: any network reading counts); nil (null) otherwise, a
	// pointer as Into writes a nil slice as []
	WatchedPorts *[]int `json:"watched_ports"`
}

// mitigationSeenJS is contract.ts MitigationSeen: what still reached a mitigated flaw over the network, and when.
type mitigationSeenJS struct {
	At   string `json:"at"`
	What string `json:"what"`
}

func handledOf(f Finding) *handledJS {
	if f.State != StateHandled {
		return nil
	}
	via := f.Via
	if !via.Valid() {
		via = ViaPerson
	}
	h := &handledJS{Resolution: string(f.Resolution), Via: string(via), By: f.ResolvedBy, At: store.FormatTS(f.ResolvedAt),
		Note: optional(f.Note), FromVersion: optional(f.FromVersion), ToVersion: optional(f.ToVersion)}
	if !f.AcceptedUntil.IsZero() {
		d := f.AcceptedUntil.Format(time.DateOnly)
		h.AcceptedUntil = &d
	}
	if !f.ReviewAt.IsZero() {
		d := f.ReviewAt.Format(time.DateOnly)
		h.ReviewAt, h.ReviewDue = &d, f.ReviewTold
	}
	if !f.MitigationSeenAt.IsZero() {
		h.MitigationSeen = &mitigationSeenJS{At: store.FormatTS(f.MitigationSeenAt), What: f.MitigationSeen}
	}
	if f.Resolution == ResolutionMitigated {
		w := append([]int{}, portsOfMark(f)...)
		h.WatchedPorts = &w
	}
	return h
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// heldJS is contract.ts Held: why an open finding the data no longer detects stays open (Evidence.Held), since when.
type heldJS struct {
	Cause string `json:"cause"`
	At    string `json:"at"`
	// Note is the newest held event's note (what changed and what the data states), Version the version the device runs now when it
	// moved since the finding was found (the page offers to confirm it patched); nil when none.
	Note    *string `json:"note"`
	Version *string `json:"version"`
}

// heldOf is the held line of an open finding the closing gate holds: its cause and the time of the newest held event (when it was held,
// or its cause last changed); nil for any other finding.
func heldOf(f Finding, evs []Event) *heldJS {
	if f.State != StateOpen || f.held() == "" {
		return nil
	}
	out := &heldJS{Cause: string(heldCause(f.held())), At: store.FormatTS(f.UpdatedAt)}
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Kind == EvHeld {
			out.At = store.FormatTS(evs[i].TS)
			if d := evs[i].Detail; d.Note != "" {
				out.Note = &d.Note
			}
			if d := evs[i].Detail; d.ToVersion != "" {
				out.Version = &d.ToVersion
			}
			break
		}
	}
	return out
}

type reopenedJS struct {
	Why string `json:"why"`
	At  string `json:"at"`
	// By is, for detected_again, the person whose version entry made the finding detected again (they set the version back); null
	// when a source's reading did.
	By *string `json:"by"`
}

// reopenedOf says why an open finding that was handled before is open again: its newest reopening, when no handling came after it.
func reopenedOf(f Finding, evs []Event) *reopenedJS {
	if f.State != StateOpen {
		return nil
	}
	for i := len(evs) - 1; i >= 0; i-- {
		e := evs[i]
		switch e.Kind {
		case EvHandled:
			return nil
		case EvAcceptanceExpire:
			return &reopenedJS{Why: WhyAcceptanceExpired, At: store.FormatTS(e.TS)}
		case EvReopened:
			switch e.Detail.Why {
			case WhyStillDetected, WhyDetectedAgain, WhyAcceptanceExpired:
				at := e.TS
				if t, err := parseTS(e.Detail.ReadingAt); err == nil && e.Detail.Why == WhyStillDetected {
					at = t
				}
				return &reopenedJS{Why: e.Detail.Why, At: store.FormatTS(at), By: optional(e.Detail.By)}
			}
			return nil // a person reopened it: nothing to explain
		}
	}
	return nil
}

type eventJS struct {
	TS         string  `json:"ts"`
	Actor      string  `json:"actor"`
	Kind       string  `json:"kind"`
	Layer      *int    `json:"layer"`
	Resolution *string `json:"resolution"`
	Via        *string `json:"via"`
	Note       *string `json:"note"`
}

func eventOf(e Event) (eventJS, bool) {
	if !slices.Contains(EventKinds, e.Kind) {
		return eventJS{}, false
	}
	out := eventJS{TS: store.FormatTS(e.TS), Actor: e.Actor, Kind: string(e.Kind), Note: optional(e.Detail.Note)}
	if e.Kind == EvHeld && (e.Detail.ToVersion == "" || e.Detail.Note == "") {
		out.Note = optional(strings.TrimSpace(HeldWords(GateCause(e.Detail.Why)) + " " + e.Detail.Note))
	} // after an update the note says it all, the reason with it (movedWhy): never the reason twice
	if e.Kind == EvReviewDue {
		out.Note = optional("The review day " + e.Detail.AcceptedUntil + " came.")
	}
	if e.Kind == EvUrgencyChanged && e.Detail.Layer >= 1 && e.Detail.Layer <= UrgencyUpdate {
		l := e.Detail.Layer
		out.Layer = &l
	}
	if e.Kind == EvHandled && e.Detail.Resolution.Valid() {
		r := string(e.Detail.Resolution)
		out.Resolution = &r
		if e.Detail.Via.Valid() {
			v := string(e.Detail.Via)
			out.Via = &v
		}
	}
	return out, true
}

type sameJS struct {
	ID       string         `json:"id"`
	Software *softwareRefJS `json:"software"`
	Status   string         `json:"status"`
}

// ViewJS is contract.ts View.
type ViewJS struct {
	ID           string         `json:"id"`
	CVE          string         `json:"cve"`
	Device       deviceRefJS    `json:"device"`
	Software     *softwareRefJS `json:"software"`
	Status       string         `json:"status"`
	Urgency      urgencyJS      `json:"urgency"`
	Severity     *cveSeverityJS `json:"severity"`
	Verification verificationJS `json:"verification"`
	Handled      *handledJS     `json:"handled"`
	Reopened     *reopenedJS    `json:"reopened"`
	Held         *heldJS        `json:"held"`
	Fix          fixJS          `json:"fix"`
	SameCVE      []sameJS       `json:"same_cve"`
	FirstSeen    string         `json:"first_seen"`
	LastSeen     string         `json:"last_seen"`
	Events       []eventJS      `json:"events"`
	AICheck      *CheckJS       `json:"ai_check"`
	Identity     *identityJS    `json:"identity"`
	// OtherHardware is CveRow's: the finding page says what the vendor lists and offers "Not relevant" with that evidence
	OtherHardware *otherHardwareJS `json:"other_hardware"`
	// Public is what External exposure states of a public target's finding (the issues behind it, the place, the evidence); nil for a
	// LAN finding
	Public *publicFactsJS `json:"public"`
}

// identityJS is contract.ts View.identity.
type identityJS struct {
	Method  string `json:"method"`
	Title   string `json:"title"`
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Reason  string `json:"reason"`
	Model   string `json:"model"`
	// Confirmed: a person confirmed the product for the finding's line (Evidence.Identity.ConfirmedBy), null otherwise.
	Confirmed *confirmedJS `json:"confirmed"`
}

// identityAISharedJS is contract.ts AiIdentity.method of a product the identity feed gave the line (IdentityNote.Shared).
const identityAISharedJS = "ai_shared"

// identityAIListedJS is contract.ts AiIdentity.method of a product the placed program names gave the line (basisListed).
const identityAIListedJS = "ai_listed"

// confirmedJS is contract.ts AiIdentity.confirmed.
type confirmedJS struct {
	By string `json:"by"`
	At string `json:"at"`
}

func identityOfView(v *IdentityView) *identityJS {
	if v == nil {
		return nil
	}
	m := v.Method
	if v.Shared && v.Basis == basisListed && m == IdentityAI {
		m = identityAIListedJS
	} else if v.Shared && m == IdentityAI {
		m = identityAISharedJS
	}
	out := &identityJS{Method: m, Title: cmpNonEmpty(v.Title, v.Product), Vendor: v.Vendor, Product: v.Product, Reason: v.Reason, Model: v.Model}
	if v.ConfirmedBy != "" {
		out.Confirmed = &confirmedJS{By: v.ConfirmedBy, At: store.FormatTS(v.ConfirmedAt)}
	}
	return out
}

// JSON is the view as the API sends it.
func (v View) JSON() ViewJS {
	f := v.Finding
	out := ViewJS{ID: f.ID, CVE: f.CVE, Device: deviceRef(v.Device), Software: softwareRef(v), Status: v.Status(), Urgency: urgencyOf(v),
		Severity: severityJS(v.Severity), Verification: verificationOf(f, v.Events), Handled: handledOf(f), Reopened: reopenedOf(f, v.Events),
		Held: heldOf(f, v.Events), Fix: fixOf(f.FixKey, f.Fix, productName(f, v.Line)), SameCVE: []sameJS{}, FirstSeen: store.FormatTS(f.FirstSeen),
		LastSeen: store.FormatTS(f.LastSeen), Events: []eventJS{}, AICheck: checkJS(v.AICheck), Identity: identityOfView(v.Identity),
		OtherHardware: otherHardwareOf(f), Public: publicFactsOf(v.public)}
	for _, o := range v.Same {
		out.SameCVE = append(out.SameCVE, sameJS{ID: o.Finding.ID, Software: softwareRef(o), Status: o.Status()})
	}
	for _, e := range v.Events {
		if x, ok := eventOf(e); ok {
			out.Events = append(out.Events, x)
		}
	}
	return out
}

// ViewFilter selects the findings Views reads: the findings of one device and of one CVE; an empty field selects all.
type ViewFilter struct {
	AssetID, CVE string
	OpenOnly     bool
}

// Views reads findings as every place shows them, newest first, each with its history (the confirming person and day are read from it).
// The urgency reasons and the other findings of the CVE are only on Service.View. The readers that talk about findings (the assistant,
// the MCP tools, response) read this, never the columns of fnd_finding. The findings of a device a person ignored are left out, as on
// every list (Service.View still reads one: its page stays reachable from the Ignored tab; a reader of one finding checks
// View.Device.Ignored). With a read of the public issues in ctx (WithPublic) the public targets' findings are in too, as the lists
// count them: the open ones, and without OpenOnly the Closed tab's (no history: External exposure keeps it); a CVE to review is not a
// finding.
func (s *Service) Views(ctx context.Context, f ViewFilter) ([]View, error) {
	q := s.cfg.DB.Reader()
	where := eqOrAll("asset_id", "?1", f.AssetID) + " AND " + eqOrAll("cve", "?2", f.CVE)
	if f.OpenOnly {
		where += ` AND state = 'open'`
	}
	fs, err := queryFindings(ctx, q, where, f.AssetID, f.CVE)
	if err != nil {
		return nil, err
	}
	pub, err := s.publicViews(ctx, f)
	if err != nil {
		return nil, err
	}
	if len(fs)+len(pub) == 0 {
		return nil, nil
	}
	evs, err := eventsOf(ctx, q, strings.ReplaceAll(where, "asset_id", "f.asset_id"), f.AssetID, f.CVE)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the history: %w", err)
	}
	if len(pub) > 0 { // newest first with the LAN's, as queryFindings orders them
		fs = append(fs, pub...)
		slices.SortStableFunc(fs, func(a, b Finding) int { return b.FirstSeen.Compare(a.FirstSeen) })
	}
	vs, err := s.views(ctx, fs)
	if err != nil {
		return nil, err
	}
	vs = slices.DeleteFunc(vs, func(v View) bool { return v.Device.Ignored })
	for i := range vs {
		vs[i].Events = evs[vs[i].Finding.ID]
	}
	return vs, nil
}

// publicViews is the public targets' findings of ctx's read that f selects: the open ones counted open, and without OpenOnly the
// closed ones the Closed tab lists, strong ones only: a CVE to review, open or handled from Needs review, was never an open finding
// (a report would count it open before the period and handled in it). None without a read.
func (s *Service) publicViews(ctx context.Context, f ViewFilter) ([]Finding, error) {
	ps, err := s.public(ctx)
	if err != nil {
		return nil, err
	}
	units := ps.open()
	if !f.OpenOnly {
		units = append(units, ps.closed()...)
	}
	var out []Finding
	for _, u := range units {
		if u.strong && (f.AssetID == "" || u.f.AssetID == f.AssetID) && (f.CVE == "" || u.f.CVE == f.CVE) {
			out = append(out, u.f)
		}
	}
	return out, nil
}

// Confirmation is how sure Vedette is that the device is affected, and who or what said so: the one answer every reader gives to
// "who confirmed it" (the view's Verification on the API is the same fact).
type Confirmation struct {
	Verified Verified
	Basis    DetectionBasis
	By       string    // the person, for Verified person; "" otherwise
	At       time.Time // zero when the finding is not confirmed
	Entered  bool      // Verified person: Vedette confirmed it on the version By entered, not on a Confirm they pressed
	ReadByAI bool      // the affected versions were read by AI (range origin RangeReading)
}

// Confirmation reads the confirmation of the finding from its row and its history.
func (v View) Confirmation() Confirmation {
	j := verificationOf(v.Finding, v.Events)
	c := Confirmation{Verified: v.Finding.Verified, Basis: DetectionBasis(j.Basis)}
	if j.By != nil {
		c.By = *j.By
	}
	c.Entered, c.ReadByAI = j.Entered, j.ReadByAI
	if j.At != nil {
		c.At, _ = parseTS(*j.At)
	}
	return c
}

// FixProduct is the product the finding's fix is for, as people name it: the catalogue's name, else the software line's, else the key.
func (v View) FixProduct() string { return productName(v.Finding, v.Line) }
