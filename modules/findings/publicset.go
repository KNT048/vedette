package findings

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/productid"
)

// The public findings: External exposure's issues read once per answer (withPublic) and turned into findings of the read model.
//   - A finding is one (target, service, CVE), as one (device, line, CVE) is on the LAN: a CVE on two ports is two findings, and one
//     issue that names two exploited CVEs is two. Its id is ext:<target id>:<service id, or "-" and the port>:<CVE>; its device is
//     ext:<target id>, one row of By device.
//   - Only a CVE exploited now is one (the set Home showed apart before: the rule exposure's alerts use, findings' exploited layers
//     with no device), so every public finding is exploited; its layer is rated as a LAN finding's, the target reachable from the
//     Internet. The reporting window always keeps an exploited CVE: nothing of it applies here.
//   - A strong issue's CVE is an open finding; a weak one's (a version that does not compare, a possible backport, a library's version)
//     is listed apart in Needs review, as the LAN's undecided CVEs are, and never counted open.
//   - Its product is the catalogue's product of the CPE the matcher compared (core/productid, as the inventory's lines), so its fix key
//     equals a LAN line's of the same product and fix and By fix lists both under one block. An issue written before exposure kept the
//     CPE keys its product by its name ("public:<name>", never one of the LAN), one with no product at all is on no line (product
//     unknown), as a safe check's hit on a device with no line for it.

// publicKey is the context key of an answer's read of the public issues.
type publicKey struct{}

// publicRead is the one read of the public issues an answer makes: loaded at its first use, shared by every part of the answer, so
// its totals, its pages and its cards agree.
type publicRead struct {
	src  PublicSource
	once sync.Once
	set  *publicSet
	err  error
	// findingsOnly: the read of a reader outside the lists (WithPublic), which reads no weak unit
	findingsOnly bool
}

// withPublic gives ctx a new read of src's public issues (none when src is nil). It always replaces a read ctx carries: a background
// computation started from a request never counts with the request's older read.
func withPublic(ctx context.Context, src PublicSource) context.Context {
	var r *publicRead
	if src != nil {
		r = &publicRead{src: src}
	}
	return context.WithValue(ctx, publicKey{}, r)
}

// WithPublic gives ctx one new read of External exposure's public issues (the source FindingHandlers.SetPublic registered; none
// before or without one) for one answer of a reader outside the Findings page and Home: Views, View, ListedFixes and PublicCVEs called
// with it count the public targets' findings as the lists do, every part of the answer from that one read (INV-60). The report, the
// assistant and the MCP tools call it; a reader of devices (the badges, a response, a mitigation, a notice of a findings event) never
// does, so it reads the LAN's findings only.
// Such a reader reads findings only: a CVE to review of a public target (a weak issue, open or handled from Needs review) is no
// finding of it (findingsOnly).
func (s *Service) WithPublic(ctx context.Context) context.Context {
	ctx = withPublic(ctx, s.publicSource())
	if r, _ := ctx.Value(publicKey{}).(*publicRead); r != nil {
		r.findingsOnly = true
	}
	return ctx
}

// readsFindingsOnly says ctx's read is a reader's outside the lists (WithPublic): it reads no weak public unit.
func readsFindingsOnly(ctx context.Context) bool {
	r, _ := ctx.Value(publicKey{}).(*publicRead)
	return r != nil && r.findingsOnly
}

// publicHolder carries the registered PublicSource in an atomic pointer.
type publicHolder struct{ src PublicSource }

// setPublicSource registers src (FindingHandlers.SetPublic); nil removes it.
func (s *Service) setPublicSource(src PublicSource) {
	if src == nil {
		s.pub.Store(nil)
		return
	}
	s.pub.Store(&publicHolder{src: src})
}

// publicSource is the registered source of the public issues; nil when none.
func (s *Service) publicSource() PublicSource {
	if h := s.pub.Load(); h != nil {
		return h.src
	}
	return nil
}

// PublicCVEs is the CVEs of ctx's read (WithPublic) that a public target has a finding or a CVE to review of, in any state, sorted:
// a CVE External exposure matched to an asset of the customer. None without a read.
func (s *Service) PublicCVEs(ctx context.Context) ([]string, error) {
	ps, err := s.public(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, u := range ps.units {
		out = append(out, u.f.CVE)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// public is the public findings of ctx's read (withPublic, WithPublic); none without one (a reader of devices: the badges of the
// Devices page, a response, a mitigation, a notice of a findings event).
func (s *Service) public(ctx context.Context) (*publicSet, error) {
	r, _ := ctx.Value(publicKey{}).(*publicRead)
	if r == nil {
		return &publicSet{}, nil
	}
	r.once.Do(func() { r.set, r.err = s.loadPublic(ctx, r.src) })
	return r.set, r.err
}

// publicSet is the public findings of one read.
type publicSet struct {
	units  []*publicUnit // id order
	byID   map[string]*publicUnit
	assets map[string]AssetView // by device id (ext:<target id>)
	lines  map[string]Line      // by line id
}

// publicUnit is one public finding with the issues behind it.
type publicUnit struct {
	f        Finding
	strong   bool
	gone     bool     // closed because a later scan no longer found it (Finding: handled, patched, via scan_clear)
	issues   []string // the issues that name the CVE at that place: handling the finding handles them
	others   []string // the other CVEs those issues name: their findings close with it
	host     string
	port     int
	basis    string
	backport bool
	qod      *int
	product  string // the product as people name it
	version  string
	lastSeen time.Time
}

// PublicDevicePrefix starts the device id of a public target (and the id of its findings): ext:<target id>.
const PublicDevicePrefix = "ext:"

// isPublic says id is a public target's device or one of its findings.
func isPublic(id string) bool { return strings.HasPrefix(id, PublicDevicePrefix) }

// open is the strong open findings: the ones counted open.
func (ps *publicSet) open() []*publicUnit {
	var out []*publicUnit
	for _, u := range ps.units {
		if u.strong && u.f.State == StateOpen {
			out = append(out, u)
		}
	}
	return out
}

// weak is the open findings whose evidence does not prove the flaw: Needs review's public group.
func (ps *publicSet) weak() []*publicUnit {
	var out []*publicUnit
	for _, u := range ps.units {
		if !u.strong && u.f.State == StateOpen {
			out = append(out, u)
		}
	}
	return out
}

// closed is the findings a person handled (strong or weak: either was offered to them) and the strong ones a later scan no longer
// found: the Closed tab's public rows.
func (ps *publicSet) closed() []*publicUnit {
	var out []*publicUnit
	for _, u := range ps.units {
		if u.f.State == StateHandled && (!u.gone || u.strong) {
			out = append(out, u)
		}
	}
	return out
}

// loadPublic reads src's issues and turns them into findings: their exploited CVEs split by place, rated, keyed by product and fix.
func (s *Service) loadPublic(ctx context.Context, src PublicSource) (*publicSet, error) {
	ps := &publicSet{byID: map[string]*publicUnit{}, assets: map[string]AssetView{}, lines: map[string]Line{}}
	issues, err := src.Issues(ctx)
	if err != nil {
		return nil, fmt.Errorf("findings: reading External exposure's public issues: %w", err)
	}
	if len(issues) == 0 || !s.rates() { // with no urgency facts nothing says which CVE is exploited now
		return ps, nil
	}
	var cves []string
	for _, is := range issues {
		cves = append(cves, is.CVEs...)
	}
	slices.Sort(cves)
	cves = slices.Compact(cves)
	facts, err := s.cfg.Urgency.Facts(ctx, cves)
	if err != nil {
		return nil, fmt.Errorf("findings: public issues: reading the CVEs' signals: %w", err)
	}
	now := s.now().UTC()
	var attacks map[string][]Attack
	if s.cfg.Urgency.Attacks != nil {
		as, err := s.cfg.Urgency.Attacks(ctx, now.Add(-AttackWindow))
		if err != nil {
			return nil, fmt.Errorf("findings: public issues: reading the attacks: %w", err)
		}
		attacks = AttacksByCVE(as)
	}
	exploited := map[string]bool{}
	for _, c := range cves {
		exploited[c] = ExploitedLayer(Urgency(c, facts[c], Target{}, nil, now).Layer)
	}
	type place struct{ target, service, cve string }
	byPlace := map[place][]PublicIssue{}
	var order []place
	for _, is := range issues {
		svc := is.ServiceID
		if svc == "" {
			svc = "-"
			if is.Port > 0 {
				svc += strconv.Itoa(is.Port)
			}
		}
		for _, c := range slices.Compact(slices.Sorted(slices.Values(is.CVEs))) {
			if !exploited[c] {
				continue
			}
			k := place{is.Target.ID, svc, c}
			if _, ok := byPlace[k]; !ok {
				order = append(order, k)
			}
			byPlace[k] = append(byPlace[k], is)
		}
	}
	for _, k := range order {
		u := publicUnitOf(k.target, k.service, k.cve, byPlace[k])
		r := Urgency(k.cve, facts[k.cve], Target{AssetID: u.f.AssetID, Class: ClassOf(u.f), Affected: true, Internet: true, InternetSeen: u.lastSeen},
			attacks[k.cve], now)
		u.f.Urgency, u.f.UrgencyAt = r.Layer, cmp.Or(r.Since, u.f.FirstSeen)
		ps.units = append(ps.units, u)
		ps.byID[u.f.ID] = u
		t := byPlace[k][0].Target
		if _, ok := ps.assets[u.f.AssetID]; !ok {
			ps.assets[u.f.AssetID] = publicAsset(u.f.AssetID, t)
		}
		if u.f.SoftwareID != "" {
			ps.lines[u.f.SoftwareID] = Line{ID: u.f.SoftwareID, AssetID: u.f.AssetID, Display: u.product, ProductKey: productPart(u.f), Version: u.version}
		}
	}
	slices.SortFunc(ps.units, func(a, b *publicUnit) int { return strings.Compare(a.f.ID, b.f.ID) })
	return ps, nil
}

// publicAsset is a public target as the lists name a device.
func publicAsset(id string, t PublicTarget) AssetView {
	a := AssetView{ID: id, Name: t.Value, IP: NoIP, Kind: "unknown", Display: "Public domain", Approved: true, Public: &t}
	if t.Kind == "ip" {
		a.IP, a.Display = t.Value, "Public IP address"
	}
	return a
}

// publicUnitOf is the finding of one place and CVE from the issues that name it there: open while one of them is open (strong when
// an open one is), else handled as the last person handled one, else gone (a later scan no longer found any).
func publicUnitOf(target, service, cve string, issues []PublicIssue) *publicUnit {
	slices.SortFunc(issues, func(a, b PublicIssue) int {
		return cmp.Or(stateRank(a.State)-stateRank(b.State), boolFirst(a.Strong, b.Strong), basisRank(a.Basis)-basisRank(b.Basis), strings.Compare(a.ID, b.ID))
	})
	lead := issues[0] // the open, strong, best-proved one: its basis, state and handling
	u := &publicUnit{host: lead.Host, port: lead.Port, basis: lead.Basis, backport: lead.Backport, qod: lead.QoD}
	f := Finding{ID: PublicDevicePrefix + target + ":" + service + ":" + cve, AssetID: PublicDevicePrefix + target, CVE: cve, Detected: lead.State == PublicOpen}
	others := map[string]bool{}
	for _, is := range issues {
		u.issues = append(u.issues, is.ID)
		for _, c := range is.CVEs {
			if c != cve {
				others[c] = true
			}
		}
		if is.State == lead.State && is.Strong {
			u.strong = true
		}
		if f.FirstSeen.IsZero() || is.FirstSeen.Before(f.FirstSeen) {
			f.FirstSeen = is.FirstSeen
		}
		if is.LastSeen.After(u.lastSeen) {
			u.lastSeen = is.LastSeen
		}
	}
	u.others = keys(others)
	slices.Sort(u.issues)
	// the product and fix: of the issue that names them best (a CPE, then a name), whatever its state
	idn := slices.Clone(issues)
	slices.SortStableFunc(idn, func(a, b PublicIssue) int {
		return cmp.Or(boolFirst(a.CPE != "", b.CPE != ""), boolFirst(a.Product != "", b.Product != ""), boolFirst(a.Fix != nil, b.Fix != nil))
	})
	pi := idn[0]
	key, label := publicProduct(pi)
	u.product, u.version = label, pi.Version
	fx := Fix{Kind: FixUnknown}
	switch {
	case pi.Fix != nil && pi.Fix.Kind != "":
		fx = *pi.Fix
	case pi.FixedIn != "":
		fx = Fix{Kind: FixUpdate, Version: pi.FixedIn}
	}
	if fx.Chan() == ChannelPublic {
		fx.Channel = ""
	}
	f.Fix, f.FixKey = fx, FixKey(key, fx)
	if key != "" { // the product at that place is its line: the CVEs of one product on one port combine into one block
		f.SoftwareID = PublicDevicePrefix + target + ":" + service + ":" + key
	}
	f.MatchedVersion = pi.Version
	f.Basis, f.Verified = DetectBannerVersion, VerifiedNo
	if lead.Strong && (lead.Basis == "template" || lead.Basis == "openvas") { // the service answered the check: confirmed by a scan
		f.Basis, f.Verified = DetectScan, VerifiedScan
	}
	switch lead.State {
	case PublicOpen:
		f.State = StateOpen
	case PublicHandled:
		f.State, f.Resolution, f.Via, f.ResolvedBy, f.ResolvedAt, f.Note, f.AcceptedUntil =
			StateHandled, lead.Resolution, ViaPerson, lead.ResolvedBy, lead.ResolvedAt, lead.Note, lead.AcceptedUntil
	default:
		u.gone = true
		f.State, f.Resolution, f.Via, f.ResolvedBy, f.ResolvedAt = StateHandled, ResolutionPatched, ViaScanClear, SystemUser, u.lastSeen
	}
	f.LastSeen, f.UpdatedAt = u.lastSeen, u.lastSeen
	if f.State == StateHandled && !f.ResolvedAt.IsZero() && f.ResolvedAt.After(f.UpdatedAt) {
		f.UpdatedAt = f.ResolvedAt
	}
	u.f = f
	return u
}

// publicProduct is the product key and name of an issue's product: the catalogue's product of its CPE (or a product of its own named
// by it), else "public:<name>" for an issue that names a product but not its CPE, else none.
func publicProduct(is PublicIssue) (key, label string) {
	if c := strings.TrimSpace(is.CPE); c != "" {
		if !strings.HasPrefix(strings.ToLower(c), "cpe:") {
			c = "cpe:/" + c
		}
		if p, ok := productid.ResolveStored("", "", "", c); ok && p.Key != "" {
			return p.Key, cmp.Or(p.Display, is.Product)
		}
	}
	if n := strings.TrimSpace(is.Product); n != "" {
		return "public:" + strings.ToLower(n), n
	}
	return "", ""
}

func stateRank(s string) int {
	switch s {
	case PublicOpen:
		return 0
	case PublicHandled:
		return 1
	}
	return 2
}

// basisRank orders the bases from the best proof: a check that saw the flaw, a version compared, an OpenVAS result, the product alone,
// a library's version.
func basisRank(b string) int {
	switch b {
	case "template":
		return 0
	case "version":
		return 1
	case "openvas":
		return 2
	case "product":
		return 3
	}
	return 4
}

func boolFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// ---- the list filter on the public findings (lists.go's where and search, in Go) ----

// rowsSelect says f's device part selects u (where's rows: open, never an ignored device, f's device or devices).
func (ps *publicSet) rowsSelect(f ListFilter, u *publicUnit) bool {
	if f.Ignored || f.Device != "" && u.f.AssetID != f.Device {
		return false
	}
	return f.Devices == nil || slices.Contains(f.Devices, u.f.AssetID)
}

// statusSelects says f's statuses, CVE, severity and search select u (where's status part).
func (ps *publicSet) statusSelects(f ListFilter, u *publicUnit) bool {
	if len(f.Layers) > 0 && !slices.Contains(f.Layers, u.f.Urgency) || f.CVE != "" && u.f.CVE != f.CVE || f.Severity != "" && !f.band[u.f.CVE] {
		return false
	}
	q := strings.TrimSpace(f.Q)
	if q == "" {
		return true
	}
	low := strings.ToLower(q)
	a := ps.assets[u.f.AssetID]
	return strings.Contains(u.f.CVE, strings.ToUpper(q)) || strings.Contains(strings.ToLower(a.Name), low) || strings.Contains(u.host, low) ||
		strings.Contains(strings.ToLower(ps.lines[u.f.SoftwareID].Display), low)
}

// lineGroups are the open public findings f's devices select, grouped by (device, line, fix key) and combined into blocks as the
// LAN's are (combine, with no vendor rows: each CVE cleared by its own fix and any later release).
func (ps *publicSet) lineGroups(f ListFilter) []lineGroup {
	idx := map[[3]string]int{}
	var out []lineGroup
	for _, u := range ps.open() {
		if !ps.rowsSelect(f, u) {
			continue
		}
		k := [3]string{u.f.AssetID, u.f.SoftwareID, u.f.FixKey}
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, lineGroup{Asset: k[0], Software: k[1], Key: k[2], Fix: u.f.Fix, Product: productPart(u.f)})
		}
		out[i].All++
		if out[i].UAll == 0 || u.f.Urgency < out[i].UAll {
			out[i].UAll = u.f.Urgency
		}
		if ps.statusSelects(f, u) {
			out[i].N++
			if out[i].Urgency == 0 || u.f.Urgency < out[i].Urgency {
				out[i].Urgency = u.f.Urgency
			}
		}
	}
	combine(out, nil)
	return out
}

// rows are the open public findings of these devices f selects (listRows).
func (ps *publicSet) rows(f ListFilter, assets []string) []Finding {
	var out []Finding
	for _, u := range ps.open() {
		if slices.Contains(assets, u.f.AssetID) && ps.rowsSelect(f, u) && ps.statusSelects(f, u) {
			out = append(out, u.f)
		}
	}
	return out
}
