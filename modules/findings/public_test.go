package findings

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/server"
)

// fakePublic is External exposure's side of PublicSource: its issues, and what a handling or reopening did to them.
type fakePublic struct {
	mu      sync.Mutex
	issues  []PublicIssue
	reads   int
	handled [][]string
	until   time.Time
	opened  [][]string
}

func (p *fakePublic) Issues(context.Context) ([]PublicIssue, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reads++
	return slices.Clone(p.issues), nil
}

func (p *fakePublic) Handle(_ context.Context, ids []string, res Resolution, note string, until time.Time, by string) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.handled, p.until = append(p.handled, ids), until
	n := 0
	for i := range p.issues {
		if slices.Contains(ids, p.issues[i].ID) && p.issues[i].State == PublicOpen {
			p.issues[i].State, p.issues[i].Resolution, p.issues[i].ResolvedBy, p.issues[i].ResolvedAt, p.issues[i].Note = PublicHandled, res, by, t0, note
			n++
		}
	}
	return n, nil
}

func (p *fakePublic) Reopen(_ context.Context, ids []string, _ string) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.opened = append(p.opened, ids)
	n := 0
	for i := range p.issues {
		if slices.Contains(ids, p.issues[i].ID) && p.issues[i].State == PublicHandled {
			p.issues[i].State, p.issues[i].Resolution, p.issues[i].ResolvedBy, p.issues[i].Note = PublicOpen, "", "", ""
			n++
		}
	}
	return n, nil
}

func (p *fakePublic) readCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reads
}

// The public targets of the tests: an IP address and a name discovered under a domain.
var (
	pubIP  = PublicTarget{ID: "xt-1", Value: "203.0.113.10", Kind: "ip"}
	pubDom = PublicTarget{ID: "xt-2", Value: "shop.example.com", Kind: "domain", Parent: "xt-3", ParentValue: "example.com"}
)

// publicEnv is modelEnv with External exposure's issues of two public targets:
//   - 203.0.113.10: OpenSSH 9.6p1 on port 22 and on port 2222 with one exploited CVE (two findings), fixed in 10.6 like the LAN's
//     OpenSSH lines (one By fix block with them); an OpenVAS result on port 443 with no product naming two exploited CVEs and one that
//     is not (two findings, one issue); a handled issue; an issue whose only CVE is not exploited (no finding).
//   - shop.example.com (under example.com): a strong issue of a product without a CPE (its own key), a weak one (Needs review), a strong
//     one a later scan no longer found (Closed), a weak one gone (nowhere).
//
// Open: the LAN's 8 and 5 public findings.
func publicEnv(t *testing.T) (*httpEnv, *fakePublic) {
	t.Helper()
	e := modelEnv(t)
	kev := []Signal{exploitedBy("cisa-kev", 72*time.Hour)}
	sig := map[string][]Signal{}
	for _, c := range []string{"CVE-2026-7001", "CVE-2026-7002", "CVE-2026-7003", "CVE-2026-7004", "CVE-2026-7005", "CVE-2026-7006", "CVE-2026-7007", "CVE-2026-7008"} {
		sig[c] = kev
	}
	withSources(e, sig)
	e.feeds.cvss["CVE-2026-7001"] = CVSS{Score: 9.8, Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
	seen := t0.Add(-24 * time.Hour)
	qod := 98
	is := func(id string, tg PublicTarget, svc string, port int, cves ...string) PublicIssue {
		return PublicIssue{ID: id, Target: tg, ServiceID: svc, Host: tg.Value, Port: port, Engine: "match", CVEs: cves, Title: id, Basis: "version", Strong: true,
			State: PublicOpen, FirstSeen: seen, OpenedAt: seen, LastSeen: t0.Add(-time.Hour)}
	}
	ssh := func(id, svc string, port int) PublicIssue {
		x := is(id, pubIP, svc, port, "CVE-2026-7001")
		x.CPE, x.Product, x.Version, x.Fix = "cpe:/a:openbsd:openssh:9.6p1", "OpenSSH", "9.6p1", &Fix{Kind: FixUpdate, Version: "10.6"}
		return x
	}
	ov := is("i-ov", pubIP, "xs-2", 443, "CVE-2026-7002", "CVE-2026-7003", "CVE-2026-0001")
	ov.Engine, ov.Basis, ov.QoD = "openvas", "openvas", &qod
	weak := is("i-weak", pubDom, "xs-4", 80, "CVE-2026-7004")
	weak.Basis, weak.Strong, weak.CPE, weak.Product, weak.Version = "product", false, "a:php:php", "PHP", "7.4.13"
	dom := is("i-dom", pubDom, "xs-4", 80, "CVE-2026-7005")
	dom.Product, dom.Version, dom.FixedIn = "Acme Widget", "1.2", "2.0"
	handled := is("i-handled", pubIP, "xs-1", 22, "CVE-2026-7006")
	handled.State, handled.Resolution, handled.ResolvedBy, handled.ResolvedAt, handled.Note = PublicHandled, ResolutionAccepted, "alice@acme.example", t0.Add(-2*time.Hour), "behind the VPN"
	handled.AcceptedUntil = t0.AddDate(0, 1, 0).Truncate(24 * time.Hour)
	gone := is("i-gone", pubDom, "xs-4", 80, "CVE-2026-7007")
	gone.State, gone.LastSeen = PublicGone, t0.Add(-3*time.Hour)
	goneWeak := is("i-gone-weak", pubDom, "xs-4", 80, "CVE-2026-7008")
	goneWeak.State, goneWeak.Strong, goneWeak.Basis = PublicGone, false, "product"
	src := &fakePublic{issues: []PublicIssue{ssh("i-ssh", "xs-1", 22), ssh("i-ssh2", "xs-3", 2222), ov, weak, dom, handled, gone, goneWeak,
		is("i-notexp", pubIP, "xs-1", 22, "CVE-2026-0001")}}
	e.fh.SetPublic(src)
	return e, src
}

const (
	unitSSH  = "ext:xt-1:xs-1:CVE-2026-7001"
	unitOV2  = "ext:xt-1:xs-2:CVE-2026-7002"
	unitOV3  = "ext:xt-1:xs-2:CVE-2026-7003"
	unitDom  = "ext:xt-2:xs-4:CVE-2026-7005"
	unitWeak = "ext:xt-2:xs-4:CVE-2026-7004"
	unitHand = "ext:xt-1:xs-1:CVE-2026-7006"
	unitGone = "ext:xt-2:xs-4:CVE-2026-7007"
)

// INV-23 with the public targets: open == Σ By device == Σ By fix for every filter, page by page, the public targets' findings in all
// three; one read of External exposure per answer.
func TestPublic_OpenEqualsSumByDeviceEqualsSumByFix(t *testing.T) {
	e, src := publicEnv(t)
	o := overviewJSON(t, e)
	if o.Open.Findings != 13 {
		t.Errorf("open %d, want 13 (8 LAN, 5 public)", o.Open.Findings)
	}
	if o.Open.ByStatus.Exploited != 7 || o.PublicReview != 1 {
		t.Errorf("exploited %d (want 7: 2 LAN, 5 public), public review %d (want 1)", o.Open.ByStatus.Exploited, o.PublicReview)
	}
	if a := o.Devices.Affected; a.Exploited != 4 {
		t.Errorf("affected %+v: want 4 exploited (nas01, printer-07 and the two public targets)", a)
	}
	if d := o.Devices; d.AffectedPublic != 2 || d.AffectedNotAdded != 1 { // printer-07 is the one not added
		t.Errorf("devices %+v: want the 2 public targets and the 1 device not added counted apart from those of the Devices page", d)
	}
	added := 0
	for id, a := range e.inv.assets {
		if _, read := e.inv.match[id]; read && (a.Approved || a.Box) {
			added++
		}
	}
	if o.Devices.Total != added {
		t.Errorf("devices total %d, want the %d added devices: a public target is no device of the Devices page", o.Devices.Total, added)
	}
	if o.Devices.ByStatus.Exploited != 2 {
		t.Errorf("by_status %+v: the Devices page's badges, public targets left out", o.Devices.ByStatus)
	}
	if last := o.Trend[len(o.Trend)-1]; last != 13 {
		t.Errorf("trend ends at %d, want the open 13", last)
	}
	sev := o.Open.BySeverity
	if sum := sev.Critical + sev.High + sev.Medium + sev.Low + sev.None + sev.Unscored; sum != 13 {
		t.Errorf("by severity sums to %d", sum)
	}
	for _, q := range []string{"", "status=exploited", "status=critical_edge,update_recommended", "q=openssh", "q=203.0.113", "q=shop.example",
		"q=cve-2026-7001", "q=acme%20widget"} {
		dp, df := allCards(t, e, "/findings/devices?"+q)
		fp, ff := allCards(t, e, "/findings/fixes?"+q)
		if dp != df || fp != ff || df != ff {
			t.Errorf("%q: by device %d (pages %d), by fix %d (pages %d)", q, df, dp, ff, fp)
		}
		if q == "" && df != o.Open.Findings {
			t.Errorf("by device %d, open %d", df, o.Open.Findings)
		}
	}
	dp, df := allCards(t, e, "/findings/devices?device=ext:xt-1")
	if dp != 4 || df != 4 {
		t.Errorf("the IP target: %d findings (pages %d), want 4", df, dp)
	}
	if _, b := e.call("GET", "/findings/devices?ignored=true", "viewer", ""); b["findings"].(float64) != 1 {
		t.Errorf("ignored tab: %v (a public target is never ignored)", b)
	}
	before := src.readCount()
	conform[oas.FindingsGetFindingsDevicesOK](t, e, "GET", "/findings/devices?limit=2&offset=2", "viewer", "")
	if n := src.readCount() - before; n != 1 {
		t.Errorf("one page read External exposure %d times, want once", n)
	}
}

// Inside one layer a public target (reachable from the Internet) comes before the LAN's devices, in By device, By fix and Fix first;
// a public product shares the By fix block of the LAN's line of the same product and fix.
func TestPublic_RankedFirstInItsLayerAndMergedWithTheLANBlock(t *testing.T) {
	e, _ := publicEnv(t)
	cards := conform[oas.FindingsGetFindingsDevicesOK](t, e, "GET", "/findings/devices", "viewer", "")
	var order []string
	for _, c := range cards.Items {
		order = append(order, c.Device.ID)
	}
	if want := []string{"ext:xt-1", "ext:xt-2", "a-nas", "a-new", "a-fw"}; !slices.Equal(order, want) {
		t.Errorf("By device %v, want %v", order, want)
	}
	ip := cards.Items[0]
	p, ok := ip.Device.Public.Get()
	if !ok || p.TargetID != "xt-1" || string(p.Kind) != "ip" || ip.Device.Name != "203.0.113.10" || ip.Findings != 4 || ip.Cves != 3 {
		t.Errorf("the IP target's card: %+v", ip)
	}
	if d, _ := cards.Items[1].Device.Public.Get(); d.Parent.Or("") != "example.com" {
		t.Errorf("the domain's parent: %+v", d)
	}
	if lan, set := cards.Items[2].Device.Public.Get(); set {
		t.Errorf("a LAN device carries public %+v", lan)
	}
	fixes := conform[oas.FindingsGetFindingsFixesOK](t, e, "GET", "/findings/fixes?q=openssh", "viewer", "")
	if len(fixes.Items) != 1 || fixes.Items[0].Devices != 3 || fixes.Items[0].Findings != 6 {
		t.Fatalf("By fix OpenSSH: %+v, want one card of 3 devices and 6 findings", fixes.Items)
	}
	if first := fixes.Items[0].Items[0].Device.ID; first != "ext:xt-1" {
		t.Errorf("the card's first device %s, want the public target", first)
	}
	all := conform[oas.FindingsGetFindingsFixesOK](t, e, "GET", "/findings/fixes", "viewer", "")
	if k := all.Items[0].Fix.Key; k != fixes.Items[0].Fix.Key {
		t.Errorf("By fix's first card %s, want the OpenSSH one (layer 2, reachable)", k)
	}
	if !slices.ContainsFunc(all.Items, func(c oas.FindingsGetFindingsFixesOKItemsItem) bool {
		return strings.HasPrefix(c.Fix.Key, "public:acme widget|update|2.0")
	}) {
		t.Errorf("no block of the product named without a CPE")
	}
	o := overviewJSON(t, e)
	if len(o.First) == 0 || !isPublic(o.First[0].Device.ID) {
		t.Errorf("Fix first starts with %+v, want a public target's block", o.First)
	}
}

// The Closed tab lists the public findings a person handled and the strong ones a scan no longer found, merged with the LAN's by the
// time of the handling across pages; a weak finding gone is nowhere.
func TestPublic_ClosedMergesHandledAndGone(t *testing.T) {
	e, _ := publicEnv(t)
	l := conform[oas.FindingsGetFindingsHandledOK](t, e, "GET", "/findings/handled", "viewer", "")
	var ids []string
	for _, r := range l.Items {
		ids = append(ids, r.ID)
	}
	if l.Total != 4 || !slices.Equal(ids, []string{"f-h1", "f-h2", unitHand, unitGone}) {
		t.Errorf("closed %d: %v", l.Total, ids)
	}
	if h := l.Items[3].Handled; string(h.Via) != "scan_clear" || string(h.Resolution) != "patched" {
		t.Errorf("gone: %+v", h)
	}
	var paged []string
	for off := 0; off < 4; off++ {
		p := conform[oas.FindingsGetFindingsHandledOK](t, e, "GET", fmt.Sprintf("/findings/handled?limit=1&offset=%d", off), "viewer", "")
		if p.Total != 4 || len(p.Items) != 1 {
			t.Fatalf("page %d: %+v", off, p)
		}
		paged = append(paged, p.Items[0].ID)
	}
	if !slices.Equal(paged, ids) {
		t.Errorf("paged %v, whole %v", paged, ids)
	}
	if q := conform[oas.FindingsGetFindingsHandledOK](t, e, "GET", "/findings/handled?q=shop.example", "viewer", ""); q.Total != 1 || q.Items[0].ID != unitGone {
		t.Errorf("q=shop.example: %+v", q)
	}
	if r := conform[oas.FindingsGetFindingsHandledOK](t, e, "GET", "/findings/handled?resolution=accepted", "viewer", ""); r.Total != 2 {
		t.Errorf("accepted: %+v", r)
	}
	if d := conform[oas.FindingsGetFindingsHandledOK](t, e, "GET", "/findings/handled?device=ext:xt-1", "viewer", ""); d.Total != 1 || d.Items[0].ID != unitHand {
		t.Errorf("device=ext:xt-1: %+v", d)
	}
}

// A public finding reads as any finding (its view with External exposure's facts); the weak ones are Needs review's public group.
func TestPublic_ViewAndNeedsReview(t *testing.T) {
	e, _ := publicEnv(t)
	v := conform[oas.FindingsGetFindingsIDViewOK](t, e, "GET", "/findings/"+unitOV2+"/view", "viewer", "")
	pf, ok := v.Public.Get()
	if !ok || !pf.Strong || pf.Port.Or(0) != 443 || !slices.Equal(pf.Issues, []string{"i-ov"}) || !slices.Equal(pf.Others, []string{"CVE-2026-0001", "CVE-2026-7003"}) {
		t.Errorf("public facts %+v", pf)
	}
	if v.Verification.Verified != "scan" || string(v.Fix.Kind) != "unknown" || v.Status != CodeExploited || v.Urgency.Internet.IsNull() {
		t.Errorf("view %+v", v)
	}
	if sw, set := v.Software.Get(); set {
		t.Errorf("a finding with no product is on a line: %+v", sw)
	}
	ssh := conform[oas.FindingsGetFindingsIDViewOK](t, e, "GET", "/findings/"+unitSSH+"/view", "viewer", "")
	if len(ssh.SameCve) != 1 || ssh.SameCve[0].ID != "ext:xt-1:xs-3:CVE-2026-7001" {
		t.Errorf("same CVE on the other port: %+v", ssh.SameCve)
	}
	r := conform[oas.FindingsGetFindingsPublicReviewOK](t, e, "GET", "/findings/public-review", "viewer", "")
	if r.Total != 1 || r.Items[0].ID != unitWeak || r.Items[0].Public.Strong || string(r.Items[0].Public.Basis) != "product" {
		t.Errorf("public review %+v", r)
	}
	if code, b := e.call("GET", "/findings/ext:xt-9:xs-1:CVE-2026-7001/view", "viewer", ""); code != 404 || errCode(b) != "not_found" {
		t.Errorf("unknown public finding: %d %v", code, b)
	}
}

// Handling a public target's findings goes whole to External exposure: by ids or by one of its fixes, every issue behind them; an
// issue that names two CVEs closes both findings. One request never names a public target and a device together; the accepted risk
// starts tomorrow (exposure's rule); what only a LAN finding takes is refused.
func TestPublic_HandleAndReopenGoToExposure(t *testing.T) {
	e, src := publicEnv(t)
	out := conform[oas.FindingsPostFindingsHandleOK](t, e, "POST", "/findings/handle", "operator", `{"ids":["`+unitOV2+`"],"resolution":"not_relevant","note":"a test host"}`)
	if out.Handled != 1 || out.Skipped != 0 || len(src.handled) != 1 || !slices.Equal(src.handled[0], []string{"i-ov"}) {
		t.Errorf("handled %+v, exposure got %v", out, src.handled)
	}
	if o := overviewJSON(t, e); o.Open.Findings != 11 {
		t.Errorf("open %d after closing the OpenVAS result: want 11 (its two findings closed)", o.Open.Findings)
	}
	cards := conform[oas.FindingsGetFindingsDevicesOK](t, e, "GET", "/findings/devices?device=ext:xt-1", "viewer", "")
	var block oas.FindingsGetFindingsDevicesOKItemsItemBlocksItem
	for _, b := range cards.Items[0].Blocks {
		if sw, ok := b.Software.Get(); ok && strings.Contains(sw.ID, ":xs-1:") {
			block = b
		}
	}
	sw, _ := block.Software.Get()
	conform[oas.FindingsPostFindingsHandleOK](t, e, "POST", "/findings/handle", "operator",
		fmt.Sprintf(`{"device":"ext:xt-1","fix":%q,"software":%q,"resolution":"patched","note":""}`, block.Fix.Key, sw.ID))
	if got := src.handled[len(src.handled)-1]; !slices.Equal(got, []string{"i-ssh"}) {
		t.Errorf("by fix: exposure got %v, want i-ssh", got)
	}
	for _, c := range []struct{ body, code string }{
		{`{"ids":["` + unitDom + `","f-n1"],"resolution":"patched","note":""}`, "many_devices"},
		{`{"ids":["` + unitDom + `","ext:xt-1:xs-3:CVE-2026-7001"],"resolution":"patched","note":""}`, "many_devices"},
		{`{"ids":["` + unitDom + `"],"resolution":"accepted","note":"next week","until":"` + t0.Format(time.DateOnly) + `"}`, "bad_until"},
		{`{"ids":["` + unitDom + `"],"resolution":"mitigated","note":""}`, "measure_required"},
		{`{"ids":["` + unitDom + `"],"resolution":"mitigated","note":"behind the WAF","review":"` + t0.AddDate(0, 0, 9).Format(time.DateOnly) + `"}`, "public_finding"},
	} {
		if code, b := e.call("POST", "/findings/handle", "operator", c.body); code != 400 || errCode(b) != c.code {
			t.Errorf("%s: %d %v, want %s", c.body, code, b, c.code)
		}
	}
	conform[oas.FindingsPostFindingsHandleOK](t, e, "POST", "/findings/handle", "operator",
		`{"ids":["`+unitDom+`"],"resolution":"accepted","note":"next week","until":"`+t0.AddDate(0, 0, 1).Format(time.DateOnly)+`"}`)
	if !src.until.Equal(dayOf(t0).AddDate(0, 0, 1)) {
		t.Errorf("until %v", src.until)
	}
	v := conform[oas.FindingsPostFindingsIDReopenOK](t, e, "POST", "/findings/"+unitHand+"/reopen", "operator", `{"note":""}`)
	if v.Status != CodeExploited || len(src.opened) != 1 || !slices.Equal(src.opened[0], []string{"i-handled"}) {
		t.Errorf("reopened %s, exposure got %v", v.Status, src.opened)
	}
	if code, b := e.call("POST", "/findings/"+unitGone+"/reopen", "operator", `{"note":""}`); code != 409 || errCode(b) != "no_longer_found" {
		t.Errorf("reopen gone: %d %v", code, b)
	}
	if code, b := e.call("POST", "/findings/"+unitSSH+"/verify", "admin", `{"note":"seen it"}`); code != 400 || errCode(b) != "public_finding" {
		t.Errorf("verify: %d %v", code, b)
	}
}

// A change of the public issues makes Home's answer and every kept list stale (computed again); a person's change makes the next
// request compute its answer.
func TestPublic_ChangeMakesHomeAndTheKeptListsStale(t *testing.T) {
	e, _ := publicEnv(t)
	overviewJSON(t, e)
	e.fh.mu.RLock()
	current := e.fh.ov.current(e.fh.ovGen(), true)
	e.fh.mu.RUnlock()
	if !current {
		t.Fatal("Home's answer is not current after its computation")
	}
	e.fh.kept.mu.Lock()
	outside, person := e.fh.kept.outside, e.fh.kept.person
	e.fh.kept.mu.Unlock()
	ctx := server.WithPrincipal(t.Context(), server.Principal{ID: "u-1", Email: "it@acme.example", Role: routes.Operator})
	e.fh.PublicChanged(ctx, true)
	e.fh.mu.RLock()
	current = e.fh.ov.current(e.fh.ovGen(), true)
	e.fh.mu.RUnlock()
	if current {
		t.Error("Home's answer is still current after the public issues changed")
	}
	e.fh.kept.mu.Lock()
	defer e.fh.kept.mu.Unlock()
	if e.fh.kept.outside != outside+1 || e.fh.kept.person != person+1 {
		t.Errorf("kept lists: outside %d → %d, person %d → %d", outside, e.fh.kept.outside, person, e.fh.kept.person)
	}
}

// A handling whose findings rest on more issues than External exposure takes at once is refused with its own answer (400), never
// handed to exposure to fail there.
func TestPublic_HandleOverExposuresLimitIsRefused(t *testing.T) {
	e, src := publicEnv(t)
	src.mu.Lock()
	for i := range PublicMaxIssues {
		x := src.issues[0] // i-ssh: OpenSSH on port 22, CVE-2026-7001
		x.ID = fmt.Sprintf("i-ssh-%03d", i)
		src.issues = append(src.issues, x)
	}
	src.mu.Unlock()
	code, b := e.call("POST", "/findings/handle", "operator", `{"ids":["`+unitSSH+`"],"resolution":"patched","note":""}`)
	src.mu.Lock()
	defer src.mu.Unlock()
	if code != 400 || errCode(b) != "too_many_issues" || len(src.handled) != 0 {
		t.Errorf("%d %v, exposure got %v: want 400 too_many_issues and nothing handed over", code, b, src.handled)
	}
}
