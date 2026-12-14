package findings

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/oas"
)

// INV-60 for the readers outside Findings and Home (the report, the assistant, the MCP tools): with WithPublic, Views counts the
// public targets' findings as Home does (open == Home's open), ListedFixes names their By fix block, and the whole answer reads
// External exposure once; without it (a reader of devices) they read the LAN's findings only.
func TestPublic_ReadersOutsideTheListsCountAsHome(t *testing.T) {
	e, src := publicEnv(t)
	o := overviewJSON(t, e)
	ctx := t.Context()

	lan, err := e.svc.Views(ctx, ViewFilter{OpenOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(lan) != 8 || slices.ContainsFunc(lan, func(v View) bool { return isPublic(v.Finding.ID) }) {
		t.Fatalf("without a read: %d open, want the LAN's 8 only", len(lan))
	}

	before := src.readCount()
	rc := e.svc.WithPublic(ctx)
	open, err := e.svc.Views(rc, ViewFilter{OpenOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != o.Open.Findings || len(open) != 13 {
		t.Errorf("open views %d, Home's open %d: want both 13", len(open), o.Open.Findings)
	}
	all, err := e.svc.Views(rc, ViewFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, v := range all {
		if isPublic(v.Finding.ID) {
			ids = append(ids, v.Finding.ID)
		}
	}
	slices.Sort(ids)
	want := []string{unitSSH, unitOV2, unitOV3, unitHand, "ext:xt-1:xs-3:CVE-2026-7001", unitDom, unitGone}
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		t.Errorf("public views %v, want the open and closed ones (no CVE to review) %v", ids, want)
	}
	for i := 1; i < len(all); i++ {
		if all[i].Finding.FirstSeen.After(all[i-1].Finding.FirstSeen) {
			t.Fatalf("not newest first at %d", i)
		}
	}
	listed, err := e.svc.ListedFixes(rc)
	if err != nil {
		t.Fatal(err)
	}
	if n := src.readCount() - before; n != 1 {
		t.Errorf("one answer read External exposure %d times, want once", n)
	}
	fixes := conform[oas.FindingsGetFindingsFixesOK](t, e, "GET", "/findings/fixes?q=openssh", "viewer", "")
	if l, ok := listed[unitSSH]; !ok || len(fixes.Items) != 1 || l.Key != fixes.Items[0].Fix.Key {
		t.Errorf("listed fix of the public OpenSSH finding %+v, want By fix's block %+v", l, fixes.Items)
	}
	if _, ok := listed[unitHand]; ok {
		t.Error("a handled public finding has a listed fix")
	}
	one, err := e.svc.Views(rc, ViewFilter{AssetID: "ext:xt-2", CVE: "CVE-2026-7005", OpenOnly: true})
	if err != nil || len(one) != 1 || one[0].Finding.ID != unitDom || one[0].Device.Name != "shop.example.com" {
		t.Errorf("filtered by target and CVE: %+v %v", one, err)
	}
	cves, err := e.svc.PublicCVEs(e.svc.WithPublic(ctx))
	if err != nil {
		t.Fatal(err)
	}
	if w := []string{"CVE-2026-7001", "CVE-2026-7002", "CVE-2026-7003", "CVE-2026-7004", "CVE-2026-7005", "CVE-2026-7006", "CVE-2026-7007",
		"CVE-2026-7008"}; !slices.Equal(cves, w) {
		t.Errorf("public CVEs %v, want %v", cves, w)
	}
	if none, err := e.svc.PublicCVEs(ctx); err != nil || len(none) != 0 {
		t.Errorf("without a read: %v %v", none, err)
	}
}

// A reader outside the lists (WithPublic) reads no CVE to review: a weak issue, open or closed from Needs review, is neither in Views
// nor read one at a time, while the Findings page still opens it.
func TestPublic_ReadersOutsideTheListsReadNoCVEToReview(t *testing.T) {
	e, src := publicEnv(t)
	ctx := t.Context()
	src.mu.Lock()
	weakHandled := src.issues[3] // i-weak, shop.example.com port 80
	weakHandled.ID, weakHandled.ServiceID, weakHandled.Port = "i-weak-h", "xs-9", 8080
	weakHandled.State, weakHandled.Resolution, weakHandled.ResolvedBy, weakHandled.ResolvedAt = PublicHandled, ResolutionFalsePositive, "alice@acme.example", t0.Add(-time.Hour)
	src.issues = append(src.issues, weakHandled)
	src.mu.Unlock()
	const unitWeakHandled = "ext:xt-2:xs-9:CVE-2026-7004"

	rc := e.svc.WithPublic(ctx)
	all, err := e.svc.Views(rc, ViewFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range all {
		if v.Finding.ID == unitWeak || v.Finding.ID == unitWeakHandled {
			t.Errorf("Views reads the CVE to review %s (%s)", v.Finding.ID, v.Finding.State)
		}
	}
	for _, id := range []string{unitWeak, unitWeakHandled} {
		if _, err := e.svc.View(e.svc.WithPublic(ctx), id); !errors.Is(err, ErrNotFound) {
			t.Errorf("View of the CVE to review %s outside the lists: %v, want not found", id, err)
		}
	}
	if v, err := e.svc.View(rc, unitSSH); err != nil || len(v.Same) != 1 {
		t.Errorf("a strong finding outside the lists: %+v %v", v.Same, err)
	}
	if code, _ := e.call("GET", "/findings/"+unitWeak+"/view", "viewer", ""); code != 200 {
		t.Errorf("the Findings page's view of a CVE to review: %d", code)
	}
}
