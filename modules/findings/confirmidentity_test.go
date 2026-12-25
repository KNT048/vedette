package findings

import (
	"errors"
	"slices"
	"testing"
	"time"
)

const cveAcmeLater = "CVE-2026-91003" // Widget Server 3.0 before 3.2, exploited: 2.1.0 is below the first affected release

// confirmWorld is acmeWorld with a second server running the same package and an exploited CVE whose affected releases start above
// the version both run.
func confirmWorld(t *testing.T) *env {
	t.Helper()
	e, _ := acmeWorld(t)
	e.feeds.vulns = append(e.feeds.vulns, Vuln{CVE: cveAcmeLater, NVDAnswered: true, Origin: RangeCNA, RangesFrom: RangesCVEOrg, Signalled: true,
		Published: t0.AddDate(0, -1, 0), Affected: []Affected{{CPE: "cpe:2.3:*:acme:widgetserver:*:*:*:*:*:*:*:*",
			Range: VersionRange{StartIncl: "3.0", EndExcl: "3.2"}, VendorList: true, VendorCNA: true}}})
	second := e.inv.match["srv-01"]
	second.ID, second.Name = "srv-02", "srv-02"
	second.Software = []Software{acmeDeb("sw-server-2", "blue-widget-server", "2.1.0", acmeMeta)}
	e.inv.match["srv-02"] = second
	e.inv.assets["srv-02"] = AssetView{ID: "srv-02", Name: "srv-02", Hostname: ptr("srv-02"), IP: "192.0.2.21", Kind: "server", Approved: true}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	return e
}

// serverFinding is the finding of the CVE whose range holds the version on the first server's package.
func serverFinding(t *testing.T, e *env) string {
	t.Helper()
	var id string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE software_id = 'sw-server' AND cve = ?`, cveAcmeIn).Scan(&id); err != nil {
		t.Fatalf("the finding of %s on the server package: %v", cveAcmeIn, err)
	}
	return id
}

// pairCounts is the coverage's pairs decided not affected and the pairs undecided as identity_unproven.
func pairCounts(t *testing.T, e *env) (notAffected, unproven int) {
	t.Helper()
	notAffected, unproven, _ = pairCountsAll(t, e)
	return notAffected, unproven
}

// pairCountsAll is pairCounts and every undecided pair.
func pairCountsAll(t *testing.T, e *env) (notAffected, unproven, undecided int) {
	t.Helper()
	c, _, err := e.svc.Coverage(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range c.Decided {
		notAffected += d.NotAffected
	}
	for _, p := range c.Possible {
		undecided += p.Count
		if p.Cause == CauseIdentityUnproven {
			unproven += p.Count
		}
	}
	return notAffected, unproven, undecided
}

// A person's "Confirm product" on a finding its package metadata opened makes the product that line's own, on that line alone: the
// vendor's own record then proves the CVE the version is past not affected, the finding the version is inside stays open and says
// who confirmed its product, and the coverage counts the line as confirmed. The
// same package on another server keeps its weak identity. The exploited CVE whose affected releases start above the version is
// still not closed: the person confirmed the product, not the CVE.
func TestConfirmIdentity_TheVendorsDataDecidesTheConfirmedLine(t *testing.T) {
	t.Parallel()
	e := confirmWorld(t)
	if na, un := pairCounts(t, e); na != 0 || un != 4 {
		t.Fatalf("before: %d not affected and %d identity_unproven, want 0 and 4 (two CVEs on each server)", na, un)
	}
	id := serverFinding(t, e)
	if err := e.svc.ConfirmIdentity(t.Context(), id, "it@bluewidget.example"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_identity_confirmed WHERE line = 'sw-server' AND by = 'it@bluewidget.example'`); n != 1 {
		t.Errorf("%d confirmations of the line, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.metadata_identity_confirmed' AND target = '` + id + `'`); n != 1 {
		t.Errorf("%d audit entries of the confirmation, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE software_id = 'sw-server' AND cve = '` + cveAcmeIn + `' AND state = 'open'
		AND json_extract(evidence, '$.identity.confirmed_by') = 'it@bluewidget.example'`); n != 1 {
		t.Errorf("%d open findings on the confirmed line carrying the confirmation at once, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE software_id = 'sw-server-2' AND state = 'open' AND verified = 'no'
		AND json_extract(evidence, '$.identity.confirmed_by') IS NULL`); n != 1 {
		t.Errorf("%d suspected findings on the other server, want 1: a confirmation holds for its line alone", n)
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil { // the coverage is a pass's
		t.Fatal(err)
	}
	if got := identityLines(t, e); got[IdentityConfirmed] != 1 || got[IdentityMetadata] != 1 {
		t.Errorf("identity %v: want one line confirmed and the other server's metadata", got)
	}
	if na, un, all := pairCountsAll(t, e); na != 1 || un != 2 || all != 3 {
		t.Errorf("after: %d not affected, %d identity_unproven and %d undecided, want 1 (the CVE the version is past, on the confirmed "+
			"line), 2 (the other server) and 3 (the exploited CVE on the confirmed line stays undecided)", na, un, all)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveAcmeLater + `'`); n != 0 {
		t.Errorf("%d findings of the CVE whose affected releases start above the version", n)
	}
	v, err := e.svc.View(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if got := v.JSON().Identity; got == nil || got.Method != IdentityMetadata || got.Confirmed == nil || got.Confirmed.By != "it@bluewidget.example" {
		t.Errorf("view identity %+v: want the metadata identity confirmed by the person", got)
	}
	if err := e.svc.ConfirmIdentity(t.Context(), id, "it@bluewidget.example"); err != nil { // a second click changes nothing
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.metadata_identity_confirmed'`); n != 1 {
		t.Errorf("%d audit entries after a second click, want 1", n)
	}
}

// The confirmation holds only while the package's metadata reads as it did: a new homepage (the package now states something else)
// lapses it at the next reading, and the line's identity is weak again until a person confirms again.
func TestConfirmIdentity_ItLapsesWhenTheMetadataChanges(t *testing.T) {
	t.Parallel()
	e := confirmWorld(t)
	if err := e.svc.ConfirmIdentity(t.Context(), serverFinding(t, e), "it@bluewidget.example"); err != nil {
		t.Fatal(err)
	}
	a := e.inv.match["srv-01"]
	moved := acmeMeta
	moved.Home = "www.blue-widgets.example"
	a.Software = []Software{acmeDeb("sw-server", "blue-widget-server", "2.1.0", moved), acmeDeb("sw-doc", "blue-widget-doc", "2.1.0", moved)}
	e.inv.match["srv-01"] = a
	e.advance(time.Hour)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := identityLines(t, e); got[IdentityConfirmed] != 0 || got[IdentityMetadata] != 2 {
		t.Errorf("identity %v: want the confirmation lapsed and both servers by metadata", got)
	}
	if na, un := pairCounts(t, e); na != 0 || un != 4 {
		t.Errorf("%d not affected and %d identity_unproven, want 0 and 4 once the confirmation lapsed", na, un)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE software_id = 'sw-server' AND state = 'open' AND verified = 'no'
		AND json_extract(evidence, '$.identity.confirmed_by') IS NULL`); n != 1 {
		t.Errorf("%d suspected findings on the line, want 1", n)
	}
}

// Undo takes the confirmation back (audited) and the identity is weak again at once; "Not this product" after a confirmation wins: it
// removes the confirmation with the product and the finding closes.
func TestConfirmIdentity_UndoAndNotThisProduct(t *testing.T) {
	t.Parallel()
	e := confirmWorld(t)
	id := serverFinding(t, e)
	if err := e.svc.ConfirmIdentity(t.Context(), id, "it@bluewidget.example"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.UnconfirmIdentity(t.Context(), id, "it@bluewidget.example"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_identity_confirmed`) + e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.metadata_identity_unconfirmed'`); n != 1 {
		t.Errorf("rows and audit entries after Undo: %d, want no confirmation and one audit entry", n)
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := identityLines(t, e); got[IdentityConfirmed] != 0 {
		t.Errorf("identity %v after Undo: want no confirmed line", got)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE id = '` + id + `' AND state = 'open' AND json_extract(evidence, '$.identity.confirmed_by') IS NULL`); n != 1 {
		t.Errorf("the finding after Undo: want open on the metadata identity alone")
	}
	if err := e.svc.UnconfirmIdentity(t.Context(), id, "it@bluewidget.example"); err != nil { // nothing to undo: changes nothing
		t.Fatal(err)
	}
	if err := e.svc.ConfirmIdentity(t.Context(), id, "it@bluewidget.example"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RejectIdentity(t.Context(), id, "it@bluewidget.example"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_identity_confirmed`); n != 0 {
		t.Errorf("%d confirmations after Not this product, want none", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveAcmeIn + `' AND state = 'open'`); n != 0 {
		t.Errorf("%d findings open after Not this product, want none", n)
	}
}

// Only a metadata identity the box still reads can be confirmed: a finding the AI's choice opened is refused (an AI's choice is never
// confirmed this way), and so is one whose line no longer gives that product.
func TestConfirmIdentity_OnlyTheMetadataIdentityTheBoxStillReads(t *testing.T) {
	t.Parallel()
	ea, _, _ := identityWorld(t)
	runIdentify(t, ea)
	var aiID string
	if err := ea.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE cve = ? LIMIT 1`, cveWidgetIn).Scan(&aiID); err != nil {
		t.Fatal(err)
	}
	if err := ea.svc.ConfirmIdentity(t.Context(), aiID, "it@bluewidget.example"); !errors.Is(err, ErrNoMetadataIdentity) {
		t.Errorf("confirming the AI's choice: %v, want %v", err, ErrNoMetadataIdentity)
	}
	if err := ea.svc.ConfirmIdentity(t.Context(), "no-such-finding", "it@bluewidget.example"); !errors.Is(err, ErrNotFound) {
		t.Errorf("confirming no finding: %v, want %v", err, ErrNotFound)
	}
	e := confirmWorld(t)
	id := serverFinding(t, e)
	a := e.inv.match["srv-01"]
	bare := acmeMeta // the package states nothing about who made it any more
	bare.Maint, bare.Home, bare.Repo, bare.Archive = "", "", "", ""
	a.Software = []Software{acmeDeb("sw-server", "blue-widget-server", "2.1.0", bare)}
	e.inv.match["srv-01"] = a
	if err := e.svc.ConfirmIdentity(t.Context(), id, "it@bluewidget.example"); !errors.Is(err, ErrIdentityChanged) {
		t.Errorf("confirming a product the line no longer gives: %v, want %v", err, ErrIdentityChanged)
	}
	if err := e.svc.ConfirmIdentity(t.Context(), id, ""); !errors.Is(err, ErrInvalidUser) {
		t.Errorf("confirming without a user: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_identity_confirmed`); n != 0 {
		t.Errorf("%d confirmations stored, want none", n)
	}
}

// The hash a confirmation is pinned to changes with every field the metadata identity rests on.
func TestConfirmIdentity_MetaHashCoversWhatTheIdentityRestsOn(t *testing.T) {
	t.Parallel()
	q := MakerQuery{Package: "blue-widget-server", Source: "blue-widget", Maint: "bluewidget.example", Home: "www.bluewidget.example", Repo: "pkg.bluewidget.example", Label: "Acme"}
	p := AIProduct{Vendor: "acme", Product: "widgetserver", Publisher: metaPublisher("acme"), Name: "blue-widget-server"}
	base := metaHash(q, &p)
	if len(base) != 64 {
		t.Fatalf("hash %q: want 64 hex digits", base)
	}
	for name, change := range map[string]func(*MakerQuery, *AIProduct){
		"package": func(q *MakerQuery, _ *AIProduct) { q.Package += "x" },
		"source":  func(q *MakerQuery, _ *AIProduct) { q.Source += "x" },
		"maint":   func(q *MakerQuery, _ *AIProduct) { q.Maint += "x" },
		"home":    func(q *MakerQuery, _ *AIProduct) { q.Home += "x" },
		"repo":    func(q *MakerQuery, _ *AIProduct) { q.Repo += "x" },
		"label":   func(q *MakerQuery, _ *AIProduct) { q.Label += "x" },
		"cna":     func(_ *MakerQuery, p *AIProduct) { p.Publisher += "x" },
		"vendor":  func(_ *MakerQuery, p *AIProduct) { p.Vendor += "x" },
		"product": func(_ *MakerQuery, p *AIProduct) { p.Product += "x" },
		"shift":   func(q *MakerQuery, _ *AIProduct) { q.Package, q.Source = q.Package+"\x00", "x"+q.Source },
	} {
		q2, p2 := q, p
		change(&q2, &p2)
		if metaHash(q2, &p2) == base {
			t.Errorf("changing the %s keeps the hash", name)
		}
	}
}

// The closing gate reads a confirmed product as the line's own (Installation.Product), and never a product that is only chosen.
func TestConfirmIdentity_TheGateReadsTheConfirmedProduct(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "srv-01", OS: "Ubuntu 24.04.1 LTS", AgentOS: "Ubuntu 24.04.1 LTS"}
	product := ProductRef{Vendor: "acme", Product: "widgetserver"}
	for _, confirmed := range []bool{false, true} {
		s := acmeDeb("sw-server", "blue-widget-server", "2.1.0", acmeMeta)
		s.AIProduct = &AIProduct{Method: IdentityMetadata, Vendor: "acme", Product: "widgetserver", Record: true, Publisher: metaPublisher("acme"), Name: "blue-widget-server"}
		if confirmed {
			s.AIProduct.Confirmed = &IdentityConfirmation{By: "it@bluewidget.example", At: t0}
		}
		in := rowInfo(s, a)
		got := slices.Contains(installationOf(a, s, in, nil).Product, product)
		if got != confirmed {
			t.Errorf("confirmed %t: the gate reads the product %t, want %t", confirmed, got, confirmed)
		}
	}
}
