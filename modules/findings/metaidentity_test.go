package findings

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

// fakeMakers is the binary's adapter over feeds' identity index: a fixed answer per package name, and the queries it was asked.
type fakeMakers struct {
	by    map[string]MakerAnswer
	asked []MakerQuery
}

func (f *fakeMakers) answer(_ context.Context, qs []MakerQuery) ([]MakerAnswer, error) {
	out := make([]MakerAnswer, len(qs))
	for i, q := range qs {
		f.asked = append(f.asked, q)
		out[i] = f.by[q.Package]
	}
	return out, nil
}

const (
	cveAcmeIn  = "CVE-2026-91001" // Widget Server 2.0 before 2.1.4: 2.1.0 is inside
	cveAcmeOut = "CVE-2026-91002" // Widget Server 1.0 before 1.9.9: 2.1.0 is past it
)

// acmeVendor is the identity index's answer for a package whose maintainer address is at bluewidget.example: the CNA "acme" of "Acme Corp",
// whose own CVE records name the product "Widget Server" (key widgetserver) and the product "Widget" (key widget, spelled with fit 1 by
// every package here). The fit and the words left are the index's for the package's name (feeds productFit).
func acmeVendor(serverFit int, serverLeft []string, widgetLeft []string) MakerVendor {
	return MakerVendor{CNA: "acme", Organization: "Acme Corp", Signals: []MakerSignal{{"maintainer", "bluewidget.example"}, {"repository", "bluewidget.example"}},
		Products: []MakerProduct{
			{Vendor: "acme", Product: "widgetserver", Records: 2, Fit: serverFit, Left: serverLeft},
			{Vendor: "acme", Product: "widget", Records: 1, Fit: 1, Left: widgetLeft},
		}}
}

// acmeDeb is a deb an agent read on an Ubuntu device, built by Acme in its own repository (version without a distribution revision).
func acmeDeb(id, name, version string, meta observe.PkgMeta) Software {
	return Software{ID: id, Display: name, Vendor: name, Product: name, Version: version, Source: "agent", Packaged: true, PkgVersion: version,
		PkgSource: name, PkgOrigin: meta.Origin, Meta: meta}
}

var acmeMeta = observe.PkgMeta{Origin: observe.OriginVendor, Archive: "Blue", Repo: "pkg.bluewidget.example", Maint: "bluewidget.example", Home: "www.bluewidget.example"}

// acmeWorld is one Ubuntu server with Acme's server package and its documentation package, both from Acme's own repository, and the
// catalogue's two CVE records of Widget Server (record rows, as feeds gives them: no NVD row).
func acmeWorld(t *testing.T) (*env, *fakeMakers) {
	t.Helper()
	e := newEnv(t)
	row := func(start, end string) Affected {
		return Affected{CPE: "cpe:2.3:*:acme:widgetserver:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: start, EndExcl: end}, VendorList: true, VendorCNA: true}
	}
	e.feeds.vulns = []Vuln{
		{CVE: cveAcmeIn, NVDAnswered: true, Origin: RangeCNA, RangesFrom: RangesCVEOrg, Published: t0.AddDate(0, -1, 0), Affected: []Affected{row("2.0", "2.1.4")}},
		{CVE: cveAcmeOut, NVDAnswered: true, Origin: RangeCNA, RangesFrom: RangesCVEOrg, Published: t0.AddDate(0, -1, 0), Affected: []Affected{row("1.0", "1.9.9")}},
	}
	e.inv.assets = map[string]AssetView{"srv-01": {ID: "srv-01", Name: "srv-01", Hostname: ptr("srv-01"), IP: "192.0.2.20", Kind: "server", Approved: true}}
	e.inv.match = map[string]Asset{"srv-01": {ID: "srv-01", Name: "srv-01", OS: "Ubuntu 24.04.1 LTS", AgentOS: "Ubuntu 24.04.1 LTS", Software: []Software{
		acmeDeb("sw-server", "blue-widget-server", "2.1.0", acmeMeta),
		acmeDeb("sw-doc", "blue-widget-doc", "2.1.0", acmeMeta),
	}}}
	fm := &fakeMakers{by: map[string]MakerAnswer{
		"blue-widget-server": {Vendors: []MakerVendor{acmeVendor(2, nil, []string{"server"})}},
		"blue-widget-doc":    {Vendors: []MakerVendor{acmeVendor(-1, []string{"widget", "doc"}, []string{"doc"})}},
	}}
	e.svc.SetMakers(fm.answer)
	return e, fm
}

func lineFindings(e *env, line, cve string) int {
	return e.count(`SELECT count(*) FROM fnd_finding WHERE software_id = '` + line + `' AND cve = '` + cve + `' AND state = 'open' AND detected = 1`)
}

// A vendor's own package no catalogue names gets its product from its package metadata: the maintainer's domain points at the
// vendor's CNA, and the package's name spells the CNA's product "Widget Server" with no word left. The CVE whose range holds the
// version opens a finding labelled with that identity (suspected: the package states its own maintainer); the CVE the version is past
// decides nothing (no finding, no question, no proof: the coverage counts it undecided, identity_unproven). The documentation package
// of the same vendor and repository is not the product ("doc" is a word the product does not explain): it gets nothing.
func TestMetadataIdentity_TheVendorsPackageGetsItsProduct(t *testing.T) {
	t.Parallel()
	e, fm := acmeWorld(t)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := lineFindings(e, "sw-server", cveAcmeIn); n != 1 {
		t.Fatalf("%d open findings of %s on the server package, want 1", n, cveAcmeIn)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveAcmeIn + `' AND verified = 'no' AND json_extract(evidence, '$.identity.method') = 'metadata'
		AND json_extract(evidence, '$.summary') LIKE '%maintainer address and repository (bluewidget.example) point at Acme Corp%'`); n != 1 {
		t.Errorf("%d findings labelled with the metadata identity and its basis, want 1 (suspected)", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE software_id = 'sw-doc'`) + e.count(`SELECT count(*) FROM fnd_question`); n != 0 {
		t.Errorf("%d findings of the documentation package or questions: want none", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveAcmeOut + `'`); n != 0 {
		t.Errorf("%d findings of the CVE the version is past", n)
	}
	if got := identityLines(t, e); got[IdentityMetadata] != 1 || got[IdentityNone] != 1 {
		t.Errorf("identity %v: want the server package metadata and the documentation package none", got)
	}
	c, _, _ := e.svc.Coverage(t.Context())
	var unproven, notAffected int
	for _, p := range c.Possible {
		if p.Cause == CauseIdentityUnproven {
			unproven += p.Count
		}
	}
	for _, d := range c.Decided {
		notAffected += d.NotAffected
	}
	if unproven != 1 || notAffected != 0 {
		t.Errorf("coverage: %d pairs identity_unproven and %d not affected, want the past CVE undecided (1) and none not affected", unproven, notAffected)
	}
	if len(fm.asked) == 0 || fm.asked[0].Maint != "bluewidget.example" || fm.asked[0].Repo != "pkg.bluewidget.example" || fm.asked[0].Label != "Blue" {
		t.Errorf("queries %+v: want the package's maintainer domain, repository host and archive label", fm.asked)
	}
	var id string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE software_id = 'sw-server'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	v, err := e.svc.View(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if got := v.JSON().Identity; got == nil || got.Method != IdentityMetadata || got.Title != "acme widgetserver" || !strings.Contains(got.Reason, "Acme Corp") || got.Model != "" {
		t.Errorf("view identity %+v: want the metadata identity with what it rests on and no model", got)
	}
}

// The distribution's own build is never identified from its metadata, whatever it says (a maintainer address can name anyone): its
// distribution's data speaks for it. So is a package whose metadata points at several vendors (the AI's to choose), and one whose
// name fits two of the vendor's products alike.
func TestMetadataIdentity_NeverForTheDistributionsBuildNorATie(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		edit func(e *env, fm *fakeMakers)
	}{
		{"the distribution's build with a vendor's maintainer", func(e *env, _ *fakeMakers) {
			a := e.inv.match["srv-01"]
			m := acmeMeta
			m.Origin = observe.OriginDistribution
			a.Software = []Software{acmeDeb("sw-server", "blue-widget-server", "2.1.0", m)}
			e.inv.match["srv-01"] = a
		}},
		{"a distribution's release form", func(e *env, _ *fakeMakers) {
			a := e.inv.match["srv-01"]
			s := acmeDeb("sw-server", "blue-widget-server", "2.1.0", observe.PkgMeta{Maint: "bluewidget.example"})
			s.PkgVersion = "2.1.0-1ubuntu2"
			a.Software = []Software{s}
			e.inv.match["srv-01"] = a
		}},
		{"two vendors", func(_ *env, fm *fakeMakers) {
			other := MakerVendor{CNA: "beta", Organization: "Beta Inc", Signals: []MakerSignal{{"homepage", "beta.example"}},
				Products: []MakerProduct{{Vendor: "beta", Product: "widgetserver", Records: 1, Fit: 2}}}
			fm.by["blue-widget-server"] = MakerAnswer{Vendors: []MakerVendor{acmeVendor(2, nil, []string{"server"}), other}}
		}},
		{"two products alike", func(_ *env, fm *fakeMakers) {
			v := acmeVendor(2, nil, []string{"server"})
			v.Products = append(v.Products, MakerProduct{Vendor: "acmecorp", Product: "widgetserver", Records: 1, Fit: 2})
			fm.by["blue-widget-server"] = MakerAnswer{Vendors: []MakerVendor{v}}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, fm := acmeWorld(t)
			c.edit(e, fm)
			if _, err := e.svc.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			if n := e.count(`SELECT count(*) FROM fnd_finding`); n != 0 {
				t.Errorf("%d findings: want none", n)
			}
			if got := identityLines(t, e); got[IdentityMetadata] != 0 {
				t.Errorf("identity %v: want no line identified from metadata", got)
			}
		})
	}
}

// A tie goes to the customer's AI with the vendors' products as the first candidates: it is told who the metadata points at (never
// the device), and its choice of one of them opens through the AI's guard. With no AI the line stays unidentified (identity none).
func TestMetadataIdentity_ATieIsTheAIsWithTheVendorsProducts(t *testing.T) {
	t.Parallel()
	e, fm := acmeWorld(t)
	v := acmeVendor(2, nil, []string{"server"})
	v.Products = append(v.Products, MakerProduct{Vendor: "acmecorp", Product: "widgetserver", Records: 1, Fit: 2})
	fm.by["blue-widget-server"] = MakerAnswer{Vendors: []MakerVendor{v}}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := identityLines(t, e); got[IdentityNone] != 2 {
		t.Fatalf("identity %v: want both lines none while no AI answered", got)
	}
	e.svc.SetChecker(&fakeChecker{budget: ReadBudget{Auto: true}})
	server := choose("acme:widgetserver")
	fi := &fakeIdentifier{products: []CatalogueName{{Vendor: "zeta", Product: "widget_tool", CVEs: 3}}, private: []string{"srv-01"},
		choose: func(it IdentifyItem) (string, string) {
			if it.Name != "blue-widget-server" {
				return ChoiceNone, "Documentation, not the product."
			}
			return server(it)
		}}
	e.svc.SetIdentifier(fi)
	if n := runIdentify(t, e); n != 1 {
		t.Fatalf("%d names identified, want the server package", n)
	}
	var it IdentifyItem
	for _, r := range fi.sent {
		for _, x := range r.Items {
			if x.Name == "blue-widget-server" {
				it = x
			}
		}
	}
	if it.Publisher != "Acme Corp (bluewidget.example)" || len(it.Candidates) < 2 || it.Candidates[0].Product != "acme:widgetserver" || it.Candidates[1].Product != "acmecorp:widgetserver" {
		t.Fatalf("item sent %+v: want the vendor the metadata points at as publisher and its two products first", it)
	}
	if !slices.ContainsFunc(it.Candidates, func(c IdentifyCandidate) bool { return c.Product == "acme:widget" }) {
		t.Errorf("candidates %+v: want the vendor's other product offered too", it.Candidates)
	}
	if n := lineFindings(e, "sw-server", cveAcmeIn); n != 1 {
		t.Fatalf("%d open findings after the AI chose among the vendor's products, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE json_extract(evidence, '$.identity.method') = 'ai'`); n != 1 {
		t.Errorf("%d findings labelled with the AI's identity, want 1", n)
	}
}

// "Not this product" on a finding its package metadata opened holds for the package and the vendor's CNA on every device: the finding
// closes at once as the person's correction, and the metadata never gives the package that product again.
func TestMetadataIdentity_NotThisProductHoldsForThePackage(t *testing.T) {
	t.Parallel()
	e, _ := acmeWorld(t)
	second := e.inv.match["srv-01"]
	second.ID, second.Name = "srv-02", "srv-02"
	second.Software = []Software{acmeDeb("sw-server-2", "blue-widget-server", "2.1.0", acmeMeta)}
	e.inv.match["srv-02"] = second
	e.inv.assets["srv-02"] = AssetView{ID: "srv-02", Name: "srv-02", Hostname: ptr("srv-02"), IP: "192.0.2.21", Kind: "server", Approved: true}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveAcmeIn + `' AND state = 'open'`); n != 2 {
		t.Fatalf("%d open findings, want one per server", n)
	}
	var id string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE software_id = 'sw-server'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RejectIdentity(t.Context(), id, "it@bluewidget.example"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveAcmeIn + `' AND state = 'open'`); n != 0 {
		t.Errorf("%d findings still open after Not this product, want none on either server", n)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.metadata_identity_rejected' AND target = '` + id + `'`); n != 1 {
		t.Errorf("%d audit entries of the rejection, want 1", n)
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveAcmeIn + `' AND state = 'open'`); n != 0 {
		t.Errorf("%d findings open again at the next pass", n)
	}
	if got := identityLines(t, e); got[IdentityMetadata] != 0 {
		t.Errorf("identity %v: the rejected product is never given again", got)
	}
}

// A distribution's own package is never the AI's, even one whose release has no distribution revision (a native metapackage such as
// ubuntu-server 1.570.4, its metadata naming the distribution's list): it is not asked about, and a stored answer for its name does not
// apply. A vendor's package (its package manager names another archive) is asked about.
func TestAIIdentity_ADistributionsNativePackageIsNotTheAIs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.feeds.vulns = []Vuln{{CVE: "CVE-2026-91101", NVDAnswered: true, Origin: RangeNVD, Published: t0.AddDate(0, -1, 0),
		Affected: []Affected{uncAff("cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*", "2.0")}}}
	native := Software{ID: "sw-meta", Display: "ubuntu-server", Vendor: "ubuntu-server", Product: "ubuntu-server", Version: "1.570.4", Source: "agent",
		Packaged: true, PkgVersion: "1.570.4", PkgSource: "ubuntu-meta", Meta: observe.PkgMeta{Maint: "lists.ubuntu.com"}}
	vendor := acmeDeb("sw-vendor", "acme-ubuntu-tools", "1.2.0", observe.PkgMeta{Origin: observe.OriginVendor, Archive: "Blue"})
	e.inv.assets = map[string]AssetView{"srv-01": {ID: "srv-01", Name: "srv-01", Hostname: ptr("srv-01"), IP: "192.0.2.20", Kind: "server", Approved: true}}
	e.inv.match = map[string]Asset{"srv-01": {ID: "srv-01", Name: "srv-01", OS: "Ubuntu 26.04 LTS", AgentOS: "Ubuntu 26.04 LTS", Software: []Software{native, vendor}}}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.svc.SetChecker(&fakeChecker{budget: ReadBudget{Auto: true}})
	fi := &fakeIdentifier{products: []CatalogueName{{Vendor: "canonical", Product: "ubuntu_linux", CVEs: 9}}, choose: choose("canonical:ubuntu_linux"), private: []string{"srv-01"}}
	e.svc.SetIdentifier(fi)
	runIdentify(t, e)
	if asked := fi.asked(); !slices.Equal(asked, []string{"acme-ubuntu-tools"}) {
		t.Errorf("asked %v: want the vendor's package only, never the distribution's native package", asked)
	}
	pub, name, _ := IdentityKey(native)
	if err := e.svc.storeIdentities(t.Context(), []identityRow{{Publisher: pub, Name: name, Kind: "ai", Choice: ChoiceProduct, Fit: MatchExact, Vendor: "canonical",
		Product: "ubuntu_linux", By: SystemUser, At: t0}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE software_id = 'sw-meta'`); n != 0 {
		t.Errorf("%d findings on the native package from a stored answer, want none", n)
	}
}
