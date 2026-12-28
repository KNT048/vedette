package findings

import (
	"testing"
)

// An exploited-list entry whose list names the product otherwise than the line (another vendor, another product name), and whose
// upstream ranges name another release line than the installed one, is still decided on a distribution's own package by the
// distribution's word on (distribution, release, source package): the identity of a distribution's row is the package it names, never
// the list's or the record's product names, and the release's fixed build is compared with the installed build whatever upstream
// release the distribution later moved the release to. VulnCheck KEV's entries come this way as CISA's do.
//   - fixed above the installed build (a stable update of the same upstream release, a backport of a later upstream release, an
//     Ubuntu Pro pocket's fix): a finding with that fix;
//   - affected with no fix yet (Debian open, unimportant; Ubuntu needed): a finding with no fix;
//   - fixed at or below the installed build, or not affected for the release: not affected, by the distribution's own statement;
//   - another builder's package of the same source (a PPA): never decided by the distribution's word.
func TestDistroListedEntry_DecidedByTheDistributionsRowOfItsOwnPackage(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	now := *e.clock
	pkg := func(id, version, full string) Software {
		return Software{ID: id, Display: "Widget", Vendor: "Acme", Product: "Widget", Version: version, Source: "agent", Packaged: true, PkgVersion: full,
			PkgSource: "acme-widget"}
	}
	devices := []Asset{
		{ID: "d-1", Name: "proxy-01", OS: "Debian GNU/Linux 13 (trixie)", Software: []Software{pkg("d-rel", "6.13", "6.13-2")}},
		{ID: "d-2", Name: "proxy-02", OS: "Debian GNU/Linux 13 (trixie)", Software: []Software{pkg("d-upd", "6.13", "6.13-2+deb13u4")}},
		{ID: "u-1", Name: "proxy-03", OS: "Ubuntu 24.04.3 LTS", Software: []Software{pkg("u-rel", "6.6", "6.6-1ubuntu5")}},
		{ID: "u-2", Name: "proxy-04", OS: "Ubuntu 24.04.3 LTS", Software: []Software{pkg("u-ppa", "6.6", "6.6-1~ppa1")}},
	}
	on := map[string]bool{"ubuntu": true, "debian": true}
	listed := func(cve, source string, rows ...DistroFix) Vuln {
		return Vuln{CVE: cve, Vendor: "Globex", Product: "Widget Proxy", Name: "Globex Widget Proxy flaw", Source: source, NVDAnswered: true, Origin: RangeNVD,
			Distro: rows, DistroOn: on, DateAdded: now.AddDate(0, -1, 0), Published: now.AddDate(0, -2, 0),
			// the upstream record names another product, and a release line the installed builds are not on
			Affected: []Affected{{CPE: "cpe:2.3:a:globex:widget_proxy:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "7.0", EndExcl: "7.2"}}}}
	}
	debian := func(status, fixed, reason string) DistroFix {
		return DistroFix{Distro: "debian", Release: "13", Package: "acme-widget", Status: status, Fixed: fixed, Reason: reason}
	}
	ubuntu := func(status, fixed string, pro bool) DistroFix {
		return DistroFix{Distro: "ubuntu", Release: "24.04", Package: "acme-widget", Status: status, Fixed: fixed, Pro: pro}
	}
	cases := []struct {
		name    string
		device  string
		sw      string
		vuln    Vuln
		finding bool
		fix     string // the finding's fixed release
		closed  bool   // decided not affected
		none    bool   // no pair: the distribution's word is not about this build
	}{
		{name: "Debian's stable update above the release's build", device: "d-1", sw: "d-rel", finding: true, fix: "6.13-2+deb13u1",
			vuln: listed("CVE-2026-93101", "vulncheck-kev", debian("fixed", "6.13-2+deb13u1", ""))},
		{name: "the same on CISA's list", device: "d-1", sw: "d-rel", finding: true, fix: "6.13-2+deb13u1",
			vuln: listed("CVE-2026-93102", "cisa-kev", debian("fixed", "6.13-2+deb13u1", ""))},
		{name: "Debian's fix of a later upstream release", device: "d-1", sw: "d-rel", finding: true, fix: "6.14+dfsg-0+deb13u1",
			vuln: listed("CVE-2026-93103", "vulncheck-kev", debian("fixed", "6.14+dfsg-0+deb13u1", ""))},
		{name: "Ubuntu's backport of a later upstream release", device: "u-1", sw: "u-rel", finding: true, fix: "6.13-0ubuntu0.24.04.3",
			vuln: listed("CVE-2026-93104", "vulncheck-kev", ubuntu("fixed", "6.13-0ubuntu0.24.04.3", false))},
		{name: "Ubuntu Pro's fix of the release's build", device: "u-1", sw: "u-rel", finding: true, fix: "6.6-1ubuntu5+esm1",
			vuln: listed("CVE-2026-93105", "vulncheck-kev", ubuntu("fixed", "6.6-1ubuntu5+esm1", true))},
		{name: "Debian open", device: "d-1", sw: "d-rel", finding: true,
			vuln: listed("CVE-2026-93106", "vulncheck-kev", debian("open", "", ""))},
		{name: "Debian unimportant", device: "d-1", sw: "d-rel", finding: true,
			vuln: listed("CVE-2026-93107", "vulncheck-kev", debian("open", "", "unimportant"))},
		{name: "Ubuntu needed", device: "u-1", sw: "u-rel", finding: true,
			vuln: listed("CVE-2026-93108", "vulncheck-kev", ubuntu("open", "", false))},
		{name: "the installed update carries Debian's fix", device: "d-2", sw: "d-upd", closed: true,
			vuln: listed("CVE-2026-93109", "vulncheck-kev", debian("fixed", "6.13-2+deb13u1", ""))},
		{name: "Ubuntu not affected for the release", device: "u-1", sw: "u-rel", closed: true,
			vuln: listed("CVE-2026-93110", "vulncheck-kev", ubuntu("not_affected", "", false))},
		{name: "a PPA's build of the same source", device: "u-2", sw: "u-ppa", none: true,
			vuln: listed("CVE-2026-93111", "vulncheck-kev", ubuntu("fixed", "6.13-0ubuntu0.24.04.3", false))},
	}
	var vulns []Vuln
	for _, c := range cases {
		vulns = append(vulns, c.vuln)
	}
	e.inv.assets = map[string]AssetView{}
	e.inv.match = map[string]Asset{}
	for _, a := range devices {
		e.inv.assets[a.ID] = AssetView{ID: a.ID, Hostname: ptr(a.Name), IP: "192.0.2.10", Kind: "server", Approved: true}
		e.inv.match[a.ID] = a
	}
	e.feeds.vulns = vulns
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	states := map[string]pairState{}
	type found struct{ fix string }
	findings := map[string]found{}
	for _, a := range devices {
		rows, err := readDeviceRows(t.Context(), e.db.Reader(), a.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range rows.findings {
			if f.Detected {
				findings[a.ID+"/"+lineKey(f.CVE, f.SoftwareID)] = found{fix: f.Fix.Version}
			}
		}
		in, err := e.svc.causeInputsOf(t.Context(), rows.questions, cveSet(vulns))
		if err != nil {
			t.Fatal(err)
		}
		read := inWindow(vulns)
		st, _, _ := pairStates(t.Context(), newDevMatch(a, read, now), rows, in)
		for k, v := range st {
			states[a.ID+"/"+k] = v
		}
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key := c.device + "/" + lineKey(c.vuln.CVE, c.sw)
			st, paired := states[key]
			f, open := findings[key]
			switch {
			case c.none:
				if open || paired && (st.by == RangeDistro || st.by == CoverageDistroNoFix) {
					t.Errorf("decided by the distribution's word: %+v, finding %v", st, open)
				}
			case c.closed:
				if open || !paired || st.affected || st.by != RangeDistro {
					t.Errorf("state %+v, finding %v: want not affected by the distribution", st, open)
				}
			default:
				if !open || !paired || !st.affected {
					t.Errorf("state %+v (paired %v), finding %v: want a finding", st, paired, open)
				}
				if open && f.fix != c.fix {
					t.Errorf("fix %q, want %q", f.fix, c.fix)
				}
			}
		})
	}
}
