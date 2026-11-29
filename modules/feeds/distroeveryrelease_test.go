package feeds

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A tier CVE's rows of a device's package are kept in every release by the files of fixed and affected rows (EveryRelease), and by
// Ubuntu's VEX file in the devices' releases and the newer ones (Since): findings reads every release the data lists for the CVE and
// package to tell a release published after every fix. Another package's rows and a CVE outside the tier are still never kept.
func TestDistroWant_KeepsEveryReleaseOfTheDevicesPackages(t *testing.T) {
	t.Parallel()
	base := DistroWant{Tier: map[string]bool{"CVE-2016-70001": true}, Packages: map[string]bool{"acme-widget": true},
		Releases: map[string]bool{"26.04": true}}
	every, since := base, base
	every.EveryRelease = true
	since.Since = oldestRelease(map[string]bool{"26.04": true, "24.04": true, "bad": true})
	if since.Since != "24.04" {
		t.Fatalf("oldest release %q", since.Since)
	}
	for _, c := range []struct {
		release, pkg, cve        string
		plain, everyRel, sinceRe bool
	}{
		{"26.04", "acme-widget", "CVE-2016-70001", true, true, true},
		{"24.04", "acme-widget", "CVE-2016-70001", false, true, true},
		{"22.04", "acme-widget", "CVE-2016-70001", false, true, false},
		{"26.10", "acme-widget", "CVE-2016-70001", false, true, true},
		{"22.04", "acme-gadget", "CVE-2016-70001", false, false, false},
		{"22.04", "acme-widget", "CVE-2016-70002", false, false, false},
	} {
		if got := base.Row(c.cve, c.release, c.pkg); got != c.plain {
			t.Errorf("devices' releases only: %s %s %s = %v", c.cve, c.release, c.pkg, got)
		}
		if got := every.Row(c.cve, c.release, c.pkg); got != c.everyRel {
			t.Errorf("every release: %s %s %s = %v", c.cve, c.release, c.pkg, got)
		}
		if got := since.Row(c.cve, c.release, c.pkg); got != c.sinceRe {
			t.Errorf("since 24.04: %s %s %s = %v", c.cve, c.release, c.pkg, got)
		}
	}
	for _, c := range []struct {
		a, b string
		want int
	}{{"26.04", "24.04", 1}, {"24.04", "24.10", -1}, {"13", "12", 1}, {"9", "13", -1}, {"13", "13", 0}, {"x", "13", -1}} {
		if got := releaseOrder(c.a, c.b); got != c.want {
			t.Errorf("releaseOrder(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
	// Debian's tracker with a Debian 13 device: the rows of 11 and 12 come along
	doc := `{"acme-widget": {"CVE-2016-70001": {"releases": {
   "bullseye": {"status": "resolved", "fixed_version": "2.0.1-1+deb11u1"},
   "bookworm": {"status": "resolved", "fixed_version": "2.1.0-1+deb12u2"}}}}}`
	want := DistroWant{Tier: map[string]bool{"CVE-2016-70001": true}, Packages: map[string]bool{"acme-widget": true},
		Releases: map[string]bool{"13": true}, EveryRelease: true}
	res, err := ParseDebianTracker(strings.NewReader(doc), want)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range res.Rows {
		got = append(got, r.Release+" "+r.Status+" "+r.Fixed)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"11 fixed 2.0.1-1+deb11u1", "12 fixed 2.1.0-1+deb12u2"}) {
		t.Fatalf("rows %v", got)
	}
	want.EveryRelease = false
	if res, err := ParseDebianTracker(strings.NewReader(doc), want); err != nil || len(res.Rows) != 0 {
		t.Fatalf("without EveryRelease: %+v %v", res.Rows, err)
	}
}

// Ubuntu's VEX file is the only one that states a release's triage and an Ubuntu Pro pocket's "affected, no fix yet" (the OSV file
// keeps no open row for a Pro-only entry and writes a triage like "needed"). Those words are kept for the devices' packages in every
// release, older than Since too, so a release published after the CVE closed is never decided while an older release is still
// affected or being triaged; only the bulk of older "not affected" statements is left out.
func TestParseUbuntuVEXKeepsEveryReleasesUnfixedWord(t *testing.T) {
	t.Parallel()
	stmt := func(status, codename string) string {
		return `{"status":"` + status + `","products":[{"@id":"pkg:deb/ubuntu/acme-widget@2.0.1-1?arch=source&distro=` + codename + `"}]}`
	}
	doc := `{"statements":[` + stmt("affected", "esm-apps/focal") + `,` + stmt("under_investigation", "jammy") + `,` +
		stmt("not_affected", "noble") + `,` + stmt("not_affected", "resolute") + `,` +
		`{"status":"affected","products":[{"@id":"pkg:deb/ubuntu/acme-gadget@1.0-1?arch=source&distro=jammy"}]}]}`
	data := xzTar(t, [2]string{"vex/cve/2016/CVE-2016-70001.json", doc})
	want := DistroWant{Tier: map[string]bool{"CVE-2016-70001": true}, Packages: map[string]bool{"acme-widget": true},
		Releases: map[string]bool{"26.04": true}, Since: "26.04"}
	res, err := ParseUbuntuVEX(bytes.NewReader(data), want)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range res.Rows {
		got = append(got, r.Release+" "+r.Package+" "+r.Status+" "+strconv.FormatBool(r.Pro))
	}
	slices.Sort(got)
	exp := []string{"20.04 acme-widget open true", "22.04 acme-widget under_investigation false", "26.04 acme-widget not_affected false"}
	if !slices.Equal(got, exp) {
		t.Fatalf("rows\n%v\nwant\n%v", got, exp)
	}
}
