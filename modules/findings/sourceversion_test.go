package findings

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

// A package whose binary is numbered apart from its source is compared with the distribution's data by the source's version, and
// read for who built it, and shown, by its own.
func TestSourceVersion_TheDataComparesTheSourcesVersion(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, distro, os, rel string
		src, bin, sv, fixed   string
		affected, namesSource bool
	}{
		{"binary above the fix, source below", "ubuntu", "Ubuntu 26.04.1 LTS", "26.04",
			"acme", "2:1.02.205-2ubuntu3", "2.03.31-2ubuntu3", "2.03.31-2ubuntu4", true, true},
		{"binary below the fix, source at it", "ubuntu", "Ubuntu 26.04.1 LTS", "26.04",
			"acme", "1:1.02-2ubuntu3", "2.03.31-2ubuntu3", "2.03.31-2ubuntu3", false, true},
		{"a really binary", "ubuntu", "Ubuntu 24.04.3 LTS", "24.04",
			"acme", "1:4.16.0-2+really2.41.3-3ubuntu2.4", "2.41.3-3ubuntu2.4", "2.41.3-3ubuntu2.5", true, true},
		{"debian, binary above, source below", "debian", "Debian GNU/Linux 13 (trixie)", "13",
			"acme", "2:1.0-1+deb13u1", "3.0-1+deb13u1", "3.0-1+deb13u2", true, true},
		{"debian rebuild of the fixed source", "debian", "Debian GNU/Linux 13 (trixie)", "13",
			"acme", "3.0-1+deb13u2+b1", "3.0-1+deb13u2", "3.0-1+deb13u2", false, false},
		{"debian rebuild that carries the fix", "debian", "Debian GNU/Linux 13 (trixie)", "13",
			"acme", "3.0-1+deb13u2+b1", "3.0-1+deb13u2", "3.0-1+deb13u2+b1", false, false},
		{"signed kernel read under the kernel's source", "ubuntu", "Ubuntu 26.04.1 LTS", "26.04",
			"linux-signed", "7.0.0-44.44", "7.0.0-43.43", "7.0.0-44.44", false, false},
		{"native source, binary with a revision", "ubuntu", "Ubuntu 24.04.3 LTS", "24.04",
			"acme-signed", "1.202.5+2.12-1ubuntu7.4", "1.202.5", "1.202.5", false, true},
		{"native source below its fix", "ubuntu", "Ubuntu 24.04.3 LTS", "24.04",
			"acme-signed", "1.202.5+2.12-1ubuntu7.4", "1.202.5", "1.202.6", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			a := Asset{ID: "a", Name: "web-01", OS: c.os, Software: []Software{{ID: "s", Display: "Acme", Vendor: "Acme", Product: "Acme",
				Version: "1.0", Source: "agent", Packaged: true, PkgVersion: c.bin, PkgSource: c.src, Meta: observe.PkgMeta{SourceVersion: c.sv}}}}
			pkg := c.src
			if c.src == "linux-signed" {
				pkg = "linux"
			}
			v := Vuln{CVE: "CVE-2026-91101", NVDAnswered: true, Origin: RangeNVD, DistroOn: map[string]bool{c.distro: true},
				Distro: []DistroFix{{Distro: c.distro, Release: c.rel, Package: pkg, Status: "fixed", Fixed: c.fixed}}}
			if c.src == "linux-signed" { // the Kernel row
				a.Software[0].Display, a.Software[0].Vendor, a.Software[0].Product = "Kernel", "Linux", "Kernel"
			}
			var held map[string]bool // a finding of the pair exists: what a "not affected" would close
			if !c.affected {
				held = map[string]bool{v.CVE: true}
			}
			r := MatchAsset(a, []Vuln{v}, held, distroNow)
			if !c.affected {
				if len(r.New) != 0 || len(r.NotAffected) != 1 {
					t.Fatalf("want not affected: %+v", r)
				}
				return
			}
			if len(r.New) != 1 || len(r.NotAffected) != 0 {
				t.Fatalf("want a finding: %+v", r)
			}
			summary := r.New[0].Evidence.Summary
			named := "(source package " + c.src + " " + c.sv + ")"
			if !strings.Contains(summary, c.bin) || strings.Contains(summary, named) != c.namesSource {
				t.Errorf("summary %q", summary)
			}
			f := FixedInOn(a, a.Software[0], v)
			if f == nil || f.Version != c.bin || f.DistroFixed != c.fixed || f.SourcePackage != c.src || f.SourceVersion != c.sv {
				t.Errorf("fixed in %+v", f)
			}
		})
	}
}

// A source without a revision says nothing of who built the package: the binary's own version does, so a distribution build never
// turns into an upstream build by it.
func TestSourceVersion_WhoBuiltItIsReadFromTheBinary(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "a", Name: "web-01", OS: "Ubuntu 26.04.1 LTS"}
	for _, bin := range []string{"9.5-1ubuntu2+0.0.0~ubuntu25", "1.202.5+2.12-1ubuntu7.4", "2:1.02.205-2ubuntu3"} {
		s := Software{ID: "s", Display: "Acme", Vendor: "Acme", Product: "Acme", Version: "1.0", Source: "agent", Packaged: true,
			PkgVersion: bin, PkgSource: "acme"}
		without := swInfoOn(s, a)
		s.Meta.SourceVersion = "0.0.0~ubuntu25"
		with := swInfoOn(s, a)
		if with.packaged != without.packaged || with.upstreamBuild != without.upstreamBuild || with.pkgStream != without.pkgStream {
			t.Errorf("%s: %+v, without the source version %+v", bin, with, without)
		}
	}
}

// A "not affected" compares no version: the plain revision or backport the package manager says the distribution's archive holds is
// the distribution's build; one of an unknown origin or a vendor's archive is not.
func TestStrictOwn_TheArchivesWordForAnOwnFormBuild(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "a", Name: "web-01", OS: "Ubuntu 26.04.1 LTS", Software: []Software{{ID: "s", Display: "Acme", Vendor: "Acme",
		Product: "Acme", Version: "2.1.0", Source: "agent", Packaged: true, PkgVersion: "2.1.0-1", PkgSource: "acme"}}}
	v := Vuln{CVE: "CVE-2026-91102", NVDAnswered: true, Origin: RangeNVD, DistroOn: map[string]bool{"ubuntu": true},
		Distro: []DistroFix{{Distro: "ubuntu", Release: "26.04", Package: "acme", Status: "not_affected"}}}
	for origin, proved := range map[string]bool{"": false, PkgOriginDistribution: true, PkgOriginVendor: false} {
		a.Software[0].PkgOrigin = origin
		r := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, distroNow)
		if (len(r.NotAffected) == 1) != proved {
			t.Errorf("origin %q: %+v", origin, r)
		}
	}
}
