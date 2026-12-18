package findings

import (
	"testing"

	"github.com/knt048/vedette/core/productid"
)

// A kernel.org record states the mainline release a bug was fixed in as a pre-release ("5.19 lessThan 7.4-rc2"). Read, it places a
// kernel on a branch with no stable fix row (affected) and a kernel before the introduced release (outside the range, closed); a
// distribution's own kernel keeps the verdict of the distribution's data, whatever the upstream row covers.
func TestKernelPreReleaseBounds(t *testing.T) {
	t.Parallel()
	kKey := productid.Key("Linux", "Kernel")
	upstream := Vuln{CVE: "CVE-2026-60001", NVDAnswered: true, Origin: RangeCNA,
		Schemed: schemedRows(t, "linux-kernel", kKey, [3]string{"6.1", "6.1.30", ""}, [3]string{"5.19", "7.4-rc2", ""})}
	appliance := func(version string) Asset {
		return Asset{ID: "appliance-" + version, Name: "appliance", OS: "Linux", AgentOS: "Linux", Software: []Software{{ID: "s-k", Display: "Linux kernel",
			Vendor: "Linux", Product: "Kernel", Version: version, Source: "agent"}}}
	}
	ubuntu := func(version, pkg string) Asset {
		os := "Ubuntu 26.04.1 LTS"
		return Asset{ID: "ubuntu-" + pkg, Name: "ubuntu", OS: os, AgentOS: os, Software: []Software{{ID: "s-k", Display: "Linux kernel", Vendor: "Linux",
			Product: "Kernel", Version: version, Source: "agent", Packaged: true, PkgVersion: pkg, PkgSource: "linux-signed", KevKeys: []string{"linux|kernel"}}}}
	}
	distroFixed := func(v Vuln) Vuln {
		v.Distro = []DistroFix{{Distro: "ubuntu", Release: "26.04", Package: "linux", Status: "fixed", Fixed: "7.0.0-31.31"}}
		return v
	}
	for _, tc := range []struct {
		name string
		a    Asset
		v    Vuln
		want bool
	}{
		{"EOL branch inside 5.19 lessThan 7.4-rc2 is affected", appliance("6.4.5"), upstream, true},
		{"a stable branch before its fix is affected", appliance("6.1.10"), upstream, true},
		{"a stable branch at its fix is not", appliance("6.1.30"), upstream, false},
		{"a kernel before the introduced release is closed", appliance("5.15.100"), upstream, false},
		{"a release at or after the pre-release is not affected", appliance("7.4.1"), upstream, false},
		// distribution kernels: 7.0.0 is covered by the upstream row, but the distribution's data decides
		{"Ubuntu kernel the distribution fixed stays closed", ubuntu("7.0.0", "7.0.0-31.31"), distroFixed(upstream), false},
		{"Ubuntu kernel past the distribution's fix stays closed", ubuntu("7.0.0", "7.0.0-44.44"), distroFixed(upstream), false},
		{"Ubuntu kernel before the distribution's fix is affected", ubuntu("7.0.0", "7.0.0-22.22"), distroFixed(upstream), true},
		{"Ubuntu kernel with only the upstream row is never read", ubuntu("7.0.0", "7.0.0-22.22"), upstream, false},
	} {
		res := MatchAsset(tc.a, []Vuln{tc.v}, nil, t0)
		got := false
		for _, m := range res.New {
			got = got || m.CVE == tc.v.CVE
		}
		if got != tc.want {
			t.Errorf("%s: finding %v, want %v", tc.name, got, tc.want)
		}
	}
}
