package feeds

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// The memory a pull's kept rows cost when the tier rows of the devices' packages are kept in every release (EveryRelease) against the
// devices' release only: a Debian tracker file shaped like a fleet of 2,000 source packages with 3 tier CVEs each and a kernel with
// 3,000, each listed in Debian 11, 12, 13 and 14, read for a Debian 13 fleet. It reports the rows kept and the heap they hold after the
// parse (the parse's own peak is the file's stream and is the same either way). Run: go test ./modules/feeds -run '^$' -bench
// DistroEveryRelease -benchtime 1x.
func BenchmarkDistroEveryReleaseRows(b *testing.B) {
	const pkgs, perPkg, kernelCVEs = 2000, 3, 3000
	var sb strings.Builder
	want := DistroWant{Tier: map[string]bool{}, Packages: map[string]bool{}, Releases: map[string]bool{"13": true}}
	sb.WriteString("{")
	n := 0
	entry := func(pkg string, cves int) {
		if n > 0 {
			sb.WriteString(",")
		}
		n++
		want.Packages[pkg] = true
		fmt.Fprintf(&sb, "%q: {", pkg)
		for i := range cves {
			cve := fmt.Sprintf("CVE-2026-%d", 100000+n*10000+i)
			want.Tier[cve] = true
			if i > 0 {
				sb.WriteString(",")
			}
			fmt.Fprintf(&sb, `%q: {"releases": {"bullseye": {"status": "resolved", "fixed_version": "1.2.3-1+deb11u1"}, "bookworm": {"status": "resolved", "fixed_version": "1.2.3-2+deb12u1"}, "trixie": {"status": "resolved", "fixed_version": "1.4.0-1"}, "forky": {"status": "resolved", "fixed_version": "1.4.0-1"}}}`, cve)
		}
		sb.WriteString("}")
	}
	for i := range pkgs {
		entry(fmt.Sprintf("acme-pkg%04d", i), perPkg)
	}
	entry("linux", kernelCVEs)
	sb.WriteString("}")
	doc := sb.String()
	for _, every := range []bool{false, true} {
		name := "device-release"
		if every {
			name = "every-release"
		}
		b.Run(name, func(b *testing.B) {
			w := want
			w.EveryRelease = every
			for b.Loop() {
				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				res, err := ParseDebianTracker(strings.NewReader(doc), w)
				if err != nil {
					b.Fatal(err)
				}
				runtime.GC()
				runtime.ReadMemStats(&after)
				b.ReportMetric(float64(len(res.Rows)), "rows")
				b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/(1<<20), "retained-MB")
				runtime.KeepAlive(res)
			}
		})
	}
}
