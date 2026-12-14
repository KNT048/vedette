package findings

import (
	"slices"
	"strings"

	"github.com/knt048/vedette/core/productid"
)

// NVD's "running on" condition. NVD writes a product affected only on some operating systems in two ways: the system in the product's
// own CPE (target_sw: "cpe:2.3:a:google:chrome:…:android:…", read by judge and platformApart), or a configuration that ANDs the
// vulnerable product with non-vulnerable operating-system entries ("google:chrome" running on "google:android"), whose systems feeds
// keeps with the row (Affected.Platforms). runsElsewhere reads the second form as judge and platformApart read the first: a row whose
// condition names only systems of other families than the one the device's own agent reports is about builds for those systems.

// runningOnFamilies is the family (osFamilies' ids) of each operating system, as NVD's condition names it ("vendor:product"), that
// surely is one: Microsoft's "windows…" products (runningOnFamily) and the names below. Any other name is no family, so a row whose
// condition names it is never ruled out: Chrome OS, Fuchsia, tvOS, watchOS, macOS Server (an app on macOS), a network system (Cisco's
// "ios" is no iPhone OS, Junos, FortiOS) or a name the table does not list.
var runningOnFamilies = map[string]string{
	"apple:macos": "macos", "apple:mac_os_x": "macos", "apple:mac_os": "macos",
	"apple:iphone_os": "ios", "apple:ipados": "ios",
	"google:android":         "android",
	"linux:linux_kernel":     "linux",
	"canonical:ubuntu_linux": "linux", "debian:debian_linux": "linux",
	"redhat:enterprise_linux": "linux", "redhat:enterprise_linux_server": "linux", "redhat:enterprise_linux_desktop": "linux",
	"redhat:enterprise_linux_workstation": "linux", "fedoraproject:fedora": "linux", "centos:centos": "linux",
	"rockylinux:rocky_linux": "linux", "almalinux:almalinux": "linux", "oracle:linux": "linux",
	"suse:linux_enterprise_server": "linux", "suse:linux_enterprise_desktop": "linux", "opensuse:leap": "linux",
	"alpinelinux:alpine_linux": "linux",
}

// runningOnFamily is the family of system p ("microsoft:windows_10_22h2") of NVD's condition, "" for one that is surely none
// (runningOnFamilies).
func runningOnFamily(p string) string {
	p = strings.ToLower(p)
	if v, prod, ok := strings.Cut(p, ":"); ok && v == "microsoft" && strings.HasPrefix(prod, "windows") {
		return "windows"
	}
	return runningOnFamilies[p]
}

// runsElsewhere is how NVD row af of v is about builds for other systems than the line's, read from the row's "running on" condition
// as platformApart reads target_sw: os are the families of gateFamilies the builds of the condition's systems run on (a closing proof's
// scope), and ok is true only when all of these hold:
//   - feeds read the row with a reader that keeps the whole condition (PlatformsRead), and the condition names systems alone (no "*":
//     an application, a negated entry or more systems than feeds keeps leave the environment open);
//   - every system it names has a family (runningOnFamily), and none is the line's nor one whose builds run on it (platformsMeet);
//   - the line's system is the one the device's own agent reports (osReported: never a person's word or a guess), and the line's own CPE
//     does not state a system (pinnedAttrs reads that);
//   - a line read from a package database is on a Linux device: on another system such a package runs in a Linux environment beside it
//     (WSL, a container), which the agent's system says nothing about;
//   - v is on no exploited list: there NVD's rows read as before, and a person decides;
//   - the product's own CNA does not speak for the product apart from that condition (vendorSpeaks): its word ranks above NVD's.
func (in swInfo) runsElsewhere(af Affected, c CPE, v *Vuln) (os []string, ok bool) {
	at := in.install
	if !af.PlatformsRead || len(af.Platforms) == 0 || !at.osReported || at.platform == "" || v == nil || v.exploited() ||
		in.hasCPE && in.cpe.TargetSW.Kind != Any || (in.packaged || in.upstreamBuild || in.pkgSrc != "") && at.platform != "linux" {
		return nil, false
	}
	for _, p := range af.Platforms {
		if w := runningOnFamily(p); w == "" || platformsMeet(at.platform, w) {
			return nil, false
		}
	}
	if in.vendorSpeaks(c, v) {
		return nil, false
	}
	for _, p := range af.Platforms {
		w := runningOnFamily(p)
		for _, fam := range gateFamilies {
			if platformsMeet(fam, w) && !slices.Contains(os, fam) {
				os = append(os, fam)
			}
		}
	}
	return os, true
}

// runningOnNames names the families of NVD row af's running-on systems in a sentence ("Android, iOS or iPadOS"), for the evidence.
func runningOnNames(af Affected) string {
	var fams []string
	for _, p := range af.Platforms {
		if w := runningOnFamily(p); w != "" && !slices.Contains(fams, w) {
			fams = append(fams, w)
		}
	}
	var names []string
	for _, f := range gateFamilies {
		if slices.Contains(fams, f) {
			names = append(names, osFamilyNames[f])
		}
	}
	return strings.Join(names, ", ")
}

// vendorSpeaks says a CVE record row of v that its product's own CNA wrote (Affected.VendorCNA) states a product of NVD row c, of the
// line, or near either, beside NVD's condition: a row that was lost (it may name any system), or one not limited to a system the device
// does not run (otherSystem: a row of every system, or of the device's). Near is nearRowsApart's rule: the same vendor and a product
// name that extends the other's or that the other's extends (".NET 10.0 runtime" beside NVD's ".net"), or the same product name under
// another vendor. A record that names no such product says nothing of it: NVD's condition then decides. NVD's own rows (PlatformsRead,
// written with the row read here) are not the record's. The vendor's rows the match does not compare (Vuln.VendorRecord) count too.
func (in swInfo) vendorSpeaks(c CPE, v *Vuln) bool {
	names := slices.Clone(in.ids)
	if cv, cp, ok := c.normNames(); ok {
		names = append(names, identity{vendor: cv, product: cp})
	}
	if in.hasCPE {
		if cv, cp, ok := in.cpe.normNames(); ok {
			names = append(names, identity{vendor: cv, product: cp})
		}
	}
	for _, af := range slices.Concat(v.Affected, v.VendorLists, v.VendorRecord) {
		if !af.VendorCNA || af.PlatformsRead {
			continue
		}
		rc, err := af.cpe()
		if err != nil {
			return true // which product the vendor's row names is not known
		}
		rv, rp, ok := rc.normNames()
		if !ok {
			return true
		}
		if !slices.ContainsFunc(names, func(i identity) bool { return i.ok() && nearName(i, rv, rp) }) {
			continue
		}
		if af.Lost || !otherSystem(in, rc) {
			return true
		}
	}
	return false
}

// nearName says vendor and product (productid.Norm) name i's product or one near it (nearRowsApart's rule).
func nearName(i identity, vendor, product string) bool {
	iv, ip := productid.Norm(i.vendor), productid.Norm(i.product)
	return iv == vendor && (strings.HasPrefix(ip, product) || strings.HasPrefix(product, ip)) || iv != vendor && ip == product
}

// otherSystemRow says NVD row af of v (parsed c) names builds for another system than the line's: its target_sw (otherSystem) or its
// "running on" condition (runsElsewhere). The readings that take a row's fix or affected span as the line's own skip such a row.
func otherSystemRow(in swInfo, af Affected, c CPE, v *Vuln) bool {
	if otherSystem(in, c) {
		return true
	}
	_, ok := in.runsElsewhere(af, c, v)
	return ok
}
