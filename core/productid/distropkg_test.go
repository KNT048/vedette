package productid

import "testing"

// TestDistributionPackagesNameTheirUpstreamProduct pins the package names of the distribution packages whose upstream product a CVE
// record names the same way (a name that equals the product of one vendor): each binary package of every family resolves to the key
// of the vendor and product the CVE ranges are stored under, so a package no distribution fix list covers is still read against them.
func TestDistributionPackagesNameTheirUpstreamProduct(t *testing.T) {
	t.Parallel()
	for pkg, want := range map[string]string{
		"iperf3": "esnet|iperf3", "suricata": "oisf|suricata", "caddy": "caddyserver|caddy", "strongswan": "strongswan|strongswan",
		"mod_http2": "icing|mod_http2", "libssh": "libssh|libssh", "libssh-4": "libssh|libssh",
	} {
		p, ok := Resolve(Linux, pkg, "", "")
		if !ok {
			t.Errorf("%s: no product", pkg)
			continue
		}
		if p.Key != want {
			t.Errorf("%s resolves to %q, want %q", pkg, p.Key, want)
		}
	}
	// NVD names iperf3's vendor "es", a CVE record "esnet": both reach the one product
	if p, ok := ByRangeName("a", "es", "iperf3"); !ok || p.ID != "iperf3" {
		t.Errorf("NVD's es:iperf3 is %q (%v), want iperf3", p.ID, ok)
	}
	if p, ok := ByRangeName("", "esnet", "iperf3"); !ok || p.ID != "iperf3" {
		t.Errorf("a record's esnet|iperf3 is %q (%v), want iperf3", p.ID, ok)
	}
}

// TestDistroPackaged_ADistributionsOwnPackageOnly marks the products a Linux distribution ships as its own package (linux or linux_prefix
// names): a vendor's own package (linux_upstream) and a Windows-only program are not.
func TestDistroPackaged_ADistributionsOwnPackageOnly(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]bool{
		"openssl": true, "nginx": true, "php": true, "linux-kernel": true, // linux, or linux_prefix alone (php7., kernel-core)
		"google-chrome": false, "microsoft-edge": false, "7-zip": false, // a vendor's own package; Windows only
	} {
		p, ok := ByID(id)
		if !ok {
			t.Fatalf("%s: not in the catalogue", id)
		}
		if p.DistroPackaged != want {
			t.Errorf("%s: DistroPackaged %v, want %v", id, p.DistroPackaged, want)
		}
	}
}
