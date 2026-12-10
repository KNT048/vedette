package productid

import "testing"

// TestDistributionPackagesNameTheirUpstreamProduct pins the package names of the distribution packages whose upstream product a CVE
// record names the same way (a name that equals the product of one vendor): each binary package of every family resolves to the key
// of the vendor and product the CVE ranges are stored under, so a package no distribution fix list covers is still read against them.
func TestDistributionPackagesNameTheirUpstreamProduct(t *testing.T) {
	t.Parallel()
	for pkg, want := range map[string]string{
		"iperf3": "esnet|iperf3", "suricata": "oisf|suricata", "caddy": "caddyserver|caddy", "strongswan": "strongswan|strongswan",
		"nghttp2": "nghttp2|nghttp2", "nghttp2-libs": "nghttp2|nghttp2", "libnghttp2-14": "nghttp2|nghttp2",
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
	// the agent keeps the zabbix agent apart: the server's CVEs are not the agent's
	if p, ok := Resolve(Linux, "zabbix-agent2", "", ""); ok && p.Product == "zabbix" {
		t.Errorf("zabbix-agent2 resolves to the Zabbix server product %q", p.Key)
	}
}
