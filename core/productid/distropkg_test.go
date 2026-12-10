package productid

import "testing"

// TestDistributionPackagesNameTheirUpstreamProduct pins the package names of the distribution packages whose upstream product a CVE
// record names the same way (a name that equals the product of one vendor): each binary package of every family resolves to the key
// of the vendor and product the CVE ranges are stored under, so a package no distribution fix list covers is still read against them.
func TestDistributionPackagesNameTheirUpstreamProduct(t *testing.T) {
	t.Parallel()
	for pkg, want := range map[string]string{
		"iperf3": "esnet|iperf3", "suricata": "oisf|suricata", "caddy": "caddyserver|caddy", "frr": "frrouting|frr",
		"binutils": "gnu|binutils", "sed": "gnu|sed", "diffutils": "gnu|diffutils", "dpkg": "debian|dpkg",
		"libbz2": "bzip2|bzip2", "libbz2-1.0": "bzip2|bzip2", "bzip2-libs": "bzip2|bzip2",
		"c-ares": "c-ares|c-ares", "jq": "jqlang|jq", "kea-dhcp4": "isc|kea", "kea-hook-lease-cmds": "isc|kea",
		"krb5-libs": "mit|krb5", "libgssapi-krb5-2": "mit|krb5", "libkrb5support0": "mit|krb5",
		"musl": "musl libc|musl", "musl-utils": "musl libc|musl", "nghttp2-libs": "nghttp2|nghttp2", "libnghttp2-14": "nghttp2|nghttp2",
		"pcre2": "pcre|pcre2", "libpcre2-8-0": "pcre|pcre2", "popt": "rpm software management|popt", "strongswan": "strongswan|strongswan",
		"apr-util": "apache|apr-util", "libaprutil1t64": "apache|apr-util", "libarchive": "libarchive|libarchive",
		"libevent": "libevent|libevent", "libgcrypt": "gnupg|libgcrypt", "libsolv": "opensuse|libsolv", "mod_http2": "icing|mod_http2",
		"openldap": "openldap|openldap", "libldap2": "openldap|openldap", "libfreetype6": "freetype|freetype",
		"libfido2-1": "yubico|libfido2", "libssh-4": "libssh|libssh", "libxi6": "x.org|libxi",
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
