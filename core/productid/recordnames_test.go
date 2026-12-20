package productid

import "testing"

// CVE records name products in their CNA's own words; the names feeds keys a record range by (NormVendor, NormProduct of the record's
// vendor and product) reach the catalogue entry through its "record" list. Each pair below is how CVE records name the product in the
// public CVE list (the GNU C Library's own CNA writes "The GNU C Library"/"glibc", the Python Software Foundation "CPython", ISC
// "BIND 9"); without the name, ByRangeName finds no entry and a reader of the catalogue (the Red Hat VEX feed's choice of documents,
// the record rows' scheme) skips the CVE.
func TestByRangeName_RecordNames(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ vendor, product, want string }{
		{"thegnuclibrary", "glibc", "gnu-c-library"},
		{"glibc", "glibc", "gnu-c-library"},
		{"libexpatproject", "libexpat", "expat"},
		{"libexpat", "libexpat", "expat"},
		{"containerd", "containerd", "containerd"},
		{"proftpdproject", "proftpd", "proftpd"},
		{"gnome", "libxml2", "libxml2"},
		{"utillinux", "utillinux", "util-linux"},
		{"dnsmasq", "dnsmasq", "dnsmasq"},
		{"sudoproject", "sudo", "sudo"},
		{"gnutlsproject", "gnutls", "gnutls"},
		{"keepassxreboot", "keepassxc", "keepassxc"},
		{"rsyncproject", "rsync", "rsync"},
		{"greenwoodsoftware", "less", "less"},
		{"isc", "bind9", "isc-bind"},
		{"videolan", "vlc", "vlc"},
		{"python", "cpython", "python"},
		{"mit", "krb5", "mit-kerberos"},
		{"mit", "kerberos5", "mit-kerberos"},
		{"videolan", "vlcmediaplayer", "vlc"}, // the entry's own name, as before
	} {
		p, ok := ByRangeName("", c.vendor, c.product)
		if !ok || p.ID != c.want {
			t.Errorf("%s|%s: %q %v, want %q", c.vendor, c.product, p.ID, ok, c.want)
		}
	}
	// a product of another vendor with the same name stays unnamed: the record names are the CNA's words for this product only
	for _, c := range [][2]string{{"oracle", "httpserver"}, {"gitforwindows", "git"}, {"opentelemetry", "python"}, {"suse", "grub2"}} {
		if p, ok := ByRangeName("", c[0], c[1]); ok {
			t.Errorf("%s|%s: %q, want no entry", c[0], c[1], p.ID)
		}
	}
}

// A record that names a product by the words of one of its own NVD CPE names names that product, for every maker ("Juniper Networks"
// "Junos" is o:juniper:junos, "Oracle" "VM VirtualBox" o:oracle:vm_virtualbox), and a name another entry states keeps its entry.
func TestByRangeName_CPENamesInWords(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ vendor, product, want string }{
		{"juniper", "junos", "juniper-junos-os"},
		{"oracle", "vmvirtualbox", "oracle-virtualbox"},
		{"haxx", "libcurl", "curl"},
		{"thegnuclibrary", "glibc", "gnu-c-library"}, // a stated record name, as before
	} {
		p, ok := ByRangeName("", c.vendor, c.product)
		if !ok || p.ID != c.want {
			t.Errorf("%s|%s: %q %v, want %q", c.vendor, c.product, p.ID, ok, c.want)
		}
	}
}

// Each record name taken from the words of a product's CPE name names one product: a catalogue row whose CPE words another product's
// CPE also gives would silently take that maker's records (the first in file order wins).
func TestCPEWordsNameOneProduct(t *testing.T) {
	t.Parallel()
	owners := map[string]map[string]bool{}
	for _, p := range Products() {
		for _, n := range p.CPEs {
			if k := recordKey(n.Vendor, n.Product); !n.Prefix {
				if owners[k] == nil {
					owners[k] = map[string]bool{}
				}
				owners[k][p.ID] = true
			}
		}
	}
	for k, ids := range owners {
		if len(ids) > 1 {
			t.Errorf("the CPE words %q name %v: one product only", k, ids)
		}
	}
}
