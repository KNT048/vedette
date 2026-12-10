package inventory

import "testing"

// INV-60: a reading of one port (the weekly follow-up's instance port-N) is compared exactly, so a second port's reading of the same
// product (a container beside the host's sshd) never keeps an answer given for the first, whatever the order of the ports and with or
// without another address. Only a whole scan's reading (instance "") may miss its port for a while: then it keeps the ports it had,
// one reading for one reading.
func TestBasisHolds_EachPortReadingIsItsOwn(t *testing.T) {
	t.Parallel()
	svcs := []basisService{{port: 22, source: "nmap", product: "OpenSSH", tcp: true}, {port: 2222, source: "nmap", product: "OpenSSH", tcp: true},
		{port: 22, source: "nmap", addr: "ad-1", product: "OpenSSH", tcp: true}, {port: 2222, source: "nmap", addr: "ad-1", product: "OpenSSH", tcp: true}}
	at := func(port, addr, version string) Reading {
		return Reading{Source: "nmap", Instance: "port-" + port, Display: "OpenSSH", Version: version, Addr: addr}
	}
	whole := func(addr, version string) Reading {
		return Reading{Source: "nmap", Display: "OpenSSH", Version: version, Addr: addr}
	}
	basis := func(rs []Reading, svcs []basisService) string {
		b, _ := lineBasis(rs, svcs, deviceOS{})
		return b
	}
	for _, addr := range []string{"", "ad-1"} {
		h22, c2222 := at("22", addr, "9.6"), at("2222", addr, "8.4")
		for _, tc := range []struct {
			name         string
			given, now   []Reading
			svcsNow      []basisService
			holds        bool
			givenSvcsAll bool
		}{
			{"22, then 2222 too", []Reading{h22}, []Reading{h22, c2222}, svcs, false, true},
			{"2222, then 22 too", []Reading{c2222}, []Reading{h22, c2222}, svcs, false, true},
			{"22 and 2222, then 2222 alone", []Reading{h22, c2222}, []Reading{c2222}, svcs, false, true},
			{"22, then 22 again", []Reading{h22}, []Reading{h22}, svcs, true, true},
			{"a whole scan on 22, then 22 and a follow-up on 2222", []Reading{whole(addr, "9.6")}, []Reading{whole(addr, "9.6"), c2222}, svcs, false, true},
			{"a whole scan on 22, then the same scan without its port", []Reading{whole(addr, "9.6")}, []Reading{whole(addr, "9.6")}, nil, true, true},
		} {
			given := basis(tc.given, svcs)
			now := basis(tc.now, tc.svcsNow)
			if got := basisHolds(given, now); got != tc.holds {
				t.Errorf("address %q, %s: given %q, now %q: holds %v, want %v", addr, tc.name, given, now, got, tc.holds)
			}
		}
	}
	// a whole scan's two readings (two releases, two ports) are two readings: one without its port keeps one of the two, never both
	two := "nmap:22; nmap:2222; os://"
	if !basisHolds(two, "nmap:; nmap:2222; os://") || basisHolds(two, "nmap:2222; nmap:2222; os://") || basisHolds(two, "nmap:; nmap:8022; os://") {
		t.Error("a whole scan's readings are matched one for one")
	}
}
