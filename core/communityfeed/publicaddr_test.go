package communityfeed

import (
	"net/netip"
	"testing"
)

func TestPublicAddr_RefusesSpecialRangesNetipMisses(t *testing.T) {
	for _, a := range []string{"100.64.0.1", "100.127.255.254", "192.0.0.8", "198.18.0.1", "198.19.255.1", "240.0.0.1", "255.255.255.255",
		"10.1.1.1", "127.0.0.1", "169.254.169.254", "0.1.2.3", "192.0.2.1", "198.51.100.7", "203.0.113.9", "fd00::1", "::1", "64:ff9b::a40:101",
		"::ffff:100.64.0.1"} {
		if PublicAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s is called public", a)
		}
	}
	for _, a := range []string{"93.184.215.14", "100.63.255.255", "100.128.0.1", "198.20.0.1", "2606:4700::1111"} {
		if !PublicAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s is not called public", a)
		}
	}
	for _, u := range []string{"https://100.64.0.1/a", "https://198.18.0.1/a", "https://[64:ff9b::a40:101]/a"} {
		if _, ok := PublicURL(u); ok {
			t.Errorf("%s was accepted", u)
		}
	}
}
