package honeypot_test

import (
	"net/netip"
	"testing"

	"github.com/knt048/vedette/modules/honeypot"
)

// The box's network comes from its own interface as the host reports it; the scan ranges only stand in when the host says nothing.
func TestBoxNetworkComesFromTheHostNotTheScanRanges(t *testing.T) {
	t.Parallel()
	own := netip.MustParsePrefix("192.168.18.0/24")
	for name, c := range map[string]struct {
		ranges  []string
		network netip.Prefix
		want    string
	}{
		"two single addresses that do not hold the box": {[]string{"192.168.18.1/32", "192.168.18.67/32"}, own, "192.168.18.0/24"},
		"no scan range at all":                          {nil, own, "192.168.18.0/24"},
		"host bits are cleared":                         {nil, netip.MustParsePrefix("192.168.18.146/24"), "192.168.18.0/24"},
		"no host view: the range that holds the box":    {[]string{"10.0.0.0/8", "192.168.18.0/24"}, netip.Prefix{}, "192.168.18.0/24"},
		"no host view: the first range":                 {[]string{"10.1.0.0/16", "10.2.0.0/16"}, netip.Prefix{}, "10.1.0.0/16"},
		"no host view and no range":                     {nil, netip.Prefix{}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.inv.mu.Lock()
			e.inv.ranges = nil
			for _, r := range c.ranges {
				e.inv.ranges = append(e.inv.ranges, netip.MustParsePrefix(r))
			}
			e.inv.box = honeypot.Box{IP: addr("192.168.18.146"), Name: "vedette-hq", Network: c.network}
			e.inv.mu.Unlock()
			o, err := e.svc.Overview(e.ctx())
			if err != nil {
				t.Fatal(err)
			}
			switch got := o.LAN; {
			case c.want == "" && got != nil, c.want != "" && (got == nil || *got != c.want):
				t.Fatalf("LAN = %v, want %q", got, c.want)
			}
		})
	}
}
