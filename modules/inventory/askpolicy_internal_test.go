package inventory

import (
	"net/netip"
	"slices"
	"testing"
)

// The ranking by source: a person > an agent > SNMP > the device's answer to the box's question > its LLDP statement > a scan > a
// passive hint > a scan's type.
func TestRankOrder(t *testing.T) {
	t.Parallel()
	order := []obs{
		{source: "manual", field: "os"}, {source: "agent", field: "os"}, {source: "snmp", field: "os"}, {source: "ask", field: "os"},
		{source: "passive", field: "os", stated: true}, {source: "nmap", field: "os"}, {source: "passive", field: "os"}, {source: "nmap", field: "kind"},
	}
	for i := 1; i < len(order); i++ {
		if order[i-1].rank() <= order[i].rank() {
			t.Errorf("%+v (%d) does not outrank %+v (%d)", order[i-1], order[i-1].rank(), order[i], order[i].rank())
		}
	}
}

// AskPolicy's order: the scope, no card, never, the switch off (every reader), the IPP read only with the switch on and only for a
// printer; the UPnP read with the switch on even for a fragile device or one of unknown kind still settling, and the rule of before
// (decideUPnP) at the default.
func TestAskPolicyOrder(t *testing.T) {
	t.Parallel()
	addr := netip.MustParseAddr("192.168.1.20")
	st := Settings{LANRanges: []string{"192.168.1.0/24"}}
	base := scanFacts{addr: addr, origin: "discovered", kind: "printer", regular: "follow"}
	const mac, first, settled = "aa:bb:cc:00:00:01", "2026-12-01T10:00:00.000Z", "2026-12-01T09:00:00.000Z" // first seen after the settle line
	for name, c := range map[string]struct {
		f                scanFacts
		mac, ask, reader string
		suggestions      bool
		allowed          bool
		reason           string
	}{
		"ipp default":              {base, mac, "", ReaderIPP, true, false, AskReasonNotOn},
		"ipp on":                   {base, mac, SourceOn, ReaderIPP, true, true, ""},
		"ipp on, fragile":          {with(base, func(f *scanFacts) { f.fragile = true }), mac, SourceOn, ReaderIPP, true, true, ""},
		"ipp on, suggestions off":  {base, mac, SourceOn, ReaderIPP, false, true, ""},
		"ipp on, not a printer":    {with(base, func(f *scanFacts) { f.kind = "router" }), mac, SourceOn, ReaderIPP, true, false, AskReasonNotPrinter},
		"ipp on, never":            {with(base, func(f *scanFacts) { f.regular = "never" }), mac, SourceOn, ReaderIPP, true, false, AskReasonNever},
		"ipp on, no card":          {base, "", SourceOn, ReaderIPP, true, false, AskReasonNoCard},
		"ipp on, ignored":          {with(base, func(f *scanFacts) { f.ignored = true }), mac, SourceOn, ReaderIPP, true, false, ScopeIgnored},
		"ipp on, scan turned off":  {with(base, func(f *scanFacts) { f.scanSrc = SourceOff }), mac, SourceOn, ReaderIPP, true, false, ScopeTurnedOff},
		"ipp on, added by hand":    {with(base, func(f *scanFacts) { f.origin = "manual" }), mac, SourceOn, ReaderIPP, true, true, ""},
		"ipp default, by hand":     {with(base, func(f *scanFacts) { f.origin = "manual" }), mac, "", ReaderIPP, true, false, AskReasonNotOn},
		"ipp on, by hand, no card": {with(base, func(f *scanFacts) { f.origin = "manual" }), "", SourceOn, ReaderIPP, true, false, AskReasonNoCard},
		"upnp on, added by hand":   {with(base, func(f *scanFacts) { f.origin = "manual" }), mac, SourceOn, ReaderUPnP, true, false, ScopeByHand},
		"ipp off":                  {base, mac, SourceOff, ReaderIPP, true, false, AskReasonOff},
		"upnp off":                 {base, mac, SourceOff, ReaderUPnP, true, false, AskReasonOff},
		"upnp on, fragile":         {with(base, func(f *scanFacts) { f.fragile = true }), mac, SourceOn, ReaderUPnP, true, true, ""},
		"upnp on, settling":        {with(base, func(f *scanFacts) { f.kind = "unknown" }), mac, SourceOn, ReaderUPnP, true, true, ""},
		"upnp on, suggestions off": {base, mac, SourceOn, ReaderUPnP, false, false, "suggestions_off"},
	} {
		d := decideAsk(c.f, st, nil, c.mac, first, c.suggestions, settled, c.ask, c.reader)
		if d.Allowed != c.allowed || d.Reason != c.reason {
			t.Errorf("%s: %+v, want allowed %v reason %q", name, d, c.allowed, c.reason)
		}
	}
}

// At the default the UPnP read is decided exactly as before the switch existed.
func TestUPnPDefaultUnchanged(t *testing.T) {
	t.Parallel()
	addr := netip.MustParseAddr("192.168.1.20")
	st := Settings{LANRanges: []string{"192.168.1.0/24"}}
	const first, settledBefore, settledAfter = "2026-12-01T10:00:00.000Z", "2026-12-01T09:00:00.000Z", "2026-12-01T11:00:00.000Z"
	var cases []scanFacts
	for _, kind := range []string{"printer", "unknown", "camera"} {
		for _, fragile := range []bool{false, true} {
			for _, regular := range []string{"follow", "never"} {
				for _, scan := range []string{"", SourceOff, SourceOn} {
					cases = append(cases, scanFacts{addr: addr, origin: "discovered", kind: kind, fragile: fragile, regular: regular, scanSrc: scan})
				}
			}
		}
	}
	cases = append(cases, scanFacts{origin: "discovered", kind: "printer"}, scanFacts{addr: addr, origin: "manual", kind: "printer"})
	for _, f := range cases {
		for _, mac := range []string{"", "aa:bb:cc:00:00:01"} {
			for _, sugg := range []bool{false, true} {
				for _, settled := range []string{settledBefore, settledAfter} {
					want := decideUPnP(f, st, nil, mac, first, sugg, settled)
					if got := decideAsk(f, st, nil, mac, first, sugg, settled, "", ReaderUPnP); got != want {
						t.Fatalf("%+v %q %v %s: %+v, want %+v", f, mac, sugg, settled, got, want)
					}
				}
			}
		}
	}
	if !slices.Contains([]string{"ipp", "upnp"}, ReaderIPP) {
		t.Fatal("readers")
	}
}

func with(f scanFacts, change func(*scanFacts)) scanFacts {
	change(&f)
	return f
}
