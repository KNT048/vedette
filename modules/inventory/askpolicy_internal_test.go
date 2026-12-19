package inventory

import (
	"net/netip"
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

// AskPolicy's order: the scope (but added by hand), network scanning off for the box, no card, never, the admin's switch off (every reader); then the firmware is read by
// default: the IPP read of a printer kind and the UPnP description, fragile or not, of unknown kind or not (decision of 19/12: reading
// the firmware is no scan). The UPnP description waits while suggestions are off (nothing reads it).
func TestFirmwareReadIsOnByDefault(t *testing.T) {
	t.Parallel()
	addr := netip.MustParseAddr("192.168.1.20")
	st := Settings{LANRanges: []string{"192.168.1.0/24"}, Active: ActiveWindow{Enabled: true}}
	base := scanFacts{addr: addr, origin: "discovered", kind: "printer", regular: "follow"}
	fragile := with(base, func(f *scanFacts) { f.fragile = true })
	unknown := with(base, func(f *scanFacts) { f.kind = "unknown" })
	const mac = "aa:bb:cc:00:00:01"
	for name, c := range map[string]struct {
		f                scanFacts
		mac, ask, reader string
		suggestions      bool
		allowed          bool
		reason           string
	}{
		"ipp default":                 {base, mac, "", ReaderIPP, true, true, ""},
		"ipp default, fragile":        {fragile, mac, "", ReaderIPP, true, true, ""},
		"ipp default, sugg off":       {base, mac, "", ReaderIPP, false, true, ""},
		"ipp on (the default)":        {base, mac, SourceOn, ReaderIPP, true, true, ""},
		"ipp default, added by hand":  {with(base, func(f *scanFacts) { f.origin = "manual" }), mac, "", ReaderIPP, true, true, ""},
		"ipp default, not a printer":  {with(base, func(f *scanFacts) { f.kind = "router" }), mac, "", ReaderIPP, true, false, AskReasonNotPrinter},
		"ipp default, never":          {with(base, func(f *scanFacts) { f.regular = "never" }), mac, "", ReaderIPP, true, false, AskReasonNever},
		"ipp default, no card":        {base, "", "", ReaderIPP, true, false, AskReasonNoCard},
		"ipp default, ignored":        {with(base, func(f *scanFacts) { f.ignored = true }), mac, "", ReaderIPP, true, false, ScopeIgnored},
		"ipp default, scan off":       {with(base, func(f *scanFacts) { f.scanSrc = SourceOff }), mac, "", ReaderIPP, true, false, ScopeTurnedOff},
		"ipp off":                     {base, mac, SourceOff, ReaderIPP, true, false, AskReasonOff},
		"ipp off, fragile":            {fragile, mac, SourceOff, ReaderIPP, true, false, AskReasonOff},
		"upnp default":                {base, mac, "", ReaderUPnP, true, true, ""},
		"upnp default, fragile":       {fragile, mac, "", ReaderUPnP, true, true, ""},
		"upnp default, unknown kind":  {unknown, mac, "", ReaderUPnP, true, true, ""},
		"upnp default, added by hand": {with(base, func(f *scanFacts) { f.origin = "manual" }), mac, "", ReaderUPnP, true, true, ""},
		"upnp default, sugg off":      {base, mac, "", ReaderUPnP, false, false, "suggestions_off"},
		"upnp off":                    {fragile, mac, SourceOff, ReaderUPnP, true, false, AskReasonOff},
		"upnp default, never":         {with(fragile, func(f *scanFacts) { f.regular = "never" }), mac, "", ReaderUPnP, true, false, AskReasonNever},
	} {
		d := decideAsk(c.f, st, nil, c.mac, c.suggestions, c.ask, c.reader)
		if d.Allowed != c.allowed || d.Reason != c.reason {
			t.Errorf("%s: %+v, want allowed %v reason %q", name, d, c.allowed, c.reason)
		}
	}
	// network scanning off for the box: no reader asks any device; a refusal of the scope still names itself
	off := st
	off.Active.Enabled = false
	for _, reader := range []string{ReaderIPP, ReaderUPnP} {
		for _, f := range []scanFacts{base, fragile, unknown} {
			if d := decideAsk(f, off, nil, mac, true, SourceOn, reader); d.Allowed || d.Reason != AskReasonScanningOff {
				t.Errorf("%s, %s, scanning off: %+v", reader, f.kind, d)
			}
		}
		if d := decideAsk(with(base, func(f *scanFacts) { f.ignored = true }), off, nil, mac, true, "", reader); d.Reason != ScopeIgnored {
			t.Errorf("%s, ignored, scanning off: %+v", reader, d)
		}
	}
}

func with(f scanFacts, change func(*scanFacts)) scanFacts {
	change(&f)
	return f
}
