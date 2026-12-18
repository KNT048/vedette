package capture

import (
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// What an LLDP frame's enabled capabilities state as the sender's type. Bridge and Router together are what both a multilayer switch
// and a router with switch ports enable: the role the frame's own system description names decides, else its system name, and a
// frame that names none states no type at all (the device stays unknown and is scanned carefully, never typed a switch by default).
func TestLLDPCapabilitiesToKind(t *testing.T) {
	t.Parallel()
	br := uint16(lldpCapBridge | lldpCapRouter)
	for _, c := range []struct {
		caps       uint16
		desc, name string
		want       string // "" = no type observation
	}{
		{lldpCapBridge, "", "", "switch"},
		{lldpCapRouter, "", "", "router"},
		{lldpCapAP, "", "", "ap"},
		{lldpCapAP | lldpCapBridge, "", "", "ap"},
		{lldpCapTelephone | lldpCapBridge, "", "", "ip_phone"},
		{br, "Juniper Networks, Inc. ex4200-48t Ethernet Switch, kernel JUNOS 12.3R12.4", "", "switch"},
		{br, "MikroTik RouterOS 7.25.2 RB760iGS", "", "router"},
		{br, "Juniper SRX240 Firewall", "", "firewall"},
		{br, "EdgeRouter X 5-Port", "", "router"},
		{br, "Cisco IOS Software, Catalyst L3 Switch Software (CAT3K_CAA-UNIVERSALK9-M)", "", "switch"},
		{br, "Cisco IOS Software, C3750E Software (C3750E-UNIVERSALK9-M), Version 15.0(2)SE11", "", ""},
		{br, "Huawei Versatile Routing Platform Software", "", ""},
		{br, "", "core-router-1", "router"},
		{br, "Dell EMC Networking OS10 Enterprise", "dist-switch-2", "switch"},
		{br, "Juniper Networks, Inc. ex4200-48t Ethernet Switch", "gw-router", "switch"}, // the description first
		{br, "Switchboard controller", "", ""},                                           // a word, not a part of one
		{0, "Ethernet Switch", "", ""},
	} {
		e, _ := newEngine(own)
		e.Handle(Packet{At: pktgen.T0, Data: pktgen.LLDP(pktgen.Switch, pktgen.LLDPInfo{Chassis: pktgen.Switch, Port: "1", SysDesc: c.desc, SysName: c.name, Caps: c.caps})})
		obs, _ := e.Drain(pktgen.T0, true)
		var kinds []string
		for _, o := range obs {
			if o.Field == observe.Kind {
				kinds = append(kinds, o.Value)
			}
		}
		want := []string{c.want}
		if c.want == "" {
			want = nil
		}
		if len(kinds) != len(want) || len(want) == 1 && kinds[0] != want[0] {
			t.Errorf("caps %#x, %q / %q: kinds %v, want %v", c.caps, c.desc, c.name, kinds, want)
		}
	}
}
