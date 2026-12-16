package main

import (
	"maps"
	"strings"
	"testing"
)

// The default routes of /proc/net/route: the lowest metric per card, only routes that are up and not reject routes, nothing from a
// line that does not parse.
func TestDefaultRouteFromProcNetRoute(t *testing.T) {
	t.Parallel()
	const head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	for _, c := range []struct {
		name, table string
		want        map[string]uint32
	}{
		{"one default route", head +
			"enp4s0\t00000000\t01510A0A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
			"enp4s0\t00510A0A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n", map[string]uint32{"enp4s0": 100}},
		{"wired and Wi-Fi", head +
			"enp4s0\t00000000\t01510A0A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
			"wlp2s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n", map[string]uint32{"enp4s0": 100, "wlp2s0": 600}},
		{"two on one card: the lower metric", head +
			"eth0\t00000000\t01510A0A\t0003\t0\t0\t300\t00000000\t0\t0\t0\n" +
			"eth0\t00000000\t02510A0A\t0003\t0\t0\t20\t00000000\t0\t0\t0\n", map[string]uint32{"eth0": 20}},
		{"a reject route and a route that is down", head +
			"eth0\t00000000\t00000000\t0201\t0\t0\t0\t00000000\t0\t0\t0\n" +
			"eth1\t00000000\t01510A0A\t0002\t0\t0\t0\t00000000\t0\t0\t0\n", map[string]uint32{}},
		{"malformed lines", head +
			"eth0\t00000000\t01510A0A\tzz\t0\t0\t100\t00000000\t0\t0\t0\n" +
			"eth1\t00000000\t01510A0A\t0003\t0\t0\t-1\t00000000\t0\t0\t0\n" +
			"eth2\t00000000\n" +
			"bad name!\t00000000\t01510A0A\t0003\t0\t0\t1\t00000000\t0\t0\t0\n" +
			"eth3\t00000000\t01510A0A\t0003\t0\t0\t99999999999\t00000000\t0\t0\t0\n", map[string]uint32{}},
		{"a default route only by its mask", head + "eth0\t0000000A\t01510A0A\t0003\t0\t0\t1\t00000000\t0\t0\t0\n", map[string]uint32{}},
		{"the header alone", head, map[string]uint32{}},
		{"empty", "", map[string]uint32{}},
	} {
		if got := defaultRoutes(strings.NewReader(c.table)); !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
