package inventory

import (
	"slices"
	"strconv"
)

// PortRead is one TCP port a network scan read a software line on, with when a reading last named it (MatchSoftware.LinePorts).
type PortRead struct {
	Port   int
	SeenAt string // RFC 3339, fixed width: text order is time order
}

// linePortsOf reads, from every reading of a line, also the ones the resolver folds into another (the same release read on two ports,
// the device's SNMP answer winning over the scan's), the TCP ports its network readings (nmap, scan; never a guess) were read on that
// the device still has open, each with the newest time a reading named it, lowest first; and the newest of the line's network readings,
// with a port or without. A reading of one port (observe.PortInstance) names its own port, kept only while an open port of the same
// source and address is listed (a scan leaves the reading of a port that closed until it reads that port again); a reading of the
// whole device names the open ports readingPorts gives it.
func linePortsOf(rs []Reading, svcs []basisService) (ports []PortRead, readAt string) {
	newest := map[int]string{}
	for _, r := range rs {
		if r.Source != "nmap" && r.Source != "scan" || r.guess() {
			continue
		}
		readAt = max(readAt, r.SeenAt)
		var named []int
		if m := portInstanceRE.FindStringSubmatch(r.Instance); m != nil {
			p, _ := strconv.Atoi(m[1])
			if slices.ContainsFunc(svcs, func(sv basisService) bool {
				return sv.tcp && sv.port == p && sv.source == r.Source && sv.addr == r.Addr
			}) {
				named = []int{p}
			}
		} else {
			named = readingPorts(r, svcs)
		}
		for _, p := range named {
			newest[p] = max(newest[p], r.SeenAt)
		}
	}
	for p, at := range newest {
		ports = append(ports, PortRead{Port: p, SeenAt: at})
	}
	slices.SortFunc(ports, func(a, b PortRead) int { return a.Port - b.Port })
	return ports, readAt
}
