package inventory

import (
	"context"
	"fmt"
	"slices"
	"strconv"
)

// PortRead is one TCP port a network scan read a software line on, with when a reading last named it (MatchSoftware.LinePorts).
type PortRead struct {
	Port   int
	SeenAt string // RFC 3339, fixed width: text order is time order
}

// openPort is one open TCP port a network scan lists on a device (inv_service), whether or not it named a product there.
type openPort struct {
	port         int
	source, addr string
}

// deviceOpenPorts reads the device's open TCP ports that a network scan listed.
func deviceOpenPorts(ctx context.Context, q querier, assetID string) ([]openPort, error) {
	rows, err := q.QueryContext(ctx, `SELECT port, source, addr_id FROM inv_service WHERE asset_id = ? AND proto = 'tcp' AND source IN ('nmap', 'scan')
		ORDER BY port, source, addr_id`, assetID)
	if err != nil {
		return nil, fmt.Errorf("inventory: read open ports: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []openPort
	for rows.Next() {
		var o openPort
		if err := rows.Scan(&o.port, &o.source, &o.addr); err != nil {
			return nil, fmt.Errorf("inventory: read open ports: %w", err)
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// linePortsOf reads, from every reading of a line, also the ones the resolver folds into another (the same release read on two ports,
// the device's SNMP answer winning over the scan's), the TCP ports its network readings (nmap, scan; never a guess) were read on that
// the device has open, each with the newest time a reading named it, lowest first; and the newest of the line's network readings,
// with a port or without. A reading of one port (observe.PortInstance) names its own port while an open port of the same source and
// address is listed, whether or not it named a product there (a scan's list of services takes the reading of a port that closed with
// it, ReplaceServices; this only covers a match between the scan's two writes, its software and then its services); a reading of the
// whole device names the open ports readingPorts gives it.
func linePortsOf(rs []Reading, svcs []basisService, open []openPort) (ports []PortRead, readAt string) {
	newest := map[int]string{}
	for _, r := range rs {
		if r.Source != "nmap" && r.Source != "scan" || r.guess() {
			continue
		}
		readAt = max(readAt, r.SeenAt)
		var named []int
		if m := portInstanceRE.FindStringSubmatch(r.Instance); m != nil {
			p, _ := strconv.Atoi(m[1])
			if slices.ContainsFunc(open, func(o openPort) bool { return o.port == p && o.source == r.Source && o.addr == r.Addr }) {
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
