package findings

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"
)

// networkSources are the sources of a software reading that reach a service on the device over the network: a scan's service banner
// (nmap, the vulnerability scan). A newer reading from one of them says the service still answers. Not among them: the device's own
// list (its agent, SNMP, the box's packages), a person's entry, and what the device announces by itself on the wire (passive: LLDP,
// SSDP, mDNS state its system every few seconds whatever service is turned off), nor a sensor's guess (an OS fingerprint): none says
// the blocked service answers.
var networkSources = map[string]bool{"nmap": true, "scan": true}

// PortRead is one open TCP port a network scan read a software line on, with its newest reading (Software.LinePorts).
type PortRead struct {
	Port   int
	SeenAt time.Time
}

// MarkPorts are the TCP ports a network scan read a mitigated finding's line on when the person marked it (Finding.MitigationPorts).
type MarkPorts struct {
	At    time.Time // the mark they belong to (the finding's ResolvedAt): another mark takes them again
	Ports []int     // lowest first; nil: no port known then (the line read on no port, or only by the device's own list)
}

// markPorts are ports as the mark at stores them (nil for none, so a stored and a fresh value compare equal).
func markPorts(at time.Time, ports []int) *MarkPorts {
	if len(ports) == 0 {
		ports = nil
	}
	return &MarkPorts{At: at, Ports: ports}
}

// portsOfMark are the ports finding f's mitigation is checked on; nil when none is known (its mark took none, or an older build made
// it): then any network reading of its line after the mark counts, as it did before ports were known.
func portsOfMark(f Finding) []int {
	if f.MitigationPorts == nil {
		return nil
	}
	return f.MitigationPorts.Ports
}

// checkMitigations reads, for every finding of device a that a person marked mitigated, whether the services the measure is about
// still answer after the mark (TrReached): when the mark knows the TCP ports the line answered on then (MitigationPorts), none of them
// gone quiet and one answering a network scan again (a port gone quiet is the measure's own effect: SSH turned off while the web
// interface still answers on the same line; one no scan read since is not looked at yet), all named in the words; when it knows none (the line was read on no port, only the device's own list read
// it, or an older build marked it), any network reading of the line, whether or not the match compares it. Both read every network
// reading of the line, also the ones inventory folds into another row (Software.LinePorts, LineReadAt). A safe check that still finds
// the flaw is told by the match itself (TrDetected). The finding stays mitigated; the first sighting after the mark is said once.
func (s *Service) checkMitigations(ctx context.Context, tx *sql.Tx, a Asset, existing []Finding, now time.Time, emit func(string, any)) error {
	for _, was := range existing {
		if !mitigatedByPerson(was) || was.SoftwareID == "" {
			continue
		}
		ports := portsOfMark(was)
		var r Software
		var read time.Time
		var ok bool
		if len(ports) > 0 {
			r, read, ok = stillAnswering(a, was.SoftwareID, ports, was.ResolvedAt)
		} else {
			r, read, ok = newestNetworkReading(a, was.SoftwareID)
		}
		if !ok || !read.After(was.ResolvedAt) || !read.After(was.MitigationSeenAt) {
			continue
		}
		f, err := loadFinding(ctx, tx, was.ID) // as this pass left it: a step above may have changed it (an update credited the patch)
		if err != nil {
			return err
		}
		if !mitigatedByPerson(f) || !slices.Equal(portsOfMark(f), ports) {
			continue
		}
		src := r.Source
		if !networkSources[src] { // a scan's reading inventory folded into the line's row (an SNMP answer of the same release won)
			src = "nmap"
		}
		ev := Evidence{Read: &Reading{Software: softwareName(r.Display, r.Version), Source: src, Version: clean(r.Version), At: read}}
		d := Detection{SoftwareID: f.SoftwareID, Basis: DetectBannerVersion, Verified: VerifiedNo, MatchedVersion: clean(r.Version), ReadAt: read,
			Evidence: &ev, Ports: slices.Clone(ports)}
		if _, _, err := s.step(ctx, tx, f, false, Trigger{Kind: TrReached, At: now, Detection: d}, emit); err != nil {
			return fmt.Errorf("findings: %s on %s: %w", f.CVE, a.ID, err)
		}
	}
	return nil
}

// deviceForMark reads device id for a mitigation's mark: the ports its lines answer on now (linePorts). ok is false when it could not
// be read; the mark is made all the same, with no port known.
func (s *Service) deviceForMark(ctx context.Context, id string) (Asset, bool) {
	a, ok, err := s.cfg.Inventory.MatchInput(ctx, id)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: reading the device for a mitigation's ports", "device", id, "error", err)
		return Asset{}, false
	}
	return a, ok
}

// markTrigger is the trigger of a person's handling of f: on a mitigation, with the ports f's line answers on now when device a was
// read (read).
func markTrigger(t Trigger, f Finding, a Asset, read bool) Trigger {
	if t.Resolution == ResolutionMitigated && read && a.ID == f.AssetID {
		t.Ports, t.PortsRead = linePorts(a, f.SoftwareID), true
	}
	return t
}

// lineRow is the row of software line id on device a a sighting is told with: its newest network reading, else its first row (an
// agent's or SNMP's reading that won over the scan's); ok is false when a has no row of it.
func lineRow(a Asset, id string) (Software, bool) {
	var out Software
	found, network := false, false
	for _, sw := range a.Software {
		if sw.ID != id {
			continue
		}
		isNet := networkSources[sw.Source] && !sw.Guess && !sw.SeenAt.IsZero()
		switch {
		case !found:
			out, found, network = sw, true, isNet
		case isNet && (!network || sw.SeenAt.After(out.SeenAt)):
			out, network = sw, true
		}
	}
	return out, found
}

// linePorts are the open TCP ports software line id on device a was read on over the network (Software.LinePorts of its rows),
// lowest first.
func linePorts(a Asset, id string) []int {
	var out []int
	for _, sw := range a.Software {
		if sw.ID != id {
			continue
		}
		for _, p := range sw.LinePorts {
			out = append(out, p.Port)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// stillAnswering says whether the services of a mark made at mark still answer on software line id of device a: no port of the mark
// went quiet (a port quiet is one no longer among the line's open ports, Software.LinePorts: a scan that finds it closed takes it), and
// at least one of them answered a network scan after the mark; a port still open that no scan read since (the weekly follow-up reads
// ports outside the normal scan's list) is not looked at yet, never quiet. It gives the row to tell it with and the newest of those
// readings.
func stillAnswering(a Asset, id string, ports []int, mark time.Time) (Software, time.Time, bool) {
	newest := map[int]time.Time{}
	for _, sw := range a.Software {
		if sw.ID != id {
			continue
		}
		for _, p := range sw.LinePorts {
			if at, ok := newest[p.Port]; !ok || p.SeenAt.After(at) {
				newest[p.Port] = p.SeenAt
			}
		}
	}
	var read time.Time
	for _, p := range ports {
		at, open := newest[p]
		if !open {
			return Software{}, time.Time{}, false
		}
		if at.After(mark) && at.After(read) {
			read = at
		}
	}
	r, ok := lineRow(a, id)
	return r, read, ok && !read.IsZero()
}

// newestNetworkReading is the newest network reading of software line id on device a: the newest of its rows from a source that reaches
// it over the network, or a newer one inventory folded into another row (LineReadAt), told with the line's row.
func newestNetworkReading(a Asset, id string) (Software, time.Time, bool) {
	r, ok := lineRow(a, id)
	if !ok {
		return Software{}, time.Time{}, false
	}
	var read time.Time
	if networkSources[r.Source] && !r.Guess {
		read = r.SeenAt
	}
	for _, sw := range a.Software {
		if sw.ID == id && sw.LineReadAt.After(read) {
			read = sw.LineReadAt
		}
	}
	return r, read, !read.IsZero()
}

// mitigatedByPerson says f is handled as mitigated (only a person marks a mitigation).
func mitigatedByPerson(f Finding) bool {
	return f.State == StateHandled && f.Via == ViaPerson && f.Resolution == ResolutionMitigated
}
