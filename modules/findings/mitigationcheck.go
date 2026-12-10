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

// MarkPorts are the TCP ports a network scan read a mitigated finding's line on when the person marked it (Finding.MitigationPorts).
type MarkPorts struct {
	At    time.Time // the mark they belong to (the finding's ResolvedAt): another mark takes them again
	Ports []int     // lowest first; nil: the line was read on no port then (the device's own list, readings that name no port)
}

// markPorts are ports as the mark at stores them (nil for none, so a stored and a fresh value compare equal).
func markPorts(at time.Time, ports []int) *MarkPorts {
	if len(ports) == 0 {
		ports = nil
	}
	return &MarkPorts{At: at, Ports: ports}
}

// checkMitigations reads, for every finding of device a that a person marked mitigated, whether the services the measure is about
// still answer: every TCP port its line answered a network scan on at the mark (MitigationPorts) has answered one again since
// (TrReached, naming the ports). A port of the mark gone quiet is the measure's own effect (SSH turned off while the web interface still
// answers on the same line); a reading that names no port says the software is there, not which service answers, and like the device's
// own list it is no sign. A line read on no port at the mark is left to its review day; a safe check that still finds the flaw is
// told by the match itself (TrDetected). A mark whose ports are not taken yet takes them here, from the line's readings at or before
// the mark, and nothing is said in that pass. The finding stays mitigated; the first sighting after the mark is said once.
func (s *Service) checkMitigations(ctx context.Context, tx *sql.Tx, a Asset, existing []Finding, now time.Time, emit func(string, any)) error {
	for _, was := range existing {
		if !mitigatedByPerson(was) || was.SoftwareID == "" {
			continue
		}
		if was.MitigationPorts == nil {
			if err := takeMarkPorts(ctx, tx, was.ID, a); err != nil {
				return fmt.Errorf("findings: %s on %s: %w", was.CVE, a.ID, err)
			}
			continue
		}
		r, read, ok := stillAnswering(a, was.SoftwareID, was.MitigationPorts.Ports, was.ResolvedAt)
		if !ok || !read.After(was.MitigationSeenAt) {
			continue
		}
		f, err := loadFinding(ctx, tx, was.ID) // as this pass left it: a step above may have changed it (an update credited the patch)
		if err != nil {
			return err
		}
		if !mitigatedByPerson(f) || f.MitigationPorts == nil {
			continue
		}
		ev := Evidence{Read: &Reading{Software: softwareName(r.Display, r.Version), Source: r.Source, Version: clean(r.Version), At: read}}
		d := Detection{SoftwareID: f.SoftwareID, Basis: DetectBannerVersion, Verified: VerifiedNo, MatchedVersion: clean(r.Version), ReadAt: read,
			Evidence: &ev, Ports: slices.Clone(f.MitigationPorts.Ports)}
		if _, _, err := s.step(ctx, tx, f, false, Trigger{Kind: TrReached, At: now, Detection: d}, emit); err != nil {
			return fmt.Errorf("findings: %s on %s: %w", f.CVE, a.ID, err)
		}
	}
	return nil
}

// deviceForMark reads device id for a mitigation's mark: the ports its lines answer on now (linePorts). ok is false when it could not
// be read; the mark is made all the same, and the next match takes its ports (checkMitigations).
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
		t.Ports, t.PortsRead = linePorts(a, f.SoftwareID, time.Time{}), true
	}
	return t
}

// takeMarkPorts stores, on finding id marked mitigated without its ports (an older build's mark), the ports its line was read on at or
// before the mark: readings after it already show the measure (a closed port is no longer among them), so they are not the mark's.
func takeMarkPorts(ctx context.Context, tx *sql.Tx, id string, a Asset) error {
	f, err := loadFinding(ctx, tx, id)
	if err != nil {
		return err
	}
	if !mitigatedByPerson(f) || f.MitigationPorts != nil {
		return nil
	}
	f.MitigationPorts = markPorts(f.ResolvedAt, linePorts(a, f.SoftwareID, f.ResolvedAt))
	return writeFinding(ctx, tx, f, false, nil)
}

// linePorts are the TCP ports the network readings of software line id on device a were read on (Software.Ports of its rows from a
// networkSources source, never a guess), lowest first; when by is not zero, only of the readings taken at or before it.
func linePorts(a Asset, id string, by time.Time) []int {
	var out []int
	for _, sw := range a.Software {
		if sw.ID != id || !networkSources[sw.Source] || sw.Guess || !by.IsZero() && (sw.SeenAt.IsZero() || sw.SeenAt.After(by)) {
			continue
		}
		out = append(out, sw.Ports...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// stillAnswering says whether every port of a mark made at mark answered a network scan of software line id on device a after it: the
// newest such reading (for its words) and the time the last port of them answered (the newest reading on each port, the oldest of
// those: when the measure was last seen not to hold). false when ports is empty or one port has no reading after the mark.
func stillAnswering(a Asset, id string, ports []int, mark time.Time) (Software, time.Time, bool) {
	if len(ports) == 0 {
		return Software{}, time.Time{}, false
	}
	newest := make(map[int]time.Time, len(ports))
	var r Software
	for _, sw := range a.Software {
		if sw.ID != id || !networkSources[sw.Source] || sw.Guess || !sw.SeenAt.After(mark) {
			continue
		}
		hit := false
		for _, p := range sw.Ports {
			if slices.Contains(ports, p) {
				hit = true
				if sw.SeenAt.After(newest[p]) {
					newest[p] = sw.SeenAt
				}
			}
		}
		if hit && sw.SeenAt.After(r.SeenAt) {
			r = sw
		}
	}
	var read time.Time
	for _, p := range ports {
		at, ok := newest[p]
		if !ok {
			return Software{}, time.Time{}, false
		}
		if read.IsZero() || at.Before(read) {
			read = at
		}
	}
	return r, read, true
}

// mitigatedByPerson says f is handled as mitigated (only a person marks a mitigation).
func mitigatedByPerson(f Finding) bool {
	return f.State == StateHandled && f.Via == ViaPerson && f.Resolution == ResolutionMitigated
}
