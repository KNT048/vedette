package findings

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// networkSources are the sources of a software reading that reach a service on the device over the network: a scan's service banner
// (nmap, the vulnerability scan). A newer reading from one of them says the service still answers. Not among them: the device's own
// list (its agent, SNMP, the box's packages), a person's entry, and what the device announces by itself on the wire (passive: LLDP,
// SSDP, mDNS state its system every few seconds whatever service is turned off), nor a sensor's guess (an OS fingerprint): none says
// the blocked service answers.
var networkSources = map[string]bool{"nmap": true, "scan": true}

// checkMitigations reads, for every finding of device a that a person marked mitigated, whether a network reading of its software line is
// newer than the mark (TrReached): the service the measure should have closed still answers, whether or not the match could compare
// the reading with the CVE (a mitigation made from a question has no version to compare). The finding stays mitigated; the first such
// reading after the mark is said once (mitigation_not_seen).
func (s *Service) checkMitigations(ctx context.Context, tx *sql.Tx, a Asset, existing []Finding, now time.Time, emit func(string, any)) error {
	for _, was := range existing {
		if !mitigatedByPerson(was) || was.SoftwareID == "" {
			continue
		}
		r, ok := newestNetworkReading(a, was.SoftwareID)
		if !ok || !r.SeenAt.After(was.ResolvedAt) || !r.SeenAt.After(was.MitigationSeenAt) {
			continue
		}
		f, err := loadFinding(ctx, tx, was.ID) // as this pass left it: a step above may have changed it (an update credited the patch)
		if err != nil {
			return err
		}
		if !mitigatedByPerson(f) {
			continue
		}
		ev := Evidence{Read: &Reading{Software: softwareName(r.Display, r.Version), Source: r.Source, Version: clean(r.Version), At: r.SeenAt}}
		d := Detection{SoftwareID: f.SoftwareID, Basis: DetectBannerVersion, Verified: VerifiedNo, MatchedVersion: clean(r.Version), ReadAt: r.SeenAt, Evidence: &ev}
		if _, _, err := s.step(ctx, tx, f, false, Trigger{Kind: TrReached, At: now, Detection: d}, emit); err != nil {
			return fmt.Errorf("findings: %s on %s: %w", f.CVE, a.ID, err)
		}
	}
	return nil
}

// newestNetworkReading is the newest reading of software line id on device a from a source that reaches it over the network.
func newestNetworkReading(a Asset, id string) (Software, bool) {
	var out Software
	found := false
	for _, sw := range a.Software {
		if sw.ID != id || !networkSources[sw.Source] || sw.Guess || sw.SeenAt.IsZero() {
			continue
		}
		if !found || sw.SeenAt.After(out.SeenAt) {
			out, found = sw, true
		}
	}
	return out, found
}

// mitigatedByPerson says f is handled as mitigated (only a person marks a mitigation).
func mitigatedByPerson(f Finding) bool {
	return f.State == StateHandled && f.Via == ViaPerson && f.Resolution == ResolutionMitigated
}
