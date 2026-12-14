package exposure

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
)

// The scan writer: the one writer of exp_host, exp_address, exp_service and exp_issue. A scan's content is merged into the rows of its
// target: what it saw gets last_seen (and first_seen when new), a service it no longer finds on an address it checked is closed, an
// issue an engine that ran no longer reports is gone. What a scan did not check is left as it was, so one scan that could not reach
// an address never reads as a fix.

// engineSet is the engines whose issues one write replaces: an issue of an engine in it that the write does not report is gone (when
// its service was seen by this scan, or it is about the target as a whole); the issues of the other engines are left as they were.
type engineSet map[IssueEngine]bool

// scanWrite is what one scan hands the writer.
type scanWrite struct {
	target Target
	runID  string
	user   string
	at     time.Time
	c      Content // sanitized
	// verdicts are this run's verdicts of each address and port (observe.go): the only thing the closing of a service reads; gone is
	// the addresses of the services open before that no name of the domain points at any more.
	verdicts verdictSet
	gone     map[string]bool
	ran      engineSet // the engines that ran in this scan, besides the surface (the surface always ran when there is a write)
	// reused are the findings of the deep scans of a domain's addresses this run reused (INV-47), and reusedAt those addresses: the
	// findings are written as the domain's, never opened again, and the comparison closes nothing there.
	reused   []issueIn
	reusedAt map[string]bool
	vulns    []VulnRow // the exploited CVEs matched on its services (withVulns)
	gaps     []GapRow  // the services whose exploited CVEs need a version the scan did not read (withVulns): nothing compared there
	first    bool      // the target had no rows before this scan
}

// written is what a write changed.
type written struct {
	closed []string // the services this scan closed
	// retireLines name, for each address, the rows this scan no longer lists without the target having closed them (the box's own
	// network answers them (INV-44), or they were not reached for 30 days: their issues are gone, they are not counted as closed)
	// and the network's ports it kept for their open issues until a second scan agrees (closeVanished). They are the first of the
	// target's lines, so a wrong retire is never silent.
	retireLines []vantageLine
	// held are the lines of the admin pages and certificates found before whose port this scan saw open but whose page or
	// certificate it did not read: their issues stay open (heldPageLines).
	held      []NotCheckedRow
	verdicts  verdictSet    // the run's verdicts: its run items
	lines     []vantageLine // what they say: the target's lines, the run's log and its reason
	final     vulnSet       // the content as written, with the exploited CVEs matched on it
	counts    ScanCounts
	opened    []PortRow
	newIssues []string
	// openedAt and newAt are opened and newIssues with the target that holds each row once the tree settled: the target the alert and
	// the event name.
	openedAt []OpenedService
	newAt    []NewIssue
	first    bool              // the target's first scan: the baseline
	again    map[string]string // the new issues a scan opened again after a person marked them patched or mitigated: how
	probed   map[string]string // the names the scan probed (its hosts), with the ids of their rows: items of its run
}

// issueIn is one issue a scan reported, before it is a row.
type issueIn struct {
	engine   IssueEngine
	key      string
	ip       string // with port: the service it is about; empty: about the target, or a name in host
	host     string // a name under the domain whose address carries the service (resolved through the scan's own hosts)
	port     int
	title    string
	severity string
	cves     []string
	detail   IssueDetail
	match    *IssueMatch   // stored with the detail (storedDetail): how a match issue's CVE was matched
	openvas  *IssueOpenVAS // stored with the detail: an OpenVAS result's QoD
	reused   bool          // a finding of the run a domain's step reused (INV-47): it adds and keeps, never opens again what was closed or fixed
}

// writeScan writes the rows of one scan in tx, with its exposure.scan audit row, and returns what changed.
func (s *Service) writeScan(ctx context.Context, tx *sql.Tx, w scanWrite) (written, error) {
	if _, err := loadTarget(ctx, tx, w.target.ID); err != nil { // deleted while the scan ran
		return written{}, err
	}
	at := store.FormatTS(w.at)
	hostIDs, err := writeHosts(ctx, tx, w.target.ID, at, w.c.Hosts)
	if err != nil {
		return written{}, err
	}
	out := written{probed: hostIDs}
	if _, err := writeHosts(ctx, tx, w.target.ID, at, w.c.Listed); err != nil { // found, not probed: rows without addresses
		return written{}, err
	}
	if err := writeAddresses(ctx, tx, w.target, at, w.c.Hosts, hostIDs); err != nil {
		return written{}, err
	}
	var gone vanished
	if out.opened, gone, err = s.writeServices(ctx, tx, w, at); err != nil {
		return written{}, err
	}
	out.closed, out.retireLines = gone.closed, retireLines(gone.network, gone.unreached, gone.held)
	retiredIDs := gone.retired
	out.counts.ClosedServices = len(out.closed)
	issues := append(surfaceIssues(w.c, w.at), wpIssues(w.c.WebComponents)...)
	ran := engineSet{EngineSurface: true}
	for e, ok := range w.ran {
		ran[e] = ok
	}
	if ran[EngineNuclei] {
		issues = append(issues, nucleiIssues(w.c.Templates)...)
	}
	if ran[EngineZAP] {
		issues = append(issues, zapIssues(w.c.WebFindings)...)
	}
	if ran[EngineMatch] {
		issues = append(issues, matchIssues(w.vulns)...)
	}
	issues = append(issues, w.reused...)
	hosts := hostAddrs(w.target, w.c.Hosts)
	var again []reopenedIssue
	if out.newIssues, again, err = writeIssues(ctx, tx, w.target.ID, w.runID, at, hosts, issues, ran, scanCoverage(w)); err != nil {
		return written{}, err
	}
	if out.again, err = s.auditAgain(ctx, tx, again); err != nil {
		return written{}, err
	}
	if err := goneWithService(ctx, tx, append(slices.Clone(out.closed), retiredIDs...)); err != nil {
		return written{}, err
	}
	if out.held, err = heldPageLines(ctx, tx, w.target.ID, w.runID); err != nil {
		return written{}, err
	}
	if ran[EngineMatch] {
		lines, err := heldMatchLines(ctx, tx, w)
		if err != nil {
			return written{}, err
		}
		out.held = append(out.held, lines...)
	}
	// The tree as it is now decides which of these names the target scans: the rows of a name another target took over while the scan ran
	// (or one a runner probed against the plan) go to that target, and what went with them is not new here.
	openedIDs, err := serviceIDs(ctx, tx, w.target.ID, out.opened)
	if err != nil {
		return written{}, err
	}
	hl, err := settleTree(ctx, tx, "")
	if err != nil {
		return written{}, err
	}
	var keptIDs []string
	out.opened, keptIDs, out.newIssues = stillNew(hl, out.opened, openedIDs, out.newIssues)
	out.counts.NewServices, out.counts.NewIssues = len(out.opened), len(out.newIssues)
	if out.openedAt, err = holders(ctx, tx, w.target.ID, out.opened, keptIDs); err != nil {
		return written{}, err
	}
	if out.newAt, err = issueHolders(ctx, tx, out.newIssues, out.again); err != nil {
		return written{}, err
	}
	if err := rowCounts(ctx, tx, w.target.ID, &out.counts); err != nil {
		return written{}, err
	}
	found := countsOf(w.c, ipOf(w.target), w.at)
	if err := updateSummary(ctx, tx, w.runID, func(sum *scanSummary) {
		sum.Counts, sum.Found = &out.counts, &found
		sum.Checks, sum.NotChecked = append(sum.Checks, w.c.Checks...), append(lineRows(out.retireLines), append(append(sum.NotChecked, w.c.NotChecked...), out.held...)...)
	}); err != nil {
		return written{}, err
	}
	detail := fmt.Sprintf("%d names, %d open services (%d new, %d closed), %d open issues (%d new)", out.counts.Hosts, out.counts.Services,
		out.counts.NewServices, out.counts.ClosedServices, out.counts.Issues, out.counts.NewIssues)
	return out, s.audit(ctx, tx, w.user, "exposure.scan", w.target.Value, detail)
}

// serviceIDs is the id of target's row of each port.
func serviceIDs(ctx context.Context, tx *sql.Tx, target string, ports []PortRow) ([]string, error) {
	ids := make([]string, len(ports))
	for i, p := range ports {
		err := tx.QueryRowContext(ctx, `SELECT id FROM exp_service WHERE target_id = ? AND ip = ? AND port = ? AND proto = 'tcp'`, target, ipKey(p.IP), p.Port).Scan(&ids[i])
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("the services opened: %w", err)
		}
	}
	return ids, nil
}

// stillNew keeps, of the services opened (ids: their rows) and the issues new in a write, those the settle did not fold into a row another
// target held before: a port or an issue new here stays new (once) when it moves with its name to the target that scans it now.
func stillNew(hl *handLog, opened []PortRow, ids []string, fresh []string) ([]PortRow, []string, []string) {
	var ports []PortRow
	var kept []string
	for i, p := range opened {
		if !hl.merged[ids[i]] {
			ports, kept = append(ports, p), append(kept, ids[i])
		}
	}
	var out []string
	for _, id := range fresh {
		if !hl.merged[id] {
			out = append(out, id)
		}
	}
	return ports, kept, out
}

// writeOpenVAS writes the issues of the OpenVAS step of a scan whose other rows are written. covered is where OpenVAS finished (the
// addresses it scanned to the end, and their open ports): an OpenVAS issue it no longer reports is gone only there; nil (a step that
// failed, was stopped or was cut short everywhere) only adds what it found.
func (s *Service) writeOpenVAS(ctx context.Context, tx *sql.Tx, t Target, runID string, at time.Time, o gbOutcome, covered coverFunc) ([]NewIssue, error) {
	if _, err := loadTarget(ctx, tx, t.ID); err != nil {
		return nil, err
	}
	issues := make([]issueIn, 0, len(o.rows))
	for _, r := range o.rows {
		issues = append(issues, openvasIssue(r))
	}
	hosts, err := storedHostAddrs(ctx, tx, t)
	if err != nil {
		return nil, err
	}
	fresh, reopened, err := writeIssues(ctx, tx, t.ID, runID, store.FormatTS(at), hosts, issues, engineSet{EngineOpenVAS: covered != nil}, map[IssueEngine]coverFunc{EngineOpenVAS: covered})
	if err != nil {
		return nil, err
	}
	again, err := s.auditAgain(ctx, tx, reopened)
	if err != nil {
		return nil, err
	}
	var countErr error
	err = updateSummary(ctx, tx, runID, func(sum *scanSummary) {
		not := slices.DeleteFunc(sum.NotChecked, func(n NotCheckedRow) bool { return n.Kind == "greenbone" && n.Text == gbPending })
		sum.NotChecked, sum.Checks = append(not, o.not...), append(sum.Checks, o.checks...)
		if sum.Counts != nil {
			sum.Counts.NewIssues += len(fresh)
			if err := rowCounts(ctx, tx, t.ID, sum.Counts); err != nil {
				countErr = err
			}
		}
	})
	if err == nil {
		err = countErr
	}
	if err != nil {
		return nil, err
	}
	return issueHolders(ctx, tx, fresh, again)
}

// ---- hosts and addresses ----

// writeHosts upserts the names a domain scan found and returns their ids by name. A name whose lookup failed this time is not in the
// content: its row keeps what the scan before saw.
func writeHosts(ctx context.Context, tx *sql.Tx, target, at string, hosts []HostRow) (map[string]string, error) {
	ids := map[string]string{}
	written := map[string]string{} // name -> what was last written for it: a row that repeats it changes nothing
	for _, h := range hosts {
		if h.Name == "" || h.LookupFailed {
			continue
		}
		src := HostSource(h.Source)
		if !src.Valid() {
			src = SourceDNS
		}
		sig := string(src) + "\x00" + h.CNAME
		if written[h.Name] == sig && ids[h.Name] != "" {
			continue
		}
		written[h.Name] = sig
		var id string
		err := tx.QueryRowContext(ctx, `INSERT INTO exp_host (id, target_id, name, source, cname, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (target_id, name) DO UPDATE SET cname = excluded.cname, last_seen = max(last_seen, excluded.last_seen)
			RETURNING id`, store.NewID("xh"), target, h.Name, string(src), nullString(h.CNAME), at, at).Scan(&id)
		if err != nil {
			return nil, fmt.Errorf("writing the name %s: %w", h.Name, err)
		}
		ids[h.Name] = id
	}
	return ids, nil
}

// writeAddresses upserts the addresses of the names (and of an IP target, itself).
func writeAddresses(ctx context.Context, tx *sql.Tx, t Target, at string, hosts []HostRow, ids map[string]string) error {
	done := map[[2]any]string{} // (host, ip) -> family and class last written: a row that repeats them changes nothing
	put := func(host any, ip, family, class string) error {
		key, sig := [2]any{host, ip}, family+"\x00"+class
		if done[key] == sig {
			return nil
		}
		done[key] = sig
		if _, err := tx.ExecContext(ctx, `INSERT INTO exp_address (host_id, target_id, ip, family, class, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (target_id, ifnull(host_id, ''), ip) DO UPDATE SET family = excluded.family, class = excluded.class, last_seen = max(last_seen, excluded.last_seen)`,
			host, t.ID, ip, family, class, at, at); err != nil {
			return fmt.Errorf("writing the address %s: %w", ip, err)
		}
		return nil
	}
	if t.Kind == KindIP {
		class := ClassPublic
		if t.Origin == OriginBox {
			class = ClassBox
		}
		return put(nil, t.Value, "ipv4", class)
	}
	for _, h := range hosts {
		id, ok := ids[h.Name]
		if !ok {
			continue
		}
		for _, a := range h.IPs {
			if err := put(id, a.IP, a.Family, a.Class); err != nil {
				return err
			}
		}
		if len(h.IPs) == 0 && h.IP != "" { // a row of an older scanner: only its first address
			if ip, err := netip.ParseAddr(h.IP); err == nil {
				fam := "ipv4"
				if ip.Unmap().Is6() {
					fam = "ipv6"
				}
				if err := put(id, ip.Unmap().String(), fam, ClassPublic); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// hostAddrs is where each name of a scan points (and an IP target, itself): the addresses an issue reported by name is resolved on.
func hostAddrs(t Target, hosts []HostRow) map[string][]string {
	out := map[string][]string{}
	if t.Kind == KindIP {
		out[t.Value] = []string{t.Value}
	}
	for _, h := range hosts {
		for _, a := range h.IPs {
			out[h.Name] = append(out[h.Name], a.IP)
		}
		if len(h.IPs) == 0 && h.IP != "" {
			out[h.Name] = append(out[h.Name], ipKey(h.IP))
		}
	}
	return out
}

// storedHostAddrs is hostAddrs from the stored rows (the OpenVAS step writes after the scan's own rows).
func storedHostAddrs(ctx context.Context, q querier, t Target) (map[string][]string, error) {
	hosts, err := storedHosts(ctx, q, t.ID)
	if err != nil {
		return nil, err
	}
	return hostAddrs(t, hosts), nil
}

// storedHosts reads the names of a target with their addresses, in the shape a scan hands them over: what the previous scans left.
func storedHosts(ctx context.Context, q querier, target string) ([]HostRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT h.name, a.ip, a.family, a.class FROM exp_host h LEFT JOIN exp_address a ON a.host_id = h.id
		WHERE h.target_id = ? ORDER BY h.name, a.id`, target)
	if err != nil {
		return nil, fmt.Errorf("names: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []HostRow
	for rows.Next() {
		var name string
		var ip, fam, class sql.NullString
		if err := rows.Scan(&name, &ip, &fam, &class); err != nil {
			return nil, fmt.Errorf("names: %w", err)
		}
		if len(out) == 0 || out[len(out)-1].Name != name {
			out = append(out, HostRow{Name: name})
		}
		h := &out[len(out)-1]
		if ip.Valid {
			h.IPs = append(h.IPs, HostIP{IP: ip.String, Family: fam.String, Class: class.String})
			if h.IP == "" && fam.String == "ipv4" {
				h.IP = ip.String
			}
		}
	}
	return out, rows.Err()
}

// ---- services ----

// writeServices upserts the services a scan reported open and closes the open ones it no longer finds on an address it checked. It
// returns the services open now that were not before, the ones it closed, and the ones it no longer lists (closeVanished).
func (s *Service) writeServices(ctx context.Context, tx *sql.Tx, w scanWrite, at string) ([]PortRow, vanished, error) {
	opened0, err := openedAt(at)
	if err != nil {
		return nil, vanished{}, err
	}
	svc := map[string]ServiceRow{}
	for _, r := range w.c.Services {
		svc[portKey(r.IP, r.Port)] = r
	}
	certs := certsByService(w.target, w.c)
	seen := map[string]bool{}
	var opened []PortRow
	for _, p := range w.c.Ports {
		k := portKey(p.IP, p.Port)
		if seen[k] {
			continue
		}
		seen[k] = true
		row := serviceOf(p, svc[k], certs[k])
		var id, state, prevIdent, prevName, prevProduct, prevVersion, prevCPE, prevTitle string
		var prevWeb int
		var prevCert sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT id, state, ident, name, product, version, cpe, title, is_web, cert FROM exp_service
			WHERE target_id = ? AND ip = ? AND port = ? AND proto = 'tcp'`, w.target.ID, row.IP, row.Port).
			Scan(&id, &state, &prevIdent, &prevName, &prevProduct, &prevVersion, &prevCPE, &prevTitle, &prevWeb, &prevCert)
		if errors.Is(err, sql.ErrNoRows) {
			_, err = tx.ExecContext(ctx, `INSERT INTO exp_service (id, target_id, ip, port, proto, name, product, version, cpe, title, cert, is_web, ident, state,
				first_seen, last_seen, last_run_id, opened_at) VALUES (?, ?, ?, ?, 'tcp', ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?)`,
				store.NewID("xs"), w.target.ID, row.IP, row.Port, row.Name, row.Product, row.Version, row.CPE, row.Title, certDoc(row.Cert), boolInt(row.IsWeb), row.Ident,
				at, at, w.runID, opened0)
			if err != nil {
				return nil, vanished{}, fmt.Errorf("writing the service %s:%d: %w", row.IP, row.Port, err)
			}
			opened = append(opened, p)
			continue
		}
		if err != nil {
			return nil, vanished{}, fmt.Errorf("reading the service %s:%d: %w", row.IP, row.Port, err)
		}
		// What this scan read wins; what it did not read (a lighter scan, a probe that got no answer) keeps the earlier reading.
		ident := row.Ident
		if ident == identNone && prevIdent != identNone {
			ident = prevIdent
		}
		web := row.IsWeb || (prevWeb == 1 && row.Ident != identProbed)
		cert := certDoc(mergeCert(row.Cert, prevCert))
		_, err = tx.ExecContext(ctx, `UPDATE exp_service SET name = ?, product = ?, version = ?, cpe = ?, title = ?, cert = ?, is_web = ?, ident = ?,
			opened_at = CASE WHEN state = 'closed' THEN ? ELSE coalesce(opened_at, first_seen) END, state = 'open', last_seen = max(last_seen, ?), last_run_id = ? WHERE id = ?`,
			firstOf(row.Name, prevName), firstOf(row.Product, prevProduct), firstOf(row.Version, prevVersion), firstOf(row.CPE, prevCPE), firstOf(row.Title, prevTitle),
			cert, boolInt(web), ident, opened0, at, w.runID, id)
		if err != nil {
			return nil, vanished{}, fmt.Errorf("writing the service %s:%d: %w", row.IP, row.Port, err)
		}
		if state == ServiceClosed {
			opened = append(opened, p)
		}
	}
	v, err := s.closeVanished(ctx, tx, w, seen)
	return opened, v, err
}

// vanished is what closeVanished did: the services it closed, the ones it no longer lists without the target having closed them
// (retired), and those by address: the network's ports, and the ports not reached for 30 days; and held, by address, the network's
// ports whose rows it kept for their open issues until a second scan agrees.
type vanished struct {
	closed, retired          []string
	network, unreached, held map[string][]int
}

// closeVanished decides each open service of the target that this scan did not report from this run's verdict of its port (INV-22):
//
//	| verdict                     | the row                                                                                         |
//	|-----------------------------|-------------------------------------------------------------------------------------------------|
//	| none (the scan did not probe it), open | kept                                                                               |
//	| closed                      | closed at once when two probes of this run missed it, else when the newest scan before with a verdict of it missed it too |
//	| filtered                    | closed by the third filtered scan in a row since it was last seen, at least a day after the first |
//	| unreached, lost, unknown    | kept; no longer listed once it was last seen more than 30 days ago (not counted as closed, no alert) |
//	| network (accepted)          | no longer listed when this scan read its answer and it was the network's, and no scan ever saw it open over a clean path; a row with open issues only when the scan before judged it the network's (accepted) too; else kept |
//	| network (refused)           | kept: a network that refuses the port for every address says nothing about the target          |
//
// A service on an address that left the domain is closed at once. A row no longer listed has its issues gone like a closed one.
func (s *Service) closeVanished(ctx context.Context, tx *sql.Tx, w scanWrite, reported map[string]bool) (vanished, error) {
	var out vanished
	open, err := servicesOf(ctx, tx, w.target.ID, true)
	if err != nil {
		return out, err
	}
	now := runStart(ctx, tx, w.runID)
	if now == "" {
		now = store.FormatTS(w.at)
	}
	retire := func(x ServiceView, into *map[string][]int) error {
		if _, err := tx.ExecContext(ctx, `UPDATE exp_service SET state = 'closed' WHERE id = ?`, x.ID); err != nil {
			return fmt.Errorf("retiring the service %s:%d: %w", x.IP, x.Port, err)
		}
		if *into == nil {
			*into = map[string][]int{}
		}
		k := ipKey(x.IP)
		out.retired, (*into)[k] = append(out.retired, x.ID), append((*into)[k], x.Port)
		return nil
	}
	for _, x := range open {
		k := ipKey(x.IP)
		if reported[portKey(x.IP, x.Port)] {
			continue
		}
		v, ok := w.verdicts.of(k, x.Port)
		shut := w.gone[k]
		if !shut && ok {
			var prior []priorVerdict
			if v.v != verdictOpen {
				if prior, err = priorVerdicts(ctx, tx, w.target.ID, w.runID, portKey(k, x.Port)); err != nil {
					return out, err
				}
			}
			switch v.v {
			case verdictClosed:
				shut = v.probes >= 2 || (len(prior) > 0 && prior[0].outcome == verdictClosed && x.LastSeen < prior[0].at)
			case verdictFiltered:
				shut = filteredStreak(prior, x.LastSeen, now)
			case verdictUnreached, verdictLost, verdictUnknown:
				if seen, err := parseTS(x.LastSeen); err == nil && w.at.Sub(seen) > notReachedFor {
					if err := retire(x, &out.unreached); err != nil {
						return out, err
					}
				}
			case verdictNetwork: // only a network that accepts the port for every address can have made the row; one that refuses it cannot.
				// And only when this scan read the target's own answer there and found it the network's: a port it did not probe, or whose
				// comparison failed, says nothing about the target.
				if v.reason == reasonSynAck && v.same && !seenClean(prior) {
					// A row with open issues needs a second scan that agrees: the newest verdict before this one accepted by the network too.
					if len(prior) == 0 || !networkAccepted(prior[0]) {
						held, err := hasOpenIssues(ctx, tx, x.ID)
						if err != nil {
							return out, err
						}
						if held {
							if out.held == nil {
								out.held = map[string][]int{}
							}
							out.held[k] = append(out.held[k], x.Port)
							continue
						}
					}
					if err := retire(x, &out.network); err != nil {
						return out, err
					}
				}
			}
		}
		if !shut {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE exp_service SET state = 'closed' WHERE id = ?`, x.ID); err != nil {
			return out, fmt.Errorf("closing the service %s:%d: %w", x.IP, x.Port, err)
		}
		out.closed = append(out.closed, x.ID)
	}
	return out, nil
}

// hasOpenIssues says service id holds an open issue.
func hasOpenIssues(ctx context.Context, q querier, id string) (bool, error) {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM exp_issue WHERE service_id = ? AND state = 'open')`, id).Scan(&n); err != nil {
		return false, fmt.Errorf("the open issues of the service %s: %w", id, err)
	}
	return n == 1, nil
}

// goneWithService marks gone the open issues of the services a scan closed: what was found on a port that is closed is no longer
// exposed, whichever engine found it.
func goneWithService(ctx context.Context, tx *sql.Tx, closed []string) error {
	for _, id := range closed {
		if _, err := tx.ExecContext(ctx, `UPDATE exp_issue SET state = 'gone' WHERE service_id = ? AND state = 'open'`, id); err != nil {
			return fmt.Errorf("the issues of a closed service: %w", err)
		}
	}
	return nil
}

// serviceRow is a service as the writer stores it.
type serviceRow struct {
	IP                                 string
	Port                               int
	Name, Product, Version, CPE, Title string
	Cert                               *CertView
	IsWeb                              bool
	Ident                              string
}

// serviceOf merges what the scan read on one open port: the port scan's row, service identification's row and the certificate.
func serviceOf(p PortRow, r ServiceRow, cert *CertView) serviceRow {
	out := serviceRow{IP: ipKey(p.IP), Port: p.Port, Name: clipText(firstOf(r.Name, p.Service), 100), Product: firstOf(r.Product, p.Product),
		Version: r.Version, CPE: r.CPE, Title: p.Title, Cert: cert}
	if out.Cert == nil && len(p.CertNames) > 0 { // the names a deep scan's script read, with no expiry: kept for what they name
		out.Cert = &CertView{Names: p.CertNames}
	}
	switch p.Ident {
	case IdentProbed:
		out.Ident = identProbed
	case IdentPort:
		out.Ident = identTable
	case IdentNone:
		out.Ident = identNone
	default:
		switch identOf(r) {
		case IdentProbed:
			out.Ident = identProbed
		case IdentPort:
			out.Ident = identTable
		default:
			out.Ident = identNone
			if p.Product != "" { // the surface scan's own GET read a Server header
				out.Ident = identProbed
			}
		}
	}
	out.IsWeb = answeredHTTP(p, r)
	return out
}

// answeredHTTP says the service answered HTTP: the scan read a page title, a Server header or a redirect on it, the page request read a product,
// or a probe named it an HTTP service. The passive web scan takes exactly these (webPages).
func answeredHTTP(p PortRow, r ServiceRow) bool {
	if p.HTTP || p.Title != "" || p.Server != "" || p.Location != "" {
		return true
	}
	if p.Product != "" && serviceFamily(p.Service) == "http" { // the surface scan's own page request read who answers, whatever nmap's table says
		return true
	}
	return serviceFamily(firstOf(r.Name, p.Service)) == "http" && (r.Method == "probed" || p.Ident == IdentProbed)
}

// certsByService maps the certificates a scan read to the services that showed them: a row named "ip:port" to that service, a row
// named by a host name to port 443 of the name's addresses.
func certsByService(t Target, c Content) map[string]*CertView {
	addrs := hostAddrs(t, c.Hosts)
	names := map[string][]string{}
	for _, p := range c.Ports {
		names[portKey(p.IP, p.Port)] = p.CertNames
	}
	out := map[string]*CertView{}
	for _, x := range c.Certs {
		host, port := x.Host, 443
		if h, ps, err := net.SplitHostPort(x.Host); err == nil {
			if n, err := strconv.Atoi(ps); err == nil {
				host, port = h, n
			}
		}
		ips := addrs[host]
		if a, err := netip.ParseAddr(host); err == nil {
			ips = []string{a.Unmap().String()}
		}
		for _, ip := range ips {
			k := portKey(ip, port)
			if out[k] != nil {
				continue
			}
			n := names[k]
			if len(n) == 0 && net.ParseIP(host) == nil {
				n = []string{host}
			}
			out[k] = &CertView{Names: nz(n), Issuer: x.Issuer, ExpiresAt: x.ExpiresAt}
		}
	}
	return out
}

// mergeCert is the certificate this scan read, with what an earlier scan read that this one did not (the expiry a names-only reading
// lacks); the earlier one when this scan read none.
func mergeCert(now *CertView, prev sql.NullString) *CertView {
	var old *CertView
	if prev.Valid {
		old = new(CertView)
		if json.Unmarshal([]byte(prev.String), old) != nil {
			old = nil
		}
	}
	switch {
	case now == nil:
		return old
	case old != nil && now.ExpiresAt == "":
		return &CertView{Names: firstNames(now.Names, old.Names), Issuer: old.Issuer, ExpiresAt: old.ExpiresAt}
	}
	return now
}

func firstNames(a, b []string) []string {
	if len(a) > 0 {
		return a
	}
	return b
}

func certDoc(c *CertView) any {
	if c == nil {
		return nil
	}
	b, err := json.Marshal(c)
	if err != nil {
		return nil
	}
	return string(b)
}

// ---- issues ----

// surfaceIssues are the issues of the surface: admin pages open to the Internet, certificates that expire soon, and the findings an
// nmap script confirmed.
func surfaceIssues(c Content, at time.Time) []issueIn {
	var out []issueIn
	for _, a := range c.AdminPanels {
		sev := "medium"
		if a.Risk == "danger" {
			sev = "high"
		}
		product := firstOf(a.Product, "a device")
		out = append(out, issueIn{engine: EngineSurface, key: keyAdminPage + a.URL, ip: a.IP, port: a.Port, severity: sev,
			title: clipText("Admin page of "+product+" open to the Internet", 300),
			detail: IssueDetail{Description: "The administration page of " + product + " answers anyone on the Internet at " + a.URL + ".",
				Solution: "Allow it only from the addresses that need it, or reach it through a VPN.", Evidence: []string{a.URL}}})
	}
	limit := at.Add(CertWarnDays * 24 * time.Hour)
	for _, x := range c.Certs {
		exp, err := parseTS(x.ExpiresAt)
		if err != nil || exp.After(limit) {
			continue
		}
		host, port := x.Host, 443
		if h, ps, err := net.SplitHostPort(x.Host); err == nil {
			if n, err := strconv.Atoi(ps); err == nil {
				host, port = h, n
			}
		}
		sev, title := "medium", "Certificate of "+host+" expires soon"
		if !exp.After(at) {
			sev, title = "high", "Certificate of "+host+" has expired"
		}
		in := issueIn{engine: EngineSurface, key: keyCertExpiry + x.Host, port: port, severity: sev, title: clipText(title, 300),
			detail: IssueDetail{Description: "The TLS certificate " + host + " shows (issued by " + firstOf(x.Issuer, "an unknown issuer") + ") expires at " + x.ExpiresAt + ".",
				Solution: "Renew the certificate before it expires.", Evidence: []string{x.Host}}}
		if _, err := netip.ParseAddr(host); err == nil {
			in.ip = host
		} else {
			in.host = host
		}
		out = append(out, in)
	}
	return append(out, scriptIssues(c.Scripts, keyScript)...)
}

// scriptIssues are the findings nmap's scripts confirmed, in the key space prefix (keyScript: the deep scan's first nmap run;
// keyScriptDisruptive: its disruptive scripts, the last step).
func scriptIssues(rows []ScriptRow, prefix string) []issueIn {
	var out []issueIn
	for _, r := range rows {
		for _, f := range r.Findings {
			if f.State != "vulnerable" {
				continue
			}
			title := firstOf(f.Title, r.ID)
			out = append(out, issueIn{engine: EngineSurface, key: prefix + ipKey(r.IP) + " " + r.ID + ":" + clipText(title, 200), ip: r.IP, port: r.Port, severity: "high",
				title: clipText(title, 300), cves: f.CVEs,
				detail: IssueDetail{Description: "The nmap script " + r.ID + " confirmed this finding.", Evidence: []string{clipText(r.Output, 500)}}})
		}
	}
	return out
}

// nucleiIssues are the templates that matched.
func nucleiIssues(rows []TemplateRow) []issueIn {
	var out []issueIn
	for _, r := range rows {
		if r.Outcome != OutcomeMatched || r.Template == "" {
			continue
		}
		sev := r.Severity
		if !slices.Contains(severities, sev) {
			sev = "info"
			if r.CVE != "" { // a safe template of an exploited CVE confirmed it
				sev = "critical"
			}
		}
		var cves []string
		if r.CVE != "" {
			cves = []string{r.CVE}
		}
		out = append(out, issueIn{engine: EngineNuclei, key: r.Template, ip: r.IP, port: r.Port, severity: sev, cves: cves,
			title:  clipText(firstOf(r.Name, r.CVE, r.Template), 300),
			detail: IssueDetail{Description: "The nuclei template " + r.Template + " matched on this service.", Evidence: []string{fmt.Sprintf("%s:%d", r.IP, r.Port)}}})
	}
	return out
}

// zapIssues are the alerts of the passive web scan, one per alert and site.
func zapIssues(rows []WebFindingRow) []issueIn {
	var out []issueIn
	for _, r := range rows {
		sev := r.Risk
		if !slices.Contains(severities, sev) {
			sev = "info"
		}
		pass := "passive"
		if r.Pass == passActive {
			pass = passActive
		}
		in := issueIn{engine: EngineZAP, key: r.PluginID + "@" + r.Site, severity: sev, title: clipText(firstOf(r.Name, "ZAP alert "+r.PluginID), 300),
			detail: IssueDetail{Description: r.Description, Solution: r.Solution, Evidence: nz(r.URLs), ZAP: &IssueZAP{Risk: r.Risk, Confidence: r.Confidence, Pass: pass, Disruptive: pass == passActive && r.Disruptive, Ajax: r.Ajax}}}
		if pass == passActive && slices.Contains(zapConfidences[2:], r.Confidence) { // a low-confidence hit is a guess: no CVE, so no exploited alert
			in.cves = slices.Clone(zapActiveCVEs[r.PluginID])
		}
		if u, err := url.Parse(r.Site); err == nil && u.Hostname() != "" {
			port := 80
			if u.Scheme == "https" {
				port = 443
			}
			if p, err := strconv.Atoi(u.Port()); err == nil {
				port = p
			}
			in.port = port
			if _, err := netip.ParseAddr(u.Hostname()); err == nil {
				in.ip = u.Hostname()
			} else {
				in.host = u.Hostname()
			}
		}
		out = append(out, in)
	}
	return out
}

// matchIssues are the exploited CVEs matched on the services (OpenVAS's own CVEs are its issues).
// wpMatchKey is the key of the match issue of a CVE on a WordPress component ("<kind>:<slug>", "core:" for WordPress itself) of site.
func wpMatchKey(cve, component, site string) string {
	kind, slug, _ := strings.Cut(component, ":")
	if kind == "core" {
		return cve + keyWPMatch + "core@" + wpSiteKey(site)
	}
	return cve + keyWPMatch + kind + ":" + slug + "@" + wpSiteKey(site)
}

func matchIssues(rows []VulnRow) []issueIn {
	var out []issueIn
	for _, r := range rows {
		if r.Basis == "greenbone" || r.CVE == "" {
			continue
		}
		sev := "critical"
		if r.Basis == "product" || r.Basis == "js_library" || r.Backport != "" {
			sev = "high" // only the product matched, or a distribution may have backported the fix: not proved
		}
		key, port := r.CVE, r.Port
		if r.Site != "" { // a WordPress component's CVE is its site's (INV-50): two sites never share one issue, and it is bound to no service
			key, port = wpMatchKey(r.CVE, r.Component, r.Site), 0
		}
		in := issueIn{engine: EngineMatch, key: key, port: port, severity: sev, cves: []string{r.CVE},
			title:  clipText(firstOf(r.Name, r.CVE), 300),
			detail: IssueDetail{Description: r.Summary, Evidence: []string{fmt.Sprintf("%s:%d (%s)", r.IP, r.Port, r.Basis)}},
			match: &IssueMatch{Basis: r.Basis, Backport: r.Backport != "", Product: clipText(r.Product, 200), Version: clipText(r.Version, 100), FixedIn: clipText(r.FixedIn, 100),
				CPE: clipText(r.CPE, 200), Fix: r.Fix, Web: r.Web}}
		if _, err := netip.ParseAddr(r.IP); err == nil {
			in.ip = r.IP
		} else {
			in.host = r.IP
		}
		out = append(out, in)
	}
	return out
}

// openvasIssue is one OpenVAS result.
func openvasIssue(r GreenboneRow) issueIn {
	sev := "info"
	switch {
	case r.Severity >= 9:
		sev = "critical"
	case r.Severity >= 7:
		sev = "high"
	case r.Severity >= 4:
		sev = "medium"
	case r.Severity > 0:
		sev = "low"
	}
	key := firstOf(r.OID, r.Name) + "@" + ipKey(r.IP)
	if isFactOID(r.OID) && greenbonePort(r.Port) > 0 { // a fact is true of a port: the same fact on two ports is two issues
		key = r.OID + ":" + strconv.Itoa(greenbonePort(r.Port)) + "@" + ipKey(r.IP)
	}
	return issueIn{engine: EngineOpenVAS, key: key, ip: r.IP, port: greenbonePort(r.Port), severity: sev, cves: r.CVEs,
		title:   clipText(firstOf(r.Name, r.OID), 300),
		detail:  IssueDetail{Description: firstOf(r.Description, gmpDescription(r.Name, "", "")), Solution: r.Solution, Evidence: []string{strings.TrimSpace(r.IP + " " + r.Port)}},
		openvas: &IssueOpenVAS{QoD: r.QoD}}
}

// reopenedIssue is an issue a person marked patched or mitigated that a scan reported again: the flaw is still there, so it is open
// again (as findings does), with how and by whom it had been marked.
type reopenedIssue struct{ id, was, by string }

// writeIssues upserts the issues of one write and marks gone the open issues of the engines in ran that it did not report, when their
// service was seen by this scan or they are about the target as a whole. It returns the ids of the issues that are open now and were
// not before, and among them the ones it opened again: patched or mitigated before this run started, and reported again (a mark made
// while the run ran, during a long OpenVAS step say, is newer than what it saw and stays). Accepted, not relevant and false positive
// keep the person's decision.
func writeIssues(ctx context.Context, tx *sql.Tx, target, runID, at string, hosts map[string][]string, issues []issueIn, ran engineSet, cov map[IssueEngine]coverFunc) ([]string, []reopenedIssue, error) {
	var again []reopenedIssue
	svcIDs, seenNow, err := serviceIndex(ctx, tx, target, runID)
	if err != nil {
		return nil, nil, err
	}
	opened0, err := openedAt(at)
	if err != nil {
		return nil, nil, err
	}
	checked, err := exploitedMark(markChecked)
	if err != nil {
		return nil, nil, err
	}
	// A mark made after this run started is newer than what the run saw: only a mark from before it can be proved wrong by it.
	since := at
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(started_at, ?) FROM core_run WHERE id = ?`, at, runID).Scan(&since); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, nil, fmt.Errorf("the start of the run: %w", err)
	}
	reported := map[string]bool{}
	var fresh []string
	for _, in := range issues {
		if in.key == "" {
			continue
		}
		var svc any
		if in.port > 0 {
			for _, ip := range append([]string{in.ip}, hosts[in.host]...) {
				if id, ok := svcIDs[portKey(ip, in.port)]; ok && ip != "" {
					svc = id
					break
				}
			}
		}
		cves, err := json.Marshal(nz(in.cves))
		if err != nil {
			return nil, nil, err
		}
		in.detail.Evidence = nz(in.detail.Evidence)
		detail, err := json.Marshal(storedDetail{IssueDetail: in.detail, Match: in.match, OpenVAS: in.openvas})
		if err != nil {
			return nil, nil, err
		}
		var id, state, res, by, resolvedAt, wasEvidence string
		var wasAjax bool
		err = tx.QueryRowContext(ctx, `SELECT id, state, coalesce(resolution, ''), coalesce(resolved_by, ''), coalesce(resolved_at, ''),
			coalesce(json_extract(detail, '$.zap.ajax'), 0) = 1, coalesce(json_extract(detail, '$.evidence'), '[]') FROM exp_issue
			WHERE target_id = ? AND engine = ? AND key = ? AND ifnull(service_id, '') = ifnull(?, '')`,
			target, string(in.engine), clipText(in.key, 600), svc).Scan(&id, &state, &res, &by, &resolvedAt, &wasAjax, &wasEvidence)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			id = store.NewID("xi")
			_, err = tx.ExecContext(ctx, `INSERT INTO exp_issue (id, target_id, service_id, engine, key, title, severity, cves, detail, state, first_seen, last_seen, last_run_id,
				opened_at, exploited) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)`, id, target, svc, string(in.engine), clipText(in.key, 600), in.title, in.severity,
				string(cves), string(detail), at, at, runID, opened0, checked)
			fresh = append(fresh, id)
		case err == nil && in.reused && (state == IssueGone || state == IssueHandled && (res == string(ResolvedPatched) || res == string(ResolvedMitigated))):
			reported[id] = true // a reuse never opens again what a scan closed or a person marked fixed (INV-47)
			continue
		case err == nil:
			if keepAjaxMark(in.engine, in.detail.ZAP, in.detail.Evidence, state, wasAjax, wasEvidence) {
				z := *in.detail.ZAP
				z.Ajax = true
				in.detail.ZAP = &z
				if detail, err = json.Marshal(storedDetail{IssueDetail: in.detail, Match: in.match, OpenVAS: in.openvas}); err != nil {
					return nil, nil, err
				}
			}
			reopened := false
			if state == IssueGone {
				fresh = append(fresh, id)
				state, reopened = IssueOpen, true
			}
			if state == IssueHandled && (res == string(ResolvedPatched) || res == string(ResolvedMitigated)) && resolvedAt < since {
				fresh, again = append(fresh, id), append(again, reopenedIssue{id: id, was: res, by: by})
				state, reopened = IssueOpen, true
				if _, err := tx.ExecContext(ctx, `UPDATE exp_issue SET state = 'open', resolution = NULL, resolved_by = NULL, resolved_at = NULL, note = NULL,
					accepted_until = NULL WHERE id = ?`, id); err != nil {
					return nil, nil, fmt.Errorf("opening the issue %s again: %w", id, err)
				}
			}
			// an issue open again is news of this scan (the daily summary's span) and is told as exploited again if it is (once per re-open)
			_, err = tx.ExecContext(ctx, `UPDATE exp_issue SET title = ?, severity = ?, cves = ?, detail = ?, state = ?, last_seen = max(last_seen, ?), last_run_id = ?,
				opened_at = CASE WHEN ? THEN ? ELSE coalesce(opened_at, first_seen) END, exploited = CASE WHEN ? THEN ? ELSE exploited END WHERE id = ?`,
				in.title, in.severity, string(cves), string(detail), state, at, runID, reopened, opened0, reopened, checked, id)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("writing the issue %s %s: %w", in.engine, in.key, err)
		}
		reported[id] = true
	}
	for e, ok := range ran {
		if !ok {
			continue
		}
		rows, err := tx.QueryContext(ctx, `SELECT i.id, i.key, i.service_id IS NOT NULL, coalesce(x.ip, ''), coalesce(x.port, 0), coalesce(json_extract(i.detail, '$.zap.pass'), ''), coalesce(json_extract(i.detail, '$.zap.disruptive'), 0) = 1,
			coalesce(json_extract(i.detail, '$.zap.ajax'), 0) = 1, coalesce(json_extract(i.detail, '$.evidence'), '[]'), coalesce(json_extract(i.detail, '$.match.basis'), ''),
			coalesce(json_extract(i.detail, '$.match.web'), ''), coalesce(json_extract(i.detail, '$.match.product'), ''), coalesce(json_extract(i.detail, '$.description'), '') FROM exp_issue i
			LEFT JOIN exp_service x ON x.id = i.service_id WHERE i.target_id = ? AND i.engine = ? AND i.state = 'open'`, target, string(e))
		if err != nil {
			return nil, nil, fmt.Errorf("issues of %s: %w", e, err)
		}
		var gone []string
		for rows.Next() {
			var id string
			var w issueWhere
			var evidence, web string
			if err := rows.Scan(&id, &w.key, &w.service, &w.ip, &w.port, &w.pass, &w.disruptive, &w.ajax, &evidence, &w.basis, &web, &w.product, &w.description); err != nil {
				_ = rows.Close()
				return nil, nil, err
			}
			if e == EngineZAP && json.Unmarshal([]byte(evidence), &w.evidence) != nil {
				w.evidence, w.evidenceBad = nil, true // unreadable: as if under every path skipped, never gone because of one
			}
			if e == EngineMatch { // how its CVE was matched and where ZAP read it (matchSource); unreadable: as an issue stored before them
				_ = json.Unmarshal([]byte(evidence), &w.evidence)
				if web != "" && json.Unmarshal([]byte(web), &w.web) != nil {
					w.web = nil
				}
			}
			if w.service {
				w.seen = seenNow[svcIDs[portKey(w.ip, w.port)]]
			} else {
				w.ip = keyAddr(e, w.key)
			}
			covered := cov[e]
			if covered == nil { // the default: the issue's service was seen by this scan, or it is about the target as a whole
				covered = func(w issueWhere) bool { return !w.service || w.seen }
			}
			if !reported[id] && covered(w) {
				gone = append(gone, id)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, nil, err
		}
		for _, id := range gone {
			if _, err := tx.ExecContext(ctx, `UPDATE exp_issue SET state = 'gone' WHERE id = ?`, id); err != nil {
				return nil, nil, fmt.Errorf("issue %s gone: %w", id, err)
			}
		}
	}
	return fresh, again, nil
}

// heldPageLines are the "Not checked" lines of the open admin-page and certificate issues of target that the scan runID did not
// report although it saw their port open: it did not read that page or certificate (scanCoverage), so they stay open, and the run
// says so instead of reading as if it had checked them. An issue whose port was not seen has its port's own line.
func heldPageLines(ctx context.Context, tx *sql.Tx, target, runID string) ([]NotCheckedRow, error) {
	adminFrom, adminTo := keyRange(keyAdminPage)
	certFrom, certTo := keyRange(keyCertExpiry)
	rows, err := tx.QueryContext(ctx, `SELECT i.key FROM exp_issue i JOIN exp_service x ON x.id = i.service_id
		WHERE i.target_id = ? AND i.engine = 'surface' AND i.state = 'open' AND i.last_run_id IS NOT ? AND x.last_run_id = ? AND x.state = 'open'
		AND ((i.key >= ? AND i.key < ?) OR (i.key >= ? AND i.key < ?)) ORDER BY i.key LIMIT ?`, target, runID, runID, adminFrom, adminTo, certFrom, certTo, maxLines)
	if err != nil {
		return nil, fmt.Errorf("issues held: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []NotCheckedRow
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, fmt.Errorf("issues held: %w", err)
		}
		text := strings.TrimPrefix(key, keyAdminPage) + ": its page was not read in this scan (the page request got no answer), so the admin page found there before stays listed."
		if host, ok := strings.CutPrefix(key, keyCertExpiry); ok {
			text = "The certificate of " + host + " was not read in this scan (its port was open, but no certificate came back), so the warning that it expires stays open."
		}
		out = append(out, NotCheckedRow{Kind: "web", Text: clipText(text, maxLineText)})
	}
	return out, rows.Err()
}

// heldMatchLines are the "Not checked" lines of the open match issues the scan w did not report because the comparison could not decide
// their CVE where it read the port or the site again (matchHeldAt, Content.wpHeld): they stay open (INV-53), and the line says why,
// so the person who knows the port runs a fixed release can mark the issue patched.
func heldMatchLines(ctx context.Context, tx *sql.Tx, w scanWrite) ([]NotCheckedRow, error) {
	held := matchHeldAt(w.c, hostAddrs(w.target, w.c.Hosts))
	if len(held) == 0 && len(w.c.wpHeld) == 0 {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT i.key, coalesce(x.ip, ''), coalesce(x.port, 0) FROM exp_issue i LEFT JOIN exp_service x ON x.id = i.service_id
		WHERE i.target_id = ? AND i.engine = 'match' AND i.state = 'open' AND i.last_run_id IS NOT ? ORDER BY i.key`, w.target.ID, w.runID)
	if err != nil {
		return nil, fmt.Errorf("match issues held: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []NotCheckedRow
	for rows.Next() && len(out) < maxLines {
		var key, ip string
		var port int
		if err := rows.Scan(&key, &ip, &port); err != nil {
			return nil, fmt.Errorf("match issues held: %w", err)
		}
		cve, where := key, ""
		why, ok := w.c.wpHeld[key]
		if c, _, wp := strings.Cut(key, keyWPMatch); wp {
			component, site, _ := wpKeyOf(EngineMatch, key)
			kind, slug, _ := strings.Cut(component, ":")
			cve, where = c, "the WordPress "+kind+" "+slug+" of "+site
			if kind == "core" {
				where = "WordPress on " + site
			}
		} else if ip != "" {
			// the address too: a domain's two addresses may both serve the port
			where = fmt.Sprintf("%s port %d", ip, port)
			why, ok = held[portKey(ip, port)+"|"+key]
		}
		if !ok {
			continue
		}
		// what closes it first, then why: a long reason is cut, never the step
		head := fmt.Sprintf("%s on %s stays open until a scan can decide it or it is marked patched. ", cve, where)
		why = strings.TrimSuffix(strings.TrimSpace(why), ".")
		switch room := maxLineText - len(head) - 1; {
		case why == "":
		case len(why) > room:
			why = strings.TrimSpace(clipText(why, max(room-len("…"), 0))) + "…"
		default:
			why += "."
		}
		if why != "" {
			why = strings.ToUpper(why[:1]) + why[1:]
		}
		out = append(out, NotCheckedRow{Kind: "cve", Text: strings.TrimSpace(head + why)})
	}
	return out, rows.Err()
}

// keepAjaxMark says an open ZAP issue found with the AJAX spider (its stored detail.zap.ajax) keeps the mark although this scan
// reported it without (z): only when this scan's URLs for the alert (urls, a ZAP issue's IssueDetail.Evidence, as the coverage of
// skipped paths reads them) cover every stored one (was, the JSON list) did a pass without the AJAX spider see it where it was.
// Otherwise it may be one alert on two kinds of page, and dropping the mark would let a run without the AJAX spider close what only it
// reaches (closed, then opened again by the next run with it). Stored URLs that cannot be read are not covered.
func keepAjaxMark(engine IssueEngine, z *IssueZAP, urls []string, state string, wasAjax bool, was string) bool {
	if engine != EngineZAP || z == nil || z.Ajax || !wasAjax || state == IssueGone {
		return false
	}
	var wasURLs []string
	if json.Unmarshal([]byte(was), &wasURLs) != nil {
		return true
	}
	for _, u := range wasURLs {
		if !slices.Contains(urls, u) {
			return true
		}
	}
	return false
}

// issueWhere is where an open issue is, for the coverage of the engine that reported it.
type issueWhere struct {
	key     string
	service bool   // it is about a service
	seen    bool   // its service was seen open by this scan
	ip      string // the service's address, or the address its key names; "" when neither
	port    int    // the service's port; 0 when none
	pass    string // a ZAP issue's pass (IssueZAP.Pass): "active" is covered only by the active scan
	// disruptive: an active ZAP issue of a disruptive rule (IssueZAP.Disruptive), covered only by an active scan that ran them
	disruptive bool
	// ajax: a ZAP issue found by a pass that read the AJAX spider's pages (IssueZAP.Ajax), covered only by such a pass of the same kind
	ajax bool
	// evidence are a ZAP issue's URLs (IssueDetail.Evidence): one under a web path this run skipped was not looked at again
	evidence    []string
	evidenceBad bool // the evidence could not be read
	// basis, web and product are how a match issue's CVE was matched and where ZAP read it (IssueMatch), description its summary
	// (IssueDetail): matchSource tells a version nmap read from one ZAP read, for an issue stored before IssueMatch too
	basis, product, description string
	web                         *IssueWeb
}

// coverFunc says the engine probed where the issue is in this run: only then does an issue it no longer reports go.
type coverFunc func(issueWhere) bool

// scriptPortKey is one port of an address among the places nmap's scripts ran to the end (Content.ScriptsRan, the disruptive step's
// finished set): "ip|port", a shape no address takes, so it never reads as an address whose every port they ran on (the address
// alone), whatever the address family.
func scriptPortKey(ip string, port int) string { return ipKey(ip) + "|" + strconv.Itoa(port) }

// keyAddr is the address an issue's key names when it is about no service: OpenVAS's "<oid>@<ip>", a script finding's
// "nse:<ip> <script>:<title>".
func keyAddr(e IssueEngine, key string) string {
	switch {
	case e == EngineOpenVAS:
		if i := strings.LastIndex(key, "@"); i >= 0 {
			return key[i+1:]
		}
	case e == EngineSurface && strings.HasPrefix(key, keyScript):
		ip, _, _ := strings.Cut(strings.TrimPrefix(key, keyScript), " ")
		return ip
	case e == EngineSurface && strings.HasPrefix(key, keyScriptDisruptive):
		ip, _, _ := strings.Cut(strings.TrimPrefix(key, keyScriptDisruptive), " ")
		return ip
	}
	return ""
}

// scanCoverage is where each engine of one scan probed, from what the scan handed over: an issue an engine no longer reports is gone
// only there (a domain's deep engines reach a few rotated addresses per run, ZAP its pages).
func scanCoverage(w scanWrite) map[IssueEngine]coverFunc {
	c := w.c
	scripted, tplRan, certRead := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, x := range c.Certs { // the certificates this run's handshakes read: "name" (port 443) or "name:port"
		certRead[x.Host] = true
	}
	for _, k := range c.ScriptsRan { // an address ("ip": every port of it) or one port (scriptPortKey)
		scripted[ipKey(k)] = true
	}
	for _, k := range c.TemplatesRan {
		tplRan[k] = true
	}
	pagesRead := map[string]bool{} // "<pageKey> <ip>": the pages the surface scan read at that address (an admin page's own URL)
	for _, r := range c.PagesRead {
		if k, ok := pageKey(r.URL); ok {
			pagesRead[k+" "+ipKey(r.IP)] = true
		}
	}
	ports := map[string]PortRow{}
	for _, p := range c.Ports {
		if p.LastSeen == "" {
			ports[portKey(p.IP, p.Port)] = p
		}
	}
	pages, activePages, disruptivePages := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, u := range c.WebPages {
		pages[siteOf(u)] = true
	}
	for _, u := range c.WebActivePages {
		activePages[siteOf(u)] = true
	}
	for _, u := range c.WebDisruptivePages {
		disruptivePages[siteOf(u)] = true
	}
	ajaxPages, activeAjaxPages := map[string]bool{}, map[string]bool{} // the passes that read the AJAX spider's pages too
	for _, u := range c.WebAjaxPages {
		ajaxPages[siteOf(u)] = true
	}
	for _, u := range c.WebNoAjaxPages { // the AJAX spider never runs there under this run's settings: the passive pass decides
		ajaxPages[siteOf(u)] = true
	}
	for _, u := range c.WebActiveAjaxPages {
		activeAjaxPages[siteOf(u)] = true
	}
	skippedRules, roughRules := map[string]bool{}, map[string]bool{}
	for _, k := range c.WebSkippedRules {
		skippedRules[k] = true
	}
	for _, k := range c.WebRoughRules {
		roughRules[k] = true
	}
	// where the link guard ran, what it left out, where it did not keep working
	guardSites, guardSkips, guardFailed := map[string]bool{}, guardSkipsBySite(c.WebGuardSkips), map[string]bool{}
	for _, site := range c.WebGuardSites {
		guardSites[site] = true
	}
	for _, site := range c.WebGuardFailed {
		guardFailed[site] = true
	}
	skippedPaths := map[string][]string{} // the web paths each site's passes left out
	for _, k := range c.WebSkippedPaths {
		if site, prefix, ok := strings.Cut(k, " "); ok {
			skippedPaths[site] = append(skippedPaths[site], prefix)
		}
	}
	names := hostAddrs(w.target, c.Hosts)
	on := func(host string, port int, into map[string]bool, suffix string) { // a name stands for each address it resolved to in this run
		addrs := names[host]
		if _, err := netip.ParseAddr(host); err == nil {
			addrs = []string{host}
		}
		for _, ip := range addrs {
			into[portKey(ip, port)+suffix] = true
		}
	}
	// The comparison with exploited CVEs decides only where it had what it needs. A service nmap identified: the comparison looks it
	// up by the CPE nmap printed, so one without a CPE was never compared, and a CVE that needs a version nmap did not read (a version
	// gap, by CVE) cannot be told apart from an affected one. A version ZAP read in a response header decides only the CVEs of that
	// header's product (headerRead: "ip:port|<header>|<CPE base>"; an issue stored before its product was kept names it in its
	// summary). A JavaScript library is ZAP's read of a page: its CVE goes where the alert that showed it would go (zapCover), or, stored
	// before that alert's site was kept, where ZAP read a page of its port with no path left out (webRead). An issue elsewhere stays
	// open, as the comparison's lines say.
	cpeRead, gap, headerRead, webRead, pathsLeft := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	held := matchHeldAt(c, names) // "ip:port|CVE": the comparison could not decide that CVE there (INV-53)
	for _, g := range w.gaps {
		for _, cve := range g.CVEs {
			gap[portKey(g.IP, g.Port)+"|"+cve] = true
		}
	}
	for _, r := range c.Services {
		if r.CPE != "" {
			cpeRead[portKey(r.IP, r.Port)] = true
		}
	}
	for k := range c.webCompared { // "host:port|<header>[|<base>]"
		hp, rest, _ := strings.Cut(k, "|")
		if host, ps, err := net.SplitHostPort(hp); err == nil {
			if port, err := strconv.Atoi(ps); err == nil {
				on(host, port, headerRead, "|"+rest)
			}
		}
	}
	if c.webVersionsCompared {
		for _, u := range c.WebPages {
			if host, port, ok := siteHostPort(u); ok {
				on(host, port, webRead, "")
			}
		}
	}
	for site := range skippedPaths {
		if host, port, ok := siteHostPort(site); ok {
			on(host, port, pathsLeft, "")
		}
	}
	for site := range guardFailed { // and where the link guard did not keep working or left a URL out
		if host, port, ok := siteHostPort(site); ok {
			on(host, port, pathsLeft, "")
		}
	}
	for site := range guardSkips {
		if host, port, ok := siteHostPort(site); ok {
			on(host, port, pathsLeft, "")
		}
	}
	zapCover := func(x issueWhere) bool { // an alert of the active rules goes only when the active scan looked at its page again
		plugin, site, ok := strings.Cut(x.key, "@")
		if skip := skippedPaths[siteOf(site)]; ok && len(skip) > 0 && (x.evidenceBad || underSkippedPath(x.evidence, skip)) { // seen where this run's passes never requested
			return false
		}
		if ok && guardFailed[siteOf(site)] { // the link guard did not keep working there, or left out URLs it could not name
			return false
		}
		if g := guardSkips[siteOf(site)]; ok && len(g) > 0 && (x.evidenceBad || underGuardSkip(x.evidence, g, x.pass == passActive)) { // seen at a link the guard left out
			return false
		}
		if ok && guardSites[siteOf(site)] && underGuardWord(x.evidence) { // seen at a path with a word the guard never requests
			return false
		}
		// One found with the AJAX spider only when the same pass ran it again: a run without it never looked at the pages it found.
		if x.pass == passActive { // and one of a disruptive rule only when that scan ran the disruptive rules, and never one of a rule the settings left out
			// (a rule only the disruptive rules run counts whatever the issue was stored with: it may have joined that class since)
			rough := x.disruptive || roughRules[plugin+"@"+siteOf(site)]
			return ok && activePages[siteOf(site)] && (!rough || disruptivePages[siteOf(site)]) && (!x.ajax || activeAjaxPages[siteOf(site)]) &&
				!skippedRules[plugin+"@"+siteOf(site)]
		}
		return ok && pages[siteOf(site)] && (!x.ajax || ajaxPages[siteOf(site)])
	}
	// adminRead says this run read the admin page at ip:port: the surface scan's request of that very URL at that address got an
	// answer, and no request of that name on that port got a firewall's block page (INV-48: a name's block page counts for each of
	// its addresses); or, for a page by the address itself (an appliance's), the deep scan's scripts ran to the end on the port and
	// read its page or certificate there.
	adminRead := func(page, ip string, port int) bool {
		k, ok := pageKey(page)
		u, err := url.Parse(page)
		if !ok || err != nil {
			return false
		}
		host := strings.ToLower(u.Hostname())
		if pageBlocked(c, WebPage{Host: host, Port: port}) {
			return false
		}
		if pagesRead[k+" "+ipKey(ip)] {
			return true
		}
		p := ports[portKey(ip, port)]
		read := p.Title != "" || p.Server != "" || p.Location != "" || len(p.CertNames) > 0
		return host == ipKey(ip) && read && (scripted[ipKey(ip)] || scripted[scriptPortKey(ip, port)])
	}
	return map[IssueEngine]coverFunc{
		EngineSurface: func(x issueWhere) bool {
			switch {
			case strings.HasPrefix(x.key, keyWP): // a WordPress component: only a run whose reads of its site finished and asked about it (INV-50)
				return wpCovered(c, EngineSurface, x.key)
			case strings.HasPrefix(x.key, keyScript): // the scripts ran to the end on the whole address, or on the issue's own port
				if x.service {
					return x.seen && (scripted[ipKey(x.ip)] || scripted[scriptPortKey(x.ip, x.port)])
				}
				return scripted[ipKey(x.ip)]
			case strings.HasPrefix(x.key, keyScriptDisruptive): // only a later run of the disruptive scripts closes one (writeDisruptive)
				return false
			case strings.HasPrefix(x.key, keyAdminPage):
				// Only where this run read that page: a port seen open whose request of that URL got no answer (a timeout, a reset),
				// or got a firewall's block page, did not show the admin page is gone; nor did another name answering on the address.
				return x.service && x.seen && adminRead(strings.TrimPrefix(x.key, keyAdminPage), x.ip, x.port)
			case strings.HasPrefix(x.key, keyCertExpiry):
				// Only a run that read that certificate again: a name that resolved and a port that answered say nothing of a
				// handshake that failed or timed out, which leaves a certificate that still expires unread.
				return certRead[strings.TrimPrefix(x.key, keyCertExpiry)] && (!x.service || x.seen)
			}
			return !x.service || x.seen
		},
		EngineNuclei: func(x issueWhere) bool { // this template ran to the end on this port and found nothing (TemplatesCovered)
			return x.ip != "" && tplRan[portKey(x.ip, x.port)+"|"+x.key]
		},
		EngineZAP: zapCover,
		EngineMatch: func(x issueWhere) bool { // the comparison read again what the CVE rests on, and could decide there
			if strings.Contains(x.key, keyWPMatch) { // a WordPress component's CVE: by the reads of its site, whatever its service (INV-50)
				// Still installed: only where the comparison looked the component up and decided the CVE; removed from the site: gone.
				component, site, _ := wpKeyOf(EngineMatch, x.key)
				_, held := c.wpHeld[x.key]
				installed := slices.ContainsFunc(c.WebComponents, func(r WebComponentRow) bool {
					return wpSiteKey(r.Site) == site && r.Kind+":"+r.Slug == component && r.Outcome == "installed"
				})
				return wpCovered(c, EngineMatch, x.key) && (!installed || c.wpLooked[component+"@"+site]) && !held
			}
			if !x.service || !x.seen || w.reusedAt[ipKey(x.ip)] { // nothing closes on the services a reuse gave (INV-47)
				return false
			}
			k := portKey(x.ip, x.port)
			if _, ok := held[k+"|"+x.key]; ok { // the comparison read what the port runs and could not decide this CVE: no proof, no close
				return false
			}
			switch basis, web := matchSource(x); {
			case basis == "js_library" && web != nil && web.Site != "": // as the alert of rule 10003 that showed the library
				return c.webVersionsCompared && zapCover(issueWhere{key: ruleJSLibrary + "@" + web.Site, ajax: web.Ajax, evidence: web.URLs})
			case basis == "js_library":
				return webRead[k] && !pathsLeft[k]
			case web != nil && web.Header != "":
				// The product the header showed: kept with the issue, else (stored before) the one its summary says the port runs.
				// One the header table does not know is decided by nothing here: the issue stays until its port closes.
				base := headerCPE[strings.ToLower(cmp.Or(x.product, runsProduct(x.description)))]
				if base == "" {
					return false
				}
				return headerRead[k+"|"+web.Header+"|"+base] || nmapRead(c.Services, x.ip, x.port, base) && c.matchCompared[k] && !gap[k+"|"+x.key]
			}
			if !c.matchCompared[k] { // a port the comparison did not look up (no exploited CVE listed under its name today): only
				// another product than the issue's on it closes the issue, never the same one the list could not be read for
				return cpeRead[k] && productChanged(x, c.Services)
			}
			return !gap[k+"|"+x.key]
		},
	}
}

// matchHeldAt is every CVE the comparison could not decide this run, by "ip:port|CVE", with why: those of the services nmap
// identified, and those of a version ZAP read in a response header, a name's for each address it resolved to (names).
func matchHeldAt(c Content, names map[string][]string) map[string]string {
	out := make(map[string]string, len(c.matchHeld)+len(c.webHeld))
	for k, why := range c.matchHeld {
		out[k] = why
	}
	for k, why := range c.webHeld {
		hp, cve, _ := strings.Cut(k, "|")
		host, ps, err := net.SplitHostPort(hp)
		port, perr := strconv.Atoi(ps)
		if err != nil || perr != nil {
			continue
		}
		addrs := names[host]
		if _, err := netip.ParseAddr(host); err == nil {
			addrs = []string{host}
		}
		for _, ip := range addrs {
			if _, ok := out[portKey(ip, port)+"|"+cve]; !ok {
				out[portKey(ip, port)+"|"+cve] = why
			}
		}
	}
	return out
}

// productChanged says the port of match issue x now runs another product than the one its CVE was matched on: the product kept with
// the issue (else the one its summary says the port runs) is not the product nmap names there now. Unknown either way, or a kept name
// that is only the service's (the matcher names a service without a product by it: "http"): not changed.
func productChanged(x issueWhere, services []ServiceRow) bool {
	was := strings.ToLower(strings.TrimSpace(cmp.Or(x.product, runsProduct(x.description))))
	if was == "" {
		return false
	}
	for _, s := range services {
		if ipKey(s.IP) == ipKey(x.ip) && s.Port == x.port {
			now := strings.ToLower(strings.TrimSpace(s.Product))
			return now != "" && now != was && was != strings.ToLower(strings.TrimSpace(s.Name))
		}
	}
	return false
}

// matchSource is how a match issue's CVE was matched (its stored basis) and where ZAP read it (IssueMatch.Web). An issue stored before
// either was kept reads its basis from its evidence line ("host:port (js_library)") and its header from the sentence withWebVersions
// adds to its description ("… seen in the X-Powered-By header by ZAP."), wherever it stands: a note of a distribution that may have
// backported the fix comes after it (markBackports).
func matchSource(x issueWhere) (string, *IssueWeb) {
	basis, web := x.basis, x.web
	if basis == "" && len(x.evidence) > 0 {
		if i := strings.LastIndexByte(x.evidence[0], '('); i >= 0 && strings.HasSuffix(x.evidence[0], ")") {
			basis = x.evidence[0][i+1 : len(x.evidence[0])-1]
		}
	}
	if web == nil && basis != "js_library" {
		if m := headerSentence.FindStringSubmatch(x.description); m != nil {
			web = &IssueWeb{Header: m[1]}
		}
	}
	return basis, web
}

// headerSentence is the sentence withWebVersions adds to the summary of a CVE matched on a version ZAP read in a response header, and
// runsSentence the matcher's first sentence of a summary, "<address> runs <product> <version>.": a header's product is one token
// (headerTokenRE), which runsProduct reads.
var (
	headerSentence = regexp.MustCompile(`The version was seen in the (Server|X-Powered-By) header by ZAP\.`)
	runsSentence   = regexp.MustCompile(`\bruns ([A-Za-z][A-Za-z0-9_-]{0,39}) [0-9]`)
)

// runsProduct is the product the summary of a match issue says its port runs, "" when it names none of a header's shape.
func runsProduct(summary string) string {
	if m := runsSentence.FindStringSubmatch(summary); m != nil {
		return m[1]
	}
	return ""
}

// siteOf is the scheme, host and port of a web address, the one spelling a page and a ZAP site are compared by.
func siteOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return raw
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// serviceIndex maps "ip:port" to the service id of every service of the target, and says which ones this run saw open.
func serviceIndex(ctx context.Context, q querier, target, runID string) (map[string]string, map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, ip, port, last_run_id = ? AND state = 'open' FROM exp_service WHERE target_id = ? AND proto = 'tcp'`, runID, target)
	if err != nil {
		return nil, nil, fmt.Errorf("services: %w", err)
	}
	defer func() { _ = rows.Close() }()
	ids, seen := map[string]string{}, map[string]bool{}
	for rows.Next() {
		var id, ip string
		var port int
		var now bool
		if err := rows.Scan(&id, &ip, &port, &now); err != nil {
			return nil, nil, fmt.Errorf("services: %w", err)
		}
		ids[portKey(ip, port)] = id
		seen[id] = now
	}
	return ids, seen, rows.Err()
}

// rowCounts sets the numbers of what the rows say is exposed now.
func rowCounts(ctx context.Context, q querier, target string, c *ScanCounts) error {
	err := q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM exp_host WHERE target_id = ?1),
		(SELECT count(*) FROM exp_service WHERE target_id = ?1 AND state = 'open'),
		(SELECT count(*) FROM exp_issue WHERE target_id = ?1 AND state = 'open')`, target).Scan(&c.Hosts, &c.Services, &c.Issues)
	if err != nil {
		return fmt.Errorf("counting rows: %w", err)
	}
	return nil
}

// updateSummary reads, changes and writes back the summary of a scan.
func updateSummary(ctx context.Context, tx *sql.Tx, runID string, change func(*scanSummary)) error {
	var doc string
	if err := tx.QueryRowContext(ctx, `SELECT summary FROM exp_scan WHERE run_id = ?`, runID).Scan(&doc); err != nil {
		return fmt.Errorf("the summary of %s: %w", runID, err)
	}
	var sum scanSummary
	if err := json.Unmarshal([]byte(doc), &sum); err != nil {
		return fmt.Errorf("the summary of %s: %w", runID, err)
	}
	change(&sum)
	sum.Checks, sum.NotChecked = sanitizeChecks(sum.Checks), sanitizeNotChecked(sum.NotChecked)
	b, err := json.Marshal(sum)
	if err != nil {
		return fmt.Errorf("the summary of %s: %w", runID, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE exp_scan SET summary = ? WHERE run_id = ?`, string(b), runID); err != nil {
		return fmt.Errorf("the summary of %s: %w", runID, err)
	}
	return nil
}

// ---- small helpers ----

// ipOf is the target itself when it is an IP, "" for a domain.
func ipOf(t Target) string {
	if t.Kind == KindIP {
		return t.Value
	}
	return ""
}

func firstOf(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}
