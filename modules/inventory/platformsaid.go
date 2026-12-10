package inventory

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/platformid"
)

// The system a person says one software line runs on (INV-60). Some exploited CVEs affect a product only on some systems (findings'
// platform questions); when nothing the box reads says which system a line runs on, a person answers: the system it is ("Alpine Linux
// 3.23") or that it is none of the systems the CVE affects ("Another system"). The answer is a correction of the line, never of the
// device: the device's OS stays what its sources and a person's OS correction say, so an answer about the OpenSSH a scan saw on a
// switch never renames the switch's Junos.
//
// The answer is given against the line's evidence (basis): its sources, the ports a network scan read it on and the systems the
// device's own OS names (a person's OS, its agent's, its SNMP answer, its own statement), by system, never by release or edition. While
// that holds, findings reads the answer (MatchSoftware.Platform). Once it moves (the same product seen on another port, which can be a
// container; another source; the device stating another system) the answer is set aside: it stays stored, findings no longer reads
// it and asks again, and the line's history says so once; it holds again if the evidence comes back. A transitional basis (a scan that
// read the product but not its port, a line with no reading left) sets nothing aside. A version change keeps it: the build's system
// does not move with the version.

// PlatformSaid is a person's answer about the system a software line runs on, as stored (inv_software.platform, JSON).
type PlatformSaid struct {
	// Is is the system the person says the line runs on, as they chose it ("Alpine Linux 3.23"); "" when they said none.
	Is string `json:"is,omitempty"`
	// Not are the systems (ids of findings' platform vocabulary: "alpine", "linux", "windows") the person says the line does not run
	// on: their answers "Another system", accumulated over questions. Empty when Is is set.
	Not []string `json:"not,omitempty"`
	By  string   `json:"by,omitempty"` // who answered
	At  string   `json:"at"`           // when (store time)
	// Basis is the evidence the answer was given against (lineBasis): it holds while the line's evidence is the same.
	Basis string `json:"basis"`
	// Aside is the evidence the answer was set aside at (its history row is written), "" while it holds.
	Aside string `json:"aside,omitempty"`
	// Day is the day of At in the organization's zone, for the sentences findings writes of the answer (MatchSoftware); not stored.
	Day string `json:"-"`
}

// PlatformEdit is what a person sends about a line's system (PATCH /inventory/devices/{id}/software/{sid} {platform}): the system it
// runs on, or the systems it does not run on (added to the ones they said before, unless Replace); both empty clears the answer.
// Replace sets exactly this answer: an Undo that puts back the answer the line held before (PlatformWas).
type PlatformEdit struct {
	Is      string
	Not     []string
	Replace bool
}

// PlatformWas is the answer a line held before an edit, as an edit puts it back (ids, not names): nil when it held none. An answer
// that was set aside is not one an edit can put back (it would hold on the evidence of now), so Restorable is false then.
type PlatformWas struct {
	Is         string   `json:"is,omitempty"`
	Not        []string `json:"not,omitempty"`
	Restorable bool     `json:"-"`
}

// The bounds of an answer: a system's name like an OS name, ids like findings' vocabulary.
const (
	maxPlatformIs  = 100
	maxPlatformNot = 16
)

var platformIDRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,19}$`)

const badPlatform = "Say the system the software runs on (up to 100 characters, no < or >), or the systems it does not run on."

// check validates an edit and returns it cleaned (ids sorted, once each).
func (e PlatformEdit) check() (PlatformEdit, error) {
	e.Is = strings.TrimSpace(e.Is)
	if e.Is != "" && (len(e.Is) > maxPlatformIs || !osText(e.Is)) || e.Is != "" && len(e.Not) > 0 || len(e.Not) > maxPlatformNot {
		return PlatformEdit{}, badRequest("bad_platform", badPlatform)
	}
	for _, id := range e.Not {
		if !platformIDRE.MatchString(id) {
			return PlatformEdit{}, badRequest("bad_platform", badPlatform)
		}
	}
	e.Not = slices.Compact(slices.Sorted(slices.Values(e.Not)))
	return e, nil
}

// text names an answer in the line's history and the audit trail: "Alpine Linux 3.23", "not alpine, windows".
func (p PlatformSaid) text() string {
	if p.Is != "" {
		return p.Is
	}
	if len(p.Not) > 0 {
		return "not " + strings.Join(p.Not, ", ")
	}
	return ""
}

// readPlatformSaid reads a line's stored answer; nil when there is none or it does not read (an unreadable answer is no answer).
func readPlatformSaid(raw string) *PlatformSaid {
	if raw == "" {
		return nil
	}
	var p PlatformSaid
	if err := json.Unmarshal([]byte(raw), &p); err != nil || p.Is == "" && len(p.Not) == 0 {
		return nil
	}
	return &p
}

// basisService is one open port of a device as a basis reads it (inv_service).
type basisService struct {
	port             int
	source, addr     string
	product, version string
	tcp              bool
}

// deviceServices reads the device's open ports that a network scan named a product on.
func deviceServices(ctx context.Context, q querier, assetID string) ([]basisService, error) {
	rows, err := q.QueryContext(ctx, `SELECT port, proto, source, addr_id, ifnull(product, ''), ifnull(version, '') FROM inv_service
		WHERE asset_id = ? AND source IN ('nmap', 'scan') AND ifnull(product, '') <> '' ORDER BY port, proto, source, addr_id`, assetID)
	if err != nil {
		return nil, fmt.Errorf("inventory: read open ports: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []basisService
	for rows.Next() {
		var b basisService
		var proto string
		if err := rows.Scan(&b.port, &proto, &b.source, &b.addr, &b.product, &b.version); err != nil {
			return nil, fmt.Errorf("inventory: read open ports: %w", err)
		}
		b.tcp = proto == "tcp"
		out = append(out, b)
	}
	return out, rows.Err()
}

// portInstanceRE reads the port of a reading a scan made on one port (observe.PortInstance: "port-22").
var portInstanceRE = regexp.MustCompile(`^port-(\d{1,5})$`)

// readingPorts are the TCP ports a network scan's reading was read on, lowest first: the port of its instance when the scan read one port
// (observe.PortInstance), else the open ports of the same source and address that name the reading's product with its version, or,
// when none does, its product alone (a scan writes the software before the ports: in between, the ports still name the last version).
// nil for any other reading, or when no port names it.
func readingPorts(r Reading, svcs []basisService) []int {
	if r.Source != "nmap" && r.Source != "scan" {
		return nil
	}
	if m := portInstanceRE.FindStringSubmatch(r.Instance); m != nil {
		p, _ := strconv.Atoi(m[1])
		return []int{p}
	}
	var exact, named []int
	for _, sv := range svcs {
		if !sv.tcp || sv.source != r.Source || sv.addr != r.Addr || !strings.EqualFold(strings.TrimSpace(sv.product), strings.TrimSpace(r.Display)) {
			continue
		}
		named = append(named, sv.port)
		if sv.version == "" || r.Version == "" || sv.version == r.Version {
			exact = append(exact, sv.port)
		}
	}
	out := exact
	if len(out) == 0 {
		out = named
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// deviceOS is what the device's own OS sources say of its system, by system (platformid.Key): a person's OS, its agent's report, its
// answer to Vedette's SNMP read. Never a passive source's: a DHCP fingerprint is a guess, and a guess that moves would set answers aside
// for nothing (findings reads a network device's LLDP statement itself, deviceStated).
type deviceOS struct{ manual, agent, snmp string }

// deviceOSOf reads the device's OS sources.
func deviceOSOf(ctx context.Context, q querier, assetID string) (deviceOS, error) {
	var d deviceOS
	var err error
	if d.manual, _, _, _, err = manualOS(ctx, q, assetID); err != nil {
		return d, err
	}
	if d.agent, err = osFrom(ctx, q, assetID, "agent"); err != nil {
		return d, err
	}
	d.snmp, err = osFrom(ctx, q, assetID, "snmp")
	return d, err
}

// key is the basis part of the device's OS: "os:" with each source's systems ("os:/alpine/"), so a new release or edition keeps it
// and another system moves it.
func (d deviceOS) key() string {
	return "os:" + platformid.Key(d.manual) + "/" + platformid.Key(d.agent) + "/" + platformid.Key(d.snmp)
}

// lineBasis is the evidence of a line an answer about its system is given against: each source that reads it (never a guess, never the
// person's own entry; "manual" for a line only a person's entry gives), with the ports a network scan read it on ("nmap:22,2222"), and
// the device's OS (deviceOS.key), sorted, joined by "; ". gone: the line has no reading left (a scan missed it): its evidence is not
// there to compare, and nothing is set aside.
func lineBasis(rs []Reading, svcs []basisService, dev deviceOS) (basis string, gone bool) {
	var parts []string
	entry := false
	for _, r := range rs {
		if r.entry() {
			entry = true
		}
		if r.entry() || r.guess() {
			continue
		}
		p := sourceClass(r.Source)
		switch m := portInstanceRE.FindStringSubmatch(r.Instance); {
		case m != nil && (r.Source == "nmap" || r.Source == "scan"):
			// a reading of one port (observe.PortInstance): its port is its own, never missing, so the part is compared exactly
			p += "/port-" + m[1]
			if r.Addr != "" {
				p += "@" + r.Addr
			}
		case r.Source == "nmap" || r.Source == "scan":
			ports := readingPorts(r, svcs)
			ps := make([]string, len(ports))
			for i, x := range ports {
				ps[i] = strconv.Itoa(x)
			}
			p += ":" + strings.Join(ps, ",")
			if r.Addr != "" {
				p += "@" + r.Addr
			}
		}
		if !slices.Contains(parts, p) {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		if !entry {
			return dev.key(), true
		}
		parts = append(parts, "manual")
	}
	slices.Sort(parts)
	return strings.Join(append(parts, dev.key()), "; "), false
}

// basisHolds says an answer given against basis stored holds on evidence cur: the same parts, except that a scan reading of a whole
// device (instance "") whose port no open port names now (a scan that read the product but not its port: transitional) takes the ports
// it had. A reading of one port (instance port-N) is compared exactly: its port is its own. Another source, another port, another
// address, one more reading or another system of the device's OS is another basis.
func basisHolds(stored, cur string) bool {
	if stored == cur {
		return true
	}
	split := func(b string) (map[string]bool, map[string][]string) {
		plain, scans := map[string]bool{}, map[string][]string{}
		for _, part := range strings.Split(b, "; ") {
			src, rest, ok := strings.Cut(part, ":")
			if !ok || src == "os" { // the device's OS, a reading of one port, a source that reads the whole machine
				plain[part] = true
				continue
			}
			ports, addr, _ := strings.Cut(rest, "@")
			scans[src+"@"+addr] = append(scans[src+"@"+addr], ports)
		}
		return plain, scans
	}
	sp, ss := split(stored)
	cp, cs := split(cur)
	if len(sp) != len(cp) || len(ss) != len(cs) {
		return false
	}
	for k := range sp {
		if !cp[k] {
			return false
		}
	}
	for k, was := range ss { // each reading now is one reading then: the same ports, or none named yet
		now := cs[k]
		if len(now) != len(was) {
			return false
		}
		left := slices.Clone(was)
		missing := 0
		for _, ports := range now {
			if i := slices.Index(left, ports); i >= 0 {
				left = slices.Delete(left, i, i+1)
			} else if ports == "" {
				missing++
			} else {
				return false
			}
		}
		if missing != len(left) {
			return false
		}
	}
	return true
}

// basisWords says a basis in the line's history: "nmap:22,2222; nmap/port-8022; os:/alpine/" → "nmap, ports 22,2222; nmap, port 8022;
// device OS alpine". At most 100 characters (the history's column).
func basisWords(b string) string {
	parts := strings.Split(b, "; ")
	out := parts[:0]
	for _, p := range parts {
		src, rest, ok := strings.Cut(p, ":")
		one, port, isPort := strings.Cut(p, "/port-")
		switch {
		case !ok && isPort:
			out = append(out, one+", port "+strings.SplitN(port, "@", 2)[0])
		case !ok:
			out = append(out, p)
		case src == "os":
			var said []string
			for _, k := range strings.Split(rest, "/") {
				if k != "" && !slices.Contains(said, k) {
					said = append(said, k)
				}
			}
			out = append(out, "device OS "+cmp.Or(strings.Join(said, ", "), "not known"))
		case rest == "" || strings.HasPrefix(rest, "@"):
			out = append(out, src+", no port")
		default:
			out = append(out, src+", ports "+strings.SplitN(rest, "@", 2)[0])
		}
	}
	return clip(strings.Join(out, "; "), 100)
}

// currentBasis is lineBasis of a line as the store holds it now.
func currentBasis(ctx context.Context, tx *sql.Tx, assetID, lineID string) (string, bool, error) {
	rs, err := readingsOf(ctx, tx, lineID)
	if err != nil {
		return "", false, err
	}
	svcs, err := deviceServices(ctx, tx, assetID)
	if err != nil {
		return "", false, err
	}
	dev, err := deviceOSOf(ctx, tx, assetID)
	if err != nil {
		return "", false, err
	}
	b, gone := lineBasis(rs, svcs, dev)
	return b, gone, nil
}

// setPlatformTx writes a person's answer about the system of line l (INV-60): the system it runs on replaces what they said before;
// systems it does not run on are added to the ones they said (a system they say it runs on is dropped). An empty edit clears it. changed
// is false when the stored answer already says it (nothing written). One history row and one audit row.
func (s *Service) setPlatformTx(ctx context.Context, tx *sql.Tx, actor string, l lineRow, e PlatformEdit) (changed bool, was PlatformWas, err error) {
	if l.state != statePresent {
		return false, was, badRequest("bad_edit", "This software is marked not installed: say what is installed before the system it runs on.")
	}
	var raw string
	if err := tx.QueryRowContext(ctx, `SELECT ifnull(platform, '') FROM inv_software WHERE id = ?`, l.id).Scan(&raw); err != nil {
		return false, was, fmt.Errorf("inventory: read the system of a software line: %w", err)
	}
	old := readPlatformSaid(raw)
	was.Restorable = old == nil || old.Aside == ""
	if old != nil {
		was.Is, was.Not = old.Is, slices.Clone(old.Not)
	}
	changed, err = s.writePlatformTx(ctx, tx, actor, l, e, old)
	return changed, was, err
}

// writePlatformTx is setPlatformTx once the stored answer (old) is read.
func (s *Service) writePlatformTx(ctx context.Context, tx *sql.Tx, actor string, l lineRow, e PlatformEdit, old *PlatformSaid) (changed bool, err error) {
	basis, _, err := currentBasis(ctx, tx, l.assetID, l.id)
	if err != nil {
		return false, err
	}
	var next *PlatformSaid
	switch {
	case e.Is != "":
		next = &PlatformSaid{Is: e.Is}
	case len(e.Not) > 0:
		not := slices.Clone(e.Not)
		// an answer set aside adds nothing; Replace puts back exactly the answer sent
		if !e.Replace && old != nil && old.Is == "" && basisHolds(old.Basis, basis) && old.Aside == "" {
			not = append(not, old.Not...)
		}
		next = &PlatformSaid{Not: slices.Compact(slices.Sorted(slices.Values(not)))}
		if len(next.Not) > maxPlatformNot {
			return false, badRequest("bad_platform", badPlatform)
		}
	}
	if old != nil && old.Aside == "" && basisHolds(old.Basis, basis) {
		basis = old.Basis // the evidence the answer was given against holds: a scan that has not named the port yet keeps it
	}
	if old != nil && next != nil && old.Basis == basis && old.Aside == "" && old.Is == next.Is && slices.Equal(old.Not, next.Not) || old == nil && next == nil {
		return false, nil
	}
	now := s.now()
	var stored any // NULL clears it
	kind, to := "platform_cleared", ""
	if next != nil {
		next.By, next.At, next.Basis = actor, now, basis
		b, err := json.Marshal(next)
		if err != nil {
			return false, fmt.Errorf("inventory: encode the system of a software line: %w", err)
		}
		stored, kind, to = string(b), "platform_set", next.text()
	}
	if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET platform = ? WHERE id = ?`, stored, l.id); err != nil {
		return false, fmt.Errorf("inventory: store the system of a software line: %w", err)
	}
	from := ""
	if old != nil {
		from = old.text()
	}
	if err := softwareEvent(ctx, tx, l.assetID, l.id, l.productKey, l.display, now, kind, clip(from, 100), clip(to, 100), "", actor); err != nil {
		return false, err
	}
	detail := cmp.Or(from, "none") + " → " + cmp.Or(to, "none") + " (" + basisWords(basis) + ")"
	return true, s.auditTx(ctx, tx, actor, "inventory.software_platform", deviceName(ctx, tx, l.assetID)+": "+l.display, detail)
}

// lapsePlatforms notes, for the device's lines (every line, or line alone when it is not ""), the answers about their system whose
// evidence moved since they were given (INV-60): an answer is set aside once (one history row naming the new evidence, platform_set_aside)
// and holds again when its evidence comes back (platform_holds); a transitional basis (basisHolds: a scan that missed the port; a line
// with no reading left) does neither. The answer itself stays
// stored: what a person said is never lost to a scan that missed a port. changed says one was set aside or holds again: the device's
// software changed for findings, which asks again or settles again.
func lapsePlatforms(ctx context.Context, tx *sql.Tx, assetID, now, line string) (changed bool, err error) {
	q, args := `SELECT id, product_key, display, platform FROM inv_software WHERE asset_id = ? AND platform IS NOT NULL`, []any{assetID}
	if line != "" { // settleLine runs it for every line of a write: by the primary key
		q, args = `SELECT id, product_key, display, platform FROM inv_software WHERE id = ? AND platform IS NOT NULL`, []any{line}
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return false, fmt.Errorf("inventory: read the systems of software lines: %w", err)
	}
	type said struct {
		id, key, display string
		p                *PlatformSaid
	}
	var all []said
	for rows.Next() {
		var x said
		var raw string
		if err := rows.Scan(&x.id, &x.key, &x.display, &raw); err != nil {
			_ = rows.Close()
			return false, fmt.Errorf("inventory: read the systems of software lines: %w", err)
		}
		if x.p = readPlatformSaid(raw); x.p != nil {
			all = append(all, x)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return false, fmt.Errorf("inventory: read the systems of software lines: %w", err)
	}
	if len(all) == 0 {
		return false, nil
	}
	svcs, err := deviceServices(ctx, tx, assetID)
	if err != nil {
		return false, err
	}
	dev, err := deviceOSOf(ctx, tx, assetID)
	if err != nil {
		return false, err
	}
	for _, x := range all {
		rs, err := readingsOf(ctx, tx, x.id)
		if err != nil {
			return false, err
		}
		cur, gone := lineBasis(rs, svcs, dev)
		holds := basisHolds(x.p.Basis, cur)
		kind, to := "", ""
		switch {
		case gone: // a scan missed the line: nothing to compare until it is read again
			continue
		case holds && x.p.Aside != "": // its evidence is back
			x.p.Aside, kind, to = "", "platform_holds", basisWords(cur)
		case holds, x.p.Aside != "" && basisHolds(x.p.Aside, cur): // (set aside already: a scan that missed the port says nothing new)
			continue
		default:
			x.p.Aside, kind, to = cur, "platform_set_aside", basisWords(cur)
		}
		b, err := json.Marshal(x.p)
		if err != nil {
			return false, fmt.Errorf("inventory: encode the system of a software line: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET platform = ? WHERE id = ?`, string(b), x.id); err != nil {
			return false, fmt.Errorf("inventory: note the system of a software line: %w", err)
		}
		if err := softwareEvent(ctx, tx, assetID, x.id, x.key, x.display, now, kind, clip(x.p.text(), 100), to, "", ""); err != nil {
			return false, err
		}
		changed = true
	}
	return changed, nil
}
