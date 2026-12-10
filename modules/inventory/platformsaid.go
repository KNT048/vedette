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
	"unicode"
)

// The system a person says one software line runs on (INV-60). Some exploited CVEs affect a product only on some systems (findings'
// platform questions); when nothing the box reads says which system a line runs on, a person answers: the system it is ("Alpine Linux
// 3.23") or that it is none of the systems the CVE affects ("Another system"). The answer is a correction of the line, never of the
// device: the device's OS stays what its sources and a person's OS correction say, so an answer about the OpenSSH a scan saw on a
// switch never renames the switch's Junos.
//
// The answer is given against the line's evidence (basis): its sources, the ports a network scan read it on and the systems its
// agent's OS names. While that holds, findings reads the answer (MatchSoftware.Platform); once it changes (the same product seen on
// another port, which can be a container; another source; the agent naming another system) the answer lapses: it is cleared and the
// line's history says so, and findings asks again. A version change keeps it: the build's system does not move with the version.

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
}

// PlatformEdit is what a person sends about a line's system (PATCH /inventory/devices/{id}/software/{sid} {platform}): the system it
// runs on, or the systems it does not run on (added to the ones they said before); both empty clears the answer.
type PlatformEdit struct {
	Is  string
	Not []string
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

// osWords is what an OS name says of the system, without its release: "Alpine Linux 3.23.8" → "alpine linux". A new release of the
// same system keeps the answer; another system does not.
func osWords(os string) string {
	var words []string
	for _, f := range strings.FieldsFunc(strings.ToLower(os), func(r rune) bool { return !unicode.IsLetter(r) }) {
		if len(f) > 1 && !slices.Contains(words, f) {
			words = append(words, f)
		}
	}
	return strings.Join(words, " ")
}

// lineBasis is the evidence of a line an answer about its system is given against: each source that reads it (never a guess, never the
// person's own entry), with the ports a network scan read it on and the system its agent's OS names ("agent:alpine linux",
// "nmap:22,2222"), sorted, joined by "; ". agentOS is the OS the device's own agent reports.
func lineBasis(rs []Reading, svcs []basisService, agentOS string) string {
	var parts []string
	for _, r := range rs {
		if r.entry() || r.guess() {
			continue
		}
		p := sourceClass(r.Source)
		switch {
		case p == "agent":
			p += ":" + osWords(agentOS)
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
		return "manual"
	}
	slices.Sort(parts)
	return strings.Join(parts, "; ")
}

// basisWords says a basis in the line's history: "nmap:22,2222" → "nmap, ports 22,2222". At most 100 characters (the history's column).
func basisWords(b string) string {
	parts := strings.Split(b, "; ")
	for i, p := range parts {
		src, rest, ok := strings.Cut(p, ":")
		switch {
		case !ok:
		case src == "agent":
			parts[i] = "agent, " + cmp.Or(rest, "no OS")
		case rest == "" || strings.HasPrefix(rest, "@"):
			parts[i] = src + ", no port"
		default:
			parts[i] = src + ", ports " + strings.SplitN(rest, "@", 2)[0]
		}
	}
	return clip(strings.Join(parts, "; "), 100)
}

// agentOSOf is the newest OS the device's own agent reports, "" when none.
func agentOSOf(ctx context.Context, q querier, assetID string) (string, error) {
	return osFrom(ctx, q, assetID, "agent")
}

// currentBasis is lineBasis of a line as the store holds it now.
func currentBasis(ctx context.Context, tx *sql.Tx, assetID, lineID string) (string, error) {
	rs, err := readingsOf(ctx, tx, lineID)
	if err != nil {
		return "", err
	}
	svcs, err := deviceServices(ctx, tx, assetID)
	if err != nil {
		return "", err
	}
	agent, err := agentOSOf(ctx, tx, assetID)
	if err != nil {
		return "", err
	}
	return lineBasis(rs, svcs, agent), nil
}

// setPlatformTx writes a person's answer about the system of line l (INV-60): the system it runs on replaces what they said before;
// systems it does not run on are added to the ones they said (a system they say it runs on is dropped). An empty edit clears it. changed
// is false when the stored answer already says it (nothing written). One history row and one audit row.
func (s *Service) setPlatformTx(ctx context.Context, tx *sql.Tx, actor string, l lineRow, e PlatformEdit) (changed bool, err error) {
	if l.state != statePresent {
		return false, badRequest("bad_edit", "This software is marked not installed: say what is installed before the system it runs on.")
	}
	var raw string
	if err := tx.QueryRowContext(ctx, `SELECT ifnull(platform, '') FROM inv_software WHERE id = ?`, l.id).Scan(&raw); err != nil {
		return false, fmt.Errorf("inventory: read the system of a software line: %w", err)
	}
	old := readPlatformSaid(raw)
	basis, err := currentBasis(ctx, tx, l.assetID, l.id)
	if err != nil {
		return false, err
	}
	var next *PlatformSaid
	switch {
	case e.Is != "":
		next = &PlatformSaid{Is: e.Is}
	case len(e.Not) > 0:
		not := slices.Clone(e.Not)
		if old != nil && old.Is == "" && old.Basis == basis { // a lapsed answer adds nothing
			not = append(not, old.Not...)
		}
		next = &PlatformSaid{Not: slices.Compact(slices.Sorted(slices.Values(not)))}
		if len(next.Not) > maxPlatformNot {
			return false, badRequest("bad_platform", badPlatform)
		}
	}
	if old != nil && next != nil && old.Basis == basis && old.Is == next.Is && slices.Equal(old.Not, next.Not) || old == nil && next == nil {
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

// lapsePlatforms clears the answers about the system of the device's lines (every line, or line alone when it is not "") whose evidence
// changed since they were given (INV-60), each with a history row naming the new evidence. lapsed says one was cleared: the device's
// software changed for findings, which asks again.
func lapsePlatforms(ctx context.Context, tx *sql.Tx, assetID, now, line string) (lapsed bool, err error) {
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
		x.p = readPlatformSaid(raw)
		all = append(all, x)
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
	agent, err := agentOSOf(ctx, tx, assetID)
	if err != nil {
		return false, err
	}
	for _, x := range all {
		rs, err := readingsOf(ctx, tx, x.id)
		if err != nil {
			return false, err
		}
		basis := lineBasis(rs, svcs, agent)
		if x.p != nil && x.p.Basis == basis {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE inv_software SET platform = NULL WHERE id = ?`, x.id); err != nil {
			return false, fmt.Errorf("inventory: lapse the system of a software line: %w", err)
		}
		from := ""
		if x.p != nil {
			from = x.p.text()
		}
		if err := softwareEvent(ctx, tx, assetID, x.id, x.key, x.display, now, "platform_lapsed", clip(from, 100), basisWords(basis), "", ""); err != nil {
			return false, err
		}
		lapsed = true
	}
	return lapsed, nil
}
