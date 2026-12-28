package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/productid"
)

// The operating system a network device states about itself (a switch's or firewall's SNMP system description, its own LLDP, CDP or
// MNDP announcement on its vendor's card) is a software line of the device like any other (core/productid ReadStatement): it has an
// id, a history, findings and a fix, and no reader needs a made-up software row for it. Its reading has the instance "os" and the
// source of the statement (snmp, ask for the device's answer to the box's question, or passive for an announcement). Vedette's own
// SNMP read of the device's address always counts; then the device's answer to the box's firmware read (readAsked: its
// own firmware only, the lowest within askSpan); an announcement only when neither reads one, as announcedOS reads it (the card a sighting confirmed at the device's address,
// ip_mac, INV-64, is that OS vendor's; the lowest version announced within a day of the newest). When the device's own agent reports
// another OS, the agent's reading wins and the statement is no line. While a person's OS stands (INV-41), it replaces the statement:
// the line is the person's product and version (a reading of source manual, instance "os": the line's entry), or no line when the
// person's OS is not a network OS.

// syncStatedOS makes the "os" readings of a device follow its observations, in the transaction that recorded them. changed says a
// line moved. Every OS the device announces that counts (announcedOS) is a reading of its own, so a forged frame of another OS adds a
// line and never replaces the real one; two on one line (two Junos trains of one release) are two instances of it (statedInstance).
func (s *Service) syncStatedOS(ctx context.Context, tx *sql.Tx, assetID, now string) (bool, error) {
	var mac sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT ip_mac FROM inv_asset WHERE id = ?`, assetID).Scan(&mac); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("inventory: read device: %w", err)
	}
	snmp, snmpAt, err := osFromAt(ctx, tx, assetID, "snmp")
	if err != nil {
		return false, err
	}
	announced, err := readAnnounced(ctx, tx, assetID, mac.String) // the announcements and the stored floors only, never a line
	if err != nil {
		return false, err
	}
	asked, err := readAsked(ctx, tx, assetID) // the device's answers to the box's question (INV-71)
	if err != nil {
		return false, err
	}
	if err := keepFloors(ctx, tx, assetID, announced); err != nil { // whatever wins the line below (a person, SNMP, an agent)
		return false, err
	}
	agent, err := osFrom(ctx, tx, assetID, "agent")
	if err != nil {
		return false, err
	}
	person, setAt, setBy, corrected, err := manualOS(ctx, tx, assetID)
	if err != nil {
		return false, err
	}
	maker, model, err := makerModel(ctx, tx, assetID)
	if err != nil {
		return false, err
	}
	var wants []*listed
	switch {
	case corrected: // a person's OS (INV-41) is what the device runs in place of every statement it corrects
		if st, ok := productid.ReadStatementFor(maker, "", person); ok { // with no model: never the maker's own firmware
			w := statedReading(st.Product, st.Version, sourceManual, setAt)
			w.reading.SetBy, w.reading.Confidence = setBy, 1
			wants = append(wants, w)
		}
	default:
		if st, ok := productid.ReadStatementFor(maker, model, snmp); ok {
			w := statedReading(st.Product, st.Version, "snmp", snmpAt)
			w.derived = st.Derived()
			wants = append(wants, w)
		} else if len(asked) > 0 { // the device's answer to the box's question: below its SNMP answer, above an announcement (INV-71)
			for _, a := range asked {
				w := statedReading(a.st.Product, a.st.Version, "ask", a.seenAt)
				w.derived = a.st.Derived()
				wants = append(wants, w)
			}
		} else {
			for _, a := range announced.entries { // readAnnounced read the card and the guard
				if st, ok := productid.ReadStatementFor(maker, model, a.OS); ok {
					w := statedReading(st.Product, st.Version, "passive", a.At)
					w.derived = st.Derived()
					wants = append(wants, w)
				}
			}
		}
	}
	if agent != "" && !corrected {
		st, ok := productid.ReadStatement(agent)
		wants = slices.DeleteFunc(wants, func(w *listed) bool { // the device's own agent reads another OS
			return !ok || st.Product.Key != w.id.productKey && !strings.EqualFold(st.Product.Product, w.id.product)
		})
	}
	if wants, err = withoutRepeated(ctx, tx, assetID, wants); err != nil {
		return false, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT r.software_id, r.source, r.instance, ifnull(r.version, '') FROM inv_software_reading r JOIN inv_software w ON w.id = r.software_id
		WHERE w.asset_id = ? AND (r.instance = ?2 OR r.instance LIKE ?2 || ' %') AND r.source IN ('snmp', 'ask', 'passive', 'manual')`, assetID, instanceOS)
	if err != nil {
		return false, fmt.Errorf("inventory: read the stated OS: %w", err)
	}
	type held struct{ line, source, instance, version string }
	var have []held
	for rows.Next() {
		var h held
		if err := rows.Scan(&h.line, &h.source, &h.instance, &h.version); err != nil {
			_ = rows.Close()
			return false, fmt.Errorf("inventory: read the stated OS: %w", err)
		}
		have = append(have, h)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return false, fmt.Errorf("inventory: read the stated OS: %w", err)
	}
	touched := map[string]bool{}
	kept := map[[3]string]bool{}  // line, source, instance of every wanted reading
	names := map[string]*listed{} // line → a wanted reading of it (its names for settleLine)
	for _, want := range wants {
		id, err := s.lineOf(ctx, tx, assetID, want.id, want.reading, nil)
		if err != nil {
			return false, err
		}
		if kept[[3]string{id, want.reading.Source, want.reading.Instance}] { // another OS on the same line: an instance of its own
			want.reading.Instance = instanceOS + " " + want.reading.Version
		}
		kept[[3]string{id, want.reading.Source, want.reading.Instance}] = true
		names[id] = want
		same := slices.ContainsFunc(have, func(h held) bool {
			return h.line == id && h.source == want.reading.Source && h.instance == want.reading.Instance && h.version == want.reading.Version
		})
		if err := putReading(ctx, tx, id, want.reading, want.ev); err != nil { // the same statement again only moves its time
			return false, err
		}
		if !same {
			touched[id] = true
		}
	}
	for _, h := range have {
		if kept[[3]string{h.line, h.source, h.instance}] {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_software_reading WHERE software_id = ? AND source = ? AND instance = ?`, h.line, h.source, h.instance); err != nil {
			return false, fmt.Errorf("inventory: remove the stated OS: %w", err)
		}
		touched[h.line] = true
	}
	changed := false
	for _, id := range slices.Sorted(maps.Keys(touched)) {
		var n map[[2]string][2]string
		if w := names[id]; w != nil {
			n = map[[2]string][2]string{{w.reading.Source, w.reading.Instance}: {w.id.vendor, w.id.product}}
		}
		st, err := s.settleLine(ctx, tx, id, now, n)
		if err != nil {
			return false, err
		}
		changed = changed || st.changed
	}
	return changed || len(touched) > 0, nil
}

// statedInstance says whether a reading's instance is the OS a device states: "os", or "os <version>" for a second OS on one line.
func statedInstance(instance string) bool {
	return instance == instanceOS || strings.HasPrefix(instance, instanceOS+" ")
}

// statedReading is the reading of a stated OS: the catalogue's product, the version the statement gives, its NVD name.
func statedReading(p productid.Product, version, source, seenAt string) *listed {
	cpe := ""
	for _, c := range p.CPEs {
		if c.Part == "o" && !c.Prefix {
			cpe = "cpe:2.3:" + c.Base() + ":*:*:*:*:*:*:*:*"
			break
		}
	}
	it := SoftwareItem{Display: p.Display, Vendor: p.Vendor, Product: p.Product, Version: version, CPE: cpe, KevKeys: p.KEV, Confidence: 0.9}
	id, v := identify(it, source)
	if p.Key != "" {
		id.productKey, id.line = p.Key, p.Line(v)
	}
	return &listed{id: id, reading: Reading{Source: source, Instance: instanceOS, Display: clip(p.Display, maxSwField), Version: v, CPE: cpe, Confidence: 0.9, FirstSeen: seenAt, SeenAt: seenAt}}
}

// withoutRepeated is wants without the device's own firmware (productid ReadOwnFirmware) that another line of the device already holds:
// a line of an operating system or firmware (a CPE of part o) of the same maker (productid SameMaker of the CPE's vendor and the
// firmware's brand) whose own source is another, with the same version (an nmap CPE read from the device's page, an agent, a person).
// One firmware is one line, so a CVE it names is one finding, never two under two line keys; another maker's OS of the same version
// (nmap's "Linux 2.6" on a phone stating firmware 2.6) is another product.
func withoutRepeated(ctx context.Context, tx *sql.Tx, assetID string, wants []*listed) ([]*listed, error) {
	if !slices.ContainsFunc(wants, func(w *listed) bool { return w.derived }) {
		return wants, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT ifnull(version, ''), ifnull(cpe, '') FROM inv_software WHERE asset_id = ? AND state = 'present'
		AND source NOT IN ('passive', 'snmp') AND (ifnull(cpe, '') LIKE 'cpe:2.3:o:%' OR ifnull(cpe, '') LIKE 'cpe:/o:%')`, assetID)
	if err != nil {
		return nil, fmt.Errorf("inventory: read the device's firmware lines: %w", err)
	}
	type held struct{ version, vendor string }
	var hs []held
	for rows.Next() {
		var v, cpe string
		if err := rows.Scan(&v, &cpe); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read the device's firmware lines: %w", err)
		}
		hs = append(hs, held{strings.ToLower(strings.TrimSpace(v)), cpeVendorOf(cpe)})
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read the device's firmware lines: %w", err)
	}
	return slices.DeleteFunc(wants, func(w *listed) bool {
		ver := strings.ToLower(strings.TrimSpace(w.reading.Version))
		return w.derived && slices.ContainsFunc(hs, func(h held) bool { return h.version == ver && productid.SameMaker(w.id.vendor, h.vendor) })
	}), nil
}

// cpeVendorOf is the vendor of a CPE in either form ("cpe:2.3:o:hp:..." and "cpe:/o:hp:..." are "hp"), "" when it has none.
func cpeVendorOf(cpe string) string {
	rest, ok := strings.CutPrefix(cpe, "cpe:2.3:")
	if !ok {
		if rest, ok = strings.CutPrefix(cpe, "cpe:/"); !ok {
			return ""
		}
	}
	parts := strings.SplitN(rest, ":", 3)
	if len(parts) < 2 {
		return ""
	}
	return strings.ReplaceAll(parts[1], `\`, "")
}
