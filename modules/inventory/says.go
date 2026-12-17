package inventory

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/recog"
	"github.com/knt048/vedette/core/store"
)

// Says: the short texts devices say about themselves (SNMP description, LLDP and CDP description, mDNS record, DHCP vendor class),
// kept in inv_says and read against the Recog fingerprints (recog.go) to offer a person a suggestion. Nothing here is an
// observation: no field of a device, no finding, no scan decision reads these tables (TestRecogIsReadByNoMatchingCode).

var _ observe.SaysSink = (*Service)(nil)

// SaysTTL is how long a text not heard again is kept, and how old a suggestion can be.
const SaysTTL = 30 * 24 * time.Hour

// saysCap is how many rows one device keeps of a kind (the newest by last_seen). An mDNS record is one row per TXT key.
func saysCap(k observe.SaysKind) int {
	switch k {
	case observe.SaysMDNS:
		return 8
	case observe.SaysRTSPServer:
		return 1
	}
	return 2
}

// SaysStats counts what the intake dropped, since start (a sensor counts its own rejections, sensor-protocol).
type SaysStats struct {
	TooLong   int64 // a text at or over the cap: possibly cut, neither kept nor read
	Dropped   int64 // an unknown device or card, a kind its role may not send, a malformed or stale row
	Recovered int64 // reads of the fingerprints that panicked
}

type saysCounters struct{ tooLong, dropped atomic.Int64 }

// SaysStats returns the counters.
func (s *Service) SaysStats() SaysStats {
	st := SaysStats{TooLong: s.says.tooLong.Load(), Dropped: s.says.dropped.Load()}
	if set := s.recogSet(); set != nil {
		st.Recovered = set.Recovered()
	}
	return st
}

var (
	// serialWords opens a serial number: "SN", "S/N", "Serial", "Serial No.", "Serial Number", "SerialNum".
	serialWords = `(?:s/?n|serial(?: ?(?:no\.?|num(?:ber)?))?)`
	// serialSepRE: a serial marked by a separator ("SN: ABC123", "S/N#ABC", "SerialNum: 1").
	serialSepRE = regexp.MustCompile(`(?i)\b` + serialWords + `\s*[:#=]\s*[^\s;,]+`)
	// serialBareRE: a serial after the word alone ("S/N ABC123456", "Serial 01010101010"); only a token of 5 or more with a digit is one,
	// so "serial console" and "SN 5000 series" stay (serialToken).
	serialBareRE = regexp.MustCompile(`(?i)\b` + serialWords + `\s+([A-Za-z0-9][A-Za-z0-9-]{4,})`)
	pairRE       = regexp.MustCompile(`(?i)\b(?:ser|serial|sn|loc|location|uuid|mac|name|host(?:name)?)=[^;]*;?`)
	spacesRE     = regexp.MustCompile(`\s{2,}`)
	// unameRE is the shape of uname's output that net-snmp answers with ("FreeBSD gw.example.com 14.0 ..."): the second word is the
	// host name. It runs whether or not a fingerprint matched; a word that begins like a release ("5.4.0") is not a host name.
	unameRE   = regexp.MustCompile(`^(?i:(Linux|FreeBSD|OpenBSD|NetBSD|DragonFly|Darwin|SunOS|AIX|HP-UX|IRIX64?|pfSense|OPNsense|Windows)) ([^\s]+) `)
	digitsRE  = regexp.MustCompile(`[0-9]`)
	releaseRE = regexp.MustCompile(`^[0-9]+\.[0-9]`)
	// dottedQuadRE: a host name that is an address is a host name ("Linux 10.20.30.40 5.4.0 ..."), not a release
	dottedQuadRE = regexp.MustCompile(`^[0-9]{1,3}(?:\.[0-9]{1,3}){3}$`)
)

// redactSays drops serial numbers, locations, ids and the host name of a uname-style description from a text before it is kept: the
// stored text keeps what names the product, never what names the machine or its place.
func redactSays(text string) string {
	t := pairRE.ReplaceAllString(text, "")
	t = serialSepRE.ReplaceAllString(t, "")
	t = serialBareRE.ReplaceAllStringFunc(t, func(m string) string {
		if digitsRE.MatchString(serialBareRE.FindStringSubmatch(m)[1]) {
			return ""
		}
		return m
	})
	if m := unameRE.FindStringSubmatchIndex(t); m != nil {
		if host := t[m[4]:m[5]]; host != "-" && (!releaseRE.MatchString(host) || dottedQuadRE.MatchString(host)) {
			t = t[:m[4]] + "-" + t[m[5]:]
		}
	}
	t = spacesRE.ReplaceAllString(t, " ")
	return strings.TrimSpace(strings.Trim(strings.TrimSpace(t), ";,"))
}

func saysHash(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

// saysItem is one row ready to be written: validated, redacted and (for a text that is read and not kept) already derived.
type saysItem struct {
	observe.Says
	text    string // what is kept (redacted); for dhcp60 the raw text, which is never written
	heardAt string
	derived *derived // dhcp60 only
}

// RecordSays implements observe.SaysSink: it keeps the texts devices said and reads them. It never fails for a row it cannot keep
// (a kind its role may not send, a text at the cap, an unknown device or card, a stale row): that row is dropped and counted.
func (s *Service) RecordSays(ctx context.Context, says []observe.Says) error {
	if len(says) == 0 {
		return nil
	}
	if on, err := s.recogEnabled(ctx, s.db.Reader()); err != nil || !on {
		return err // switched off: nothing is kept or read (the texts of before stay until they expire and are not shown)
	}
	now := s.clock().UTC()
	var items []saysItem
	for _, x := range says {
		if !observe.SaysAllowed(x.Kind, x.Role) || (x.Device == "" && x.MAC == "") {
			s.says.dropped.Add(1)
			continue
		}
		if x.Cut || (x.Text != "" && len(x.Text) >= observe.MaxSaysText) {
			s.says.tooLong.Add(1)
			continue
		}
		if !observe.ValidSaysText(x.Text) {
			s.says.dropped.Add(1)
			continue
		}
		heard := x.HeardAt.UTC()
		if heard.IsZero() || heard.After(now.Add(time.Minute)) {
			heard = now
		}
		if now.Sub(heard) > SaysTTL {
			s.says.dropped.Add(1)
			continue
		}
		it := saysItem{Says: x, heardAt: store.FormatTS(heard)}
		if x.MAC != "" {
			m, ok := normMAC(x.MAC)
			if !ok {
				s.says.dropped.Add(1)
				continue
			}
			it.MAC = m
		}
		if observe.SaysDerivedOnly(x.Kind) {
			it.text = x.Text // read, never kept: a vendor class can carry a serial that the fingerprint needs to match, a sign-in prompt is text a person typed
			it.derived = s.deriveOne(x.Kind, x.Text)
		} else {
			// what the fingerprint says names the machine goes first (a uname-style description holds the host name), then what
			// any text can hold (serial numbers, locations); the copy that is kept, and read, is this one
			t := x.Text
			if f, ok := saysFile(x.Kind); ok {
				t = s.recogSet().Redact(f, t)
			}
			if x.Kind == observe.SaysHTTPServer || x.Kind == observe.SaysRTSPServer {
				it.text = redactBanner(t) // a Server line has its own redaction: the labels a fingerprint reads stay
			} else {
				it.text = redactSays(t)
			}
			if it.text == "" || !observe.ValidSaysText(it.text) {
				s.says.dropped.Add(1)
				continue
			}
		}
		items = append(items, it)
	}
	if len(items) == 0 {
		return nil
	}
	d := s.newDeriver()         // the fingerprints read the batch's texts here, before the single writer is taken
	oids := map[string]string{} // the object id of each SNMP device of the batch: its description is read with it
	for _, it := range items {
		if it.Kind == observe.SaysSysObjID {
			oids[it.Device] = it.text
		}
	}
	for _, it := range items {
		if it.Kind == observe.SaysSysDescr {
			d.warmSNMP(oids[it.Device], it.text)
		} else {
			d.warm(it.Kind, it.text)
		}
	}
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		touched := map[string]map[observe.SaysKind]bool{}
		for _, it := range items {
			id, err := s.saysDevice(ctx, tx, it.Says)
			if err != nil {
				return err
			}
			if id == "" {
				s.says.dropped.Add(1)
				continue
			}
			if observe.SaysDerivedOnly(it.Kind) {
				if err := s.putDerivedOnly(ctx, tx, id, it); err != nil {
					return err
				}
				continue
			}
			if err := keepSays(ctx, tx, id, it); err != nil {
				return err
			}
			if touched[id] == nil {
				touched[id] = map[observe.SaysKind]bool{}
			}
			touched[id][it.Kind] = true
		}
		for id, kinds := range touched {
			if err := s.rederive(ctx, tx, d, id, kinds); err != nil {
				return err
			}
		}
		return nil
	})
}

// saysDevice finds the device a row belongs to: an SNMP text names it (the answer came from its read address), a passive text
// names the card that sent it. "" when the device is gone, is the box, or the card is no device's: the row is dropped, no device
// is made from a text.
func (s *Service) saysDevice(ctx context.Context, tx *sql.Tx, x observe.Says) (string, error) {
	var id string
	var err error
	switch x.Role {
	case observe.SaysFromSNMP, observe.SaysFromScan:
		err = tx.QueryRowContext(ctx, `SELECT id FROM inv_asset WHERE id = ? AND is_box = 0`, x.Device).Scan(&id)
	default:
		err = tx.QueryRowContext(ctx, `SELECT id FROM inv_asset WHERE is_box = 0 AND (mac = ?1 OR id IN (SELECT asset_id FROM inv_asset_address WHERE mac = ?1)) ORDER BY last_seen DESC LIMIT 1`, x.MAC).Scan(&id)
	}
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inventory: find the device of a text: %w", err)
	}
	return id, nil
}

// keepSays stores a text (a text heard again moves its last_seen forward) and trims the device's rows of the kind to the cap.
func keepSays(ctx context.Context, tx *sql.Tx, id string, it saysItem) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO inv_says (asset_id, kind, text_hash, role, mac, text, first_seen, last_seen) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
		ON CONFLICT (asset_id, kind, text_hash) DO UPDATE SET last_seen = max(last_seen, excluded.last_seen), mac = CASE WHEN excluded.mac <> '' THEN excluded.mac ELSE mac END`,
		id, string(it.Kind), saysHash(it.text), string(it.Role), it.MAC, it.text, it.heardAt); err != nil {
		return fmt.Errorf("inventory: keep a text: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM inv_says WHERE asset_id = ?1 AND kind = ?2 AND text_hash NOT IN
		(SELECT text_hash FROM inv_says WHERE asset_id = ?1 AND kind = ?2 ORDER BY last_seen DESC, text_hash LIMIT ?3)`, id, string(it.Kind), saysCap(it.Kind)); err != nil {
		return fmt.Errorf("inventory: trim the texts of a device: %w", err)
	}
	return nil
}

// PruneSays deletes the texts and readings not heard for SaysTTL, with one audit row when it deleted any. It is the job "says-prune"
// (housekeeping: a retention the product states, so it runs while the module is off too).
func (s *Service) PruneSays(ctx context.Context) error {
	cut := store.FormatTS(s.clock().UTC().Add(-SaysTTL))
	return s.db.Write(ctx, func(tx *sql.Tx) error {
		// a device whose older text expires may keep a newer one of another kind: what was read together with the expired text is read
		// again from what is left, so no reading outlives the text it was made from
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT asset_id FROM inv_says WHERE last_seen < ?`, cut)
		if err != nil {
			return fmt.Errorf("inventory: find expiring texts: %w", err)
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		var n int64
		for _, q := range []string{`DELETE FROM inv_says WHERE last_seen < ?`, `DELETE FROM inv_recog WHERE text_at < ?`} {
			r, err := tx.ExecContext(ctx, q, cut)
			if err != nil {
				return fmt.Errorf("inventory: prune texts: %w", err)
			}
			c, _ := r.RowsAffected()
			n += c
		}
		d := s.newDeriver()
		for _, id := range ids {
			if err := s.rederive(ctx, tx, d, id, allSaysKinds()); err != nil {
				return err
			}
		}
		if n == 0 {
			return nil
		}
		return s.auditTx(ctx, tx, systemActor, "inventory.says_pruned", "-", fmt.Sprintf("%d rows older than 30 days", n))
	})
}

// joinSays gives device into the texts, readings and dismissals of device from, which joins it, then reads the texts of into again
// (the newest text of each kind is the one it shows). Rows into already has stay.
func (s *Service) joinSays(ctx context.Context, tx *sql.Tx, from, into string) error {
	for _, q := range []string{
		`UPDATE OR IGNORE inv_says SET asset_id = ?1 WHERE asset_id = ?2`,
		`UPDATE OR IGNORE inv_recog SET asset_id = ?1 WHERE asset_id = ?2 AND kind IN ('dhcp60', 'httprealm')`, // read and not kept: nothing to read again
		`UPDATE OR IGNORE inv_recog_dismissed SET asset_id = ?1 WHERE asset_id = ?2`,
	} {
		if _, err := tx.ExecContext(ctx, q, into, from); err != nil {
			return fmt.Errorf("inventory: move texts to the kept device: %w", err)
		}
	}
	for _, k := range observe.SaysKinds() {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_says WHERE asset_id = ?1 AND kind = ?2 AND text_hash NOT IN
			(SELECT text_hash FROM inv_says WHERE asset_id = ?1 AND kind = ?2 ORDER BY last_seen DESC, text_hash LIMIT ?3)`, into, string(k), saysCap(k)); err != nil {
			return fmt.Errorf("inventory: trim the texts of a device: %w", err)
		}
	}
	return s.rederive(ctx, tx, s.newDeriver(), into, allSaysKinds())
}

// splitSays gives the device a split made (to) the texts that came from the card that split off (mac), and reads both devices'
// texts again: the suggestion of each is the one its own cards' texts give.
func (s *Service) splitSays(ctx context.Context, tx *sql.Tx, from, to, mac string) error {
	if mac != "" {
		for _, q := range []string{
			`UPDATE OR IGNORE inv_says SET asset_id = ?1 WHERE asset_id = ?2 AND mac = ?3`,
			`UPDATE OR IGNORE inv_recog SET asset_id = ?1 WHERE asset_id = ?2 AND mac = ?3 AND kind IN ('dhcp60', 'httprealm')`,
		} {
			if _, err := tx.ExecContext(ctx, q, to, from, mac); err != nil {
				return fmt.Errorf("inventory: give a card's texts to the split device: %w", err)
			}
		}
	}
	d := s.newDeriver()
	if err := s.rederive(ctx, tx, d, from, allSaysKinds()); err != nil {
		return err
	}
	return s.rederive(ctx, tx, d, to, allSaysKinds())
}

func allSaysKinds() map[observe.SaysKind]bool {
	m := map[observe.SaysKind]bool{}
	for _, k := range observe.SaysKinds() {
		m[k] = true
	}
	return m
}

// saysFile is the Recog file whose fingerprints know where a kind of text names the machine.
func saysFile(k observe.SaysKind) (recog.File, bool) {
	switch k {
	case observe.SaysSysDescr, observe.SaysLLDP, observe.SaysCDP:
		return recog.SNMPSysDescr, true
	case observe.SaysMDNS:
		return recog.MDNSDeviceInfo, true
	case observe.SaysHTTPServer:
		return recog.HTTPServers, true
	case observe.SaysRTSPServer:
		return recog.RTSPServers, true
	}
	return "", false
}

var (
	ipv4RE      = regexp.MustCompile(`[0-9]{1,3}(?:\.[0-9]{1,3}){3}`)
	ipv6RE      = regexp.MustCompile(`(?i)\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b`)
	bannerMACRE = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b|\b[0-9a-f]{2}(?:-[0-9a-f]{2}){5}\b|\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b`)
	// hostRE: a name of two or more dot-separated labels that ends in a word of letters only (a version never does: "1.1.1f", "2.4.41"),
	// or a name under a private suffix.
	hostRE  = regexp.MustCompile(`(?i)\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.(?:[a-z]{2,24}|local|lan|home|internal|localdomain|corp|intranet)\b`)
	braceRE = regexp.MustCompile(`\{[^}]*\}`)
)

// redactBanner takes out of a Server line what names the machine or its network, never what names the product: addresses (IPv4, IPv6,
// MAC), host names and the brace group some print servers fill with an id. A dotted number after a slash, a "v" or a letter is a
// version and stays ("Boa/0.94.14", "Jetty(9.4.12.v2018)").
func redactBanner(t string) string {
	t = pairRE.ReplaceAllString(t, "") // ser=, loc=, uuid=, name=, host=: the pairs a text can carry
	t = braceRE.ReplaceAllString(t, "-")
	t = serialSepRE.ReplaceAllStringFunc(t, func(m string) string { // "Serial Number: AB12" -> "Serial Number: -": the label stays, the value goes
		i := strings.IndexAny(m, ":#=")
		return m[:i+1] + " -"
	})
	t = bannerMACRE.ReplaceAllString(t, "-")
	t = ipv6RE.ReplaceAllString(t, "-")
	t = maskIPv4(t)
	t = serialBareRE.ReplaceAllStringFunc(t, func(m string) string { // "S/N ABC123456789" -> "S/N -" (only a token with a digit is a serial: "serial console" stays)
		if v := serialBareRE.FindStringSubmatch(m)[1]; digitsRE.MatchString(v) {
			return m[:len(m)-len(v)] + "-"
		}
		return m
	})
	t = hostRE.ReplaceAllStringFunc(t, func(m string) string {
		if looksLikeProduct(m) {
			return m
		}
		return "-"
	})
	return strings.TrimSpace(spacesRE.ReplaceAllString(t, " "))
}

// looksLikeProduct keeps a dotted word that is a product's name or a file name, not a host: a name with an upper-case first letter
// word and no digits ("Node.js", "Mono.Net") and the known product suffixes.
func looksLikeProduct(m string) bool {
	switch strings.ToLower(m[strings.LastIndex(m, ".")+1:]) {
	case "js", "net", "io", "py", "rb", "so", "dll", "exe", "cgi", "php", "asp", "aspx", "jsp", "html", "htm", "xml", "txt", "conf", "cfg":
		return true
	}
	return false
}

// maskIPv4 replaces the IPv4 addresses of a Server line by "-". The rule, since a version looks like an address: a dotted quad
// (each part up to 255, not part of a longer dotted number) is masked when it stands alone (the start or an end of a word: space,
// bracket, comma, semicolon, "=", "@", ":", "[", and a full stop or slash after it), when it follows "//" or "@" (a URL's host), and
// when it follows "/", "-" or "_" and is a private, loopback, link-local or shared-address range (a version is rarely 10.x.y.z or
// 192.168.x.y); it is kept after "v", "V", a letter, or "/", "-", "_" when it is a public-looking number ("Acme-Cam/1.2.3.4",
// "Boa/0.94.14.21", "(v10.2.1.9)"). A maker whose version looks like a private address loses it from the kept text, which keeps the
// rest of the line.
func maskIPv4(t string) string {
	var b strings.Builder
	last := 0
	for _, loc := range ipv4RE.FindAllStringIndex(t, -1) {
		from, to := loc[0], loc[1]
		if from > 0 && (t[from-1] >= '0' && t[from-1] <= '9' || (t[from-1] == '.' && from > 1 && t[from-2] >= '0' && t[from-2] <= '9')) {
			continue // the tail of a longer dotted number
		}
		if to < len(t) && t[to] == '.' && to+1 < len(t) && t[to+1] >= '0' && t[to+1] <= '9' {
			continue // the head of a longer dotted number
		}
		ip, err := netip.ParseAddr(t[from:to])
		if err != nil { // a part over 255, or a leading zero
			continue
		}
		prev := byte(' ')
		if from > 0 {
			prev = t[from-1]
		}
		private := ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || (ip.As4()[0] == 100 && ip.As4()[1]&0xc0 == 64)
		mask := false
		switch {
		case from >= 2 && t[from-2:from] == "//", prev == '@':
			mask = true
		case prev == '/' || prev == '-' || prev == '_':
			mask = private
		case prev == 'v' || prev == 'V' || (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z'):
			mask = false
		default: // a space, a bracket, a comma, "=", ":" ...: the address stands alone
			mask = true
		}
		if mask {
			b.WriteString(t[last:from])
			b.WriteString("-")
			last = to
		}
	}
	b.WriteString(t[last:])
	return b.String()
}
