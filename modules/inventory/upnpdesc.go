package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/recog"
	"github.com/knt048/vedette/core/store"
)

// UPnP device descriptions (INV-65, sensor-active INV-47). sensor-active asks a device on the box's own network for the description
// its root device announced, when this file's policy allows it, and hands what the document said as a says row of kind upnpdesc:
// "manufacturer=<v>; modelName=<v>; modelNumber=<v>; version=<v>; deviceType=<type:n>". It is read here by readUPnPDesc (no Recog
// file reads this shape), into a suggestion a person confirms like any other: never a field of the device, never a finding.

// UPnPSettle is how long a device of unknown kind waits in the inventory before its description may be asked: the passive sources
// (DHCP, mDNS, LLDP, WS-Discovery) usually give the kind within minutes, and a kind that is fragile then stops the request.
const UPnPSettle = 30 * time.Minute

// UPnPDecision is the answer of UPnPPolicy: whether the box may ask the device for its UPnP description now, else why not, with the
// device's card and address of the same read.
type UPnPDecision struct {
	Allowed bool
	// Reason: "" when allowed; "settling" (kind unknown, under UPnPSettle in the inventory) and "suggestions_off" are waits (the request
	// may come later); every other is the scope's reason (box, ignored, no_ip, not_local, excluded, turned_off, by_hand,
	// address_doubt, agent_address) or "fragile", "never", "no_card".
	Reason string
	MAC    string
	IP     netip.Addr
}

// UPnPPolicy decides whether sensor-active may ask a device for its UPnP description: a device known by its card, with a local address
// that is not the box's or a decoy's, not ignored, not excluded, whose network scan no person turned off or set to never, not added by
// hand (unless a person turned its network scan on), whose address is not in doubt, and that is not fragile (a person's mark, or a
// kind of the fragile kinds). A device of unknown kind waits UPnPSettle in the inventory. Suggestions off refuse it (nothing would
// read the answer). The LAN ranges, the active-scanning switch and the scan window do not apply: the request follows the device's
// own announcement on the box's own network (sensor-active INV-3's discovery exception).
func (s *Service) UPnPPolicy(ctx context.Context, assetID string) (UPnPDecision, error) {
	f, st, err := s.scanFacts(ctx, assetID)
	if err != nil {
		return UPnPDecision{}, err
	}
	box, err := s.BoxIPs(ctx)
	if err != nil {
		return UPnPDecision{}, err
	}
	var mac sql.NullString
	var first string
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT mac, first_seen FROM inv_asset WHERE id = ?`, assetID).Scan(&mac, &first); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UPnPDecision{}, ErrNotFound
		}
		return UPnPDecision{}, fmt.Errorf("inventory: read device: %w", err)
	}
	on, err := s.recogEnabled(ctx, s.db.Reader())
	if err != nil {
		return UPnPDecision{}, err
	}
	d := decideUPnP(f, st, box, mac.String, first, on, store.FormatTS(s.clock().UTC().Add(-UPnPSettle)))
	return d, nil
}

// decideUPnP is UPnPPolicy's rule over the device row: settled is the first_seen a device of unknown kind must be at or before.
func decideUPnP(f scanFacts, st Settings, box []netip.Addr, mac, firstSeen string, suggestions bool, settled string) UPnPDecision {
	d := UPnPDecision{MAC: mac, IP: f.addr}
	sc := ScopeOf(f, st, box)
	switch sc.Reason {
	case ScopeInsideNetwork, ScopeIncluded, ScopeIncludedInside, ScopeOutside:
	default:
		d.Reason = sc.Reason // the box, ignored, no or a non-local address, excluded, turned off, by hand, in doubt
		return d
	}
	switch {
	case mac == "":
		d.Reason = "no_card"
	case f.fragile:
		d.Reason = "fragile"
	case f.regular == "never":
		d.Reason = "never"
	case f.kind == "unknown" && firstSeen > settled:
		d.Reason = "settling"
	case !suggestions:
		d.Reason = "suggestions_off"
	default:
		d.Allowed = true
	}
	return d
}

// DeviceOfCard is the device that has the card mac (its own card, or one of its cards), and the address the inventory bound to that
// card: the device's address for its own card, the card's address for another. "" when no device has the card; the box is none.
func (s *Service) DeviceOfCard(ctx context.Context, mac string) (string, netip.Addr, error) {
	m, ok := normMAC(mac)
	if !ok {
		return "", netip.Addr{}, nil
	}
	var id string
	var ip sql.NullString
	err := s.db.Reader().QueryRowContext(ctx, `SELECT id, ip FROM inv_asset WHERE mac = ?1 AND is_box = 0
		UNION ALL SELECT aa.asset_id, aa.ip FROM inv_asset_address aa JOIN inv_asset a ON a.id = aa.asset_id
			WHERE aa.mac = ?1 AND a.is_box = 0 AND aa.ip IS NOT NULL AND (a.mac IS NULL OR a.mac <> ?1)
		LIMIT 1`, m).Scan(&id, &ip)
	if errors.Is(err, sql.ErrNoRows) {
		return "", netip.Addr{}, nil
	}
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("inventory: find the device of a card: %w", err)
	}
	var a netip.Addr
	if ip.Valid {
		a, _ = netip.ParseAddr(ip.String)
	}
	return id, a, nil
}

// ---- reading the text ----

// upnpdescFP names the readings of a UPnP description (no Recog fingerprint: the reader of this file).
const upnpdescFP = "upnpdesc:root"

// The certainties: a device's own structured statement of its maker and model, a little less for a firmware version from a vendor
// element.
const (
	upnpCertainty   = 0.9
	upnpOSCertainty = 0.8
)

// upnpParts splits a text of the kind into its fields; a part that is not "key=value" of a known key is ignored.
func upnpParts(text string) map[string]string {
	out := map[string]string{}
	for _, p := range strings.Split(text, "; ") {
		k, v, ok := strings.Cut(p, "=")
		if !ok || v == "" {
			continue
		}
		switch k {
		case "manufacturer", "modelName", "modelNumber", "version", "deviceType":
			if _, dup := out[k]; !dup {
				out[k] = v
			}
		}
	}
	return out
}

// upnpStacks are the root devices whose maker and model name the UPnP or media software, not the machine it runs on: the software's
// own defaults, from its public source or documentation (MiniDLNA configure.ac: "Justin Maggard", "Windows Media Connect compatible
// (MiniDLNA)", its version as the model number; miniupnpd upnpdescstrings.h: the OS name as the maker and "<OS> router" as the
// model, "MiniUPnP"/"MiniUPnPd" for its embedded devices; Kodi UPnP.cpp: "XBMC Foundation", "Kodi"; Jellyfin's DLNA profile:
// "Jellyfin", "Jellyfin Server"; Gerbera's documentation: "Gerbera Developers"; Windows Media Player's network sharing service:
// "Microsoft Corporation", "Windows Media Player Sharing"; Plex, Twonky, Serviio, Rygel, Universal Media Server, Emby, MediaTomb,
// PS3 Media Server, BubbleUPnP Server, Asset UPnP). A NAS or a PC that serves media through one of them says nothing of its maker in
// its description: such a root gives no maker, model or firmware, only the type its device type states (an Internet gateway is a
// router whoever wrote its software). One table for every maker, no reader per product.
var upnpStacks = struct {
	makers []string // normText of a maker that is the software's
	models []string // normText substrings of a model name that is the software's
}{
	makers: []string{"justinmaggard", "miniupnp", "xbmcfoundation", "teamkodi", "jellyfin", "emby", "embymediaserver", "gerberadevelopers",
		"gerberacontributors", "plex", "plexinc", "packetvideo", "packetvideocorporation", "lynxtechnology", "petrnejedly", "rygeldevelopers",
		"universalmediaserver", "mediatomb", "gennadybatyan", "ps3mediaserver", "bubblesoft", "illustrate",
		// the OS names miniupnpd writes as the maker of its root device (its configure script's OS_NAME)
		"linux", "openwrt", "pfsense", "opnsense", "freebsd", "openbsd", "netbsd", "dragonfly", "darwin", "astlinux", "tomato",
		"openembedded", "ddwrt", "sunos"},
	models: []string{"minidlna", "readymedia", "windowsmediaconnect", "windowsmediaplayer", "plexmediaserver", "kodi", "xbmc", "jellyfin",
		"embyserver", "gerbera", "mediatomb", "rygel", "serviio", "twonky", "universalmediaserver", "ps3mediaserver", "miniupnpd",
		"bubbleupnp", "assetupnp", "fuppes", "ushare"},
}

// upnpStack says a root's maker and model name the software, not the machine.
func upnpStack(maker, model string) bool {
	m, n := normText(maker), normText(model)
	for _, x := range upnpStacks.makers {
		if m == x {
			return true
		}
	}
	for _, x := range upnpStacks.models {
		if strings.Contains(n, x) {
			return true
		}
	}
	// miniupnpd's default model "<OS> router" with the OS as the maker
	return m != "" && n == m+"router"
}

// upnpCorpSuffixRE is a company form at the end of a maker's name ("Sonos, Inc.", "Synology Inc.", "AVM GmbH"): left out, so the
// maker reads as the other sources write it.
var upnpCorpSuffixRE = regexp.MustCompile(`(?i)[,.]?\s+(inc\.?|incorporated|corp\.?|corporation|co\.?,?\s*ltd\.?|ltd\.?|limited|gmbh|ag|llc|s\.?a\.?|b\.?v\.?|plc|oy|ab|a/s)$`)

// upnpTypeHints are the standard device types that name what a device is (UPnP Forum device templates); a media server or renderer
// is a role software takes, not hardware, and names nothing.
var upnpTypeHints = map[string]string{
	"InternetGatewayDevice": "router", "WFADevice": "ap", "WLANAccessPointDevice": "ap", "Printer": "printer",
	"DigitalSecurityCamera": "camera",
}

var upnpTypeRE = regexp.MustCompile(`^([A-Za-z0-9_-]{1,32}):[0-9]{1,2}$`)

// readUPnPDesc reads a text of the kind: the maker (its company form left out), the model (the model name, and the model number when
// the name does not hold it), a firmware ("<model> firmware <version>", or "<maker> firmware <version>" without a model) and the
// type its standard device type names. A root of upnpStacks gives the type only.
func readUPnPDesc(text string) (recog.Result, bool) {
	p := upnpParts(text)
	var r recog.Result
	if m := upnpTypeRE.FindStringSubmatch(p["deviceType"]); m != nil {
		r.Hint = upnpTypeHints[m[1]]
	}
	if !upnpStack(p["manufacturer"], p["modelName"]) {
		r.Vendor = strings.TrimSpace(upnpCorpSuffixRE.ReplaceAllString(p["manufacturer"], ""))
		r.Model = p["modelName"]
		if n := p["modelNumber"]; n != "" && !strings.Contains(normText(r.Model), normText(n)) {
			r.Model = strings.TrimSpace(r.Model + " " + n)
		}
		if v := p["version"]; v != "" {
			name := r.Model
			if name == "" {
				name = r.Vendor
			}
			if name != "" {
				r.OS = name + " firmware " + v
				r.With("os", upnpdescFP, upnpOSCertainty)
			}
		}
	}
	if len(r.Model) > 120 { // bounded by the text already; a model is never longer than a reading row takes
		r.Model = ""
	}
	if r.Empty() {
		return recog.Result{}, false
	}
	r.ID, r.Certainty = upnpdescFP, upnpCertainty
	return r, true
}

// redactUPnPDesc is what is kept of a text of the kind: each value redacted as any text is (the device's own names masked, then the
// addresses, host names and serial numbers any text can hold), and a value that redaction would change dropped whole, as an mDNS
// value is: a description's value is one a person or a maker typed, and a half-masked model is worse than none. Idempotent.
func redactUPnPDesc(text string, n ownNames) string {
	var out []string
	for _, part := range strings.Split(text, "; ") {
		k, v, ok := strings.Cut(part, "=")
		if !ok || v == "" {
			continue
		}
		if r := strings.TrimSpace(spacesRE.ReplaceAllString(redactSays(n.mask(v)), " ")); r != v {
			continue
		}
		out = append(out, k+"="+v)
	}
	t := strings.Join(out, "; ")
	if !observe.ValidSaysText(t) {
		return ""
	}
	return t
}
