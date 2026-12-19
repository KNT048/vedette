package inventory

import (
	"context"
	"database/sql"
	"regexp"
	"strings"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/recog"
)

// UPnP device descriptions (INV-65, sensor-active INV-47). sensor-active asks a device on the box's own network for the description
// its root device announced, when this file's policy allows it, and hands what the document said as a says row of kind upnpdesc:
// "manufacturer=<v>; modelName=<v>; modelNumber=<v>; version=<v>; deviceType=<type:n>". It is read here by readUPnPDesc (no Recog
// file reads this shape), into a suggestion a person confirms like any other: never a field of the device, never a finding.

// ---- reading the text ----

// upnpdescFP names the readings of a UPnP description (no Recog fingerprint: the reader of this file).
const upnpdescFP = "upnpdesc:root"

// upnpCertainty: a device's own structured statement of its maker, model and firmware ("Likely").
const upnpCertainty = 0.9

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
// (MiniDLNA)", its version as the model number, and NETGEAR ReadyNAS's build of it, "ReadyDLNA"; miniupnpd upnpdescstrings.h: the OS name as the maker and "<OS> router" as the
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
	models: []string{"minidlna", "readymedia", "readydlna", "windowsmediaconnect", "windowsmediaplayer", "plexmediaserver", "kodi", "xbmc", "jellyfin",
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

// redactUPnPDesc is what is kept of a text of the kind: of a root of upnpStacks only its device type; otherwise each value redacted as any text is (the device's own names masked, then the
// addresses, host names and serial numbers any text can hold), and a value that redaction would change dropped whole, as an mDNS
// value is: a description's value is one a person or a maker typed, and a half-masked model is worse than none. Idempotent.
func redactUPnPDesc(text string, n ownNames) string {
	p := upnpParts(text)
	stack := upnpStack(p["manufacturer"], p["modelName"]) // decided on the values as the device sent them, before any is masked
	var out []string
	for _, part := range strings.Split(text, "; ") {
		k, v, ok := strings.Cut(part, "=")
		if !ok || v == "" || (stack && k != "deviceType") {
			continue // a software stack's root keeps its device type only (upnpStacks)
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

// upnpFacts fills an allowed ask row of a device that is not a printer: whether the box read the UPnP description it announces, and
// when it last did (its says row of kind upnpdesc; only the time is read, never the text). It lives with the description's reader:
// only that file and the suggestion's own read the kept texts' table (recogisolation_test.go).
func (s *Service) upnpFacts(ctx context.Context, id string, r *SourceRow) error {
	var last sql.NullString
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT max(last_seen) FROM inv_says WHERE asset_id = ? AND kind = 'upnpdesc'`, id).Scan(&last); err != nil {
		return err
	}
	r.State = StateUPnPOnly
	if last.Valid {
		r.State, r.LastAt = StateUPnPRead, ptrTo(last.String)
	}
	return nil
}
