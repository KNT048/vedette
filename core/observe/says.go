package observe

import (
	"context"
	"slices"
	"time"
	"unicode/utf8"
)

// What a device says about itself in a short text (an SNMP description, an LLDP or CDP description, an mDNS record, a DHCP vendor
// class) is kept apart from observations: it is a "says" row the inventory reads against the Recog fingerprints to offer a person a
// suggestion. It never becomes an observation, a field of the device or a statement findings reads (core/recog).

// SaysKind is the closed list of texts a says row can hold.
type SaysKind string

// The kinds. sysdescr and sysobjid are the answer of an SNMP read the box made with the customer's settings; the others are what a
// device announced on the network and the passive sensor heard.
const (
	SaysSysDescr   SaysKind = "sysdescr"
	SaysSysObjID   SaysKind = "sysobjid"
	SaysLLDP       SaysKind = "lldp"
	SaysCDP        SaysKind = "cdp"
	SaysMDNS       SaysKind = "mdns"
	SaysDHCPVendor SaysKind = "dhcp60"
	// SaysSSDPServer is the SERVER header of an SSDP announcement or search answer from an on-link sender.
	SaysSSDPServer SaysKind = "ssdpserver"
	// The texts the box's own scan of a device heard: the Server line of its web page and of its video stream, and the text of its web
	// page's sign-in prompt (read, never kept: a person typed it).
	SaysHTTPServer SaysKind = "httpserver"
	SaysHTTPRealm  SaysKind = "httprealm"
	SaysRTSPServer SaysKind = "rtspserver"
	// What the passive sensor read from the request headers of devices on the box's own network (switch "headers"): the User-Agent of a
	// SIP request a device sent itself, and the kind of system a web request's User-Agent names (a family token, never the text).
	SaysSIPUA SaysKind = "sipua"
	SaysWebUA SaysKind = "webua"
	// SaysUPnPDesc is what the box read from the UPnP device description a device on the box's own network announced at its own
	// address: a fixed text of allow-listed fields ("manufacturer=...; modelName=...; modelNumber=...; version=...; deviceType=..."),
	// built by sensor-active from the worker's answer, never the document.
	SaysUPnPDesc SaysKind = "upnpdesc"
)

// SaysRole is the part of the system that sends a kind.
type SaysRole string

const (
	// SaysFromSNMP is sensor-active, from the answer of an SNMP read of a device's read address.
	SaysFromSNMP SaysRole = "snmp"
	// SaysFromPassive is sensor-passive, from frames it heard.
	SaysFromPassive SaysRole = "passive"
	// SaysFromScan is sensor-active, from the answer of the box's own network scan of a device (an inventory device's own address).
	SaysFromScan SaysRole = "scan"
)

// MaxSaysText is the longest text kept, in bytes. A text that reaches it may have been cut and is neither kept nor read.
const MaxSaysText = 200

// saysRoles says which role may send which kind: SNMP texts only from the SNMP path, announcements only from the passive sensor, what a scan heard only from the scan.
var saysRoles = map[SaysKind][]SaysRole{
	SaysSysDescr: {SaysFromSNMP}, SaysSysObjID: {SaysFromSNMP},
	SaysLLDP: {SaysFromPassive}, SaysCDP: {SaysFromPassive}, SaysMDNS: {SaysFromPassive}, SaysDHCPVendor: {SaysFromPassive}, SaysSSDPServer: {SaysFromPassive},
	SaysSIPUA: {SaysFromPassive}, SaysWebUA: {SaysFromPassive},
	// a web page's Server line: what the box's own scan heard, and what the passive sensor read from a reply of an on-link server
	SaysHTTPServer: {SaysFromScan, SaysFromPassive}, SaysHTTPRealm: {SaysFromScan}, SaysRTSPServer: {SaysFromScan},
	// a UPnP description: a request the box made to the device's own address (sensor-active), like a scan's
	SaysUPnPDesc: {SaysFromScan},
}

// SaysKinds lists the kinds.
func SaysKinds() []SaysKind {
	return []SaysKind{SaysSysDescr, SaysSysObjID, SaysLLDP, SaysCDP, SaysMDNS, SaysDHCPVendor, SaysSSDPServer, SaysSIPUA, SaysWebUA, SaysHTTPServer, SaysHTTPRealm, SaysRTSPServer, SaysUPnPDesc}
}

// SaysDerivedOnly says a kind's text is read and never kept (a DHCP vendor class, a web page's sign-in prompt): only what it said is.
func SaysDerivedOnly(k SaysKind) bool { return k == SaysDHCPVendor || k == SaysHTTPRealm }

// SaysRoleOf is the first role allowed to send kind k (the one that named it first), "" for an unknown kind.
func SaysRoleOf(k SaysKind) SaysRole {
	if r := saysRoles[k]; len(r) > 0 {
		return r[0]
	}
	return ""
}

// SaysAllowed says role may send kind k.
func SaysAllowed(k SaysKind, role SaysRole) bool {
	return slices.Contains(saysRoles[k], role)
}

// ValidSaysText says text is one a sensor may send: valid UTF-8, no control character, shorter than MaxSaysText bytes (a text at
// the cap is treated as cut).
func ValidSaysText(text string) bool {
	if text == "" || len(text) >= MaxSaysText || !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Says is one text a device said about itself. SNMP texts name the device by Device (its inventory id: an answer from its read
// address); passive texts by the MAC of the card that sent them.
type Says struct {
	Role   SaysRole
	Kind   SaysKind
	Device string
	MAC    string
	Text   string
	// HeardAt is when the text was heard (the time of the SNMP answer); zero means now.
	HeardAt time.Time
	// Cut: the sender had to cut the text to its own limit (cleaning an SNMP answer cuts at 200 characters and trims): a version past the
	// cut is lost, so the text is neither kept nor read, whatever its length now.
	Cut bool
}

// SaysSink receives says rows. It is not an observation sink: nothing it stores reaches a device's fields or findings. A row it
// cannot keep (a kind the role may not send, a text at the cap, an unknown device) is dropped and counted, never an error.
//
// RecogPassNeeded and RecogPassDone let a source that keeps texts of its own (sensor-active keeps the last SNMP answer of each device)
// hand them over again once after an upgrade, when the fingerprint data changed: needed says the source's texts were last read under
// another revision, done records that they now were.
type SaysSink interface {
	RecordSays(ctx context.Context, says []Says) error
	RecogPassNeeded(ctx context.Context, source string) (bool, error)
	RecogPassDone(ctx context.Context, source string) error
}
