package sensorlink

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The UPnP device description (sensor-protocol.md 6.2 and 6.4). A device on the box's own network announces over SSDP where its
// description is (LOCATION); the passive sensor hands the LOCATION of a root device that names the sender's own address to core as an
// item of field UPnPLocationField, and the scan worker asks that one address for the document (a job of kind upnp) and returns only the
// fields of UPnPDesc. The grammar below is the one rule of a LOCATION for the three of them: the sensor, core and the worker.

// UPnPLocationField is the field of an observation item that carries a root device's LOCATION: its value is the canonical URL, "#"
// and the key of the announcement (UPnPLocationValue). The item names both the MAC and the IP of the sender.
const UPnPLocationField = "upnp.location"

// MaxUPnPPath is the longest path of a LOCATION read, in bytes.
const MaxUPnPPath = 256

// UPnPLocation is a LOCATION that passed the grammar: http or https, an IPv4 literal, a port, an absolute path.
type UPnPLocation struct {
	Scheme string // "http" or "https"
	IP     netip.Addr
	Port   int
	Path   string // begins with "/"; printable ASCII, no "#", no "\"
}

// String is the canonical URL: lower-case scheme, the address, the port always written, the path as sent.
func (l UPnPLocation) String() string {
	return l.Scheme + "://" + l.IP.String() + ":" + strconv.Itoa(l.Port) + l.Path
}

// ParseUPnPLocation reads a LOCATION strictly: "http://" or "https://" (any case), an IPv4 address in its canonical dotted form (never
// a name: nothing is ever looked up), an optional port (1..65535, no leading zero; 80 or 443 when absent), and an absolute path of
// 1..MaxUPnPPath printable ASCII bytes with no fragment and no backslash. User information, IPv6 and anything else fail. It does not
// decide whether the address or the port may be asked: the callers check the address against what they know (the frame's source,
// the device's address) and the port with UPnPPortAllowed.
func ParseUPnPLocation(raw string) (UPnPLocation, error) {
	var l UPnPLocation
	if len(raw) > 8+15+6+MaxUPnPPath {
		return l, invalid("upnp location length")
	}
	rest := ""
	switch {
	case len(raw) > 7 && strings.EqualFold(raw[:7], "http://"):
		l.Scheme, l.Port, rest = "http", 80, raw[7:]
	case len(raw) > 8 && strings.EqualFold(raw[:8], "https://"):
		l.Scheme, l.Port, rest = "https", 443, raw[8:]
	default:
		return l, invalid("upnp location scheme")
	}
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return l, invalid("upnp location path")
	}
	hostport, path := rest[:i], rest[i:]
	host, port, hasPort := strings.Cut(hostport, ":")
	a, err := netip.ParseAddr(host)
	if err != nil || !a.Is4() || a.String() != host {
		return l, invalid("upnp location host")
	}
	l.IP = a
	if hasPort {
		if port == "" || len(port) > 5 || port[0] == '0' || strings.Trim(port, "0123456789") != "" {
			return l, invalid("upnp location port")
		}
		n, _ := strconv.Atoi(port)
		if n < 1 || n > 65535 {
			return l, invalid("upnp location port")
		}
		l.Port = n
	}
	if !validUPnPPath(path) {
		return l, invalid("upnp location path")
	}
	l.Path = path
	return l, nil
}

func validUPnPPath(p string) bool {
	if len(p) < 1 || len(p) > MaxUPnPPath || p[0] != '/' {
		return false
	}
	for i := 0; i < len(p); i++ {
		if c := p[i]; c < 0x21 || c > 0x7e || c == '#' || c == '\\' {
			return false
		}
	}
	return true
}

// upnpDeniedPorts are the ports of 1024 and above a description is never asked for: the Fetch standard's "bad ports" (other protocols
// a web request must not reach: https://fetch.spec.whatwg.org/#port-blocking), raw printing (9100..9102: a printer prints what any
// request sends), industrial and building protocols (MQTT 1883/8883, IEC 60870-5-104 2404, DNP3 20000, EtherNet/IP 44818, Niagara Fox
// 1911/4911, PCWorx 1962, MELSEC 5007, OMRON FINS 9600, GE SRTP 18245, ProConOS 20547), remote desktops (RDP 3389, VNC 5900) and
// databases (MSSQL 1433, Oracle 1521, MySQL 3306, PostgreSQL 5432, Redis 6379, Elasticsearch 9200, memcached 11211, MongoDB 27017).
var upnpDeniedPorts = []int{
	1433, 1521, 1719, 1720, 1723, 1883, 1911, 1962, 2049, 2404, 3306, 3389, 3659, 4045, 4190, 4911, 5007, 5060, 5061, 5432, 5900,
	6000, 6379, 6566, 6665, 6666, 6667, 6668, 6669, 6697, 8883, 9100, 9101, 9102, 9200, 9600, 10080, 11211, 18245, 20000, 20547,
	27017, 44818,
}

// UPnPPortAllowed says the port of a LOCATION may be asked: 80, 443, or 1024..65535 outside upnpDeniedPorts. A port under 1024 is a
// service of its own (a device serves its description on 80 or on a high port: measured 80 and 49153; UPnP stacks pick high ports).
func UPnPPortAllowed(port int) bool {
	if port == 80 || port == 443 {
		return true
	}
	return port >= 1024 && port <= 65535 && !slices.Contains(upnpDeniedPorts, port)
}

// UPnPKey names one announcement of a root device: 16 hex digits of the SHA-256 of its canonical URL, its SERVER header and its
// BOOTID.UPNP.ORG and CONFIGID.UPNP.ORG headers (UPnP 1.1: a device changes CONFIGID when its description changes). The same
// device announcing the same thing has the same key.
func UPnPKey(url, server, bootID, configID string) string {
	h := sha256.Sum256([]byte(url + "\n" + server + "\n" + bootID + "\n" + configID))
	return hex.EncodeToString(h[:8])
}

// UPnPLocationValue is the value of a UPnPLocationField item: the canonical URL, "#", the key.
func UPnPLocationValue(l UPnPLocation, key string) string { return l.String() + "#" + key }

// ParseUPnPLocationValue reads the value of a UPnPLocationField item: a canonical URL (exactly as String writes it) and a key of 16
// lower-case hex digits.
func ParseUPnPLocationValue(v string) (UPnPLocation, string, error) {
	i := strings.LastIndexByte(v, '#')
	if i < 0 {
		return UPnPLocation{}, "", invalid("upnp location value")
	}
	url, key := v[:i], v[i+1:]
	if !validUPnPKey(key) {
		return UPnPLocation{}, "", invalid("upnp location key")
	}
	l, err := ParseUPnPLocation(url)
	if err != nil {
		return UPnPLocation{}, "", err
	}
	if l.String() != url {
		return UPnPLocation{}, "", invalid("upnp location not canonical")
	}
	return l, key, nil
}

func validUPnPKey(k string) bool {
	return len(k) == 16 && strings.Trim(k, "0123456789abcdef") == ""
}

// KindUPnP is the job kind that asks devices for their UPnP description (protocol 6, sent only to a worker whose heartbeat says upnp).
const KindUPnP = "upnp"

// The limits of a upnp job: a few targets, asked one at a time, each within UPnPTimeout, a second apart (sensor-protocol.md 9).
const (
	MaxUPnPTargets = 16
	MaxUPnPSeconds = 120
	MaxUPnPJobs    = 1
	// MaxUPnPValue is the longest value of an answer, in bytes; core checks every value again before it keeps any.
	MaxUPnPValue = 256
)

// UPnPJob asks each target, in order and one at a time, for the document at its LOCATION. The worker builds the URL from the target
// itself: no URL string is on the wire.
type UPnPJob struct {
	Targets []UPnPTarget `json:"targets"`
}

// UPnPTarget is one device: the address and the card it must be (the worker refuses to send when the address is not the card's on
// its own network), and the scheme, port and path of its LOCATION.
type UPnPTarget struct {
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Scheme string `json:"scheme"`
	Port   int    `json:"port"`
	Path   string `json:"path"`
}

// Location is the target's LOCATION, checked by the grammar.
func (t UPnPTarget) Location() (UPnPLocation, error) {
	if t.Scheme != "http" && t.Scheme != "https" {
		return UPnPLocation{}, invalid("upnp scheme")
	}
	l, err := ParseUPnPLocation(t.Scheme + "://" + t.IP + ":" + strconv.Itoa(t.Port) + t.Path)
	if err != nil {
		return UPnPLocation{}, err
	}
	if l.String() != t.Scheme+"://"+t.IP+":"+strconv.Itoa(t.Port)+t.Path {
		return UPnPLocation{}, invalid("upnp target not canonical")
	}
	return l, nil
}

// CheckUPnPJob is the grammar of a upnp job, the same for core before it dispatches and for the worker before it sends anything:
// 1..MaxUPnPTargets targets of distinct addresses, each a LOCATION of the grammar on an allowed port, with a unicast MAC.
func CheckUPnPJob(j *UPnPJob) error {
	if j == nil {
		return invalid("upnp job")
	}
	if len(j.Targets) < 1 || len(j.Targets) > MaxUPnPTargets {
		return invalid("upnp targets")
	}
	seen := map[string]bool{}
	for _, t := range j.Targets {
		l, err := t.Location()
		if err != nil {
			return err
		}
		if !UPnPPortAllowed(l.Port) || !ValidMAC(t.MAC) || t.MAC == "00:00:00:00:00:00" || groupMAC(t.MAC) || seen[t.IP] {
			return invalid("upnp target")
		}
		seen[t.IP] = true
	}
	return nil
}

// groupMAC says the first octet of a MAC of the protocol's form has the group bit.
func groupMAC(m string) bool {
	b, err := strconv.ParseUint(m[:2], 16, 8)
	return err != nil || b&1 == 1
}

// The outcomes of one target of a upnp job.
const (
	UPnPOK       = "ok"        // a document was read; Desc holds what it said (possibly nothing)
	UPnPTimeout  = "timeout"   // no complete answer within the time (connect, headers and body together)
	UPnPRefused  = "refused"   // the connection was refused or reset
	UPnPStatus   = "status"    // an answer other than 200 (a redirect is UPnPRedirect)
	UPnPRedirect = "redirect"  // a 3xx answer: never followed
	UPnPTooBig   = "too_big"   // the body is over the cap: never read in part
	UPnPEncoding = "encoding"  // a compressed body, or a character set other than UTF-8
	UPnPNotXML   = "not_xml"   // not an XML document of the UPnP device schema
	UPnPParse    = "parse"     // refused by the parser (a DOCTYPE or entity, too deep, a field twice, a second root device)
	UPnPMACMoved = "mac_moved" // the ARP table gives the address to another card: no request was sent (when the box had no entry for it yet, a connection was opened to learn it, then closed)
	UPnPOffLink  = "off_link"  // the address is not on a network of the worker's own cards, or is one of its own: nothing was sent
	UPnPError    = "error"     // anything else
)

// UPnPOutcomes is the closed set of the outcomes of a upnp answer.
var UPnPOutcomes = []string{UPnPOK, UPnPTimeout, UPnPRefused, UPnPStatus, UPnPRedirect, UPnPTooBig, UPnPEncoding, UPnPNotXML, UPnPParse, UPnPMACMoved, UPnPOffLink, UPnPError}

// UPnPAnswer is what the worker got from one target: the outcome and, when it is ok, the fields read. Never the document, the URL or
// a header.
type UPnPAnswer struct {
	Target  string    `json:"target"` // the target's IP
	Outcome string    `json:"outcome"`
	Desc    *UPnPDesc `json:"desc,omitempty"`
}

// UPnPDesc is every field the worker reads of a root device's description, and nothing else: the device type, the maker, the model
// name and number, and a firmware version from a vendor element of a fixed list. The serial number, the unique device name, the
// friendly name, the presentation URL and every other element are never read into any variable.
type UPnPDesc struct {
	DeviceType   string `json:"device_type,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	ModelName    string `json:"model_name,omitempty"`
	ModelNumber  string `json:"model_number,omitempty"`
	Version      string `json:"version,omitempty"`
}

// Values lists the fields.
func (d UPnPDesc) Values() []string {
	return []string{d.DeviceType, d.Manufacturer, d.ModelName, d.ModelNumber, d.Version}
}

// cleanUPnPAnswers makes the upnp answers of a result ones core can keep, answer by answer, and never refuses the result for them:
// the GETs were sent, and core must record every answer it can (a refused result would leave every device of the job unrecorded).
// Only a done result has answers (on another, they are dropped); at most MaxUPnPTargets are kept; an answer whose target is not a
// canonical IPv4 address, or names a target already answered, is dropped; an unknown outcome reads as error; fields stay only on an
// ok answer; a value core's check refuses (ValidUPnPValue) is emptied. Which targets the job named is the Dispatcher's check.
func cleanUPnPAnswers(r *JobResult) {
	if len(r.UPnP) == 0 {
		return
	}
	if r.Status != "done" {
		r.UPnP = nil
		return
	}
	if len(r.UPnP) > MaxUPnPTargets {
		r.UPnP = r.UPnP[:MaxUPnPTargets]
	}
	seen := map[string]bool{}
	out := r.UPnP[:0]
	for _, a := range r.UPnP {
		ip, err := netip.ParseAddr(a.Target)
		if err != nil || !ip.Is4() || ip.String() != a.Target || seen[a.Target] {
			continue
		}
		seen[a.Target] = true
		if !slices.Contains(UPnPOutcomes, a.Outcome) {
			a.Outcome = UPnPError
		}
		if a.Outcome != UPnPOK {
			a.Desc = nil
		}
		if a.Desc != nil {
			d := *a.Desc
			for _, f := range []*string{&d.DeviceType, &d.Manufacturer, &d.ModelName, &d.ModelNumber, &d.Version} {
				if !ValidUPnPValue(*f) {
					*f = ""
				}
			}
			a.Desc = &d
		}
		out = append(out, a)
	}
	r.UPnP = out
}

// ValidUPnPValue says a value of an answer is one core keeps: valid UTF-8, no control character (DEL and C1 included), at most
// MaxUPnPValue bytes. The worker drops a field that is not (ParseUPnPDescription), and core empties it again.
func ValidUPnPValue(v string) bool {
	if len(v) > MaxUPnPValue || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	return true
}
