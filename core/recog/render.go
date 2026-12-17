package recog

import (
	"regexp"
	"strings"
)

// The parameters that are kept, and the shape each value must have. Everything else Recog names (serial numbers, host names,
// MAC addresses, times, CPE strings, build numbers) is dropped here, so no value of the data can reach a screen unchecked.
var (
	vendorRE  = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} .,&+'()/_|-]{0,79}$`)
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 .,&+'()/_:-]{0,79}$`)
	modelRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._/+()-]{0,63}$`)
	versionRE = regexp.MustCompile(`^[0-9][0-9A-Za-z._+()-]{0,39}$`)
)

var shapes = map[string]*regexp.Regexp{
	"os.vendor": vendorRE, "hw.vendor": vendorRE, "service.vendor": vendorRE,
	"os.product": nameRE, "os.family": nameRE, "os.device": nameRE, "hw.product": nameRE, "hw.family": nameRE, "hw.device": nameRE,
	"service.product": nameRE, "service.family": nameRE, "service.device": nameRE,
	"hw.model": modelRE, "os.version": versionRE, "hw.version": versionRE, "service.version": versionRE,
}

// sanitize keeps the allow-listed parameters whose value has its shape.
func sanitize(raw map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range raw {
		v = strings.TrimSpace(v)
		if re, ok := shapes[k]; ok && re.MatchString(v) {
			out[k] = v
		}
	}
	return out
}

// deviceTypes maps the device words of the data to the ids of content/devicetypes. A word that is not here gives no hint.
var deviceTypes = map[string]string{
	"switch": "switch", "printer": "printer", "multifunction device": "mfp", "copier": "mfp", "router": "router", "broadband router": "router",
	"adsl router": "router", "wap": "ap", "firewall": "firewall", "security appliance": "firewall", "mobile phone": "smartphone",
	"tablet": "tablet", "laptop": "laptop", "desktop": "pc", "video conferencing": "video_conferencing", "storage": "nas", "nas": "nas",
	"hypervisor": "hypervisor", "ups": "ups", "pdu": "pdu", "lights out management": "bmc", "ip camera": "camera",
	"wireless controller": "wireless_controller", "load balancer": "load_balancer", "cable modem": "modem", "adsl modem": "modem",
	"dsl modem": "modem", "plc": "plc", "thin client": "thin_client", "smart tv": "smart_tv", "media player": "media_player",
	"tape library": "tape_library", "point of sale": "pos_terminal", "vpn": "vpn_gateway", "web proxy": "proxy", "ids": "ids_sensor",
	"ips": "ids_sensor", "video encoder": "video_encoder", "hmi controller": "hmi", "network scanner": "scanner",
}

// DeviceTypes returns the device-type ids a device word can give (tests check each is a known type).
func DeviceTypes() []string {
	out := make([]string, 0, len(deviceTypes))
	seen := map[string]bool{}
	for _, v := range deviceTypes {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// Result is what a match says about a device, in the fields the device page shows. Any field may be empty.
type Result struct {
	ID        string  // the fingerprint, to check the deny list when it is read back
	Vendor    string  // "Fortinet"
	Model     string  // "FortiGate-60F"
	OS        string  // "FortiOS 7.0.12": name, and the version when the text gives one
	Hint      string  // a device-type id ("printer"): shown as "looks like a printer", never a kind
	Certainty float64 // 0..1
}

// Empty says the result names nothing.
func (r Result) Empty() bool { return r.Vendor == "" && r.Model == "" && r.OS == "" && r.Hint == "" }

// osOnlyVendors make operating systems or hypervisors that run on other makers' machines (lower case): as the OS vendor of a fingerprint
// they say who wrote the system, not who built the device, so they are never its maker. An OS vendor that also builds the machines its
// system runs on (Apple, Cisco, HP, IBM, Oracle/Sun ...) is the maker when the fingerprint names no hardware vendor.
var osOnlyVendors = map[string]bool{
	"microsoft": true, "red hat": true, "canonical": true, "ubuntu": true, "debian": true, "suse": true, "fedora project": true,
	"centos": true, "the freebsd project": true, "freebsd": true, "openbsd": true, "netbsd": true, "berkeley software design inc.": true,
	"linux": true, "google": true, "vmware": true, "cumulus": true, "wind river": true, "novell": true, "sco": true, "openwall": true,
}

// Render turns a match into a Result. The vendor is the hardware vendor, else the OS vendor unless it makes only software
// (osOnlyVendors); the vendor of a service (an SNMP agent, a DHCP client) is never the maker. The model the hardware model, else the
// hardware product when it is not only the vendor's name; the OS is its product (or family) with the vendor in front when the
// product does not carry it, and the version when there is one (an OS only when the data gives its version).
func Render(m Match) Result {
	v := m.Values
	r := Result{ID: m.ID, Certainty: m.Certainty}
	osVendor := v["os.vendor"]
	if osOnlyVendors[strings.ToLower(osVendor)] {
		osVendor = ""
	}
	r.Vendor = first(v["hw.vendor"], osVendor)
	r.Model = first(v["hw.model"], v["hw.product"])
	if strings.EqualFold(r.Model, r.Vendor) {
		r.Model = ""
	}
	// The OS: with its version when the data gives one. Without one it is the system's family ("Linux", "Windows"), which is true and
	// still named, but is told apart (Confirmable) because a family typed as a person's OS would stand for what the device itself states
	// later. A product that is a model number ("JD149", "NC-8300h") is no system: it is the model.
	prod, fam := v["os.product"], v["os.family"]
	name, ver := first(prod, fam), v["os.version"]
	switch {
	case name == "":
	case ver != "" || (fam != "" && strings.Contains(strings.ToLower(prod+" "), strings.ToLower(fam))) || (prod == "" && fam != ""):
		if osv := v["os.vendor"]; osv != "" && !strings.Contains(strings.ToLower(name), strings.ToLower(osv)) {
			name = osv + " " + name
		}
		// a plain "Linux" with a version is a kernel release ("5.4.0-100-generic"), not the version of a system
		if ver != "" && !strings.Contains(name, ver) && !strings.EqualFold(name, "Linux") {
			name += " " + ver
		}
		r.OS = name
	case r.Model == "":
		r.Model = prod
	}
	// The type comes from what the fingerprint says of the hardware only. The device word of an operating system's fingerprint names what
	// that system usually runs on ("Router" for every Cisco IOS), which is wrong on a Catalyst switch: such a word is no hint.
	if id, ok := deviceTypes[strings.ToLower(v["hw.device"])]; ok {
		r.Hint = id
	}
	return r
}

func first(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// ReadSNMP reads what a device's SNMP answer says: its description against snmp_sysdescr, and its object id followed by the
// description against snmp_sysobjid (the shape that file's fingerprints have); the description's result wins, the object id's fills what
// it leaves empty. Either text may be empty.
func (s *Set) ReadSNMP(oid, descr string) (Result, bool) {
	var out Result
	got := false
	if m, ok := s.Read(SNMPSysDescr, descr); ok {
		out, got = Render(m), true
	}
	text := strings.TrimSpace(oid + " " + descr)
	if n, ok := PENOf(oid); ok && agentPENs[n] {
		text = "" // the object id of an SNMP agent's own MIB names the agent software, which runs on every maker's machines
	}
	if m, ok := s.Read(SNMPSysObjectID, text); ok {
		r := Render(m)
		if !got {
			out, got = r, true
		} else {
			out.Vendor, out.Model, out.OS, out.Hint = first(out.Vendor, r.Vendor), first(out.Model, r.Model), first(out.OS, r.OS), first(out.Hint, r.Hint)
		}
	}
	return out, got && !out.Empty()
}

// ReadFile reads a text of any other file and renders it.
func (s *Set) ReadFile(f File, text string) (Result, bool) {
	m, ok := s.Read(f, text)
	if !ok {
		return Result{}, false
	}
	r := Render(m)
	return r, !r.Empty()
}
