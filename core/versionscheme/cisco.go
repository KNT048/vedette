package versionscheme

import (
	"regexp"
	"strings"
)

// A network device states its release in the notation of its own command line, which is not always the one its vendor's advisories
// and NVD compare. Cisco ASA software prints "9.16(4)57" (release train 9.16, maintenance release 4, interim build 57; "show
// version", SNMP sysDescr "Cisco Adaptive Security Appliance Version 9.16(4)57"), while Cisco's fixed-release tables, its download
// names and NVD's rows write the same release "9.16.4.57" ("before 9.16.4.85"). The cisco-asa scheme of
// content/catalog/network-os.json restates a stated release in that form (ASARelease) before core/productid and modules/findings
// order it, so both read a statement alike.

// asaRelease is an ASA release as the device states it: train, maintenance release in parentheses, an optional interim build.
var asaRelease = regexp.MustCompile(`^([0-9]{1,2})\.([0-9]{1,2})\(([0-9]{1,3})\)([0-9]{1,4})?$`)

// ASARelease restates a Cisco ASA release from the device's notation to the dotted one Cisco's advisories and NVD write: "9.16(4)57"
// is 9.16.4.57, "9.12(2)" is 9.12.2. ok is false for any other text (an already dotted "9.16.4.57" too: a device never states it so,
// and nothing is guessed).
func ASARelease(s string) (string, bool) {
	m := asaRelease.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	out := m[1] + "." + m[2] + "." + m[3]
	if m[4] != "" {
		out += "." + m[4]
	}
	return out, true
}

// asaBound is an ASA release as NVD sometimes writes a range bound in Cisco's parenthesis notation, after its CPE escaping is
// removed: the interim build in parentheses after three numbers ("9.1.7(9)": CVE-2016-6366), or the interim written inside the
// parentheses ("9.1(7.9)").
var asaBound = regexp.MustCompile(`^([0-9]{1,2})\.([0-9]{1,2})(?:\.([0-9]{1,3})\(([0-9]{1,4})\)|\(([0-9]{1,3})\.([0-9]{1,4})\))$`)

// ASABound restates an ASA range bound NVD writes in Cisco's parenthesis notation as the dotted release it names: "9.1.7\(9\)" and
// "9.1(7.9)" are 9.1.7.9, "8.4\(3\)" is 8.4.3 (the device's own notation, ASARelease). ok is false, and the bound is to be read as
// given, for any other text, a plain dotted bound ("9.16.4.85") too.
func ASABound(s string) (string, bool) {
	if !strings.Contains(s, "(") {
		return "", false
	}
	u := strings.ReplaceAll(strings.TrimSpace(s), `\`, "")
	if m := asaBound.FindStringSubmatch(u); m != nil {
		if m[3] != "" {
			return m[1] + "." + m[2] + "." + m[3] + "." + m[4], true
		}
		return m[1] + "." + m[2] + "." + m[5] + "." + m[6], true
	}
	return ASARelease(u)
}
