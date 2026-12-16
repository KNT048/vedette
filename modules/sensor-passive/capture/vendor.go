package capture

import (
	"regexp"

	"github.com/knt048/vedette/content/oui"
)

// The makers whose own layouts of a version string are read only from a MAC of theirs (the IEEE OUI table names them so): a
// MikroTik's platform string is the brand its owner chose and a Grandstream phone's version is its model and firmware, so the
// layout alone says nothing about who sent it.
const (
	vendorMikroTik    = "Routerboard.com"
	vendorGrandstream = "Grandstream Networks" // "Grandstream Networks, Inc." and "Grandstream Networks Inc" in the table
)

// vendorOf is the IEEE registrant of m's OUI, "" when there is none.
func vendorOf(m mac) string {
	v, _ := oui.Lookup(m)
	return v
}

// sameBlock reports whether a and b are the same MAC or share their first five bytes: two cards of one device (the chassis MAC
// an LLDP frame names and the port it was sent from) are given out in one block.
func sameBlock(a, b mac) bool { return [5]byte(a[:5]) == [5]byte(b[:5]) }

// routerOSRE is a RouterOS version as MNDP, CDP and LLDP write it: the version, then the release channel in brackets or the build
// date and time, or both ("7.25.2 2026-11-20 11:11:10", "6.49.10 (long-term)", "7.24rc1 (testing) 2026-07-01 13:53:30").
var routerOSRE = regexp.MustCompile(`^(` + routerOSVer + `)(?: \([a-z -]{1,20}\))?(?: [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})?$`)

// routerOSVer is one RouterOS version: "7.25.2", "6.49.10", "7.24rc1", "7.15beta9".
const routerOSVer = `[0-9]{1,2}\.[0-9]{1,3}(?:\.[0-9]{1,3})?(?:beta[0-9]{1,3}|rc[0-9]{1,3})?`

// routerOSVersion is the version of a RouterOS version string, "" when it is not one.
func routerOSVersion(s string) string {
	if m := routerOSRE.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}
