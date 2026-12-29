package winrel

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Windows before 10. NVD names these releases without build ranges ("windows_server_2012" version "r2" or "-"), so they are not in
// the table of releases above, which the Windows 10 and later rules read. A machine of one reports "6.3.9600" with its monthly
// update revision, and Microsoft's CVE records end each release's affected builds at the fixed revision ("6.3.9600.23074"),
// revisions of Extended Security Updates included: a version of that form is compared with those ends (findings).

// Legacy is a Windows release before 10.
type Legacy struct {
	Major, Minor, Build int
	Server              bool
	// Product is NVD's CPE product, Edition the CPE version or update NVD tells releases of one product apart by ("r2"; "-" none).
	Product, Edition string
	Display          string
	// Ended is the day Microsoft stopped updating the release without Extended Security Updates.
	Ended time.Time
}

var legacy = []Legacy{
	{6, 0, 6003, true, "windows_server_2008", "-", "Windows Server 2008", day("2020-01-14")},
	{6, 1, 7601, true, "windows_server_2008", "r2", "Windows Server 2008 R2", day("2020-01-14")},
	{6, 1, 7601, false, "windows_7", "-", "Windows 7", day("2020-01-14")},
	{6, 2, 9200, true, "windows_server_2012", "-", "Windows Server 2012", day("2023-10-10")},
	{6, 2, 9200, false, "windows_8", "-", "Windows 8", day("2016-01-12")},
	{6, 3, 9600, true, "windows_server_2012", "r2", "Windows Server 2012 R2", day("2023-10-10")},
	{6, 3, 9600, false, "windows_8.1", "-", "Windows 8.1", day("2023-01-10")},
}

var legacyVersionRE = regexp.MustCompile(`^(6)\.([0-3])\.([1-9][0-9]{3})(?:\.([1-9][0-9]{0,5}))?$`)

// ParseLegacyVersion is the build and update revision of a Windows 6.x version ("6.3.9600.22000", "6.3.9600" with revision 0: not
// known); false for any other version and for a build of no release of the table.
func ParseLegacyVersion(v string) (build, rev int, ok bool) {
	m := legacyVersionRE.FindStringSubmatch(v)
	if m == nil {
		return 0, 0, false
	}
	minor, _ := strconv.Atoi(m[2])
	build, _ = strconv.Atoi(m[3])
	rev, _ = strconv.Atoi(m[4])
	for _, r := range legacy {
		if r.Build == build && r.Minor == minor {
			return build, rev, true
		}
	}
	return 0, 0, false
}

// LegacyByBuild is the client (server false) or server release before 10 of a build.
func LegacyByBuild(build int, server bool) (Legacy, bool) {
	for _, r := range legacy {
		if r.Build == build && r.Server == server {
			return r, true
		}
	}
	return Legacy{}, false
}

// LegacyByProduct is the releases before 10 NVD names product.
func LegacyByProduct(product string, build int) (Legacy, bool) {
	for _, r := range legacy {
		if r.Product == product && r.Build == build {
			return r, true
		}
	}
	return Legacy{}, false
}

// legacyNameRE is a release before 10 as Microsoft's CVE records name it, lower case and without "version" and the Server Core
// note: "windows server 2012 r2", "windows 7 for x64-based systems service pack 1".
var legacyNameRE = regexp.MustCompile(`^(windows (?:server 2008 r2|server 2008|server 2012 r2|server 2012|7|8\.1|8))(?: for (?:32-bit|x64-based|itanium-based) systems)?(?: service pack [0-9])?$`)

// LegacyByName is the release before 10 a name of Microsoft's records means (legacyNameRE's form).
func LegacyByName(name string) (Legacy, bool) {
	m := legacyNameRE.FindStringSubmatch(name)
	if m == nil {
		return Legacy{}, false
	}
	for _, r := range legacy {
		if strings.ToLower(r.Display) == m[1] {
			return r, true
		}
	}
	return Legacy{}, false
}

// LegacyEnd says end is the fixed build, with its update revision, of a release NVD names product ("windows_server_2012" and
// "6.3.9600.23074").
func LegacyEnd(product, end string) bool {
	build, rev, ok := ParseLegacyVersion(end)
	if !ok || rev == 0 {
		return false
	}
	_, ok = LegacyByProduct(product, build)
	return ok
}
