package findings

import (
	"cmp"
	"slices"
)

// DistroAlpine is the distribution id of Alpine's rows in Vuln.Distro (feeds' alpine-osv) and of the platform list's fixed lists.
const DistroAlpine = "alpine"

// StatesAlpine says whether the device's own OS statement says Alpine Linux: the OS a person set (inventory INV-41, which
// wins), else the OS its agent reports, else its answer to Vedette's SNMP read; or a person said one of its software lines runs on
// Alpine Linux (Software.Platform, inventory INV-60: the answer to a platform question, whose package release Alpine's data then
// decides). Never the folded OS, which can be nmap's or DHCP's guess. The feeds module fetches Alpine's data only while some device
// does (DistroLister).
func StatesAlpine(a Asset) bool {
	return slices.Contains(platformsIn(cmp.Or(a.ManualOS, a.AgentOS, a.SNMPOS)), DistroAlpine) ||
		slices.ContainsFunc(a.Software, func(s Software) bool { return slices.Contains(platformsIn(s.Platform.Is), DistroAlpine) })
}
