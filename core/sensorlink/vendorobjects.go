package sensorlink

import (
	"slices"
	"strings"
)

// The vendor objects: the software version or model that some makers' own SNMP objects state and their sysDescr does not. When a
// job allows it (SNMPJob.VendorObjects, which core sets only for a worker whose heartbeat says snmp_vendor) and the first GET of
// snmpObjects was answered, not refused, the worker looks the answer's sysObjectID up here and sends one more GET of the objects of
// the rows that match (at most MaxVendorObjects). The table is fixed code shared by the worker, which sends from it, and by core,
// which refuses an answer that carries a key the table does not give for that sysObjectID: no object identifier ever comes from the wire.
// The rows state facts of the makers' public MIB files (an object identifier and its name); no MIB text is copied.

// MaxVendorObjects is the most objects one second GET carries.
const MaxVendorObjects = 6

// MaxVendorValue is the longest value of a vendor object core accepts (an SNMP DisplayString is at most 255 octets, RFC 2579).
const MaxVendorValue = 255

// VendorField is what a vendor object states.
type VendorField string

// The fields a vendor object can state.
const (
	VendorOS    VendorField = "os"    // the software version of the device's operating system
	VendorModel VendorField = "model" // the device's model
)

// VendorObject is one object of a maker's MIB. ID names the row (the interpretation of its value is in sensor-active), OID is the
// scalar's instance as dotted numbers without a leading dot, Object is its name in the MIB, and Gate says which sysObjectIDs it is
// asked of.
type VendorObject struct {
	ID     string
	OID    string
	Object string
	Field  VendorField
	gate   func(sysObjectID string) bool
}

// vendorTable is the fixed table, in the order its objects are sent. Net-SNMP and UCD agents (8072, 2021) are asked for Synology's
// objects because a DiskStation answers with its agent's number, not Synology's.
var vendorTable = []VendorObject{
	{ID: "fortigate", OID: "1.3.6.1.4.1.12356.101.4.1.1.0", Object: "fgSysVersion", Field: VendorOS, gate: fortiGateModelID},
	{ID: "fortiswitch", OID: "1.3.6.1.4.1.12356.106.4.1.1.0", Object: "fsSysVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.12356.106")},
	{ID: "fortimanager", OID: "1.3.6.1.4.1.12356.103.2.1.7.0", Object: "fmSysVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.12356.103.1")},
	{ID: "fortianalyzer", OID: "1.3.6.1.4.1.12356.103.2.1.7.0", Object: "fmSysVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.12356.103.3")},
	{ID: "fortiauthenticator", OID: "1.3.6.1.4.1.12356.113.1.3.0", Object: "facSysVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.12356.113")},
	{ID: "fortiadc", OID: "1.3.6.1.4.1.12356.112.1.3.0", Object: "fadcSysVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.12356.112")},
	{ID: "panos", OID: "1.3.6.1.4.1.25461.2.1.2.1.1.0", Object: "panSysSwVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.25461")},
	{ID: "tplink", OID: "1.3.6.1.4.1.11863.6.1.1.6.0", Object: "tpSysInfoSwVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.11863")},
	{ID: "tplink-model", OID: "1.3.6.1.4.1.11863.6.1.1.5.0", Object: "tpSysInfoHwVersion", Field: VendorModel, gate: under("1.3.6.1.4.1.11863")},
	{ID: "dsm", OID: "1.3.6.1.4.1.6574.1.5.3.0", Object: "version", Field: VendorOS, gate: under("1.3.6.1.4.1.8072", "1.3.6.1.4.1.2021")},
	{ID: "dsm-model", OID: "1.3.6.1.4.1.6574.1.5.1.0", Object: "modelName", Field: VendorModel, gate: under("1.3.6.1.4.1.8072", "1.3.6.1.4.1.2021")},
	{ID: "netscaler", OID: "1.3.6.1.4.1.5951.4.1.1.1.0", Object: "sysBuildVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.5951")},
	{ID: "gaia", OID: "1.3.6.1.4.1.2620.1.6.4.1.0", Object: "svnVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.2620", "1.3.6.1.4.1.8072", "1.3.6.1.4.1.2021")},
	{ID: "sfos", OID: "1.3.6.1.4.1.2604.5.1.1.3.0", Object: "sfosDeviceFWVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.2604.5")},
	{ID: "zyxel", OID: "1.3.6.1.4.1.890.1.15.3.1.6.0", Object: "sysSwVersionString", Field: VendorOS, gate: under("1.3.6.1.4.1.890", "1.3.6.1.4.1.8072")},
	{ID: "idrac", OID: "1.3.6.1.4.1.674.10892.5.1.1.8.0", Object: "racFirmwareVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.674.10892.5")},
	{ID: "idrac-cmc", OID: "1.3.6.1.4.1.674.10892.2.1.2.1.0", Object: "drsFirmwareVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.674.10892.5")},
	{ID: "f5", OID: "1.3.6.1.4.1.3375.2.1.4.2.0", Object: "sysProductVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.3375")},
	{ID: "fabricos", OID: "1.3.6.1.4.1.1588.2.1.1.1.1.6.0", Object: "swFirmwareVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.1588")},
	{ID: "zonedirector", OID: "1.3.6.1.4.1.25053.1.2.1.1.1.1.18.0", Object: "ruckusZDSystemVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.25053.3.1.5")},
	{ID: "unleashed", OID: "1.3.6.1.4.1.25053.1.15.1.1.1.1.18.0", Object: "ruckusUnleashedSystemVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.25053.3.1.5")},
	{ID: "fireware", OID: "1.3.6.1.4.1.3097.6.3.1.0", Object: "wgSoftwareVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.3097")},
	{ID: "rutos", OID: "1.3.6.1.4.1.48690.1.6.0", Object: "fwVersion", Field: VendorOS, gate: under("1.3.6.1.4.1.48690", "1.3.6.1.4.1.8072", "1.3.6.1.4.1.2021")},
}

// VendorTable is a copy of the table, for tests and for core's interpretation to check it covers every row.
func VendorTable() []VendorObject { return append([]VendorObject(nil), vendorTable...) }

// VendorObjectsFor is the objects asked of an agent whose sysObjectID is id (with or without a leading dot), in table order, at most
// MaxVendorObjects.
func VendorObjectsFor(id string) []VendorObject {
	id = strings.TrimPrefix(strings.TrimSpace(id), ".")
	var out []VendorObject
	for _, o := range vendorTable {
		if o.gate(id) && len(out) < MaxVendorObjects && !slices.ContainsFunc(out, func(x VendorObject) bool { return x.OID == o.OID }) {
			out = append(out, o)
		}
	}
	return out
}

// VendorKeyAllowed says whether an answer from an agent with sysObjectID id may carry a value under key (a dotted object identifier
// without a leading dot): it is one of the objects VendorObjectsFor gives for that id.
func VendorKeyAllowed(id, key string) bool {
	for _, o := range VendorObjectsFor(id) {
		if o.OID == key {
			return true
		}
	}
	return false
}

// under is a gate on sysObjectIDs equal to or below one of the prefixes (a whole number of components).
func under(prefixes ...string) func(string) bool {
	return func(id string) bool {
		for _, p := range prefixes {
			if id == p || strings.HasPrefix(id, p+".") {
				return true
			}
		}
		return false
	}
}

// fortiGateModelID gates the FortiOS version object on the FortiGate models: 1.3.6.1.4.1.12356.101.1.<n> with n a child of fgModel in
// FORTINET-FORTIGATE-MIB (the copy with SHA-256 9ff90fc12e91ed1b752dd0505a3718a4ac41d08a02585686231312d59f3b07c7, LAST-UPDATED
// 202504040000Z). FortiProxy can answer the FortiGate objects under the same branch while NVD keeps it a product of its own, so the
// branch alone is not the gate: an identifier outside the list gets no FortiOS reading. FortiWiFi models are in the list.
func fortiGateModelID(id string) bool {
	const p = "1.3.6.1.4.1.12356.101.1."
	rest, ok := strings.CutPrefix(id, p)
	if !ok {
		return false
	}
	n, _, _ := strings.Cut(rest, ".")
	return fortiGateModels[n]
}

var fortiGateModels = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Split(strings.NewReplacer(" ", "", "\n", "", "\t", "").Replace(fgModelIDs), ",") {
		m[n] = true
	}
	return m
}()

const fgModelIDs = `
	30, 40, 45, 46, 47, 60, 61, 65, 66, 70, 441, 442, 443, 444, 445, 446, 447, 448, 450, 451, 452, 453, 454, 455,
	456, 457, 458, 459, 460, 461, 462, 463, 626, 639, 640, 641, 642, 643, 644, 645, 646, 647, 648, 649, 661, 662,
	663, 664, 701, 702, 704, 705, 826, 827, 841, 842, 843, 844, 845, 846, 847, 848, 849, 850, 851, 852, 853, 854,
	900, 940, 941, 942, 943, 944, 945, 1000, 1001, 1005, 1006, 1041, 1042, 1043, 1201, 1202, 2009, 2010, 2011,
	2012, 2013, 2014, 3006, 3007, 3008, 4004, 4007, 4008, 4009, 4010, 4011, 5004, 5005, 5006, 6004, 6005, 6006,
	6007, 6008, 8004, 9001, 9002, 10005, 10006, 10007, 10008, 10009, 12000, 15000, 15001, 15002, 15003, 15004,
	18000, 18001, 20000, 25000, 26000, 26001, 26002, 30000, 30001, 30002, 30003, 30004, 30005, 31000, 32000,
	32010, 32011, 34001, 34011, 35001, 35011, 35012, 36001, 36011, 37000, 37001, 37011, 38001, 38002, 38006,
	38101, 38150, 39001, 39007, 39601, 39801, 39804, 42002, 44001, 44002, 48000, 48001, 48003, 50015, 50016,
	50017, 60001, 70001, 71201, 80000, 80001, 80002, 80003, 80004, 80005, 80006, 80007, 80008, 80009, 80010,
	80011, 80012, 80013, 80014, 80015, 80016, 80019, 80020, 80021, 80022, 80023, 80024, 80025, 80030, 90007,
	90008, 90019, 90021, 90022, 90025, 90026, 90027, 90070, 90071, 90081
`
