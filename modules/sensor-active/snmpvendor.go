package sensoractive

import (
	"cmp"
	"regexp"
	"strings"

	"github.com/knt048/vedette/core/sensorlink"
)

// What the vendor objects say. The worker's second GET (sensorlink.VendorObjectsFor)
// brings the value of a maker's own version or model object; it is the device's own statement and is read only through the fixed
// form of its row: a value that fits no form gives nothing, and the layouts of the sysDescr and ENTITY rows stand. A value that fits
// is written in the vendor's own naming, in the form the catalogue's operating-system rows (content/catalog/network-os.json) read
// and that inventory's lapse orders (modules/inventory lapse.go), one product name per line:
//
//	FortiOS 7.4.13, FortiSwitchOS 7.4.1, FortiManager 7.6.4, FortiAnalyzer 7.6.4, FortiAuthenticator 6.0.3, FortiADC 7.0.1,
//	PAN-OS 10.1.14-h6, NetScaler 13.1-49.15, DSM 7.2.1-69057 Update 5, TP-Link firmware 3.0.6 Build 20200805 Rel.55968,
//	Gaia R81.20, SFOS 19.5.3, uOS 1.21(ABXF.1), iDRAC9 6.10.30.00, BIG-IP 17.1.1.3, Fabric OS 9.1.1b, ZoneDirector
//	10.4.1.0, Unleashed 200.14.6.1, RutOS 00.07.11.2 and the models of TP-Link and Synology.
//
// For its gate the vendor object wins over what the sysDescr or the ENTITY rows said: it is the maker's own field for the value.

// vendorForm is how one row's value is read: the pattern (the value as the agent sends it) and what it is written as ($1, $2 are the
// pattern's groups).
type vendorForm struct {
	re  *regexp.Regexp
	out string
	// maker is whose object it is, for a row asked of the agents any maker's device may run (Net-SNMP): the device's maker when
	// its object id names none.
	maker string
	// arm is what is written instead on a device whose description names an ARM kernel, for a system its maker builds apart for its
	// small appliances.
	arm string
	// or reads a value re does not fit, when one object states releases of two products.
	or *vendorForm
}

// fortiVersion is the x.y.z of a Fortinet version text; the build and the date after it are dropped.
const fortiVersion = `([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3})`

// panosVersion is PAN-OS's own text: release x.y.z and, after a hotfix, -hN (NVD's CPE version and update, 10.1.14 and h6).
const panosVersion = `([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}(?:-h[0-9]{1,3})?)`

var idracForm = vendorForm{
	re: regexp.MustCompile(`^([3-7]\.[0-9]{2}(?:\.[0-9]{2}){1,2})$`), out: "iDRAC9 $1",
	or: &vendorForm{re: regexp.MustCompile(`^(1\.[0-9]{2}(?:\.[0-9]{2}){2})$`), out: "iDRAC10 $1"}, // "1.57.57" is an iDRAC7's
}

// vendorForms is by the id of a row of sensorlink's table (TestVendorFormsCoverTheTable).
var vendorForms = map[string]vendorForm{
	"fortigate":          {re: regexp.MustCompile(`^v` + fortiVersion + `,build[0-9]{1,5}`), out: "FortiOS $1"},
	"fortiswitch":        {re: regexp.MustCompile(`^(?:[A-Za-z0-9-]+ )?v` + fortiVersion + `,build[0-9]{1,5}`), out: "FortiSwitchOS $1"},
	"fortimanager":       {re: regexp.MustCompile(`^v` + fortiVersion + `-build[0-9]{1,5}`), out: "FortiManager $1"},
	"fortianalyzer":      {re: regexp.MustCompile(`^v` + fortiVersion + `-build[0-9]{1,5}`), out: "FortiAnalyzer $1"},
	"fortiauthenticator": {re: regexp.MustCompile(`^v` + fortiVersion + `-build[0-9]{1,5}`), out: "FortiAuthenticator $1"},
	"fortiadc":           {re: regexp.MustCompile(`^v` + fortiVersion + `,build[0-9]{1,5}`), out: "FortiADC $1"},
	"panos":              {re: regexp.MustCompile(`^` + panosVersion + `$`), out: "PAN-OS $1"},
	// TP-Link's own string, "3.0.6 Build 20200805 Rel.55968"; a JetStream build adds "(s)", which is dropped.
	"tplink": {re: regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2} Build [0-9]{8} Rel\.[0-9]{4,6})(?:\(s\))?$`), out: "TP-Link firmware $1"},
	// tpSysInfoHwVersion is "<model> <hardware revision>" ("T2500G-10MPS 1.0"): the first token, in a model's shape.
	"tplink-model": {re: regexp.MustCompile(`^((?:TL-[A-Z]{2,4}[0-9]{3,4}[A-Z0-9-]{0,8})|(?:[A-Z]{1,3}[0-9]{3,4}[A-Z0-9-]{0,12})) [0-9]{1,2}\.[0-9]`), out: "$1"},
	"dsm":          {re: regexp.MustCompile(`^DSM ([0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9]{1,2})?-[0-9]{4,6}(?: Update [0-9]{1,2})?)$`), out: "DSM $1", maker: "Synology"},
	"dsm-model":    {re: regexp.MustCompile(`^((?:DS|RS|DVA|FS|SA|HD|UC|DX|RX)[0-9]{3,4}[A-Za-z+]{0,4})$`), out: "$1"},
	"netscaler":    {re: regexp.MustCompile(`^NetScaler NS([0-9]{1,2}\.[0-9]): Build ([0-9]{1,3}\.[0-9]{1,3})(?:[^0-9]|$)`), out: "NetScaler $1-$2"},
	"gaia":         {re: regexp.MustCompile(`^(R[0-9]{2}(?:\.[0-9]{1,2})?)$`), out: "Gaia $1", maker: "Check Point", arm: "Gaia Embedded $1"},
	// "20.0.3 MR-3-Build427": the release is what the lists name, the maintenance words repeat its last number.
	"sfos": {re: regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3})(?: |$)`), out: "SFOS $1"},
	// uOS releases carry no "V", as the other systems of Zyxel do, whose releases one object states alike.
	"zyxel": {re: regexp.MustCompile(`^([12]\.[0-9]{2}\([A-Z]{4}\.[0-9]{1,2}\))(?:C[0-9]{1,2})?(?: |$)`), out: "uOS $1", maker: "Zyxel"},
	// iDRAC's generation is its release's first number: 3 to 7 are iDRAC9, 1 with four numbers is iDRAC10 (2, and 1 with three, are the 12th
	// and 13th servers' and name none).
	"idrac":        idracForm,
	"idrac-cmc":    idracForm,
	"f5":           {re: regexp.MustCompile(`^([0-9]{1,2}(?:\.[0-9]{1,2}){2,3})$`), out: "BIG-IP $1"},
	"fabricos":     {re: regexp.MustCompile(`^v([0-9]\.[0-9]\.[0-9][a-z]?[0-9]?)$`), out: "Fabric OS $1"},
	"zonedirector": {re: regexp.MustCompile(`^([0-9]{1,2}(?:\.[0-9]{1,3}){3}) build [0-9]{1,5}$`), out: "ZoneDirector $1"},
	"unleashed":    {re: regexp.MustCompile(`^([0-9]{3}(?:\.[0-9]{1,3}){3}) build [0-9]{1,5}$`), out: "Unleashed $1"},
	// "12.10.4.B702842": the release, then the build. A cluster's text that names two releases is read as neither.
	"fireware": {re: regexp.MustCompile(`^v?([0-9]{2}(?:[0-9]{2})?(?:\.[0-9]{1,2}){1,2})(?:[. ]B?[0-9]{4,8})?$`), out: "Fireware $1"},
	// "RUT9_R_00.07.06.16" is release 7.06.16, as the lists write it.
	"rutos": {re: regexp.MustCompile(`^[A-Z0-9]{3,8}_R_00\.0?([0-9]{1,2}(?:\.[0-9]{1,2}){1,3})$`), out: "RutOS $1", maker: "Teltonika"},
}

// applyVendorObjects returns the model and OS after the vendor objects have said theirs, and the maker a row that answered names
// (vendorForm.maker). model and os are what the other layouts read. f carries the cleaned sysObjectID.
func applyVendorObjects(v sensorlink.SNMPValues, f SNMPFacts, model, os string) (string, string, string) {
	maker := ""
	for _, row := range sensorlink.VendorObjectsFor(f.SysObjectID) {
		form, ok := vendorForms[row.ID]
		val, have := v.Vendor[row.OID]
		if !ok || !have {
			continue
		}
		if form.arm != "" && strings.Contains(f.SysDescr, " armv") {
			form.out = form.arm
		}
		out, ok := form.read(cleanSNMP(val))
		if !ok {
			continue
		}
		maker = cmp.Or(maker, form.maker)
		switch row.Field {
		case sensorlink.VendorOS:
			os = out
		case sensorlink.VendorModel:
			model = out
		}
	}
	return model, os, maker
}

// read gives the written form of val, or false when val is not of the form.
func (f vendorForm) read(val string) (string, bool) {
	m := f.re.FindStringSubmatchIndex(val)
	if m == nil {
		if f.or != nil {
			return f.or.read(val)
		}
		return "", false
	}
	return string(f.re.ExpandString(nil, f.out, val, m)), true
}
