package sensoractive

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/sensorlink"
)

// What the vendor objects and the vendor-gated ENTITY software revision say. The worker's second GET (sensorlink.VendorObjectsFor)
// brings the value of a maker's own version or model object; it is the device's own statement and is read only through the fixed
// form of its row: a value that fits no form gives nothing, and the layouts of the sysDescr and ENTITY rows stand. A value that fits
// is written in the vendor's own naming, in the form the catalogue's operating-system rows (content/catalog/network-os.json) read
// and that inventory's lapse orders (modules/inventory lapse.go), one product name per line:
//
//	FortiOS 7.4.13, FortiSwitchOS 7.4.1, FortiManager 7.6.4, FortiAnalyzer 7.6.4, FortiAuthenticator 6.0.3, FortiADC 7.0.1,
//	PAN-OS 10.1.14-h6, NetScaler 13.1-49.15, DSM 7.2.1-69057 Update 5, TP-Link firmware 3.0.6 Build 20200805 Rel.55968,
//	AOS-CX 10.07.0005, D-Link firmware 1.50.021.
//
// For its gate the vendor object wins over what the sysDescr or the ENTITY rows said: it is the maker's own field for the value.

// vendorForm is how one row's value is read: the pattern (the value as the agent sends it) and what it is written as ($1, $2 are the
// pattern's groups).
type vendorForm struct {
	re  *regexp.Regexp
	out string
}

// fortiVersion is the x.y.z of a Fortinet version text; the build and the date after it are dropped.
const fortiVersion = `([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3})`

// panosVersion is PAN-OS's own text: release x.y.z and, after a hotfix, -hN (NVD's CPE version and update, 10.1.14 and h6).
const panosVersion = `([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}(?:-h[0-9]{1,3})?)`

// vendorForms is by the id of a row of sensorlink's table (TestVendorFormsCoverTheTable).
var vendorForms = map[string]vendorForm{
	"fortigate":          {regexp.MustCompile(`^v` + fortiVersion + `,build[0-9]{1,5}`), "FortiOS $1"},
	"fortiswitch":        {regexp.MustCompile(`(?:^| )v` + fortiVersion + `,build[0-9]{1,5}`), "FortiSwitchOS $1"},
	"fortimanager":       {regexp.MustCompile(`^v` + fortiVersion + `-build[0-9]{1,5}`), "FortiManager $1"},
	"fortianalyzer":      {regexp.MustCompile(`^v` + fortiVersion + `-build[0-9]{1,5}`), "FortiAnalyzer $1"},
	"fortiauthenticator": {regexp.MustCompile(`^v` + fortiVersion + `-build[0-9]{1,5}`), "FortiAuthenticator $1"},
	"fortiadc":           {regexp.MustCompile(`^v` + fortiVersion + `,build[0-9]{1,5}`), "FortiADC $1"},
	"panos":              {regexp.MustCompile(`^` + panosVersion + `$`), "PAN-OS $1"},
	// TP-Link's own string, "3.0.6 Build 20200805 Rel.55968"; a JetStream build adds "(s)", which is dropped.
	"tplink": {regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2} Build [0-9]{8} Rel\.[0-9]{4,6})(?:\(s\))?$`), "TP-Link firmware $1"},
	// tpSysInfoHwVersion is "<model> <hardware revision>" ("T2500G-10MPS 1.0"): the first token, in a model's shape.
	"tplink-model": {regexp.MustCompile(`^((?:TL-[A-Z]{2,4}[0-9]{3,4}[A-Z0-9-]{0,8})|(?:[A-Z]{1,3}[0-9]{3,4}[A-Z0-9-]{0,12})) [0-9]{1,2}\.[0-9]`), "$1"},
	"dsm":          {regexp.MustCompile(`^DSM ([0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9]{1,2})?-[0-9]{4,6}(?: Update [0-9]{1,2})?)$`), "DSM $1"},
	"dsm-model":    {regexp.MustCompile(`^((?:DS|RS|DVA|FS|SA|HD|UC|DX|RX)[0-9]{3,4}[A-Za-z+]{0,4})$`), "$1"},
	"netscaler":    {regexp.MustCompile(`^NetScaler NS([0-9]{1,2}\.[0-9]): Build ([0-9]{1,3}\.[0-9]{1,3})`), "NetScaler $1-$2"},
}

// entitySoftware are the makers whose entPhysicalSoftwareRev.1 of a chassis or stack is a version in one fixed form: by the
// enterprise number of the sysObjectID. Only read when entPhysicalClass.1 is 3 or 11, as the hand path requires for the model.
var entitySoftware = map[int]vendorForm{
	25461: {regexp.MustCompile(`^` + panosVersion + `$`), "PAN-OS $1"},                      // Palo Alto Networks
	47196: {regexp.MustCompile(`^[A-Z]{2}\.([0-9]{2}\.[0-9]{2}\.[0-9]{4})$`), "AOS-CX $1"},  // Aruba (AOS-CX: "ML.10.07.0005")
	171:   {regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{2}\.[0-9]{3})$`), "D-Link firmware $1"}, // D-Link: the dotted three-part form only
}

// applyVendorObjects returns the model and OS after the vendor objects and the gated ENTITY software revision have said theirs. model
// and os are what the other layouts read. f carries the cleaned sysObjectID.
func applyVendorObjects(v sensorlink.SNMPValues, f SNMPFacts, model, os string) (string, string) {
	if m := enterpriseOID.FindStringSubmatch(f.SysObjectID); m != nil {
		n, _ := strconv.Atoi(m[1])
		if class := strings.TrimSpace(v.EntClass); class == "3" || class == "11" {
			if form, ok := entitySoftware[n]; ok {
				if out, ok := form.read(cleanSNMP(v.EntSoftware)); ok {
					os = out
				}
			}
		}
	}
	for _, row := range sensorlink.VendorObjectsFor(f.SysObjectID) {
		form, ok := vendorForms[row.ID]
		val, have := v.Vendor[row.OID]
		if !ok || !have {
			continue
		}
		out, ok := form.read(cleanSNMP(val))
		if !ok {
			continue
		}
		switch row.Field {
		case sensorlink.VendorOS:
			os = out
		case sensorlink.VendorModel:
			model = out
		}
	}
	return model, os
}

// read gives the written form of val, or false when val is not of the form.
func (f vendorForm) read(val string) (string, bool) {
	m := f.re.FindStringSubmatchIndex(val)
	if m == nil {
		return "", false
	}
	return string(f.re.ExpandString(nil, f.out, val, m)), true
}
