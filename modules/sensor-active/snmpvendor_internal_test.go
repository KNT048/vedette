package sensoractive

import (
	"regexp"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/core/versionscheme"
)

const (
	oidFG = "1.3.6.1.4.1.12356.101.4.1.1.0"
	idFG  = ".1.3.6.1.4.1.12356.101.1.1000"
)

func vendorAnswer(sysObjectID string, vendor map[string]string) sensorlink.SNMPValues {
	return sensorlink.SNMPValues{SysObjectID: sysObjectID, Vendor: vendor}
}

// Every row of the fixed table has a form, and no form is for a row that is not there.
func TestVendorFormsCoverTheTable(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, r := range sensorlink.VendorTable() {
		if _, ok := vendorForms[r.ID]; !ok {
			t.Errorf("row %s has no form", r.ID)
		}
		seen[r.ID] = true
	}
	for id := range vendorForms {
		if !seen[id] {
			t.Errorf("form %s has no row", id)
		}
	}
}

// Each object's value, as its maker writes it, is read into the OS or model of the vendor's own naming; a value that is not of the form gives nothing.
func TestVendorObjectsAreReadInTheirCanonicalForm(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, sysObjectID, oid, value, os, model string
	}{
		{"FortiOS", idFG, oidFG, "v7.4.13,build2933,260929 (GA.M)", "FortiOS 7.4.13", ""},
		{"FortiOS of a FortiWiFi", ".1.3.6.1.4.1.12356.101.1.445", oidFG, "v7.2.8,build1639,240120 (GA.M)", "FortiOS 7.2.8", ""},
		{"FortiOS with no patch number", idFG, oidFG, "v7.4,build2933", "", ""},
		{"FortiOS with no build", idFG, oidFG, "v7.4.13", "", ""},
		{"a FortiProxy under the FortiGate branch", ".1.3.6.1.4.1.12356.101.1.99999", oidFG, "v7.4.13,build2933,260929 (GA.M)", "", ""},
		{"FortiSwitchOS", ".1.3.6.1.4.1.12356.106.1.2", "1.3.6.1.4.1.12356.106.4.1.1.0", "FortiSwitch-248E-POE v7.4.1,build0787,230921 (GA)", "FortiSwitchOS 7.4.1", ""},
		{"FortiManager", ".1.3.6.1.4.1.12356.103.1.64", "1.3.6.1.4.1.12356.103.2.1.7.0", "v7.6.4-build3448 250505 (GA.M)", "FortiManager 7.6.4", ""},
		{"FortiAnalyzer", ".1.3.6.1.4.1.12356.103.3.64", "1.3.6.1.4.1.12356.103.2.1.7.0", "v7.6.4-build2509 250505 (GA.M)", "FortiAnalyzer 7.6.4", ""},
		{"FortiAuthenticator", ".1.3.6.1.4.1.12356.113.1.1", "1.3.6.1.4.1.12356.113.1.3.0", "v6.0.3-build0058", "FortiAuthenticator 6.0.3", ""},
		{"FortiADC", ".1.3.6.1.4.1.12356.112.1.1", "1.3.6.1.4.1.12356.112.1.3.0", "v7.0.1,build0022,220323 (Interim)", "FortiADC 7.0.1", ""},
		{"PAN-OS with a hotfix", ".1.3.6.1.4.1.25461.2.3.30", "1.3.6.1.4.1.25461.2.1.2.1.1.0", "10.1.14-h6", "PAN-OS 10.1.14-h6", ""},
		{"PAN-OS", ".1.3.6.1.4.1.25461.2.3.30", "1.3.6.1.4.1.25461.2.1.2.1.1.0", "11.1.2", "PAN-OS 11.1.2", ""},
		{"PAN-OS, a version of two numbers", ".1.3.6.1.4.1.25461.2.3.30", "1.3.6.1.4.1.25461.2.1.2.1.1.0", "10.1", "", ""},
		{"PAN-OS, text after it", ".1.3.6.1.4.1.25461.2.3.30", "1.3.6.1.4.1.25461.2.1.2.1.1.0", "10.1.14-h6 (build 12)", "", ""},
		{"TP-Link", ".1.3.6.1.4.1.11863.5.1", "1.3.6.1.4.1.11863.6.1.1.6.0", "3.0.6 Build 20200805 Rel.55968", "TP-Link firmware 3.0.6 Build 20200805 Rel.55968", ""},
		{"TP-Link, a JetStream build", ".1.3.6.1.4.1.11863.5.1", "1.3.6.1.4.1.11863.6.1.1.6.0", "1.0.0 Build 20211229 Rel.57495(s)", "TP-Link firmware 1.0.0 Build 20211229 Rel.57495", ""},
		{"TP-Link model", ".1.3.6.1.4.1.11863.5.1", "1.3.6.1.4.1.11863.6.1.1.5.0", "T2500G-10MPS 1.0", "", "T2500G-10MPS"},
		{"TP-Link model, TL- name", ".1.3.6.1.4.1.11863.5.1", "1.3.6.1.4.1.11863.6.1.1.5.0", "TL-SG108E 6.0", "", "TL-SG108E"},
		{"TP-Link, a hardware version only", ".1.3.6.1.4.1.11863.5.1", "1.3.6.1.4.1.11863.6.1.1.5.0", "1.0", "", ""},
		{"TP-Link, a word that is no model", ".1.3.6.1.4.1.11863.5.1", "1.3.6.1.4.1.11863.6.1.1.5.0", "Switch 1.0", "", ""},
		{"DSM with its update", ".1.3.6.1.4.1.8072.3.2.10", "1.3.6.1.4.1.6574.1.5.3.0", "DSM 7.2.1-69057 Update 5", "DSM 7.2.1-69057 Update 5", ""},
		{"DSM", ".1.3.6.1.4.1.8072.3.2.10", "1.3.6.1.4.1.6574.1.5.3.0", "DSM 7.1-42962", "DSM 7.1-42962", ""},
		{"DSM, a version of nobody's DSM", ".1.3.6.1.4.1.8072.3.2.10", "1.3.6.1.4.1.6574.1.5.3.0", "Linux 5.10", "", ""},
		{"DSM model", ".1.3.6.1.4.1.8072.3.2.10", "1.3.6.1.4.1.6574.1.5.1.0", "RS2212RP+", "", "RS2212RP+"},
		{"DSM model, a host name", ".1.3.6.1.4.1.8072.3.2.10", "1.3.6.1.4.1.6574.1.5.1.0", "nas-room-2", "", ""},
		{"NetScaler", ".1.3.6.1.4.1.5951.1.1", "1.3.6.1.4.1.5951.4.1.1.1.0", "NetScaler NS13.1: Build 49.15.nc, Date: Feb 26 2024, 07:24:38", "NetScaler 13.1-49.15", ""},
		{"NetScaler, no build", ".1.3.6.1.4.1.5951.1.1", "1.3.6.1.4.1.5951.4.1.1.1.0", "NetScaler NS13.1", "", ""},
		// a key of another maker's row is not read, whatever the value says
		{"a PAN-OS value under a FortiGate id", idFG, "1.3.6.1.4.1.25461.2.1.2.1.1.0", "10.1.14", "", ""},
	} {
		model, os, _ := applyVendorObjects(vendorAnswer(c.sysObjectID, map[string]string{c.oid: c.value}), SNMPFacts{SysObjectID: strings.TrimPrefix(c.sysObjectID, ".")}, "", "")
		if os != c.os || model != c.model {
			t.Errorf("%s: model %q os %q, want %q %q", c.name, model, os, c.model, c.os)
		}
	}
}

// The ENTITY software revision is not a vendor statement: its meaning (the running image, a boot or a hardware revision) is not
// verified for PAN-OS, AOS-CX or D-Link, so it writes no OS for them; PAN-OS has its own object.
func TestEntitySoftwareWritesNoOSForGatedMakers(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ sysObjectID, class, rev string }{
		{"1.3.6.1.4.1.25461.2.3.30", "3", "10.2.3-h11"},
		{"1.3.6.1.4.1.47196.4.1.1.3.1.1", "11", "ML.10.07.0005"},
		{"1.3.6.1.4.1.171.10.137.2.1", "3", "1.01.003"},
	} {
		_, os, _ := applyVendorObjects(sensorlink.SNMPValues{SysObjectID: c.sysObjectID, EntClass: c.class, EntSoftware: c.rev}, SNMPFacts{SysObjectID: c.sysObjectID}, "", "")
		if os != "" {
			t.Errorf("%s %q: wrote %q", c.sysObjectID, c.rev, os)
		}
	}
}

// Every form of the table is rendered through the code that writes the OS, and the text it writes is read by the order the inventory
// lapses by: a network-os row for the FortiOS line, core/versionscheme's line for the others. Renaming a form breaks this, not only
// the lapse silently.
func TestEveryVendorFormWritesATextAnOrderReads(t *testing.T) {
	t.Parallel()
	examples := map[string]struct{ sysObjectID, oid, value, line string }{
		"fortigate":          {".1.3.6.1.4.1.12356.101.1.1000", "1.3.6.1.4.1.12356.101.4.1.1.0", "v7.4.13,build2933,260929 (GA.M)", "row"},
		"fortiswitch":        {".1.3.6.1.4.1.12356.106.1.2", "1.3.6.1.4.1.12356.106.4.1.1.0", "FortiSwitch-248E-POE v7.4.1,build0787,230921 (GA)", "name"},
		"fortimanager":       {".1.3.6.1.4.1.12356.103.1.64", "1.3.6.1.4.1.12356.103.2.1.7.0", "v7.6.4-build3448 250505 (GA.M)", "name"},
		"fortianalyzer":      {".1.3.6.1.4.1.12356.103.3.64", "1.3.6.1.4.1.12356.103.2.1.7.0", "v7.6.4-build2509 250505 (GA.M)", "name"},
		"fortiauthenticator": {".1.3.6.1.4.1.12356.113.1.1", "1.3.6.1.4.1.12356.113.1.3.0", "v6.0.3-build0058", "name"},
		"fortiadc":           {".1.3.6.1.4.1.12356.112.1.1", "1.3.6.1.4.1.12356.112.1.3.0", "v7.0.1,build0022,220323 (Interim)", "name"},
		"panos":              {".1.3.6.1.4.1.25461.2.3.30", "1.3.6.1.4.1.25461.2.1.2.1.1.0", "10.1.14-h6", "pan-os"},
		"tplink":             {".1.3.6.1.4.1.11863.5.1", "1.3.6.1.4.1.11863.6.1.1.6.0", "3.0.6 Build 20200805 Rel.55968", "tp-link firmware"},
		"dsm":                {".1.3.6.1.4.1.8072.3.2.10", "1.3.6.1.4.1.6574.1.5.3.0", "DSM 7.2.1-69057 Update 5", "dsm"},
		"netscaler":          {".1.3.6.1.4.1.5951.1.1", "1.3.6.1.4.1.5951.4.1.1.1.0", "NetScaler NS13.1: Build 49.15.nc, Date: Feb 26 2024", "netscaler"},
		"gaia":               {".1.3.6.1.4.1.2620.1.1", "1.3.6.1.4.1.2620.1.6.4.1.0", "R81.20", "system"},
		"sfos":               {".1.3.6.1.4.1.2604.5", "1.3.6.1.4.1.2604.5.1.1.3.0", "19.5.3 MR-3-Build652", "system"},
		"zyxel":              {".1.3.6.1.4.1.890.1.15", "1.3.6.1.4.1.890.1.15.3.1.6.0", "1.21(ABXF.1)C0 | 05/01/2025", "system"},
		"idrac":              {".1.3.6.1.4.1.674.10892.5", "1.3.6.1.4.1.674.10892.5.1.1.8.0", "6.10.30.00", "system"},
		"idrac-cmc":          {".1.3.6.1.4.1.674.10892.5", "1.3.6.1.4.1.674.10892.2.1.2.1.0", "1.20.60.60", "system"},
		"f5":                 {".1.3.6.1.4.1.3375.2.1.3.4.100", "1.3.6.1.4.1.3375.2.1.4.2.0", "17.1.1.3", "system"},
		"fabricos":           {".1.3.6.1.4.1.1588.2.1.1.1", "1.3.6.1.4.1.1588.2.1.1.1.1.6.0", "v9.1.1b", "system"},
		"zonedirector":       {".1.3.6.1.4.1.25053.3.1.5.15", "1.3.6.1.4.1.25053.1.2.1.1.1.1.18.0", "10.4.1.0 build 272", "system"},
		"unleashed":          {".1.3.6.1.4.1.25053.3.1.5.20", "1.3.6.1.4.1.25053.1.15.1.1.1.1.18.0", "200.14.6.1 build 203", "system"},
		"fireware":           {".1.3.6.1.4.1.3097.1.5.49", "1.3.6.1.4.1.3097.6.3.1.0", "12.10.4.B702842", "system"},
		"rutos":              {".1.3.6.1.4.1.8072.3.2.10", "1.3.6.1.4.1.48690.1.6.0", "RUTX_R_00.07.11.2", "system"},
	}
	for _, r := range sensorlink.VendorTable() {
		if r.Field != sensorlink.VendorOS {
			continue
		}
		ex, ok := examples[r.ID]
		if !ok {
			t.Errorf("row %s has no example", r.ID)
			continue
		}
		if r.OID != ex.oid || !sensorlink.VendorKeyAllowed(ex.sysObjectID, ex.oid) {
			t.Errorf("%s: example object %s is not the row's", r.ID, ex.oid)
		}
		_, out, maker := applyVendorObjects(vendorAnswer(ex.sysObjectID, map[string]string{ex.oid: ex.value}), SNMPFacts{SysObjectID: strings.TrimPrefix(ex.sysObjectID, ".")}, "", "")
		if out == "" {
			t.Errorf("%s: wrote nothing", r.ID)
			continue
		}
		switch ex.line {
		case "row":
			if _, ok := productid.ReadStatement(out); !ok {
				t.Errorf("%s: no network-os row reads %q", r.ID, out)
			}
		case "name": // dotted "<name> x.y.z": the inventory's first-number order reads it, and the name is the product's own
			if name, ver, _ := strings.Cut(out, " "); !strings.HasPrefix(name, "Forti") || !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(ver) {
				t.Errorf("%s: %q is not '<Forti product> x.y.z'", r.ID, out)
			}
		case "system": // the maker's system by name (productid ReadSystem), with the maker the row or the object id gives
			if maker == "" {
				maker = identifySNMP(sensorlink.SNMPValues{SysObjectID: ex.sysObjectID}).Vendor
			}
			if st, ok := productid.ReadSystem(maker, out); !ok || !st.Orderable() {
				t.Errorf("%s: %q of %q is no system statement that orders", r.ID, out, maker)
			}
		default:
			if line, _, ok := versionscheme.OSLine(out); !ok || line != ex.line {
				t.Errorf("%s: %q is read as line %q (%v), want %q", r.ID, out, line, ok, ex.line)
			}
		}
	}
}

// A NetScaler build is read to its right boundary, and the FortiSwitch form starts at the text's start.
func TestVendorFormsAreAnchored(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ id, sysObjectID, oid, value, os string }{
		{"netscaler", ".1.3.6.1.4.1.5951.1.1", "1.3.6.1.4.1.5951.4.1.1.1.0", "NetScaler NS13.1: Build 49.1500.nc", ""},
		{"netscaler", ".1.3.6.1.4.1.5951.1.1", "1.3.6.1.4.1.5951.4.1.1.1.0", "NetScaler NS13.1: Build 49.15", "NetScaler 13.1-49.15"},
		{"netscaler", ".1.3.6.1.4.1.5951.1.1", "1.3.6.1.4.1.5951.4.1.1.1.0", "NetScaler NS13.1: Build 49.15.nc", "NetScaler 13.1-49.15"},
		{"fortiswitch", ".1.3.6.1.4.1.12356.106.1.2", "1.3.6.1.4.1.12356.106.4.1.1.0", "see the notes of v7.4.1,build0787", ""},
		{"fortiswitch", ".1.3.6.1.4.1.12356.106.1.2", "1.3.6.1.4.1.12356.106.4.1.1.0", "FortiSwitch 248E v7.4.1,build0787", ""},
		{"fortiswitch", ".1.3.6.1.4.1.12356.106.1.2", "1.3.6.1.4.1.12356.106.4.1.1.0", "v7.4.1,build0787", "FortiSwitchOS 7.4.1"},
		{"idrac", ".1.3.6.1.4.1.674.10892.5", "1.3.6.1.4.1.674.10892.5.1.1.8.0", "1.20.60.60", "iDRAC10 1.20.60.60"},
		{"idrac", ".1.3.6.1.4.1.674.10892.5", "1.3.6.1.4.1.674.10892.5.1.1.8.0", "1.57.57", ""}, // an iDRAC7
		{"idrac", ".1.3.6.1.4.1.674.10892.5", "1.3.6.1.4.1.674.10892.5.1.1.8.0", "2.86.86.86", ""},
	} {
		_, os, _ := applyVendorObjects(vendorAnswer(c.sysObjectID, map[string]string{c.oid: c.value}), SNMPFacts{SysObjectID: c.sysObjectID}, "", "")
		if os != c.os {
			t.Errorf("%s %q: %q, want %q", c.id, c.value, os, c.os)
		}
	}
}

// For its gate the vendor object wins over the sysDescr and ENTITY layouts, in either order of the disagreement; a value that fits no
// form leaves them. Nothing is written for a vendor object the answer's own id does not gate.
func TestVendorObjectWinsOverTheOtherLayouts(t *testing.T) {
	t.Parallel()
	base := sensorlink.SNMPValues{
		SysDescr: "FortiGate-100E", SysObjectID: idFG, SysName: "FGT-HQ", EntClass: "3", EntModel: "FGT_100E",
		EntSoftware: "FortiGate-100E v6.4.8,build1914,211117 (GA)",
	}
	f := identifySNMP(base)
	if f.OS != "FortiOS 6.4.8" || f.Model != "FortiGate-100E" {
		t.Fatalf("without the vendor object: %+v", f)
	}
	withObj := base
	withObj.Vendor = map[string]string{oidFG: "v7.4.13,build2933,260929 (GA.M)"}
	f = identifySNMP(withObj)
	if f.OS != "FortiOS 7.4.13" || f.Model != "FortiGate-100E" || f.Vendor != "Fortinet" {
		t.Fatalf("the vendor object disagrees with the ENTITY software: %+v", f)
	}
	bad := base
	bad.Vendor = map[string]string{oidFG: "garbage"}
	if f = identifySNMP(bad); f.OS != "FortiOS 6.4.8" {
		t.Fatalf("a value of no form must leave the other layout: %+v", f)
	}
	// a DiskStation: sysDescr is the kernel line, both objects state the rest
	nas := sensorlink.SNMPValues{SysDescr: "Linux DiskStation 4.4.302+ #69057 SMP", SysObjectID: ".1.3.6.1.4.1.8072.3.2.10",
		Vendor: map[string]string{"1.3.6.1.4.1.6574.1.5.3.0": "DSM 7.2.1-69057 Update 5", "1.3.6.1.4.1.6574.1.5.1.0": "DS918+"}}
	if f = identifySNMP(nas); f.OS != "DSM 7.2.1-69057 Update 5" || f.Model != "DS918+" {
		t.Fatalf("%+v", f)
	}
}
