package sensoractive

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/core/sensorlink"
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
		model, os := applyVendorObjects(vendorAnswer(c.sysObjectID, map[string]string{c.oid: c.value}), SNMPFacts{SysObjectID: strings.TrimPrefix(c.sysObjectID, ".")}, "", "")
		if os != c.os || model != c.model {
			t.Errorf("%s: model %q os %q, want %q %q", c.name, model, os, c.model, c.os)
		}
	}
}

// The ENTITY software revision of a chassis or stack is read for the makers that write one version form in it, and only then.
func TestEntitySoftwareIsReadOnlyForAChassisOfAGatedMaker(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, sysObjectID, class, rev, os string }{
		{"PAN-OS chassis", "1.3.6.1.4.1.25461.2.3.30", "3", "10.2.3-h11", "PAN-OS 10.2.3-h11"},
		{"PAN-OS stack", "1.3.6.1.4.1.25461.2.3.30", "11", "10.2.3", "PAN-OS 10.2.3"},
		{"PAN-OS, a module", "1.3.6.1.4.1.25461.2.3.30", "9", "10.2.3", ""},
		{"PAN-OS, no class", "1.3.6.1.4.1.25461.2.3.30", "", "10.2.3", ""},
		{"AOS-CX", "1.3.6.1.4.1.47196.4.1.1.3.1.1", "11", "ML.10.07.0005", "AOS-CX 10.07.0005"},
		{"AOS-CX, another shape", "1.3.6.1.4.1.47196.4.1.1.3.1.1", "11", "FL.10.07", ""},
		{"D-Link three-part", "1.3.6.1.4.1.171.10.137.2.1", "3", "1.50.021", "D-Link firmware 1.50.021"},
		{"D-Link, 1.50018 is not re-dotted", "1.3.6.1.4.1.171.10.137.2.1", "3", "1.50018", ""},
		{"D-Link, a bootloader style", "1.3.6.1.4.1.171.10.137.2.1", "3", "1.10-B09", ""},
		{"another maker", "1.3.6.1.4.1.2636.1.1.1.2.31", "3", "10.2.3", ""},
	} {
		_, os := applyVendorObjects(sensorlink.SNMPValues{SysObjectID: c.sysObjectID, EntClass: c.class, EntSoftware: c.rev}, SNMPFacts{SysObjectID: c.sysObjectID}, "", "")
		if os != c.os {
			t.Errorf("%s: %q, want %q", c.name, os, c.os)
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
