package sensoractive

import (
	"testing"

	"github.com/knt048/vedette/core/sensorlink"
)

// A Fortinet device's sysDescr is the description its admin typed: one token there is its model only in a Fortinet model's shape (the
// long name or the short form of its object names); a site or room label is no model. Another maker's one-token description stays its
// model, and a RouterOS description that states the version without the channel gives the board and the version. The strings are
// written for this test in each vendor's layout.
func TestIdentifySNMPBareDescription(t *testing.T) {
	t.Parallel()
	const forti, fortiAP, netgear = ".1.3.6.1.4.1.12356.101.1.10004", ".1.3.6.1.4.1.12356.120.10.231", ".1.3.6.1.4.1.4526.100.4.50"
	for _, c := range []struct {
		descr, oid, model, os string
	}{
		{"FortiGate-70G", forti, "FortiGate-70G", ""},
		{"FortiWiFi-50G-5G", forti, "FortiWiFi-50G-5G", ""},
		{"FGT_70G_POE", forti, "FGT_70G_POE", ""},
		{"FortiAP-432G", fortiAP, "FortiAP-432G", ""},
		{"HQ-FLOOR3-WEST-AP07", fortiAP, "", ""}, // the admin's label
		{"SITE-B-FW2", forti, "", ""},
		{"Rack4", forti, "", ""},
		{"SITE-B-FW2", netgear, "SITE-B-FW2", ""}, // another maker: the shapes alone decide (a label of an unlisted shape passes)
		{"GS724TPv3", netgear, "GS724TPv3", ""},
		{"RouterOS RB750Gr3 7.16.2", ".1.3.6.1.4.1.14988.1", "RB750Gr3", "RouterOS 7.16.2"},
	} {
		f := identifySNMP(sensorlink.SNMPValues{SysDescr: c.descr, SysObjectID: c.oid})
		if f.Model != c.model || f.OS != c.os {
			t.Errorf("%q under %s: model %q os %q; want %q %q", c.descr, c.oid, f.Model, f.OS, c.model, c.os)
		}
	}
	// the ENTITY-MIB chassis model of a FortiGate whose sysDescr is a label still gives the model
	f := identifySNMP(sensorlink.SNMPValues{SysDescr: "BRANCH-12", SysObjectID: forti, EntClass: "3", EntModel: "FGT_70G"})
	if f.Model != "FGT_70G" {
		t.Errorf("model %q, want the chassis model", f.Model)
	}
}
