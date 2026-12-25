//go:build perf

package sensoractive

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/knt048/vedette/core/sensorlink"
)

// Scratch, never committed: what the box reads in real SNMP answers (SNMP_IN: a list of answers; SNMP_OUT: the facts).
func TestZZSNMP(t *testing.T) {
	if os.Getenv("SNMP_IN") == "" {
		t.Skip()
	}
	raw, err := os.ReadFile(os.Getenv("SNMP_IN"))
	if err != nil {
		t.Fatal(err)
	}
	var in []struct {
		ID                                                                 string `json:"id"`
		SysDescr, SysObjectID, EntPhysicalSoftwareRev, EntPhysicalModelName string
		VendorObjects                                                       map[string]string `json:"vendor_objects"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	out := map[string]SNMPFacts{}
	for _, a := range in {
		v := sensorlink.SNMPValues{SysDescr: a.SysDescr, SysObjectID: a.SysObjectID, EntSoftware: a.EntPhysicalSoftwareRev, EntModel: a.EntPhysicalModelName, Vendor: map[string]string{}}
		if a.EntPhysicalModelName != "" || a.EntPhysicalSoftwareRev != "" {
			v.EntClass = "3"
		}
		for k, x := range a.VendorObjects {
			if sensorlink.VendorKeyAllowed(a.SysObjectID, k) { // the worker asks for these only
				v.Vendor[k] = x
			}
			if k == "1.3.6.1.4.1.14988.1.1.4.4.0" {
				v.OSVersion = x
			}
		}
		out[a.ID] = identifySNMP(v)
	}
	b, _ := json.MarshalIndent(out, "", " ")
	_ = os.WriteFile(os.Getenv("SNMP_OUT"), b, 0o600)
}
