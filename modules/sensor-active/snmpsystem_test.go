package sensoractive

import (
	"testing"

	"github.com/knt048/vedette/core/sensorlink"
)

// The maker from the registry, the system from the fingerprints, and neither a bare family nor a general-purpose system.
func TestIdentifySNMP_SystemsOfAnyMaker(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, oid, descr, maker, model, os string
	}{
		{"a fingerprint of ours", "1.3.6.1.4.1.14823.1.1.32", "ArubaOS Version 8.6.0.4", "Aruba", "", "ArubaOS 8.6.0.4"},
		{"a maker the reviewed table has no row for names its system", "1.3.6.1.4.1.8072.3.2.10", "Linux TS-453D 5.0.1", "QNAP", "", "QNAP QTS 5.0.1"},
		{"a model's firmware", "1.3.6.1.4.1.7367", "DrayTek Corporation, Router Model: Vigor2865, Version: 4.4.1, Build Date/Time:Jan 01 2023", "DrayTek", "Vigor2865", "DrayTek Vigor2865 firmware 4.4.1"},
		{"the maker from the registry alone", "1.3.6.1.4.1.368.1.1", "", "Axis Communications", "", ""},
		{"a general-purpose system", "1.3.6.1.4.1.8072.3.2.10", "Linux gw 5.15.0-91-generic #101-Ubuntu SMP x86_64", "", "", "Ubuntu"},
		{"a kernel is no system of the maker", "1.3.6.1.4.1.2604.5", "Linux localhost 4.14.38 #2 SMP x86_64", "Sophos", "", ""},
	} {
		f := identifySNMP(sensorlink.SNMPValues{SysObjectID: c.oid, SysDescr: c.descr})
		if f.Vendor != c.maker || f.Model != c.model || f.OS != c.os {
			t.Errorf("%s: maker %q model %q os %q, want %q %q %q", c.name, f.Vendor, f.Model, f.OS, c.maker, c.model, c.os)
		}
	}
}
