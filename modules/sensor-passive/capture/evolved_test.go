package capture

import "testing"

// A Junos OS Evolved switch's real description reads as its model and an OS that keeps the "-EVO" mark, which no network-os row
// reads as Junos OS and which the Junos row names as an OS it must not be taken for (ruled_out_by): the inventory then lets no
// announcement of the device rule other systems out. Source: a QFX5130-32CD on Junos OS Evolved 22.2R3-S1.3, sysDescr.0 of LibreNMS
// tests/snmpsim/junos_qfx5130-32cd-evo.snmprec (https://github.com/librenms/librenms).
func TestParseSysDesc_JunosOSEvolvedKeepsItsMark(t *testing.T) {
	t.Parallel()
	model, os := ParseSysDesc("Juniper Networks, Inc. qfx5130-32cd , kernel JUNOS 22.2R3-S1.3-EVO, Copyright (c) 1996-2023 Juniper Networks, Inc.")
	if model != "QFX5130-32CD" || os != "JUNOS 22.2R3-S1.3-EVO" {
		t.Fatalf("model %q, os %q", model, os)
	}
}
