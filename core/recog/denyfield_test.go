package recog

import (
	"io/fs"
	"slices"
	"strings"
	"testing"

	recogdata "github.com/knt048/vedette/content/recog"
)

// The deny list's field form ("<fingerprint id> <field>") keeps the fingerprint read and suggested and names one field that is never
// applied without a click; a plain line still ends the read. Every field-form line of the shipped list names a fingerprint of the data
// and a field a reading has.
func TestDenyFieldForm(t *testing.T) {
	t.Parallel()
	s, err := LoadFS(embeddedPlus(t, "deny.txt", "snmp_sysdescr:f4adb955 model\n"))
	if err != nil {
		t.Fatal(err)
	}
	const jetdirect = "HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD149,EEPROM JOL25090080,CIDATE 06/17/2025"
	r, ok := s.ReadSNMP("", jetdirect)
	if !ok || r.Model != "JD149" || r.FP("model") != "snmp_sysdescr:f4adb955" {
		t.Fatalf("the fingerprint is no longer read: %+v %v", r, ok)
	}
	if !s.FieldDenied("snmp_sysdescr:f4adb955", "model") || s.FieldDenied("snmp_sysdescr:f4adb955", "vendor") || s.Denied("snmp_sysdescr:f4adb955") {
		t.Error("the field form is read as something else")
	}
	raw, err := fs.ReadFile(recogdata.Files, "deny.txt")
	if err != nil {
		t.Fatal(err)
	}
	full, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, f := range Files {
		ids = append(ids, full.IDsOf(f)...)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		id, field, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok || strings.HasPrefix(id, "#") {
			continue
		}
		if !slices.Contains(ids, id) || !slices.Contains([]string{"vendor", "model", "hint"}, field) {
			t.Errorf("deny.txt %q: no such fingerprint or field", line)
		}
	}
}

// HardwareVendor: a fingerprint that names the hardware's maker (a D-Link switch) against one whose maker is the system's (Cisco IOS,
// Solaris on a PC).
func TestHardwareVendor(t *testing.T) {
	t.Parallel()
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]bool{
		"Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)": false,
		"SunOS hostname 5.11 11.3 i86pc":                     false,
		"DGS-1250-28X Gigabit Ethernet Smart Managed Switch": true,
	} {
		m, ok := s.Read(SNMPSysDescr, text)
		if !ok {
			t.Fatalf("%q not read", text)
		}
		if got := s.HardwareVendor(m.ID); got != want {
			t.Errorf("%q (%s): hardware vendor %v", text, m.ID, got)
		}
	}
	n := 0
	for _, f := range Files {
		for _, id := range s.IDsOf(f) {
			if s.HardwareVendor(id) {
				n++
			}
		}
	}
	if n < 100 {
		t.Errorf("only %d fingerprints name a hardware vendor", n)
	}
}
