package main

import (
	"testing"

	"github.com/knt048/vedette/core/cvereadings"
)

func TestSameProduct(t *testing.T) {
	for _, c := range []struct {
		record, reading, maker string
		want                   bool
	}{
		{"Adobe Photoshop", "Photoshop", "Adobe", true},
		{"Workstation", "VMware Workstation", "VMware", true},
		{"Intel(R) Chipset Software", "Chipset Software", "Intel", true},
		{"VX800v v1.0", "VX800v", "TP-Link", true},
		{"VxWorks 7", "VxWorks", "Wind River", true},
		{"EDocman extension for Joomla", "EDocman", "joomdonation.com", true},
		{"nltk/nltk", "nltk", "nltk", true},
		{"SABBATIC app", "SABBATIC", "SABBATIC", true},
		{"Router QN-I-470", "QN-I-470", "Quantum Networks", true},
		{"Chamillo LMS", "Chamilo LMS", "Chamilo", true},
		{"Hramony SASE", "Harmony SASE", "checkpoint", true},
		// a host, a plugin, a suite, a component, another product of the maker
		{"Mattermost", "Legal Hold", "Mattermost", false},
		{"Jenkins", "Jenkins Git Plugin", "Jenkins", false},
		{"Git Plugin for Jenkins", "Jenkins", "Jenkins", false},
		{"Red Hat OpenShift AI (RHOAI)", "ModelScope", "Red Hat", false},
		{"SAP NetWeaver (Visual Composer development server)", "NetWeaver", "SAP", false},
		{"Apache Lounge Windows", "HTTP Server", "Apache", false},
		{"React Native Reanimated", "React Native Worklets", "swmansion", false},
		{"ServiceNow AI Platform", "SR - CSM - Task Plan Templates", "ServiceNow", false},
		{"Sierra Wireless", "AirLink ES450", "Sierra Wireless", false},
		{"Nut/Net TCP/IP Stack", "Nut/OS", "Ethernut", false},
		{"Acme Server", "Acme", "Other", false},
		{"Scout", "Scout 5400", "Indian", false},
		{"ZXDU68 S302", "ZXDU68 S202", "ZTE", false},
	} {
		if got := sameProduct(c.record, c.reading, c.maker); got != c.want {
			t.Errorf("sameProduct(%q, %q) = %v", c.record, c.reading, got)
		}
	}
}

func TestUnderRecordName(t *testing.T) {
	c := newRDChecker(nil)
	read := []cvereadings.Affected{{Vendor: "Quill", Product: "Flow", Versions: []cvereadings.Version{{Version: "0", LessThan: "4.0"}}}}
	rec := func(entries ...cvereadings.Stated) cvereadings.Record {
		return cvereadings.Record{CVE: "CVE-2026-2097", Text: "Quill Flow before 4.0.", Affected: entries}
	}
	got := c.underRecordName(rec(cvereadings.Stated{Vendor: "Quill", Product: "Quill Flow"}), read)
	if len(got) != 2 || got[1].Product != "Quill Flow" || got[1].Versions[0] != read[0].Versions[0] {
		t.Fatalf("%+v", got)
	}
	got = c.underRecordName(rec(cvereadings.Stated{Vendor: "Quill Labs", Product: "Flow"}), read)
	if len(got) != 2 || got[1].Vendor != "Quill Labs" {
		t.Fatalf("maker: %+v", got)
	}
	for name, entries := range map[string][]cvereadings.Stated{
		"two products":  {{Vendor: "Quill", Product: "Quill Flow"}, {Vendor: "Quill", Product: "Ledger"}},
		"nothing named": {{Vendor: "n/a", Product: "n/a"}},
		"a system":      {{Vendor: "Quill", Product: "Linux"}},
		"another":       {{Vendor: "Quill", Product: "Suite"}},
		"the same":      {{Vendor: "quill", Product: "flow"}},
	} {
		if got := c.underRecordName(rec(entries...), read); len(got) != 1 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
