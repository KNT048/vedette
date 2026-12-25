package productid

import "testing"

func TestMakerKey_EverySpellingOfOneMakerIsOne(t *testing.T) {
	for _, tc := range []struct{ a, b string }{
		{"Fortinet, Inc.", "fortinet"},
		{"Fortinet Technologies Inc", "Fortinet"},
		{"Fortinet Technologies (Canada) ULC", "fortinet"},
		{"Zabbix SIA", "zabbix"},
		{"Bytedance Pte. Ltd.", "bytedance"},
		{"Cisco Systems, Inc", "cisco"},
		{"Intel Corporate", "intel"},
		{"Intel Corporation", "intel"},
		{"Microsoft Corp.", "microsoft"},
		{"CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US", "microsoft"},
		{"Grafana Labs", "grafana"},
		{"Nmap Project", "nmap"},
		{"Net-SNMP 5.5.0", "net-snmp"},
		{"Python Software Foundation", "python"},
		{"Tim Kosse <tim.kosse@filezilla-project.org>", "tim_kosse"},
		{"Google\\Chrome", "google"},
		{"Hewlett Packard Enterprise (HPE)", "hp"},
		{"HP Inc.", "hpe"},
		{"Hangzhou Hikvision Digital Technology Co.,Ltd.", "hikvision"},
		{"Grandstream Networks, Inc.", "grandstream"},
		{"Palo Alto Networks", "paloaltonetworks"},
		{"Routerboard.com", "MikroTik"},
		{"Zoom Communications, Inc.", "zoom"},
		{"WireGuard LLC", "wireguard"},
		{"Brother", "brotherindustries"},
		{"Zoom Video Communications, Inc.", "zoom"},
		{"Western Digital", "westerndigital"},
		{"Western Digital Technologies, Inc.", "western_digital"},
		{"Advanced Micro Devices, Inc.", "amd"},
		{"Brother Industries, Ltd.", "brother_industries"},
		{"sudo_project", "Sudo"},
		{"Fortinet", "fortinet"},
		{"Northwind s.r.o.", "northwind"}, // a legal form written with dots or a slash
		{"Northwind, spol. s r.o.", "northwind"},
		{"NORTHWIND S.p.A.", "northwind"},
		{"Northwind B.V.", "northwind"},
		{"Northwind A/S", "northwind"},
		{"Northwind U.S. L.P.", "northwind"},
		{"Northwind Corporation Pvt. Ltd.", "northwindcorp"},
		{"The Northwind Foundation", "thenorthwind"}, // a record's vendor is stored as one word
		{"The Northwind Project", "thenorthwindproject"},
		{"The Northwind Authors", "northwind"},
		{"Northwind Project Developers", "northwind_project"},
		{"Northwind Inc. & Contributors", "northwind"},
	} {
		if !SameMakerName(tc.a, tc.b) {
			t.Errorf("%q and %q: keys %q and %q, want one maker", tc.a, tc.b, MakerKey(tc.a), MakerKey(tc.b))
		}
		if !SameMaker(tc.a, tc.b) {
			t.Errorf("SameMaker(%q, %q) = false", tc.a, tc.b)
		}
	}
}

func TestMakerKey_TwoMakersStayTwo(t *testing.T) {
	for _, tc := range []struct{ a, b string }{
		{"Fortinet, Inc.", "Fortra"},
		{"Microsoft Corporation", "Micro Focus"},
		{"Apple Inc.", "Applied Signal"},
		{"Zoom Communications, Inc.", "Zoho Corporation"},
		{"Cisco Systems", "Citrix Systems"},
		{"", ""},
		{"Northwind A", "Northwind"}, // one letter is a name's, not a legal form
		{"Theta", "ta"},
	} {
		if SameMakerName(tc.a, tc.b) {
			t.Errorf("%q and %q: both %q, want two makers", tc.a, tc.b, MakerKey(tc.a))
		}
	}
}

func TestLooseKey_OneProductHoweverEachListWritesIt(t *testing.T) {
	for _, tc := range []struct{ v1, p1, v2, p2 string }{
		{"Zabbix SIA", "Zabbix Agent (64-bit)", "zabbix", "zabbix_agent"},
		{"DBeaver Corp", "DBeaver 25.1.0", "dbeaver", "dbeaver"},
		{"Grafana Labs", "Alloy v1.12.2", "grafana", "alloy"},
		{"Intel Corporation", "Intel(R) Computing Improvement Program", "intel", "computing_improvement_program"},
		{"Fortinet, Inc.", "FortiClient VPN", "Fortinet", "FortiClient VPN"},
		{"Fortinet Technologies Inc", "FortiOS", "fortinet", "fortios"},
		{"Microsoft Corporation", "Microsoft .NET Runtime - 6.0.16 (x64)", "microsoft", ".net_runtime"},
		{"Zalo", "Zalo", "zalo", "zalo"},
		{"WireGuard LLC", "WireGuard", "wireguard", "wireguard"},
		{"hp", "integrated lights-out 4 firmware", "hp", "integrated_lights-out_4"},
		{"Net-SNMP 5.7.0", "Net-SNMP 5.7.0", "net-snmp", "net-snmp"},
		{"PCRE", "PCRE2", "pcre", "pcre2"},
		{"Hewlett Packard Enterprise", "HPE OneView", "hpe", "oneview"},
		{"Hewlett Packard Enterprise", "HPE OneView", "hpe", "hpe_oneview"},
		{"HPE", "HPE iLO Amplifier Pack", "hpe", "ilo_amplifier_pack"},
		{"Hewlett Packard Enterprise", "HPE Smart Storage Administrator", "hp", "smart_storage_administrator"},
		{"Ubiquiti Inc.", "UBNT Discovery Tool", "ubiquiti", "discovery_tool"},
		{"Ubiquiti Inc.", "UniFi Network", "ui", "unifi_network"},
		{"Python Software Foundation", "Python 3.13", "python", "python"},
		{"kernel.org", "util-linux", "kernel", "util-linux"},
		{"Microsoft Corporation", "Microsoft.WindowsNotepad", "microsoft", "windows_notepad"},
		{"Brother Industries, Ltd.", "Brother iPrint&Scan", "brother", "iprint\\&scan"},
	} {
		a, b := LooseKey(tc.v1, tc.p1), LooseKey(tc.v2, tc.p2)
		if a == "" || a != b {
			t.Errorf("%q %q is %q, %q %q is %q: want one", tc.v1, tc.p1, a, tc.v2, tc.p2, b)
		}
	}
}

func TestLooseKey_AnotherWordIsAnotherProduct(t *testing.T) {
	for _, tc := range []struct{ v1, p1, v2, p2 string }{
		{"Fortinet", "FortiClient", "Fortinet", "FortiClient EMS"},
		{"Microsoft", "Windows 10", "Microsoft", "Windows 11"},
		{"Microsoft", "SQL Server 2019", "Microsoft", "SQL Server 2022"},
		{"Zabbix SIA", "Zabbix Agent", "zabbix", "zabbix_server"},
		{"Fortinet", "FortiOS", "Fortra", "FortiOS"},
		{"PCRE", "PCRE2", "pcre", "pcre"},
		{"PCRE", "PCRE2", "pcre", "2"},
		{"HP Inc.", "HPE OneView", "hp", "eoneview"},
	} {
		if a, b := LooseKey(tc.v1, tc.p1), LooseKey(tc.v2, tc.p2); a == b {
			t.Errorf("%q %q and %q %q are both %q: want two", tc.v1, tc.p1, tc.v2, tc.p2, a)
		}
	}
}

func TestSameProductKey(t *testing.T) {
	if !SameProductKey("fortinet, inc.|fortios", "Fortinet|FortiOS") {
		t.Error("an exploited list's key and a card maker's line key of one product differ")
	}
	if SameProductKey("fortinet|fortios", "fortinet|forticlient") {
		t.Error("two products of one maker are one")
	}
	if !KeyOfMaker("fortinet technologies inc|forticlient vpn", "Fortinet") {
		t.Error("a key of a maker's legal name is not the maker's")
	}
}

func TestSameName(t *testing.T) {
	if !SameName("Zoom Communications, Inc.", "Zoom Workplace", "zoom", "workplace") || !SameName("acme", "widget", "Acme", "Widget") {
		t.Error("one product under two spellings is two")
	}
	if SameName("zoom", "workplace", "zoom", "rooms") {
		t.Error("two products are one")
	}
}
