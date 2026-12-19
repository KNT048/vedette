package inventory

import "testing"

// The Windows build a scan reads from a device's NTLM answer lands on the line the device's agent reports its full build on, in every
// form the scan writes it: the release core/winrel decides (with its NVD CPE), or "Windows (build N)" when the build is a client and a
// server release, or one the table does not know. One line, two readings: Resolve then keeps the agent's (rule 4a).
func TestNTLMReadingJoinsTheAgentsWindowsLine(t *testing.T) {
	t.Parallel()
	keys := []string{"microsoft|windows"}
	agent := SoftwareItem{Display: "Windows 11 24H2", Vendor: "microsoft", Product: "Windows 11 24H2", Version: "10.0.26100.9711",
		CPE: "cpe:2.3:o:microsoft:windows_11_24h2:10.0.26100.9711:*:*:*:*:*:x64:*", KevKeys: keys}
	want, _ := identify(agent, "osquery")
	if want.productKey == "" {
		t.Fatalf("the agent's line has no product key: %+v", want)
	}
	for _, it := range []SoftwareItem{
		{Display: "Windows 11 24H2", Vendor: "microsoft", Product: "Windows 11 24H2", Version: "10.0.26100", CPE: "cpe:2.3:o:microsoft:windows_11_24h2:10.0.26100:*:*:*:*:*:*:*", KevKeys: keys, Instance: instanceNTLM},
		{Display: "Windows 11 24H2 / Server 2025", Vendor: "microsoft", Product: "Windows (build 26100)", Version: "10.0.26100", KevKeys: keys, Instance: instanceNTLM},
		{Display: "Windows (build 28000)", Vendor: "microsoft", Product: "Windows (build 28000)", Version: "10.0.28000", KevKeys: keys, Instance: instanceNTLM},
	} {
		got, _ := identify(it, "nmap")
		if got.productKey != want.productKey || got.line != want.line {
			t.Errorf("%s: product key %q line %q, want the agent's %q %q", it.Product, got.productKey, got.line, want.productKey, want.line)
		}
		if m := matchKeys(got.productKey, false); len(m) == 0 {
			t.Errorf("%s: no match key", it.Product)
		}
	}
}
