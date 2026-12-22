package sensoractive

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/winrel"
	"github.com/knt048/vedette/modules/sensor-active/nmapargv"
)

// What a device scan records from nmap's output (kind, OS, software with CPE) and, when it records no software, exactly
// why. The fixtures are hand-written in the shape of real nmap 7.94 output for each kind of device; no network is scanned.
func TestIdentifiedFromRealOutputShapes(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("192.168.10.20")
	for _, c := range []struct {
		file   string
		gentle bool
		kind   string   // the kind observation, "" for none
		cpes   []string // CPEs of the software recorded, in order
		found  []string // lines of Found
		why    string
	}{
		// The OS of a fingerprint is a guess: one row per OS without the generation (iOS 15 and 16 are one row), never a version.
		{file: "iphone.xml", kind: "smartphone", cpes: []string{"cpe:/o:apple:iphone_os"},
			found: []string{"Operating system: Apple iOS 15.0 - 16.1 (Darwin 21.0.0 - 22.1.0)", "Type: smartphone"}, why: WhyOSGuess},
		// "Microsoft Windows RPC" and the other banners with no version are open services, not software.
		{file: "windows.xml", kind: "pc", cpes: []string{"cpe:/o:microsoft:windows_10"},
			found: []string{"Operating system: Microsoft Windows 10 1607", "Type: pc"}, why: WhyOSGuess},
		// The versions shape (no -O) on a Windows 11 PC: RDP's NTLM answer names the release and the build; the keyed line
		// carries the build without its monthly update revision (findings: the patch level is unknown), so no software decides it.
		{file: "windows11.xml", kind: "pc", cpes: []string{"cpe:2.3:o:microsoft:windows_11_23h2:10.0.22631:*:*:*:*:*:*:*"},
			found: []string{"Operating system: Microsoft Windows 11 23H2 (build 22631)", "Type: pc"}, why: WhyOSNoPatch},
		// Linux "general purpose" gives no kind (review H2): Linux also runs embedded and OT devices.
		{file: "device.xml", cpes: []string{"cpe:/a:openbsd:openssh:8.9p1", "cpe:/a:apache:http_server:2.4.52", "", "cpe:/o:linux:linux_kernel"},
			found: []string{"Operating system: Linux 5.4 - 5.15", "Software: OpenSSH 8.9p1", "Software: Apache httpd 2.4.52", "Software: Squid http proxy 5.7"}},
		// Review M3: a device (h:) or application (a:) CPE is software even without a version: product matches on edge appliances.
		{file: "fortigate.xml", kind: "firewall", cpes: []string{"cpe:/h:fortinet:fortigate", "cpe:/o:fortinet:fortios"},
			found: []string{"Operating system: Fortinet FortiGate-60F firewall (FortiOS 7.2)", "Type: firewall", "Software: FortiGate firewall http config"}, why: WhyOSGuess},
		{file: "printer.xml", why: WhyOSUnsure},
		{file: "noversion.xml", why: WhyNoVersion},
		{file: "filtered.xml", why: WhyFiltered},
		{file: "closed.xml", why: WhyNoOpenPorts},
		{file: "down.xml", why: WhyHostDown},
		{file: "timedout.xml", why: WhyTimedOut},
		{file: "fragile.xml", gentle: true, why: WhyGentleOnly},
	} {
		t.Run(c.file, func(t *testing.T) {
			t.Parallel()
			all, err := parseNmapXML(fixture(t, c.file))
			if err != nil {
				t.Fatal(err)
			}
			hosts := onlyTargets(all, []netip.Addr{ip, netip.MustParseAddr("192.168.10.30")}) // fragile.xml is the printer at .30
			addr := ip
			if c.file == "fragile.xml" {
				addr = netip.MustParseAddr("192.168.10.30")
			}
			shape := nmapargv.Normal
			if c.gentle {
				shape = nmapargv.Gentle
			}
			found, why := identified(hosts, addr, shape)
			if why != c.why || strings.Join(found, "\n") != strings.Join(c.found, "\n") {
				t.Errorf("identified = %q, %q\nwant %q, %q", found, why, c.found, c.why)
			}
			var kind string
			var cpes []string
			if i := slices.IndexFunc(hosts, func(h host) bool { return h.addr == addr }); i >= 0 {
				for _, o := range deviceObservations(hosts[i], shape) {
					if o.Field == observe.Kind {
						kind = o.Value
					}
				}
				if !c.gentle {
					for _, s := range softwareOf(hosts[i]) {
						cpes = append(cpes, s.CPE)
					}
				}
			}
			if kind != c.kind || !slices.Equal(cpes, c.cpes) {
				t.Errorf("kind %q software CPEs %q, want %q %q", kind, cpes, c.kind, c.cpes)
			}
		})
	}
}

// A FortiGate becomes maker Fortinet (nmap's MAC table), OS FortiOS with the version nmap gives (7.2) and type firewall.
// With no sure fingerprint, the OS its admin page names (cpe:/o:fortinet:fortios) is still recorded as its OS row.
func TestFortiGateIsIdentified(t *testing.T) {
	t.Parallel()
	hosts, err := parseNmapXML(fixture(t, "fortigate.xml"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[observe.Field]string{}
	for _, o := range deviceObservations(hosts[0], nmapargv.Normal) {
		got[o.Field] = o.Value
	}
	if got[observe.Vendor] != "Fortinet" || got[observe.OS] != "Fortinet FortiGate-60F firewall (FortiOS 7.2)" || got[observe.Kind] != "firewall" {
		t.Errorf("observations = %v", got)
	}
	osRows := func(h host) []string {
		var out []string
		for _, s := range softwareOf(h) {
			if strings.HasPrefix(s.CPE, "cpe:/o:") {
				out = append(out, fmt.Sprintf("%s|%s|%s|%s|guess=%v|%s", s.Vendor, s.Product, s.Version, s.CPE, s.Guess, s.Instance))
			}
		}
		return out
	}
	// Review H1: "7.2" is the OS generation of the fingerprint, never a version; the row is a guess and gets no match keys.
	if got := osRows(hosts[0]); !slices.Equal(got, []string{"fortinet|fortios||cpe:/o:fortinet:fortios|guess=true|"}) {
		t.Errorf("OS software = %v", got)
	}
	unsure := hosts[0]
	unsure.matches = nil // the fingerprint failed and the service gave no version: no OS row at all
	if got := osRows(unsure); len(got) != 0 {
		t.Errorf("OS software without a fingerprint = %v, want none", got)
	}
	unsure.ports = slices.Clone(unsure.ports)
	// -sV read the service's version: the OS row is real and read on that service's port, but the version is the CPE's own, never the
	// service's (a "Cisco SSH 1.25" banner names IOS; 1.25 is the SSH server's): this CPE has none, so the match asks for it
	unsure.ports[1].version = "7.2.5"
	inst := observe.PortInstance(unsure.ports[1].number)
	if got := osRows(unsure); !slices.Equal(got, []string{"fortinet|fortios||cpe:/o:fortinet:fortios|guess=false|" + inst}) {
		t.Errorf("OS software from a versioned service whose CPE has no version = %v", got)
	}
	unsure.ports[1].cpes = []string{"cpe:/o:fortinet:fortios:7.2.5"} // the CPE states the release: that is the row's version
	if got := osRows(unsure); !slices.Equal(got, []string{"fortinet|fortios|7.2.5|cpe:/o:fortinet:fortios|guess=false|" + inst}) {
		t.Errorf("OS software from a CPE with its release = %v", got)
	}
	unsure.ports[1].version = "" // the CPE's release alone is enough
	if got := osRows(unsure); !slices.Equal(got, []string{"fortinet|fortios|7.2.5|cpe:/o:fortinet:fortios|guess=false|" + inst}) {
		t.Errorf("OS software from a CPE with its release, no service version = %v", got)
	}
	// a second service names the same OS: one reading per port, so the line knows both services; its own banner version is not the OS's
	unsure.ports[1].version = "7.2.5"
	unsure.ports[0].cpes, unsure.ports[0].version, unsure.ports[0].proto = []string{"cpe:/o:fortinet:fortios"}, "1.25", "tcp"
	rows := osRows(unsure)
	if len(rows) != 2 || rows[0] == rows[1] || slices.ContainsFunc(rows, func(r string) bool { return strings.Contains(r, "1.25") }) {
		t.Errorf("one OS named by two services = %v, want one reading per port and never a service's version", rows)
	}
}

// An OS guess below minOSAccuracy is not recorded: not as the OS, not as a kind, not as software (a wrong OS gives wrong findings).
func TestUnsureOSGuessIsNotRecorded(t *testing.T) {
	t.Parallel()
	hosts, err := parseNmapXML(fixture(t, "printer.xml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range deviceObservations(hosts[0], nmapargv.Normal) {
		if o.Field == observe.OS || o.Field == observe.Kind {
			t.Errorf("recorded %s=%q from an 84%% guess", o.Field, o.Value)
		}
	}
	if sw := softwareOf(hosts[0]); len(sw) != 0 {
		t.Errorf("software from an 84%% guess: %v", sw)
	}
	if hosts[0].closed != 997 || hosts[0].filtered != 0 {
		t.Errorf("closed %d filtered %d, want 997 and 0", hosts[0].closed, hosts[0].filtered)
	}
}

// Scan now's identification of a device the person picked. A device discovery scans normally keeps the normal scan; a
// fragile one gets only the gentle scan; one whose kind is unknown gets the normal scan at a quarter of the rate (the pick
// is the consent); a refusal of origin, address or scope is passed on and nothing runs.
func TestPickedPlan(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		dec  Decision
		kind nmapargv.Kind
		rate int
		why  string
	}{
		{"classified", Decision{Allowed: true, Rate: 100, Reason: "ok"}, nmapargv.Normal, 100, ""},
		{"unknown, first scan", Decision{Allowed: true, Rate: 1, Reason: "first_gentle_scan", FirstGentle: true, Unclassified: true}, nmapargv.Versions, 25, ""},
		{"unknown, after its gentle scan", Decision{Reason: reasonUnclassifiedPassive, Unclassified: true}, nmapargv.Versions, 25, ""},
		{"fragile, first scan", Decision{Allowed: true, Rate: 1, Reason: "first_gentle_scan", FirstGentle: true, Fragile: true}, nmapargv.Gentle, 1, ""},
		{"fragile and unknown", Decision{Reason: reasonFragilePassive, Fragile: true, Unclassified: true}, nmapargv.Gentle, 1, ""},
		{"never, before its gentle scan", Decision{Allowed: true, Rate: 1, Reason: "first_gentle_scan", FirstGentle: true, Unclassified: true, Never: true}, 0, 0, "regular_scan_never"},
		{"never, fragile", Decision{Reason: reasonFragilePassive, Fragile: true, Never: true}, 0, 0, "regular_scan_never"},
		{"never", Decision{Reason: "regular_scan_never", Never: true}, 0, 0, "regular_scan_never"},
		{"another first gentle scan", Decision{Allowed: true, Rate: 1, Reason: "first_gentle_scan", FirstGentle: true}, nmapargv.Gentle, 1, ""},
		{"by hand", Decision{Reason: "declared_by_hand", Unclassified: true}, 0, 0, "declared_by_hand"},
		{"out of scope", Decision{Reason: "out_of_scope"}, 0, 0, "out_of_scope"},
	} {
		kind, rate, why := pickedPlan(c.dec, 100, false)
		if kind != c.kind || rate != c.rate || why != c.why {
			t.Errorf("%s: %v %d %q, want %v %d %q", c.name, kind, rate, why, c.kind, c.rate, c.why)
		}
	}
}

// The NTLM answer is untrusted text from the device. Only the two NTLM scripts of an open port are read, only a version of the
// form major.minor.build is kept (never a name: TestNTLMNamesAreNotRead), a value longer than maxElemLen is dropped, and the parse
// never fails the batch for a script.
func TestNTLMAnswerIsReadFailClosed(t *testing.T) {
	t.Parallel()
	hosts, err := parseNmapXML(fixture(t, "windows11.xml"))
	if err != nil {
		t.Fatal(err)
	}
	// the closed port's http-ntlm-info (6.1.7601, "forged") and the open port's smb-os-discovery are ignored
	if got := hosts[0].ntlm; got != (ntlmInfo{version: "10.0.22631", port: 3389}) {
		t.Fatalf("ntlm = %+v", got)
	}
	doc := func(elems string) []byte {
		return []byte(`<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.168.10.20" addrtype="ipv4"/><ports>` +
			`<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/><script id="rdp-ntlm-info" output="">` +
			elems + `</script></port></ports></host></nmaprun>`)
	}
	for name, c := range map[string]struct {
		elems string
		want  ntlmInfo
	}{
		"build with revision":   {`<elem key="Product_Version">10.0.22631.4317</elem>`, ntlmInfo{}},
		"not a version":         {`<elem key="Product_Version">Windows 11</elem>`, ntlmInfo{}},
		"leading text":          {`<elem key="Product_Version">x10.0.22631</elem>`, ntlmInfo{}},
		"too long":              {`<elem key="Product_Version">10.0.` + strings.Repeat("1", 300) + `</elem>`, ntlmInfo{}},
		"name with a space":     {`<elem key="DNS_Computer_Name">evil name</elem>`, ntlmInfo{}},
		"name with a bidi mark": {"<elem key=\"NetBIOS_Computer_Name\">PC\u202eEXE</elem>", ntlmInfo{}},
		"other key":             {`<elem key="OS">10.0.22631</elem>`, ntlmInfo{}},
		"the first value wins":  {`<elem key="Product_Version">10.0.20348</elem><elem key="Product_Version">6.1.7601</elem>`, ntlmInfo{version: "10.0.20348", port: 3389}},
		"names only":            {`<elem key="NetBIOS_Computer_Name">SRV1</elem><elem key="DNS_Computer_Name">srv1.corp.example</elem>`, ntlmInfo{}},
	} {
		hosts, err := parseNmapXML(doc(c.elems))
		if err != nil {
			t.Errorf("%s: the batch failed: %v", name, err)
			continue
		}
		if hosts[0].ntlm != c.want {
			t.Errorf("%s: ntlm = %+v, want %+v", name, hosts[0].ntlm, c.want)
		}
	}
}

// An NTLM CHALLENGE also carries the device's names (its computer, domain and forest names: MS-NLMP AV pairs). None is read or
// stored, on any scan shape: only the version is kept, and no host name comes from the answer.
func TestNTLMNamesAreNotRead(t *testing.T) {
	t.Parallel()
	doc := []byte(`<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.168.10.20" addrtype="ipv4"/><ports>` +
		`<port protocol="tcp" portid="135"><state state="open"/><service name="msrpc"/></port>` +
		`<port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port>` +
		`<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/><script id="rdp-ntlm-info" output="">` +
		`<elem key="Target_Name">CORP</elem><elem key="NetBIOS_Domain_Name">CORP</elem><elem key="NetBIOS_Computer_Name">DESK-7</elem>` +
		`<elem key="DNS_Domain_Name">corp.example</elem><elem key="DNS_Computer_Name">desk-7.corp.example</elem>` +
		`<elem key="DNS_Tree_Name">corp.example</elem><elem key="Product_Version">10.0.22631</elem>` +
		`</script></port></ports></host></nmaprun>`)
	hosts, err := parseNmapXML(doc)
	if err != nil {
		t.Fatal(err)
	}
	if got := hosts[0].ntlm; got != (ntlmInfo{version: "10.0.22631", port: 3389}) {
		t.Errorf("ntlm = %+v, want only the version", got)
	}
	for _, shape := range []nmapargv.Kind{nmapargv.Normal, nmapargv.Versions, nmapargv.GentleTitles} {
		for _, o := range deviceObservations(hosts[0], shape) {
			if o.Field == observe.Hostname || strings.Contains(strings.ToLower(o.Value), "corp") || strings.Contains(strings.ToLower(o.Value), "desk-7") {
				t.Errorf("%s: a name from the NTLM answer was recorded: %+v", shape.Name(), o)
			}
		}
	}
}

// The Windows release a build names, and what each records. A build only a client or only Windows Server has gives that
// release and its type; a build both share names both and gives no type (review M2), unless the device is a domain controller
// (88 and 389 open); a build the table does not know is "Windows" with its build, no type. A 10.0 build is one keyed line, the build
// without its revision (instance ntlm, never a guess): the release core/winrel decides with its NVD CPE, or "Windows (build N)" with
// no CPE when the build is both releases or none; an older release (6.x) stays nmap's guess.
func TestWindowsFromNTLM(t *testing.T) {
	t.Parallel()
	ports := func(ns ...int) []portInfo {
		out := []portInfo{{number: 3389, proto: "tcp", name: "ms-wbt-server", product: "Microsoft Terminal Services"}}
		for _, n := range ns {
			out = append(out, portInfo{number: n, proto: "tcp", name: "x"})
		}
		return out
	}
	for _, c := range []struct {
		version string
		ports   []int
		display string
		kind    string
		// the software line: its product, display and CPE; guess for an older release's row
		product, swDisplay, cpe string
		guess                   bool
	}{
		{"10.0.22631", nil, "Microsoft Windows 11 23H2 (build 22631)", "pc", "Windows 11 23H2", "Windows 11 23H2", "cpe:2.3:o:microsoft:windows_11_23h2:10.0.22631:*:*:*:*:*:*:*", false},
		{"10.0.19045", nil, "Microsoft Windows 10 22H2 (build 19045)", "pc", "Windows 10 22H2", "Windows 10 22H2", "cpe:2.3:o:microsoft:windows_10_22h2:10.0.19045:*:*:*:*:*:*:*", false},
		{"10.0.20348", nil, "Microsoft Windows Server 2022 (build 20348)", "server", "Windows Server 2022", "Windows Server 2022", "cpe:2.3:o:microsoft:windows_server_2022:10.0.20348:*:*:*:*:*:*:*", false},
		{"10.0.26100", nil, "Microsoft Windows 11 24H2 / Server 2025 (build 26100)", "", "Windows (build 26100)", "Windows 11 24H2 / Server 2025", "", false},
		{"10.0.26100", []int{88, 389}, "Microsoft Windows Server 2025 (build 26100)", "server", "Windows Server 2025", "Windows Server 2025", "cpe:2.3:o:microsoft:windows_server_2025:10.0.26100:*:*:*:*:*:*:*", false},
		{"10.0.17763", nil, "Microsoft Windows 10 1809 / Server 2019 (build 17763)", "", "Windows (build 17763)", "Windows 10 1809 / Server 2019", "", false},
		{"10.0.17763", []int{88, 389}, "Microsoft Windows Server 2019 (build 17763)", "server", "Windows Server 2019", "Windows Server 2019", "cpe:2.3:o:microsoft:windows_server_2019:10.0.17763:*:*:*:*:*:*:*", false},
		{"10.0.14393", nil, "Microsoft Windows 10 1607 / Server 2016 (build 14393)", "", "Windows (build 14393)", "Windows 10 1607 / Server 2016", "", false},
		{"10.0.27000", nil, "Microsoft Windows (build 27000)", "", "Windows (build 27000)", "Windows (build 27000)", "", false},
		{"10.0.27000", []int{88, 389}, "Microsoft Windows Server (build 27000)", "server", "Windows (build 27000)", "Windows (build 27000)", "", false},
		{"6.1.7601", nil, "Microsoft Windows 7 / Server 2008 R2 (build 7601)", "", "windows", "Microsoft Windows 7 / Server 2008 R2 (build 7601)", "cpe:/o:microsoft:windows", true},
		{"6.3.9600", []int{88, 389}, "Microsoft Windows Server 2012 R2 (build 9600)", "server", "windows server", "Microsoft Windows Server 2012 R2 (build 9600)", "cpe:/o:microsoft:windows_server", true},
		{"5.1.2600", nil, "Microsoft Windows (build 2600)", "", "windows", "Microsoft Windows (build 2600)", "cpe:/o:microsoft:windows", true},
	} {
		h := host{addr: netip.MustParseAddr("192.168.10.20"), ports: ports(c.ports...), ntlm: ntlmInfo{version: c.version, port: 3389}}
		got := map[observe.Field]string{}
		for _, o := range deviceObservations(h, nmapargv.Normal) {
			got[o.Field] = o.Value
		}
		if got[observe.OS] != c.display || got[observe.Kind] != c.kind || got[observe.Hostname] != "" {
			t.Errorf("%s %v: observations %v, want %q %q", c.version, c.ports, got, c.display, c.kind)
		}
		sw := softwareOf(h)
		if len(sw) != 1 || sw[0].Display != c.swDisplay || sw[0].Version != c.version || sw[0].Guess != c.guess || sw[0].Vendor != "microsoft" ||
			sw[0].Product != c.product || sw[0].CPE != c.cpe {
			t.Errorf("%s %v: software %+v, want %q %q %q guess %v", c.version, c.ports, sw, c.product, c.swDisplay, c.cpe, c.guess)
			continue
		}
		if keyed := !c.guess; keyed && (sw[0].Instance != observe.InstanceNTLM || !slices.Equal(sw[0].KevKeys, []string{"microsoft|windows"})) {
			t.Errorf("%s: the build line %+v is not the keyed ntlm reading", c.version, sw[0])
		}
	}
}

// The NTLM version is the build without its revision on every path: whatever the CHALLENGE says, a keyed line's version is exactly
// what core/winrel reads as a build without its revision ("patch level unknown" in findings), or the line is nmap's guess.
func FuzzNTLMVersionNeverHasARevision(f *testing.F) {
	for _, v := range []string{"10.0.26100", "10.0.22631", "6.1.7601", "10.0.123", "10.0.26100.7092", "10.0.026100", "11.0.26100"} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v string) {
		h := host{addr: netip.MustParseAddr("192.168.10.20"), ports: []portInfo{{number: 135, proto: "tcp"}, {number: 445, proto: "tcp"}, {number: 3389, proto: "tcp"}}}
		h.setNTLM(3389, "Product_Version", v)
		for _, s := range softwareOf(h) {
			if s.Guess {
				continue
			}
			if _, ok := winrel.ParseBuildVersion(s.Version); !ok || s.Instance != observe.InstanceNTLM {
				t.Fatalf("%q: a keyed line %+v whose version is not a build without its revision", v, s)
			}
		}
	})
}

// Review M1: an NTLM answer names the OS only when something else on the device says Windows. FreeRDP (gnome-remote-desktop) on
// Linux answers 6.1.7601: with a sure Linux fingerprint, or OpenSSH's Linux OS CPE, or no Microsoft product on that port and no
// 135+445, the answer is ignored and the Linux fingerprint stays.
func TestNTLMNeedsCorroboration(t *testing.T) {
	t.Parallel()
	linux := []osMatch{{name: "Linux 5.0 - 6.2", accuracy: 98, classes: []osClass{{typ: "general purpose", vendor: "Linux", family: "Linux", accuracy: 98, cpes: []string{"cpe:/o:linux:linux_kernel:5"}}}}}
	rdp := portInfo{number: 3389, proto: "tcp", name: "ms-wbt-server"}
	msRDP := rdp
	msRDP.product = "Microsoft Terminal Services"
	ssh := portInfo{number: 22, proto: "tcp", product: "OpenSSH", version: "9.6p1 Ubuntu 3ubuntu13", cpes: []string{"cpe:/a:openbsd:openssh:9.6p1", "cpe:/o:linux:linux_kernel"}}
	smb := []portInfo{{number: 135, proto: "tcp"}, {number: 445, proto: "tcp"}}
	ntlm := ntlmInfo{version: "6.1.7601", port: 3389}
	for _, c := range []struct {
		name    string
		ports   []portInfo
		matches []osMatch
		os      string
	}{
		{"FreeRDP with a sure Linux fingerprint", []portInfo{ssh, rdp}, linux, "Linux 5.0 - 6.2"},
		{"a Microsoft banner does not beat a Linux fingerprint", []portInfo{msRDP}, linux, "Linux 5.0 - 6.2"},
		{"OpenSSH names Linux (versions scan, no -O)", []portInfo{ssh, msRDP}, nil, ""},
		{"no Microsoft product on that port, no 135+445", []portInfo{rdp}, nil, ""},
		{"Microsoft product on the port that answered", []portInfo{msRDP}, nil, "Microsoft Windows 7 / Server 2008 R2 (build 7601)"},
		{"135 and 445 open", append([]portInfo{rdp}, smb...), nil, "Microsoft Windows 7 / Server 2008 R2 (build 7601)"},
	} {
		h := host{addr: netip.MustParseAddr("192.168.10.31"), ports: c.ports, matches: c.matches, ntlm: ntlm}
		os := ""
		for _, o := range deviceObservations(h, nmapargv.Normal) {
			if o.Field == observe.OS {
				os = o.Value
			}
		}
		if os != c.os {
			t.Errorf("%s: OS %q, want %q", c.name, os, c.os)
		}
		if _, why := identified([]host{h}, h.addr, nmapargv.Normal); c.os == "" && why == WhyOSNoPatch {
			t.Errorf("%s: the reason still sends the person to add Windows", c.name)
		}
	}
}

// With no NTLM answer and no sure fingerprint, RPC (135) and SMB (445) together give the type at a passive hint's rank, and
// never an OS: the test network's .49 without RDP. One of the two alone gives nothing.
func TestWindowsPortRuleGivesOnlyTheType(t *testing.T) {
	t.Parallel()
	hosts, err := parseNmapXML(fixture(t, "windows11.xml"))
	if err != nil {
		t.Fatal(err)
	}
	h := hosts[0]
	h.ntlm = ntlmInfo{}
	var kinds []string
	for _, o := range deviceObservations(h, nmapargv.Versions) {
		switch o.Field {
		case observe.Kind:
			kinds = append(kinds, fmt.Sprintf("%s@%.2f", o.Value, o.Confidence))
		case observe.OS:
			t.Errorf("the port rule recorded an OS: %q", o.Value)
		}
	}
	if !slices.Equal(kinds, []string{"pc@0.40"}) {
		t.Errorf("kinds = %v, want pc at 0.4", kinds)
	}
	if sw := softwareOf(h); len(sw) != 0 {
		t.Errorf("software from the port rule: %+v", sw)
	}
	if _, why := identified([]host{h}, h.addr, nmapargv.Versions); why != WhyNoVersion {
		t.Errorf("why = %q, want %q", why, WhyNoVersion)
	}
	h.ports = slices.DeleteFunc(slices.Clone(h.ports), func(p portInfo) bool { return p.number == 135 })
	for _, o := range deviceObservations(h, nmapargv.Versions) {
		if o.Field == observe.Kind {
			t.Errorf("445 alone gave the type %q", o.Value)
		}
	}
}

// Review H1: the port rule never runs after a gentle or a normal scan. Source nmap outranks passive in the inventory, so a kind it
// gave would turn a printer, PLC or camera that passive data typed (and whose gentle scan saw 135 and 445) into a pc that is no
// longer fragile and gets the full scan. Only the versions scan, which is only for a device whose kind is still unknown, may use it.
func TestPortRuleNeverAfterAGentleOrNormalScan(t *testing.T) {
	t.Parallel()
	h := host{addr: netip.MustParseAddr("192.168.10.30"), ports: []portInfo{{number: 135, proto: "tcp"}, {number: 445, proto: "tcp"}, {number: 9100, proto: "tcp"}}}
	for _, shape := range []nmapargv.Kind{nmapargv.Gentle, nmapargv.Normal} {
		for _, o := range deviceObservations(h, shape) {
			if o.Field == observe.Kind {
				t.Errorf("%s scan recorded kind %q at %.2f", shape.Name(), o.Value, o.Confidence)
			}
		}
	}
	if found, why := identified([]host{h}, h.addr, nmapargv.Gentle); len(found) != 0 || why != WhyGentleOnly {
		t.Errorf("gentle identified = %q %q", found, why)
	}
}

// What the box's own versions scan reads of a device of unknown type never gives it a type that opens the normal scans; one that keeps
// it careful stays, and so does everything that is no type.
func TestAutomaticVersionsScanLiftsNoCare(t *testing.T) {
	var in []observe.Observation
	for _, k := range []string{"pc", "server", "firewall", "laptop", "camera", "plc"} {
		in = append(in, observe.Observation{Field: observe.Kind, Value: k})
	}
	in = append(in, observe.Observation{Field: observe.OS, Value: "Microsoft Windows"})
	var got []string
	for _, o := range withoutOpenKinds(in) {
		got = append(got, o.Value)
	}
	if want := []string{"camera", "plc", "Microsoft Windows"}; !slices.Equal(got, want) {
		t.Errorf("kept %v, want %v", got, want)
	}
}
