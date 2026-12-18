package inventory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/recog"
	"github.com/knt048/vedette/internal/reporoot"
)

func checkRedaction(t *testing.T, name string, f func(string) string, cases map[string]string) {
	t.Helper()
	for in, want := range cases {
		if got := f(in); got != want {
			t.Errorf("%s(%q) = %q, want %q", name, in, got, want)
		}
	}
}

// A serial number written after the word alone leaves a Server line with its label kept and its value "-"; a description loses both.
func TestRedactBannerBareSerial(t *testing.T) {
	t.Parallel()
	checkRedaction(t, "redactBanner", redactBanner, map[string]string{
		"Boa/0.94.14 S/N ABC123456789":                 "Boa/0.94.14 S/N -",
		"Xerox serial 0123456789":                      "Xerox serial -",
		"Acme-Cam/2.1 Serial Number: CAM0011223 (eth)": "Acme-Cam/2.1 Serial Number: - (eth)",
		"Acme serial console server 2.0":               "Acme serial console server 2.0",
	})
	checkRedaction(t, "redactSays", redactSays, map[string]string{
		"Acme Switch 4.2 S/N ABC123456789 rev B": "Acme Switch 4.2 rev B",
		",    ,0":                                "0",
	})
}

// An IPv4 address is masked wherever it stands, public or private, unless its place says it is a version (versionQuad): the kept text
// is the one that may later be read outside the box.
func TestRedactBannerIPv4Positions(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		// addresses
		"Acme httpd at 203.0.113.5":          "Acme httpd at -",
		"see 192.168.1.5.":                   "see -.",
		"GoAhead http://192.168.1.5/login":   "GoAhead http://-/login",
		"GoAhead http://203.0.113.9/":        "GoAhead http://-/",
		"GoAhead https://user@10.0.0.7:8443": "GoAhead https://-:8443",
		"proxy/192.168.1.5":                  "proxy/-",
		"proxy/203.0.113.5":                  "proxy/-",
		"dev-192.168.1.5":                    "dev--",
		"gw=203.0.113.1;":                    "gw=-;",
		"upstream:198.51.100.7":              "upstream:-",
		"Acme Server 10.0.0.1":               "Acme Server -",
		"relay srv2 10.1.1.1":                "relay srv2 -",
		"(169.254.1.1)":                      "(-)",
		"Acme/100.64.2.3":                    "Acme/-",
		"10.0.0.1-10.0.0.9 pool":             "--- pool",
		"192.168.0.4:9999":                   "-:9999",
		// versions
		"Boa/0.94.14.21":                        "Boa/0.94.14.21",
		"Acme-Cam/1.2.3.4":                      "Acme-Cam/1.2.3.4",
		"Mathopd-1.5.2.1":                       "Mathopd-1.5.2.1",
		"SMA 210 (v10.2.1.9-57sv)":              "SMA 210 (v10.2.1.9-57sv)",
		"SonicWall SMA 210 (10.2.1.9-57sv)":     "SonicWall SMA 210 (10.2.1.9-57sv)",
		"Acme Router Version 10.1.2.3":          "Acme Router Version 10.1.2.3",
		"Acme firmware: 192.168.0.1":            "Acme firmware: 192.168.0.1",
		"$ProjectRevision: 4.0.2.38 $":          "$ProjectRevision: 4.0.2.38 $",
		"Juniper WXC-500 : 5.7.7.0":             "Juniper WXC-500 : 5.7.7.0",
		"com.hp.openview.bbc.LLBServer 2.6.8.1": "com.hp.openview.bbc.LLBServer 2.6.8.1",
		"smg_pa_sip 3.18.0.67":                  "smg_pa_sip 3.18.0.67",
		"version 1.2.3.4.5 here":                "version 1.2.3.4.5 here",
		"UAP-AC-Mesh-Pro 4.3.20.11298":          "UAP-AC-Mesh-Pro 4.3.20.11298",
		"x 999.1.1.1 y":                         "x 999.1.1.1 y",
	}
	checkRedaction(t, "redactBanner", redactBanner, cases)
}

// A MAC address is masked with or without separators, also glued to a model by "_" or "-"; a 12-digit run inside a longer token stays.
func TestRedactUnseparatedMAC(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"Mitel-5320-SIP-Phone 06.05.00.11 010203040506":                                   "Mitel-5320-SIP-Phone 06.05.00.11 -",
		"Polycom/5.4.3.2389 PolycomRealPresenceTrio-Trio_8800-UA/5.4.3.2389_DEADBEEF0000": "Polycom/5.4.3.2389 PolycomRealPresenceTrio-Trio_8800-UA/5.4.3.2389_-",
		"MERCURY-00107F1ABAA0":                          "MERCURY--",
		"Yealink SIP-T46G 28.81.0.40 00:15:65:ab:cd:ef": "Yealink SIP-T46G 28.81.0.40 -",
		"Acme cam 0015.65ab.cdef":                       "Acme cam -",
		"Acme cam 00-15-65-AB-CD-EF":                    "Acme cam -",
		"Acme cam fe80::215:65ff:feab:cdef":             "Acme cam -",
		"Acme build 0123456789abc":                      "Acme build 0123456789abc",
		"Acme built 2024-01-01 23:10:59":                "Acme built 2024-01-01 23:10:59",
	}
	checkRedaction(t, "redactBanner", redactBanner, cases)
	checkRedaction(t, "redactSays", redactSays, map[string]string{
		"Acme Switch 2.1 base MAC 001122334455": "Acme Switch 2.1 base MAC -",
		"Acme Switch 2.1 mgmt 192.168.10.2":     "Acme Switch 2.1 mgmt -",
	})
}

// A version after a model token stays; a private address after a space does not (TestRedactPrivateAddressAfterASpace).
func TestRedactKeepsVersionAfterModel(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"Grandstream GXP1610 1.0.4.152":  "Grandstream GXP1610 1.0.4.152",
		"Yealink SIP-T46G 28.81.0.40":    "Yealink SIP-T46G 28.81.0.40",
		"snomD785/10.1.73.16":            "snomD785/10.1.73.16",
		"Grandstream GXP1610, 1.0.4.152": "Grandstream GXP1610, 1.0.4.152",
	}
	checkRedaction(t, "redactBanner", redactBanner, cases)
	checkRedaction(t, "redactSays", redactSays, map[string]string{"GXP1610 1.0.4.152": "GXP1610 1.0.4.152"})
}

// A dotted word with a label of digits only is a version, and a name written the other way round is software: neither is a host name.
func TestRedactKeepsDigitLabelVersions(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"Technicolor TG789vn v3 Build 10.5.2.Z.EC": "Technicolor TG789vn v3 Build 10.5.2.Z.EC",
		"JBoss-4.0.4.GA": "JBoss-4.0.4.GA",
		"BBC 11.00.044; com.hp.openview.Coda 0.0.1": "BBC 11.00.044; com.hp.openview.Coda 0.0.1",
		"Node.js express":           "Node.js express",
		"Acme httpd gw.example.com": "Acme httpd -",
	}
	checkRedaction(t, "redactBanner", redactBanner, cases)
}

// A dotted name ending in a suffix a product also uses (.net, .io, .js) is a host unless it is two labels beginning in upper case
// ("Node.js", "ASP.NET"); a mail address or a user at a host goes whole.
func TestRedactHostNamesWithProductSuffixes(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"Apache/2.4.41 (Ubuntu) files.acme.net": "Apache/2.4.41 (Ubuntu) -",
		"Server at nas.contoso.io port 80":      "Server at - port 80",
		"contact admin@acme.net":                "contact -",
		"Acme cam user@pc-anna":                 "Acme cam -",
		"Acme lib.so httpd":                     "Acme - httpd",
		"Node.js express":                       "Node.js express",
		"Microsoft-IIS/10.0 ASP.NET 4.0":        "Microsoft-IIS/10.0 ASP.NET 4.0",
		"Eltex TAU-1.IP":                        "Eltex TAU-1.IP",
	}
	checkRedaction(t, "redactBanner", redactBanner, cases)
	checkRedaction(t, "redactSays", redactSays, map[string]string{"Acme Switch 2.1 mgmt sw1.corp.acme.net": "Acme Switch 2.1 mgmt -"})
}

// A private, loopback, link-local or shared address after a space is an address whatever token stands before it, unless a version word
// does; "/" or " : " to a model token, a version word, or a public number keep the rule of a version.
func TestRedactPrivateAddressAfterASpace(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"Linux UPnP/1.0 DESKTOP-PC7 192.168.1.20": "Linux UPnP/1.0 DESKTOP-PC7 -",
		"Juniper WXC-500 192.168.0.1":             "Juniper WXC-500 -",
		"Building B3 10.0.0.5":                    "Building B3 -",
		"Acme GXP1610, 10.0.0.5":                  "Acme GXP1610, -",
		"Acme GXP1610 127.0.0.1":                  "Acme GXP1610 -",
		"Acme GXP1610 169.254.3.4":                "Acme GXP1610 -",
		"Acme GXP1610 100.64.1.1":                 "Acme GXP1610 -",
		"Acme 10.0.0.5-eth0":                      "Acme --eth0",
		"snomD785/10.1.73.16":                     "snomD785/10.1.73.16",
		"Juniper WXC-500 : 10.1.2.3":              "Juniper WXC-500 : 10.1.2.3",
		"Acme firmware: 192.168.0.1":              "Acme firmware: 192.168.0.1",
		"Acme Version 10.0.0.5":                   "Acme Version 10.0.0.5",
		"Yealink SIP-T46G 28.81.0.40":             "Yealink SIP-T46G 28.81.0.40",
		"SonicWall SMA 210 (10.2.1.9-57sv)":       "SonicWall SMA 210 (10.2.1.9-57sv)",
	}
	checkRedaction(t, "redactBanner", redactBanner, cases)
	delete(cases, "Linux UPnP/1.0 DESKTOP-PC7 192.168.1.20") // a description that begins "Linux <word>" is uname's: its second word goes as the host
	checkRedaction(t, "redactSays", redactSays, cases)
}

// No host name survives in a kept text, of a Server line or of a description.
func TestNoHostNameSurvives(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"Server on pc-anna.local", "Acme UPnP/1.0 pc-anna.local", "pc-anna.local Acme 2.0", "Acme 2.0 (printer.corp.example.com)"} {
		for name, f := range map[string]func(string) string{"redactBanner": redactBanner, "redactSays": redactSays} {
			if got := f(in); strings.Contains(got, "pc-anna") || strings.Contains(got, "example.com") || strings.Contains(got, "corp") {
				t.Errorf("%s(%q) = %q keeps a host name", name, in, got)
			}
		}
	}
}

// The names a device gave itself are masked as whole words before a text is kept; a maker or product word is never a name.
func TestOwnNamesMasked(t *testing.T) {
	t.Parallel()
	set, err := recog.Load()
	if err != nil {
		t.Fatal(err)
	}
	makers := set.MakerNames()
	for _, c := range []struct {
		text            string
		names, products []string
		want            string
	}{
		{"FPT RouterOS 7.25.2 (stable) 2026-11-20 11:11:10 RB760iGS", []string{"FPT"}, []string{"Routerboard.com"}, "- RouterOS 7.25.2 (stable) 2026-11-20 11:11:10 RB760iGS"},
		{"MikroTik RouterOS 7.25.2 (stable) 2026-11-20 11:11:10 RB760iGS", []string{"MikroTik"}, []string{"Routerboard.com"}, "MikroTik RouterOS 7.25.2 (stable) 2026-11-20 11:11:10 RB760iGS"},
		{"office-sw1 Acme Switch 2.1", []string{"office-sw1.example.com"}, nil, "- Acme Switch 2.1"},
		{"Acme Switch 2.1 (OFFICE-SW1)", []string{"office-sw1"}, nil, "Acme Switch 2.1 (-)"},
		{"Acme Switch 2.1 office-sw10", []string{"office-sw1"}, nil, "Acme Switch 2.1 office-sw10"},
		{"EX2300-24P Acme Switch 2.1", []string{"EX2300-24P"}, []string{"EX2300-24P"}, "EX2300-24P Acme Switch 2.1"},
		{"lab lab-1 Acme", []string{"lab"}, nil, "- lab-1 Acme"},
		{"Acme Switch 2.1 Reception printer", []string{"Reception printer"}, nil, "Acme Switch 2.1 -"},
		{"ap Acme", []string{"ap"}, nil, "ap Acme"},
	} {
		n := newOwnNames(c.names, c.products, makers)
		if got := n.mask(c.text); got != c.want {
			t.Errorf("names %v: %q -> %q, want %q", c.names, c.text, got, c.want)
		}
	}
	// a uname host the device did not state elsewhere is still masked by the description's own rule
	if got := redactSays(set.Redact(recog.SNMPSysDescr, "Linux office-sw1 5.4.0-100-generic #113-Ubuntu SMP x86_64")); strings.Contains(got, "office-sw1") {
		t.Errorf("uname host kept: %q", got)
	}
	// the RouterOS description is still read after its name is masked
	n := newOwnNames([]string{"FPT"}, nil, makers)
	text := redactKept(set, observe.SaysLLDP, "FPT RouterOS 7.25.2 (stable) 2026-11-20 11:11:10 RB760iGS", n)
	if r, ok := set.ReadSNMP("", text); !ok || r.Vendor != "MikroTik" || r.Model != "RB760iGS" || r.OS != "MikroTik RouterOS 7.25.2" {
		t.Errorf("%q read as %+v %v", text, r, ok)
	}
}

// The recall gate: Recog's own examples of the files that read kept texts, put through the kept-text redaction of their kinds, and the
// number whose read is lost. Each lost read is one the redaction chose (the matched token is itself an address, a MAC, a serial, a
// host name, or a version in an address's place); a rule that loses more fails here and must be weighed, one that loses fewer updates
// the pin.
func TestRedactionKeepsRecogReads(t *testing.T) {
	t.Parallel()
	set, err := recog.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		file     recog.File
		redact   func(string) string
		examples int
		lost     int
	}{
		{recog.HTTPServers, redactBanner, 752, 10},
		{recog.RTSPServers, redactBanner, 15, 2},
		{recog.SNMPSysDescr, redactSays, 1718, 23},
		{recog.SIPUserAgents, redactBanner, 102, 16},
	} {
		n, lost := 0, 0
		var list []string
		for _, fp := range set.Fingerprints(c.file) {
			if fp.Overlay {
				continue
			}
			for _, ex := range fp.Examples {
				if ex.Negative {
					continue
				}
				n++
				if _, ok := set.Read(c.file, ex.Text); !ok {
					continue
				}
				red := c.redact(set.Redact(c.file, ex.Text))
				if _, ok := set.Read(c.file, red); !ok {
					lost++
					list = append(list, red)
				}
			}
		}
		if n != c.examples {
			t.Errorf("%s: %d examples, the gate was measured on %d: measure it again with the new data", c.file, n, c.examples)
		}
		if lost != c.lost {
			t.Errorf("%s: %d examples lose their read to the redaction, pinned %d:\n%s", c.file, lost, c.lost, strings.Join(list, "\n"))
		}
	}
}

// Every kind a sender may send has its decisions made here: the role that sends it, the Recog file that reads it (or none, on purpose),
// its cap, its place in the order of suggestions and the words the page shows for it. A kind added to observe.SaysKinds without them
// fails.
func TestSaysKindTable(t *testing.T) {
	t.Parallel()
	type row struct {
		role []observe.SaysRole
		file recog.File // "" : no Recog file finds the machine's name in it (an object id; a text read and never kept)
		cap  int
		read string // a text the deriver reads into something, to show the kind is read
	}
	table := map[observe.SaysKind]row{
		observe.SaysSysDescr:   {[]observe.SaysRole{observe.SaysFromSNMP}, recog.SNMPSysDescr, 2, "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)"},
		observe.SaysSysObjID:   {[]observe.SaysRole{observe.SaysFromSNMP}, "", 2, "1.3.6.1.4.1.9.1.1208"},
		observe.SaysLLDP:       {[]observe.SaysRole{observe.SaysFromPassive}, recog.SNMPSysDescr, 2, "MikroTik RouterOS 7.25.2 (stable) RB760iGS"},
		observe.SaysCDP:        {[]observe.SaysRole{observe.SaysFromPassive}, recog.SNMPSysDescr, 2, "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)"},
		observe.SaysMDNS:       {[]observe.SaysRole{observe.SaysFromPassive}, recog.MDNSDeviceInfo, 8, "usb_MFG=Brother"},
		observe.SaysDHCPVendor: {[]observe.SaysRole{observe.SaysFromPassive}, "", 2, "MSFT 5.0"},
		observe.SaysSSDPServer: {[]observe.SaysRole{observe.SaysFromPassive}, recog.HTTPServers, 2, "Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3)"},
		observe.SaysHTTPServer: {[]observe.SaysRole{observe.SaysFromScan, observe.SaysFromPassive}, recog.HTTPServers, 2, "Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3)"},
		observe.SaysSIPUA:      {[]observe.SaysRole{observe.SaysFromPassive}, recog.SIPUserAgents, 2, "Grandstream GXP1610 1.0.4.152"},
		observe.SaysWebUA:      {[]observe.SaysRole{observe.SaysFromPassive}, "", 4, "Linux"},
		observe.SaysHTTPRealm:  {[]observe.SaysRole{observe.SaysFromScan}, "", 2, `Basic realm="DCS-930L"`},
		observe.SaysRTSPServer: {[]observe.SaysRole{observe.SaysFromScan}, recog.RTSPServers, 1, "Hipcam RealServer/V1.0"},
		observe.SaysUPnPDesc:   {[]observe.SaysRole{observe.SaysFromScan}, "", 2, "manufacturer=AVM; modelName=FRITZ!Box 7590; version=154.07.57"},
	}
	raw, err := os.ReadFile(filepath.Join(reporoot.Dir(), "web/src/locales/en/inventory.json"))
	if err != nil {
		t.Fatal(err)
	}
	var loc struct {
		Suggestion struct {
			Source map[string]string `json:"source"`
		} `json:"suggestion"`
	}
	if err := json.Unmarshal(raw, &loc); err != nil {
		t.Fatal(err)
	}
	contract, err := os.ReadFile(filepath.Join(reporoot.Dir(), "web/src/features/inventory/contract.ts"))
	if err != nil {
		t.Fatal(err)
	}
	set, err := recog.Load()
	if err != nil {
		t.Fatal(err)
	}
	d := &deriver{set: set, memo: map[string]derived{}}
	for _, k := range observe.SaysKinds() {
		r, ok := table[k]
		if !ok {
			t.Errorf("kind %s has no row in this table: decide its role, file, cap and words", k)
			continue
		}
		for _, role := range []observe.SaysRole{observe.SaysFromSNMP, observe.SaysFromPassive, observe.SaysFromScan} {
			if observe.SaysAllowed(k, role) != slices.Contains(r.role, role) {
				t.Errorf("kind %s: role %s allowed %v, the table says the roles %v", k, role, observe.SaysAllowed(k, role), r.role)
			}
		}
		if f, _ := saysFile(k); f != r.file {
			t.Errorf("kind %s: saysFile %q, the table says %q", k, f, r.file)
		}
		if saysCap(k) != r.cap {
			t.Errorf("kind %s: cap %d, the table says %d", k, saysCap(k), r.cap)
		}
		if !slices.Contains(suggestionOrder, string(k)) {
			t.Errorf("kind %s has no place in suggestionOrder", k)
		}
		if loc.Suggestion.Source[string(k)] == "" {
			t.Errorf("kind %s has no words in inventory.json suggestion.source", k)
		}
		if !strings.Contains(string(contract), "'"+string(k)+"'") {
			t.Errorf("kind %s is not in the source_kind enum of contract.ts", k)
		}
		var got derived
		switch k {
		case observe.SaysSysObjID:
			got = d.maker(r.read)
		case observe.SaysHTTPRealm, observe.SaysDHCPVendor:
			got = d.read(k, "", r.read)
		case observe.SaysWebUA: // no file: the token itself is the reading
			fam, _, _, ok := webuaFamily([]saysRow{{text: r.read, lastSeen: "2026"}}, "")
			got = derived{ok: ok && webuaFamilies[r.read], res: recog.Result{OS: fam}}
		default:
			got = d.read(k, "", redactKept(set, k, r.read, ownNames{}))
		}
		if !got.ok || got.res.Empty() {
			t.Errorf("kind %s: the deriver reads nothing of %q", k, r.read)
		}
	}
	if len(table) != len(observe.SaysKinds()) {
		t.Errorf("the table has %d rows for %d kinds: a kind was taken out of observe.SaysKinds", len(table), len(observe.SaysKinds()))
	}
}

// What is kept, redacted again with the same names, comes back unchanged: the pass of a redaction revision and a hand-over at send
// time (redactAgain) change nothing that today's rules already redacted. Over every example of the files kept texts are read against.
func TestRedactAgainIsIdempotent(t *testing.T) {
	t.Parallel()
	set, err := recog.Load()
	if err != nil {
		t.Fatal(err)
	}
	makers := set.MakerNames()
	names := []ownNames{{}, newOwnNames([]string{"office-sw1.example.com", "FPT", "Reception printer"}, []string{"QEMU virtual NIC"}, makers)}
	checked := 0
	for f, kinds := range map[recog.File][]observe.SaysKind{
		recog.HTTPServers: {observe.SaysHTTPServer, observe.SaysSSDPServer}, recog.RTSPServers: {observe.SaysRTSPServer},
		recog.SNMPSysDescr: {observe.SaysSysDescr, observe.SaysLLDP, observe.SaysCDP}, recog.SIPUserAgents: {observe.SaysSIPUA},
		recog.MDNSDeviceInfo: {observe.SaysMDNS},
	} {
		for _, fp := range set.Fingerprints(f) {
			for _, ex := range fp.Examples {
				for _, k := range kinds {
					for _, n := range names {
						in := strings.Map(func(r rune) rune { // as a sender cleans it: no control characters
							if r < 0x20 || r == 0x7f {
								return ' '
							}
							return r
						}, ex.Text)
						once := redactAgain(set, k, in, n)
						if once == "" {
							continue
						}
						checked++
						if twice := redactAgain(set, k, once, n); twice != once {
							t.Errorf("%s %q: once %q, twice %q", k, ex.Text, once, twice)
						}
					}
				}
			}
		}
	}
	for _, tok := range []string{"Linux", "Google Chrome OS"} {
		if redactAgain(set, observe.SaysWebUA, tok, ownNames{}) != tok {
			t.Errorf("a family token changed: %q", tok)
		}
	}
	if redactAgain(set, observe.SaysWebUA, "Mozilla/5.0 (X11; Linux x86_64)", ownNames{}) != "" || redactAgain(set, observe.SaysDHCPVendor, "MSFT 5.0", ownNames{}) != "" {
		t.Error("a text that is never kept was let through")
	}
	if checked < 4000 {
		t.Fatalf("only %d texts checked", checked)
	}
}
