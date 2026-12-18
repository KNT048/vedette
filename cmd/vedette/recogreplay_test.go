package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/recog"
	"github.com/knt048/vedette/modules/inventory"
)

// The suggestions of the Recog fingerprints are shown to a person and change nothing: the same inputs through the real wiring (the
// inventory's write, RecomputeAsset, matchInput, the findings match and questions) give the same bytes with them off and on. The
// corpus is the Recog examples that read as a vendor or system, and hostile strings (cut at the cap, partial versions, other
// vendors' words, kernel releases, a browser's frozen identification); each is the text of a device in each of six situations (no
// other source; its SNMP statement; its own LLDP statement; a forged lower one; an nmap guess; a person's OS). Whatever is compared
// is the device's whole match input, its rows, its software lines, its findings and its questions, normalised only for ids and times.
func TestRecogOnOffReplayIsByteIdentical(t *testing.T) {
	t.Parallel()
	corpus := replayCorpus(t)
	// The texts are played in chunks, each on its own stack: every device page lists the devices that may be the same machine, and in
	// this fixture all devices look alike (one vendor block, one OS), so the cost of a page grows with the devices in the stack and the
	// cost of the whole run with their square. One stack of every text took minutes unraced and tens of minutes under the race detector.
	var runs, findings, readings, readingsOff atomic.Int64
	t.Run("chunks", func(t *testing.T) {
		for lo := 0; lo < len(corpus); lo += replayChunk {
			chunk := corpus[lo:min(lo+replayChunk, len(corpus))]
			t.Run(fmt.Sprintf("texts_%d", lo), func(t *testing.T) {
				t.Parallel()
				off, offStack := replayRun(t, chunk, false)
				on, onStack := replayRun(t, chunk, true)
				if len(on) != len(off) || len(on) != len(chunk)*replayScenarios {
					t.Fatalf("%d and %d runs for %d texts", len(on), len(off), len(chunk))
				}
				for i := range on {
					if on[i] != off[i] {
						a, b := strings.Split(off[i], "\n"), strings.Split(on[i], "\n")
						for j := range min(len(a), len(b)) {
							if a[j] != b[j] {
								t.Fatalf("run %d (%s): recog on and off differ at line %d\n--- off\n%s\n--- on\n%s", i, replayName(chunk, i), j, a[j], b[j])
							}
						}
						t.Fatalf("run %d (%s): recog on and off differ in length", i, replayName(chunk, i))
					}
				}
				runs.Add(int64(len(on)))
				findings.Add(int64(countRows(t, offStack, `SELECT count(*) FROM fnd_finding`)))
				readings.Add(int64(countRows(t, onStack, `SELECT count(*) FROM inv_recog`)))
				readingsOff.Add(int64(countRows(t, offStack, `SELECT count(*) FROM inv_recog`) + countRows(t, offStack, `SELECT count(*) FROM inv_says`)))
			})
		}
	})
	if t.Failed() {
		return
	}
	if int(runs.Load()) != len(corpus)*replayScenarios {
		t.Fatalf("%d runs for %d texts", runs.Load(), len(corpus))
	}
	// not vacuous: findings exist in the fixture, and with the fingerprints on the texts were read into suggestions only
	if findings.Load() == 0 {
		t.Fatal("the fixture opens no finding: the comparison proves nothing")
	}
	if n := int(readings.Load()); n < len(corpus)/2 {
		t.Fatalf("only %d readings with recog on: the corpus is not read", n)
	}
	if n := readingsOff.Load(); n != 0 {
		t.Fatalf("recog off kept %d rows", n)
	}
	t.Logf("%d texts x %d situations = %d runs, byte-identical on and off", len(corpus), replayScenarios, runs.Load())
}

// replayChunk is the number of texts played on one stack.
const replayChunk = 24

const replayScenarios = 6

func replayName(corpus []replayText, i int) string {
	return fmt.Sprintf("%s text %.60q, situation %d", corpus[i/replayScenarios].kind, corpus[i/replayScenarios].text, i%replayScenarios)
}

// replayText is one text of the corpus, the kind of text it is said as and its sender ("": the kind's first role).
type replayText struct {
	kind observe.SaysKind
	text string
	role observe.SaysRole
}

// says is the text as its sender sends it: an SNMP answer or a scan names the device, the passive sensor names the card.
func (r replayText) says(device, mac string, at time.Time) observe.Says {
	x := observe.Says{Role: r.role, Kind: r.kind, Device: device, Text: r.text, HeardAt: at}
	if x.Role == "" {
		x.Role = observe.SaysRoleOf(r.kind)
	}
	if x.Role == observe.SaysFromPassive {
		x.Device, x.MAC = "", mac
	}
	return x
}

func countRows(t *testing.T, s *stack, q string) int {
	t.Helper()
	var n int
	if err := s.d.DB.Reader().QueryRowContext(t.Context(), q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func replayCorpus(t *testing.T) []replayText {
	t.Helper()
	set, err := recog.Load()
	if err != nil {
		t.Fatal(err)
	}
	var out []replayText
	n := 0
	for _, fp := range set.Fingerprints(recog.SNMPSysDescr) {
		for _, ex := range fp.Examples {
			if ex.Negative || len(ex.Text) >= observe.MaxSaysText {
				continue
			}
			if r, ok := set.ReadSNMP("", ex.Text); !ok || (r.Vendor == "" && r.OS == "") {
				continue
			}
			if n++; n%30 == 0 {
				out = append(out, replayText{kind: observe.SaysSysDescr, text: ex.Text})
			}
		}
	}
	// the texts of the box's own scan and the object ids of the table: a sample of every file's readable examples, and hostile lines
	for f, kind := range map[recog.File]observe.SaysKind{recog.HTTPServers: observe.SaysHTTPServer, recog.HTTPWWWAuth: observe.SaysHTTPRealm, recog.RTSPServers: observe.SaysRTSPServer} {
		k := 0
		for _, fp := range set.Fingerprints(f) {
			for _, ex := range fp.Examples {
				if r, ok := set.ReadFile(f, ex.Text); !ex.Negative && ok && len(ex.Text) < observe.MaxSaysText && (r.Vendor != "" || r.Model != "") {
					if k++; k%6 == 0 {
						out = append(out, replayText{kind: kind, text: ex.Text})
					}
				}
			}
		}
	}
	for _, oid := range []string{"1.3.6.1.4.1.12356.101.1.306", "1.3.6.1.4.1.12356.106.1", "1.3.6.1.4.1.25461.2.3.21", "1.3.6.1.4.1.11863.5.7", "1.3.6.1.4.1.9.1.1763",
		"1.3.6.1.4.1.11.2.3.7.11.134", "1.3.6.1.4.1.2636.1.1.1.2.31", "1.3.6.1.4.1.9.6.1.83.10.3", "1.3.6.1.4.1.232.9.4.11.1", "1.3.6.1.4.1.12356.101.1.99999", "1.3.6.1.4.1.8072.3.2.10"} {
		out = append(out, replayText{kind: observe.SaysSysObjID, text: oid})
	}
	for _, l := range []string{"Hipcam RealServer/V1.0", "HP HTTP Server; HP Officejet 6500 E709n - CB057A; Serial Number: SG1; Rainbow {abc}", "nginx/1.18.0 (Ubuntu)",
		"JUNOS 15.1R7.9 web", "Acme/1.0 gw.example.com 10.1.2.3 aa:bb:cc:dd:ee:ff"} {
		out = append(out, replayText{kind: observe.SaysHTTPServer, text: l}, replayText{kind: observe.SaysRTSPServer, text: l})
	}
	for _, l := range []string{`Basic realm="DCS-930L"`, `Basic realm="access"`, `Digest realm="JUNOS 15.1R7.9", qop="auth"`, `Basic realm="` + strings.Repeat("x", 80) + `"`} {
		out = append(out, replayText{kind: observe.SaysHTTPRealm, text: l})
	}
	// what devices announce and the passive sensor hands over: descriptions as LLDP and CDP texts, mDNS rows, DHCP vendor classes and
	// the SERVER lines of UPnP announcements, as measured on real networks and in each maker's own shape
	k := 0
	for _, fp := range set.Fingerprints(recog.SNMPSysDescr) {
		for _, ex := range fp.Examples {
			if r, ok := set.ReadSNMP("", ex.Text); !ex.Negative && ok && len(ex.Text) < observe.MaxSaysText && (r.Vendor != "" || r.OS != "") {
				if k++; k%60 == 0 {
					out = append(out, replayText{kind: observe.SaysLLDP, text: ex.Text}, replayText{kind: observe.SaysCDP, text: ex.Text})
				}
			}
		}
	}
	for _, l := range []string{"MikroTik RouterOS 7.25.2 (stable) 2026-11-20 11:11:10 RB760iGS", "FPT RouterOS 7.25.2 (stable) 2026-11-20 11:11:10 RB760iGS",
		"Juniper Networks, Inc. ex4200-48t , version 12.3R12.4 Build date: 2016-04-06 UTC", "Grandstream GXP1610 1.0.4.152", "JUNOS 15.1R7.9"} {
		out = append(out, replayText{kind: observe.SaysLLDP, text: l}, replayText{kind: observe.SaysCDP, text: l})
	}
	for _, l := range []string{"model=MacBookPro18,3", "osxvers=22", "am=AppleTV6,2", "md=Chromecast", "md=Google Nest Mini", "md=Eve Energy 20EBO8301",
		"ty=Brother HL-L2350DW series", "product=(Brother HL-L2350DW series)", "usb_MFG=Brother", "usb_MDL=HL-L2350DW series", "mfg=EPSON", "mdl=ET-2750 Series",
		"product=(LaserJet Pro M404-M405)", "ty=JUNOS 15.1R7.9"} {
		out = append(out, replayText{kind: observe.SaysMDNS, text: l})
	}
	for _, l := range []string{"MSFT 5.0", "android-dhcp-13", "udhcp 1.36.1", "Mfg=Xerox;Typ=MFP;Mod=VersaLink C405;Ser=ABC123456;Loc=Print Room", "dhcpcd-9.4.1:Linux-6.1.0:armv7l:BCM2835"} {
		out = append(out, replayText{kind: observe.SaysDHCPVendor, text: l})
	}
	for _, l := range []string{"HP-iLO-4/2.77 UPnP/1.0 HP-iLO/2.0", "Linux/3.10.104, UPnP/1.0, Portable SDK for UPnP devices/1.6.21", "Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3)",
		"Linux/3.14 UPnP/1.0 MiniUPnPd/2.2", "FRITZ!Box 7590 UPnP/1.0 AVM FRITZ!Box 7590 154.07.57", "Acme/1.0 gw.example.com 10.1.2.3 aa:bb:cc:dd:ee:ff"} {
		out = append(out, replayText{kind: observe.SaysSSDPServer, text: l})
	}
	// what the passive sensor reads from headers (switch headers): a phone's SIP user agent (a sample of Recog's readable examples and
	// the measured and hostile ones), the family tokens of web requests (and texts that are none), the Server line of an on-link web
	// server's reply, as the scan's kind from the passive role
	k = 0
	for _, fp := range set.Fingerprints(recog.SIPUserAgents) {
		for _, ex := range fp.Examples {
			if _, ok := set.ReadFile(recog.SIPUserAgents, ex.Text); !ex.Negative && ok && len(ex.Text) < observe.MaxSaysText {
				if k++; k%5 == 0 {
					out = append(out, replayText{kind: observe.SaysSIPUA, text: ex.Text})
				}
			}
		}
	}
	for _, l := range []string{"Grandstream GXP1610 1.0.4.152", "Yealink SIP-T46G 28.81.0.40", "Grandstream HT802 1.0.3.2", "PolycomVVX-VVX_400-UA/4.1.4.7430_010203040506",
		"Asterisk PBX 18.2.0", "JUNOS 15.1R7.9 sip", "Linphone/5.2.0 (belle-sip/5.2.0)"} {
		out = append(out, replayText{kind: observe.SaysSIPUA, text: l})
	}
	for _, l := range []string{"Microsoft Windows", "Apple Mac OS X", "Apple iOS", "Google Android", "Linux", "Google Chrome OS",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36", "JUNOS"} {
		out = append(out, replayText{kind: observe.SaysWebUA, text: l})
	}
	for _, l := range []string{"Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3)", "HP HTTP Server; HP Officejet 6500 E709n - CB057A; Serial Number: SG1; Rainbow {abc}",
		"Hipcam RealServer/V1.0", "Apache", "cloudflare", "Angie", "nginx/1.18.0 (Ubuntu)", "JUNOS 15.1R7.9 web", "Acme/1.0 gw.example.com 10.1.2.3 aa:bb:cc:dd:ee:ff"} {
		out = append(out, replayText{kind: observe.SaysHTTPServer, text: l, role: observe.SaysFromPassive})
	}
	hostile := []string{
		"Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)",
		"Cisco IOS Software, Version 15", "Cisco IOS XE Software, Version 17.06.04", "Cisco Adaptive Security Appliance Version 9.8(4)",
		"Juniper Networks, Inc. ex4200-48t , version 12.3R12.4 Build date: 2016-04-06 UTC", "JUNOS 15.1R7.9", "JUNOS 20.4R3.8 built 2021",
		"FortiSwitch-124E v7.2.4,build0384,230410 (GA)", "FortiGate-60F v7.0.12,build0523,230330 (GA.M)", "Linksys WRT54G firmware 4.20.7",
		"Linux router 4.19.0-21-amd64 #1 SMP Debian 4.19.249-2 x86_64", "Linux 5.15.0-91-generic", "RouterOS RB750Gr3 7.12.1",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15",
		strings.Repeat("A", 198), strings.Repeat("Cisco IOS Software Version 15.0(2)SE11 ", 8), "Version 99.99.99", "OS 3.2.1", "HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD149",
		"Brother NC-8300h, Firmware Ver.1.12  (21.10.28),MID 84UZ92", "Hardware: Intel64 Family 6 Model 85 - Software: Windows Version 6.3 (Build 9600)",
		"VMware ESXi 8.0.3 build-24022510 VMware, Inc. x86_64", "Synology DiskStation DS920+ DSM 7.2.1-69057", "NetScaler NS13.1: Build 49.13.nc",
		"Ubiquiti UniFi AP 6.5.55", "SonicWALL NSv 6.5.4.4-44v-21-1452", "ProCurve J9772A 2530-48G-PoEP Switch, revision YA.16.10.0003",
		"\x00\x01 control chars \x7f here", "<script>alert(1)</script> Cisco IOS 12.2", "Ünïcödé Gerät Version 1.2.3 \u202e", "",
	}
	for _, h := range hostile {
		if cleaned := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, h); cleaned != "" {
			out = append(out, replayText{kind: observe.SaysSysDescr, text: cleaned})
		}
	}
	if len(out) < 60 {
		t.Fatalf("a corpus of %d texts", len(out))
	}
	return out
}

var (
	replayTime = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z`)
	replayHex  = regexp.MustCompile(`\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|\b[0-9a-f]{20,}\b|\b[a-z]{1,3}-[a-z0-9]{20,}\b`)
)

// replayRun builds one stack and plays every text through every situation; it returns one normalised dump per run.
func replayRun(t *testing.T, corpus []replayText, recogOn bool) ([]string, *stack) {
	t.Helper()
	s := newStack(t)
	ctx := t.Context()
	if !recogOn {
		if err := s.d.Inventory.SetRecogEnabled(ctx, "adm@example.test", false); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, f := range []struct{ cve, vendor, product, cpe, end string }{
			{"CVE-2099-72001", "Juniper", "Junos OS", "cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*", "20.4"},
		} {
			if err := seedKEVRow(ctx, tx, f.cve, f.vendor, f.product, f.vendor+" "+f.product+" flaw", now, false, false); err != nil {
				return err
			}
			if err := seedNVD(ctx, tx, f.cve, now.AddDate(-1, 0, 0), 0); err != nil {
				return err
			}
			if err := seedRange(ctx, tx, f.cve, f.cpe, "", "", "", f.end); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	type dev struct{ id, mac string }
	var devs []dev
	for i, text := range corpus {
		for sc := 0; sc < replayScenarios; sc++ {
			n := i*replayScenarios + sc
			mac := fmt.Sprintf("3c:8a:b0:%02x:%02x:%02x", n>>16&0xff, n>>8&0xff, n&0xff) // an address block IEEE assigned to Juniper Networks
			ip := netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)})
			hint := observe.AssetHint{MAC: mac, IP: ip}
			base := []observe.Observation{
				{AssetHint: hint, Field: observe.MAC, Value: mac, Source: observe.Passive, Confidence: 0.5, SeenAt: now},
				{AssetHint: hint, Field: observe.Vendor, Value: "Juniper Networks", Source: observe.Passive, Confidence: 0.5, SeenAt: now},
			}
			if sc == 2 || sc == 3 {
				base = append(base, observe.Observation{AssetHint: hint, Field: observe.OS, Value: "JUNOS 15.1R7.9", Source: observe.Passive, Confidence: 0.5, SeenAt: now},
					observe.Observation{AssetHint: hint, Field: observe.Kind, Value: "switch", Source: observe.Passive, Confidence: 0.5, SeenAt: now})
			}
			if err := s.d.Inventory.Record(ctx, base); err != nil {
				t.Fatal(err)
			}
			id := ""
			if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT id FROM inv_asset WHERE mac = ?`, mac).Scan(&id); err != nil {
				t.Fatalf("no device for %s: %v", mac, err)
			}
			switch sc {
			case 1: // its own SNMP statement
				if err := s.d.Inventory.Record(ctx, []observe.Observation{{AssetHint: observe.AssetHint{Device: id}, Field: observe.OS, Value: "JUNOS 15.1R7.9", Source: observe.SNMP, Confidence: 0.9, SeenAt: now}}); err != nil {
					t.Fatal(err)
				}
			case 3: // a forged lower statement after the real one
				if err := s.d.Inventory.Record(ctx, []observe.Observation{{AssetHint: hint, Field: observe.OS, Value: "JUNOS 12.1R1.9", Source: observe.Passive, Confidence: 0.5, SeenAt: now.Add(time.Minute)}}); err != nil {
					t.Fatal(err)
				}
			case 4: // nmap's guess
				if err := s.d.Inventory.Record(ctx, []observe.Observation{{AssetHint: hint, Field: observe.OS, Value: "Linux 4.9 - 5.4", Source: observe.Nmap, Confidence: 0.5, SeenAt: now}}); err != nil {
					t.Fatal(err)
				}
			case 5: // a person's OS
				if err := s.d.Inventory.PatchDevice(ctx, "op@example.test", id, inventory.Patch{OS: ptrStr("JUNOS 15.1R7.9")}); err != nil {
					t.Fatal(err)
				}
			}
			if text.text != "" {
				if err := s.d.Inventory.RecordSays(ctx, []observe.Says{text.says(id, mac, now)}); err != nil {
					t.Fatal(err)
				}
			}
			devs = append(devs, dev{id, mac})
		}
	}
	if err := findingsJobs(*s.d)[0].Run(ctx); err != nil {
		t.Fatal(err)
	}
	s.idle()
	out := make([]string, 0, len(devs))
	for _, d := range devs {
		out = append(out, replayDump(t, s, d.id))
	}
	return out, s
}

func ptrStr(s string) *string { return &s }

// replayDump is everything the box derives about device id from its inputs, as text, ids and times replaced.
func replayDump(t *testing.T, s *stack, id string) string {
	t.Helper()
	ctx := t.Context()
	var b strings.Builder
	m, ok, err := s.d.Inventory.MatchInput(ctx, id)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	put := func(name string, v any) {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s %s\n", name, raw)
	}
	put("match", m)
	d, err := s.d.Inventory.Detail(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	d.Suggestions = nil // the one thing that is allowed to differ
	// the offers of other devices come in the order their times tie in, which two runs do not share: compared as a set
	slices.SortFunc(d.PossibleSame, func(a, b inventory.PossibleSame) int { return strings.Compare(a.Why+a.Name, b.Why+b.Name) })
	put("detail", d)
	rowsOf := func(name, q string) {
		r, err := s.d.DB.Reader().QueryContext(ctx, q, id)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		cols, _ := r.Columns()
		var lines []string
		for r.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := r.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			var cells []string
			for _, v := range vals {
				if x, ok := v.([]byte); ok {
					v = string(x)
				}
				cells = append(cells, fmt.Sprint(v))
			}
			lines = append(lines, strings.Join(cells, "|"))
		}
		slices.Sort(lines)
		fmt.Fprintf(&b, "%s\n  %s\n", name, strings.Join(lines, "\n  "))
	}
	rowsOf("asset", `SELECT kind, vendor, model, os, hostname, origin, approved, fragile, fragile_manual, regular_scan, suspicious, scan_source, snmp_source FROM inv_asset WHERE id = ?`)
	rowsOf("observations", `SELECT field, value, source, confidence FROM inv_observation WHERE asset_id = ?`)
	rowsOf("software", `SELECT product_key, line, display, version, source, state, differs FROM inv_software WHERE asset_id = ?`)
	rowsOf("readings", `SELECT w.product_key, r.source, r.instance, r.display, ifnull(r.version, '') FROM inv_software_reading r JOIN inv_software w ON w.id = r.software_id WHERE w.asset_id = ?`)
	rowsOf("findings", `SELECT cve, state, basis, verified, range_origin FROM fnd_finding WHERE asset_id = ?`)
	rowsOf("questions", `SELECT cve, kind, ifnull(answer, '') FROM fnd_question WHERE asset_id = ?`)
	rowsOf("floors", `SELECT grp, os FROM inv_os_floor WHERE asset_id = ?`)
	out := replayHex.ReplaceAllString(replayTime.ReplaceAllString(b.String(), "T"), "H")
	out = strings.ReplaceAll(out, id, "ID")
	return out
}
