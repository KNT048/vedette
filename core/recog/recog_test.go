package recog

import (
	"bytes"
	"compress/gzip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"unicode/utf8"

	"github.com/knt048/vedette/content/devicetypes"
)

var (
	once sync.Once
	set  *Set
	lerr error
)

func loaded(t testing.TB) *Set {
	t.Helper()
	once.Do(func() { set, lerr = Load() })
	if lerr != nil {
		t.Fatalf("Load: %v", lerr)
	}
	return set
}

// Every pattern of the embedded data compiles, so no read ever meets a compile error; the load is the warm-up the box does at start.
func TestRecogPatternsCompile(t *testing.T) {
	s := loaded(t)
	for _, f := range Files {
		if n := len(s.Fingerprints(f)); n == 0 {
			t.Errorf("%s: no fingerprints", f)
		}
	}
	if s.Revision() == "" {
		t.Error("no revision")
	}
}

// Every example of the data matches its own fingerprint and the fingerprint gives the values the example says (vocabulary coverage of
// the data, not accuracy on real devices).
func TestRecogExamples(t *testing.T) {
	s := loaded(t)
	n, bad := 0, 0
	for _, f := range Files {
		for _, fp := range s.Fingerprints(f) {
			for _, ex := range fp.Examples {
				if ex.Negative {
					continue
				}
				n++
				got, ok := fp.Evaluate(ex.Text)
				if !ok {
					bad++
					t.Errorf("%s: example %q does not match its fingerprint", fp.ID, ex.Text)
					continue
				}
				for k, want := range ex.Attrs {
					if got[k] != want {
						bad++
						t.Errorf("%s: example %q: %s = %q, the example says %q", fp.ID, ex.Text, k, got[k], want)
					}
				}
			}
		}
	}
	if n < 1500 {
		t.Fatalf("only %d examples: the data looks wrong", n)
	}
	if bad > 0 {
		t.Logf("%d of %d examples differ", bad, n)
	}
}

// Whatever any example renders passes the shapes: no value is empty-shaped, over long, or carries a character outside them.
func TestOutputsAreValid(t *testing.T) {
	s := loaded(t)
	rendered := 0
	for _, f := range Files {
		for _, fp := range s.Fingerprints(f) {
			for _, ex := range fp.Examples {
				if ex.Negative {
					continue
				}
				r, ok := s.ReadFile(f, ex.Text)
				if !ok {
					continue
				}
				rendered++
				checkResult(t, r, ex.Text)
			}
		}
	}
	if rendered < 1000 {
		t.Errorf("only %d examples render a result", rendered)
	}
}

func checkResult(t testing.TB, r Result, text string) {
	t.Helper()
	for name, v := range map[string]string{"vendor": r.Vendor, "model": r.Model, "os": r.OS} {
		if len(v) > 200 || !utf8.ValidString(v) || v != strings.TrimSpace(v) || strings.ContainsAny(v, "\x00\n\r\t{}<>") {
			t.Errorf("%q: %s %q is not a clean value", text, name, v)
		}
	}
	if r.Hint != "" && !devicetypes.Valid(r.Hint) {
		t.Errorf("%q: hint %q is not a device type", text, r.Hint)
	}
	if r.Certainty < 0 || r.Certainty > 1 {
		t.Errorf("%q: certainty %v", text, r.Certainty)
	}
}

func TestDeviceWordsAreKnownTypes(t *testing.T) {
	for _, id := range DeviceTypes() {
		if !devicetypes.Valid(id) {
			t.Errorf("device type %q is not in content/devicetypes", id)
		}
	}
}

func TestSNMPKnownStrings(t *testing.T) {
	s := loaded(t)
	cases := []struct {
		oid, descr, vendor, osHas string
	}{
		{"", "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)", "Cisco", "Cisco IOS 15.0(2)SE11"},
	}
	for _, c := range cases {
		r, ok := s.ReadSNMP(c.oid, c.descr)
		if !ok {
			t.Errorf("no result for %q", c.descr)
			continue
		}
		if c.vendor != "" && r.Vendor != c.vendor {
			t.Errorf("%q: vendor %q, want %q", c.descr, r.Vendor, c.vendor)
		}
		if r.OS != c.osHas {
			t.Errorf("%q: os %q does not name %q", c.descr, r.OS, c.osHas)
		}
	}
}

// A kernel release is not the version of a system: plain Linux gives the family and nothing a person could mistake for a release.
func TestPlainLinuxGivesTheFamilyOnly(t *testing.T) {
	s := loaded(t)
	if r, ok := s.ReadSNMP("", "Linux myhost 5.4.0-100-generic #113-Ubuntu SMP Thu Feb 3 18:43:29 UTC 2022 x86_64"); ok && strings.ContainsAny(r.OS, "0123456789") {
		t.Errorf("os %q carries a kernel release", r.OS)
	}
}

// A product that is a model number is the model, not an operating system.
// Cisco's operating-system fingerprints say "Router" of every IOS device: no type is taken from them, so a right OS on a Catalyst
// switch never drags a wrong type along.
func TestNoTypeFromAnOperatingSystemsDeviceWord(t *testing.T) {
	s := loaded(t)
	for _, text := range []string{
		"Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a, RELEASE SOFTWARE (fc3)",
		"Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)",
		"Cisco IOS Software, C3750E Software (C3750E-UNIVERSALK9-M), Version 12.2(55)SE5, RELEASE SOFTWARE (fc1)",
	} {
		r, ok := s.ReadSNMP("", text)
		if !ok || r.Hint == "router" || r.OS == "" {
			t.Errorf("%.50s: %+v %v", text, r, ok)
		}
	}
	// and a printer's own hardware word still is one
	if r, ok := s.ReadFile(DHCPVendorClass, "Mfg=Xerox;Typ=MFP;Mod=VersaLink C405;Ser=ABC123456"); !ok || r.Hint != "printer" {
		t.Errorf("%+v", r)
	}
}

func TestModelTokenIsAModelNotAnOS(t *testing.T) {
	s := loaded(t)
	r, ok := s.ReadSNMP("", "HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD149,EEPROM JSI25001,CIDATE 05/31/2018")
	if !ok || r.OS != "" || r.Model != "JD149" || r.Vendor != "HP" {
		t.Errorf("%+v", r)
	}
}

// The maker of an SNMP device from the enterprise number of its object id.
func TestMakerOfOID(t *testing.T) {
	s := loaded(t)
	if n := s.Makers(); n < 60000 {
		t.Fatalf("only %d makers", n)
	}
	for oid, want := range map[string]string{
		"1.3.6.1.4.1.12356.101.1.1": "Fortinet, Inc.", ".1.3.6.1.4.1.2636.1.1.1.2.31": "Juniper Networks, Inc."} {
		if r, ok := s.MakerOfOID(oid); !ok || r.Vendor != want || r.Certainty != penCertainty || !strings.HasPrefix(r.ID, "pen:") {
			t.Errorf("%s: %+v %v, want %s", oid, r, ok, want)
		}
	}
	// SNMP agent software runs on every maker's machines: no maker is read from its number
	// each number that names an agent, an operating system or a chip vendor's stack gives no maker
	for n, what := range map[int]string{2021: "UCD-SNMP", 8072: "Net-SNMP", 99: "SNMP Research", 3: "CMU SNMP", 4976: "AGENT++", 12325: "bsnmpd (pfSense, FreeBSD)", 10002: "airOS",
		4413: "FASTPATH", 311: "Windows", 6876: "VMware ESXi"} {
		if r, ok := s.MakerOfOID("1.3.6.1.4.1." + strconv.Itoa(n) + ".1.1.2.1.1"); ok {
			t.Errorf("%d (%s) gave the maker %+v", n, what, r)
		}
	}
	if penCertainty >= 0.9 {
		t.Errorf("a maker read from an enterprise number is shown as Likely (%v)", penCertainty)
	}
	for _, oid := range []string{"1.3.6.1.4.1.8072.3.2.10", "1.3.6.1.4.1.2021.250.10", "1.3.6.1.2.1.1", "1.3.6.1.4.1.", "1.3.6.1.4.1.0.1", "1.3.6.1.4.1.012356", "1.3.6.1.4.1.99999999999", "", "junk", "1.3.6.1.4.1.-5"} {
		if r, ok := s.MakerOfOID(oid); ok {
			t.Errorf("%q gave %+v", oid, r)
		}
	}
}

func TestPENDenyIsHonouredAndChangesTheRevision(t *testing.T) {
	m := miniFS(t, upstreamOne, "<overlay></overlay>", "pen:12356\n")
	m["pen.tsv.gz"] = &fstest.MapFile{Data: gz(t, "12356\tFortinet, Inc.\n9\tciscoSystems\n2021\tU.C. Davis\n")}
	d, err := LoadFS(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.MakerOfOID("1.3.6.1.4.1.12356.1"); ok {
		t.Error("a denied number was read")
	}
	if r, ok := d.MakerOfOID("1.3.6.1.4.1.9.1.1"); !ok || r.Vendor != "ciscoSystems" {
		t.Errorf("%+v %v", r, ok)
	}
	m["deny.txt"] = &fstest.MapFile{Data: nil}
	n, err := LoadFS(m)
	if err != nil {
		t.Fatal(err)
	}
	if n.Revision() == d.Revision() {
		t.Error("the deny list does not move the revision")
	}
}

func FuzzMakerOfOID(f *testing.F) {
	for _, s := range []string{"", "1.3.6.1.4.1.9.1", ".1.3.6.1.4.1.12356", "1.3.6.1.4.1.", "1.3.6.1.4.1.99999999999999999999"} {
		f.Add(s)
	}
	s := loaded(f)
	f.Fuzz(func(t *testing.T, oid string) {
		if r, ok := s.MakerOfOID(oid); ok {
			checkResult(t, r, oid)
		}
	})
}

func TestReadRefusesHostileInput(t *testing.T) {
	s := loaded(t)
	for _, text := range []string{"", strings.Repeat("A", maxTextBytes+1), "\xff\xfe bad utf8", strings.Repeat("Linux ", 90)} {
		if m, ok := s.Read(SNMPSysDescr, text); ok && len(text) > maxTextBytes {
			t.Errorf("a text of %d bytes was read: %+v", len(text), m)
		}
	}
}

func gz(t testing.TB, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

// miniFS is a data set of one fingerprint per file.
func miniFS(t testing.TB, sysdescr, overlay, deny string) fstest.MapFS {
	t.Helper()
	empty := gz(t, `<fingerprints></fingerprints>`)
	m := fstest.MapFS{
		"snmp_sysdescr.xml.gz":        {Data: gz(t, sysdescr)},
		"snmp_sysobjid.xml.gz":        {Data: empty},
		"mdns_device-info_txt.xml.gz": {Data: empty},
		"dhcp_vendor_class.xml.gz":    {Data: empty},
		"http_servers.xml.gz":         {Data: empty},
		"http_wwwauth.xml.gz":         {Data: empty},
		"rtsp_servers.xml.gz":         {Data: empty},
		"sip_user_agents.xml.gz":      {Data: empty},
		"overlay.xml":                 {Data: []byte(overlay)},
		"deny.txt":                    {Data: []byte(deny)},
	}
	return m
}

const upstreamOne = `<fingerprints><fingerprint pattern="^Acme Box ([0-9.]+)$">
<example os.version="1.2">Acme Box 1.2</example>
<param pos="0" name="os.vendor" value="Acme"/><param pos="0" name="os.product" value="BoxOS"/><param pos="1" name="os.version"/>
<param pos="0" name="hw.serial_number" value="SN123"/><param pos="0" name="os.cpe23" value="cpe:/o:acme:boxos"/></fingerprint></fingerprints>`

func TestRenderKeepsOnlyCheckedValues(t *testing.T) {
	s, err := LoadFS(miniFS(t, upstreamOne, "<overlay></overlay>", ""))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := s.Read(SNMPSysDescr, "Acme Box 1.2")
	if !ok {
		t.Fatal("no match")
	}
	for k := range m.Values {
		if k == "hw.serial_number" || k == "os.cpe23" {
			t.Errorf("parameter %q was kept", k)
		}
	}
	if r := Render(m); r.OS != "Acme BoxOS 1.2" || r.Vendor != "Acme" {
		t.Errorf("rendered %+v", r)
	}
	if _, ok := s.Read(SNMPSysDescr, "Acme Box 1.2; <script>"); ok {
		t.Error("a text outside the pattern matched")
	}
	// a version that is not a version is dropped, the rest stays
	if m, ok := s.Read(SNMPSysDescr, "Acme Box 1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16.17.18.19.20.21.22.23.24.25.26.27.28.29.30"); !ok || m.Values["os.version"] != "" {
		t.Errorf("a version over the length limit was kept: %+v", m)
	}
}

func TestDenyListIsHonoured(t *testing.T) {
	s, err := LoadFS(miniFS(t, upstreamOne, "<overlay></overlay>", ""))
	if err != nil {
		t.Fatal(err)
	}
	id := s.IDsOf(SNMPSysDescr)[0]
	d, err := LoadFS(miniFS(t, upstreamOne, "<overlay></overlay>", "# note\n"+id+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !d.Denied(id) {
		t.Fatal("id not denied")
	}
	if _, ok := d.Read(SNMPSysDescr, "Acme Box 1.2"); ok {
		t.Error("a denied fingerprint was read")
	}
	if s.Revision() == d.Revision() {
		t.Error("the deny list does not change the revision")
	}
}

// An overlay fingerprint is read before upstream; each must carry a positive and a negative example.
func TestOverlayNegativeExamples(t *testing.T) {
	over := `<overlay><fingerprints file="snmp_sysdescr"><fingerprint pattern="^Acme Box (9[0-9.]*)$">
<example>Acme Box 9.1</example><example negative="true">Acme Box 1.2</example>
<param pos="0" name="os.vendor" value="Acme"/><param pos="0" name="os.product" value="BoxOS Pro"/><param pos="1" name="os.version"/></fingerprint></fingerprints></overlay>`
	s, err := LoadFS(miniFS(t, upstreamOne, over, ""))
	if err != nil {
		t.Fatal(err)
	}
	var ov int
	for _, fp := range s.Fingerprints(SNMPSysDescr) {
		if !fp.Overlay {
			continue
		}
		ov++
		pos, neg := 0, 0
		for _, ex := range fp.Examples {
			if ex.Negative {
				neg++
				if fp.Matches(ex.Text) {
					t.Errorf("negative example %q matches", ex.Text)
				}
			} else {
				pos++
				if !fp.Matches(ex.Text) {
					t.Errorf("positive example %q does not match", ex.Text)
				}
			}
		}
		if pos == 0 || neg == 0 {
			t.Errorf("%s needs a positive and a negative example", fp.ID)
		}
	}
	if ov != 1 {
		t.Fatalf("overlay fingerprints: %d", ov)
	}
	if r, _ := s.ReadFile(SNMPSysDescr, "Acme Box 9.1"); r.OS != "Acme BoxOS Pro 9.1" {
		t.Errorf("overlay not read first: %+v", r)
	}
	if r, _ := s.ReadFile(SNMPSysDescr, "Acme Box 1.2"); r.OS != "Acme BoxOS 1.2" {
		t.Errorf("upstream not read after: %+v", r)
	}
}

// The embedded overlay obeys the same rule.
func TestEmbeddedOverlayHasNegatives(t *testing.T) {
	s := loaded(t)
	for _, f := range Files {
		for _, fp := range s.Fingerprints(f) {
			if !fp.Overlay {
				continue
			}
			pos, neg := 0, 0
			for _, ex := range fp.Examples {
				if ex.Negative {
					neg++
					if fp.Matches(ex.Text) {
						t.Errorf("%s: negative example %q matches", fp.ID, ex.Text)
					}
				} else {
					pos++
					if !fp.Matches(ex.Text) {
						t.Errorf("%s: positive example %q does not match", fp.ID, ex.Text)
					}
				}
			}
			if pos == 0 || neg == 0 {
				t.Errorf("%s needs a positive and a negative example", fp.ID)
			}
		}
	}
}

func TestLoaderRefusesBadData(t *testing.T) {
	cases := map[string]string{
		"entity":   `<!DOCTYPE x [<!ENTITY a "b">]><fingerprints></fingerprints>`,
		"flag":     `<fingerprints><fingerprint pattern="a" flags="REG_EXTENDED"><param pos="0" name="os.vendor" value="A"/></fingerprint></fingerprints>`,
		"badre":    `<fingerprints><fingerprint pattern="(a"><param pos="0" name="os.vendor" value="A"/></fingerprint></fingerprints>`,
		"badpos":   `<fingerprints><fingerprint pattern="a"><param pos="3" name="os.vendor"/></fingerprint></fingerprints>`,
		"encoded":  `<fingerprints><fingerprint pattern="a"><example _encoding="hex">61</example></fingerprint></fingerprints>`,
		"deep":     `<a><b><c><d><e><f><g></g></f></e></d></c></b></a>`,
		"notxml":   `not xml at all`,
		"longattr": `<fingerprints><fingerprint pattern="` + strings.Repeat("a", maxAttrValue+1) + `"></fingerprint></fingerprints>`,
	}
	for name, body := range cases {
		if _, err := LoadFS(miniFS(t, body, "<overlay></overlay>", "")); err == nil {
			t.Errorf("%s: the data was accepted", name)
		}
	}
}

// A read that panics gives no result and is counted; the next read works.
func TestRecogRecoversFromPanic(t *testing.T) {
	s, err := LoadFS(miniFS(t, upstreamOne, "<overlay></overlay>", ""))
	if err != nil {
		t.Fatal(err)
	}
	s.prints[SNMPSysDescr] = append([]Fingerprint{{ID: "x:broken"}}, s.prints[SNMPSysDescr]...) // a nil pattern panics
	if _, ok := s.Read(SNMPSysDescr, "Acme Box 1.2"); ok {
		t.Error("a panicking read gave a result")
	}
	if s.Recovered() != 1 {
		t.Errorf("recovered = %d", s.Recovered())
	}
	s.prints[SNMPSysDescr] = s.prints[SNMPSysDescr][1:]
	if _, ok := s.Read(SNMPSysDescr, "Acme Box 1.2"); !ok {
		t.Error("the next read failed")
	}
}

// The data loads quickly and a read stays cheap: the warm-up gate of the box.
func BenchmarkRecogSysdescr(b *testing.B) {
	s := loaded(b)
	texts := []string{
		"Linux gw 4.19.0-21-amd64 #1 SMP Debian 4.19.249-2 (2022-06-30) x86_64",
		"Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)",
		"nothing known about this device at all, just words",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.ReadSNMP("", texts[i%len(texts)])
	}
}

func BenchmarkRecogLoad(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := Load(); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzRecogRead(f *testing.F) {
	for _, s := range []string{"", "Linux", "Cisco IOS Software, Version 15.0(2)", "Mfg=Xerox;Typ=MFP;Mod=VersaLink C405;Ser=ABC123456", "osxvers=22", "1.3.6.1.4.1.9.1.1 x"} {
		f.Add(s)
	}
	s := loaded(f)
	f.Fuzz(func(t *testing.T, text string) {
		for _, file := range Files {
			if r, ok := s.ReadFile(file, text); ok {
				checkResult(t, r, text)
			}
		}
		if r, ok := s.ReadSNMP(text, text); ok {
			checkResult(t, r, text)
		}
	})
}

func FuzzValidators(f *testing.F) {
	f.Add("os.version", "1.2.3")
	f.Add("hw.model", "FortiGate-60F")
	f.Fuzz(func(t *testing.T, name, value string) {
		out := sanitize(map[string]string{name: value})
		for k, v := range out {
			if re, ok := shapes[k]; !ok || !re.MatchString(v) {
				t.Fatalf("%q=%q passed", k, v)
			}
		}
		_ = Render(Match{Values: map[string]string{name: value, "os.vendor": value, "os.product": value}})
	})
}

func TestDenyIDs(t *testing.T) {
	// `go test ./core/recog -run TestDenyIDs -v` prints the ids of the fingerprints of every file for a deny-list line.
	if !testing.Verbose() {
		t.Skip("prints ids with -v")
	}
	s := loaded(t)
	for _, f := range Files {
		t.Logf("%s: %d fingerprints, first ids %v", f, len(s.IDsOf(f)), s.IDsOf(f)[:2])
	}
}

// Redact takes the machine's own names out of a text and the fingerprint still reads what is left.
func TestRedactKeepsTheProductAndDropsTheMachine(t *testing.T) {
	s := loaded(t)
	cases := []struct {
		file    File
		in, out string
	}{
		{SNMPSysDescr, "SunOS integra01 5.10 Generic_127127-11 sun4v sparc SUNW,T5240", "SunOS - 5.10 Generic_127127-11 sun4v sparc SUNW,T5240"},
		{SNMPSysDescr, "Darwin host.example.com 13.4.0 Darwin Kernel Version 13.4.0: Sun Aug 17 19:50:11 PDT 2014; root:xnu-2422.115.4~1/RELEASE_X86_64 x86_64", "Darwin - 13.4.0 Darwin Kernel Version 13.4.0: Sun Aug 17 19:50:11 PDT 2014; root:xnu-2422.115.4~1/RELEASE_X86_64 x86_64"},
		{SNMPSysDescr, "nothing known about this one at all", "nothing known about this one at all"},
	}
	for _, c := range cases {
		if got := s.Redact(c.file, c.in); got != c.out {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.out)
		}
	}
	// over every example: what is kept is never longer, and when a fingerprint read the text it reads the kept copy too, to the same fingerprint
	lost, total := 0, 0
	for _, f := range Files {
		for _, fp := range s.Fingerprints(f) {
			for _, ex := range fp.Examples {
				if ex.Negative {
					continue
				}
				before, ok := s.Read(f, ex.Text)
				if !ok {
					continue
				}
				total++
				red := s.Redact(f, ex.Text)
				if len(red) > len(ex.Text) {
					t.Errorf("%q grew into %q", ex.Text, red)
				}
				if after, ok := s.Read(f, red); !ok || after.ID != before.ID {
					lost++
				}
				// (a host name can be a word of the product too; the texts of the box's own scans go through the inventory's own redaction
				// as well, which takes a serial out of a place no fingerprint captures: TestNoHostInServerSays)
				for _, key := range []string{"host.mac", "hw.serial_number"} {
					if isBannerFile(f) && key == "hw.serial_number" {
						continue
					}
					if v := ex.Attrs[key]; len(v) >= 5 && strings.Contains(red, v) && strings.Contains(ex.Text, v) {
						t.Errorf("%s: %s %q is still in %q", fp.ID, key, v, red)
					}
				}
			}
		}
	}
	t.Logf("%d of %d readable examples are no longer read by the same fingerprint after Redact", lost, total)
	if lost*50 > total { // more than 2 %
		t.Errorf("Redact loses the reading of %d of %d examples", lost, total)
	}
}
