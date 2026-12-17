package recog

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	recogdata "github.com/knt048/vedette/content/recog"
)

// A fingerprint that Ruby reads with /m (REG_MULTILINE: a dot matches a line break) reads the same here.
func TestLoaderReadsMultilineFlag(t *testing.T) {
	over := `<overlay><fingerprints file="snmp_sysdescr"><fingerprint pattern="^Acme (.*) end$" flags="REG_MULTILINE">
<example>Acme a b end</example><example negative="true">Acme a b</example>
<param pos="0" name="hw.vendor" value="Acme"/><param pos="1" name="hw.model"/></fingerprint></fingerprints></overlay>`
	s, err := LoadFS(miniFS(t, upstreamOne, over, ""))
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := s.ReadFile(SNMPSysDescr, "Acme line1\nline2 end"); !ok || r.Vendor != "Acme" {
		t.Errorf("a dot did not match a line break: %+v %v", r, ok)
	}
}

// TestBannerMakerOnlyFromHardware: a Server line names software far more often than a machine; only what a fingerprint states of the
// hardware is read, no system is ever read, and the card is never "Likely".
func TestBannerMakerOnlyFromHardware(t *testing.T) {
	s := loaded(t)
	for _, text := range []string{"nginx/1.18.0 (Ubuntu)", "Apache/2.4.41 (Ubuntu)", "mini_httpd/1.27 07Mar2017", "tinyproxy/1.8.2", "lighttpd/1.4.55", "Embedthis-Appweb/3.2.3"} {
		if r, ok := s.ReadFile(HTTPServers, text); ok {
			t.Errorf("%q names software only, read as %+v", text, r)
		}
	}
	r, ok := s.ReadFile(HTTPServers, "HP HTTP Server; HP Officejet 6500 E709n - CB057A; Serial Number: -; Rainbow Built:Sat Dec 13, 2008 10:58:21AM {-}")
	if !ok || r.Vendor != "HP" || r.Hint != "printer" || r.Certainty >= 0.9 {
		t.Errorf("a printer's own line: %+v %v", r, ok)
	}
	r, ok = s.ReadFile(HTTPWWWAuth, `Basic realm="DCS-930L"`)
	if !ok || r.Vendor != "D-Link" || r.Model != "DCS-930L" || r.Hint != "camera" || r.Certainty > promptCertainty {
		t.Errorf("a camera's prompt: %+v %v", r, ok)
	}
	if r, _ := s.ReadFile(HTTPWWWAuth, `Basic realm="access"`); r.OS != "" || r.Certainty > promptCertainty {
		t.Errorf("a generic prompt gave a system or a sure reading: %+v", r)
	}
	// over every example of the three files
	for _, f := range []File{HTTPServers, HTTPWWWAuth, RTSPServers} {
		for _, fp := range s.Fingerprints(f) {
			for _, ex := range fp.Examples {
				if ex.Negative {
					continue
				}
				res, ok := s.ReadFile(f, ex.Text)
				if !ok {
					continue
				}
				if res.OS != "" || res.Certainty >= 0.9 || res.Family != "" {
					t.Errorf("%s %q: a banner gave an OS, a family or a sure reading: %+v", f, ex.Text, res)
				}
				if osOnlyVendors[strings.ToLower(res.Vendor)] {
					t.Errorf("%s %q: the maker is an OS vendor: %q", f, ex.Text, res.Vendor)
				}
			}
		}
	}
}

func TestBannerFilesAreLoaded(t *testing.T) {
	s := loaded(t)
	for f, min := range map[File]int{HTTPServers: 400, HTTPWWWAuth: 70, RTSPServers: 10} {
		if n := len(s.Fingerprints(f)); n < min {
			t.Errorf("%s: %d fingerprints", f, n)
		}
	}
}

// ---- sysobjid.tsv ----

func TestSysObjIDRows(t *testing.T) {
	s := loaded(t)
	fams, models := s.OIDRows()
	if len(fams) < 25 || len(models) < 400 {
		t.Fatalf("the table is smaller than reviewed: %d families, %d models", len(fams), len(models))
	}
	for _, r := range s.oidModel {
		if r.certainty >= 0.9 {
			t.Errorf("%s: a model from a node is at most Possibly", r.id)
		}
		if regexp.MustCompile(`(?i)stack|xx|undefined|virtual|generic|prod$|products|\bvm\b`).MatchString(r.model) {
			t.Errorf("%s: %q names a class, not a model", r.id, r.model)
		}
		if n, _ := PENOf(r.prefix); agentPENs[n] {
			t.Errorf("%s is under an agent's number", r.id)
		}
	}
	// the longest prefix wins, a model covers its node only
	r, ok := s.ReadOID("1.3.6.1.4.1.12356.101.1.306")
	if !ok || r.Vendor != "Fortinet" || r.Family != "FortiGate" || r.Model != "FortiGate-30E" {
		t.Fatalf("FortiGate-30E node: %+v %v", r, ok)
	}
	if r.Cert("model") >= 0.9 || r.Cert("family") < 0.9 || r.FP("model") == r.FP("family") {
		t.Errorf("the model is a guess, the family a hand row, each its own row: %+v", r)
	}
	r, ok = s.ReadOID(".1.3.6.1.4.1.12356.101.1.306.5") // a node below a model is not that model
	if !ok || r.Model != "" || r.Family != "FortiGate" {
		t.Errorf("below a model: %+v %v", r, ok)
	}
	if r, ok := s.ReadOID("1.3.6.1.4.1.12356.106.1"); !ok || r.Family != "FortiSwitch" || r.Model != "" {
		t.Errorf("FortiSwitch tree: %+v %v", r, ok)
	}
	for _, bad := range []string{"", "1.3.6.1.2.1.1", "1.3.6.1.4.1.8072.3.2.10", "1.3.6.1.4.1.x", strings.Repeat("1.", 150)} {
		if r, ok := s.ReadOID(bad); ok {
			t.Errorf("ReadOID(%q) = %+v", bad, r)
		}
	}
}

func TestSysObjIDRowDeny(t *testing.T) {
	s := loaded(t)
	base := s.Revision()
	denied, err := LoadFS(embeddedPlus(t, "deny.txt", "oid:oid-12356-101-1-306\noid:fortinet-fortigate\n"))
	if err != nil {
		t.Fatal(err)
	}
	if denied.Revision() == base {
		t.Error("a deny list does not change the revision")
	}
	if r, ok := denied.ReadOID("1.3.6.1.4.1.12356.101.1.306"); ok {
		t.Errorf("a denied row was read: %+v", r)
	}
	if r, ok := denied.ReadOID("1.3.6.1.4.1.12356.101.1.4010"); !ok || r.Family != "" || r.Model != "FortiGate-400F" {
		t.Errorf("a denied family row leaves the model of another row: %+v %v", r, ok)
	}
}

func TestSysObjIDTableRefusesBadRows(t *testing.T) {
	good := "a-row\t1.3.6.1.4.1.9999.1\tAcme\tAcme Line\t-\t0.9\tACME-MIB acmeLine\n"
	for name, tsv := range map[string]string{
		"good":         good,
		"columns":      "a-row\t1.3.6.1.4.1.9999.1\tAcme\n",
		"prefix":       "a-row\t1.3.6.1.2.1.1\tAcme\tLine\t-\t0.9\tsrc\n",
		"agent":        "a-row\t1.3.6.1.4.1.8072.3\tAcme\tLine\t-\t0.9\tsrc\n",
		"certainty":    "a-row\t1.3.6.1.4.1.9999.1\tAcme\tLine\t-\t2\tsrc\n",
		"model sure":   "a-row\t1.3.6.1.4.1.9999.1\tAcme\t-\tA-1\t0.9\tsrc\n",
		"empty":        "a-row\t1.3.6.1.4.1.9999.1\t-\t-\t-\t0.6\tsrc\n",
		"no source":    "a-row\t1.3.6.1.4.1.9999.1\tAcme\tLine\t-\t0.9\t \n",
		"twice":        good + "b-row\t1.3.6.1.4.1.9999.1\tAcme\tLine\t-\t0.9\tsrc\n",
		"id twice":     good + "a-row\t1.3.6.1.4.1.9999.2\tAcme\tLine\t-\t0.9\tsrc\n",
		"bad shape":    "a-row\t1.3.6.1.4.1.9999.1\t<b>\tLine\t-\t0.9\tsrc\n",
		"model prefix": "a-row\t1.3.6.1.4.1.9999.1\tAcme\t-\tA-1\t0.6\tsrc\n",
	} {
		_, _, err := loadOIDRows([]byte(tsv))
		wantOK := name == "good" || name == "model prefix"
		if (err == nil) != wantOK {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

// ---- the naming patterns of the generated model rows ----

// humanised is the pattern of each maker's product node names, as the tool that builds sysobjid.tsv applies it; the table's rows are
// checked against it, one pattern at a time, so a row a pattern would not produce fails here.
var humanisers = []struct {
	name, tree, node, model string
	rx                      *regexp.Regexp
}{
	{"fgt", "1.3.6.1.4.1.12356.101.1.", "fgt60F", "FortiGate-60F", regexp.MustCompile(`^FortiGate-[0-9]{2,5}[A-Z]{0,2}$`)},
	{"fwf", "1.3.6.1.4.1.12356.101.1.", "fwf60E", "FortiWiFi-60E", regexp.MustCompile(`^FortiWiFi-[0-9]{2,5}[A-Z]{0,2}$`)},
	{"fgr", "1.3.6.1.4.1.12356.101.1.", "fgr60F", "FortiGateRugged-60F", regexp.MustCompile(`^FortiGateRugged-[0-9]{2,5}[A-Z]{0,2}$`)},
	{"panPA-", "1.3.6.1.4.1.25461.2.3.", "panPA-440", "PA-440", regexp.MustCompile(`^PA-[0-9]{3,4}$`)},
	{"tplink-t", "1.3.6.1.4.1.11863.5.", "tplink-t1600g-28ts", "T1600G-28TS", regexp.MustCompile(`^T[0-9]{4}G?-[0-9]{2}[A-Z]{0,4}$`)},
	{"tplink-tl", "1.3.6.1.4.1.11863.5.", "tplink-tlsg2224p", "TL-SG2224P", regexp.MustCompile(`^TL-[A-Z]{2,4}[0-9]{3,4}[A-Z0-9]{0,6}$`)},
	{"hpSwitchJ", "1.3.6.1.4.1.11.2.3.7.11.", "hpSwitchJ9625A", "J9625A", regexp.MustCompile(`^J[0-9]{4}[A-Z]$`)},
	{"cisco", "1.3.6.1.4.1.9.1.", "ciscoME1200", "ME1200", regexp.MustCompile(`^[A-Z]{1,4}[0-9]{3,5}[A-Z]{0,3}$`)},
}

func TestGeneratedModelRowsFollowTheirNamingPattern(t *testing.T) {
	s := loaded(t)
	per := map[string]int{}
	for _, r := range s.oidModel {
		matched := false
		for _, h := range humanisers {
			if strings.HasPrefix(r.prefix, h.tree) && h.rx.MatchString(r.model) && strings.Contains(r.id, "oid-") && regexp.MustCompile(`\b`+regexp.QuoteMeta(h.name)).MatchString(sourceNode(r)) {
				matched = true
				per[h.name]++
				break
			}
		}
		if !matched {
			t.Errorf("%s: model %q from %q follows no naming pattern", r.id, r.model, r.prefix)
		}
	}
	for _, h := range humanisers {
		if per[h.name] == 0 {
			t.Errorf("pattern %s has no row: its example %s -> %s is not in the table", h.name, h.node, h.model)
		}
	}
}

// sourceNode is the object name a row cites ("FORTINET-FORTIGATE-MIB fgt60F" -> "fgt60F"); the loader keeps the source out of the row, so the
// table is read again here.
func sourceNode(r oidRow) string { return sources[r.id] }

var sources = func() map[string]string {
	out := map[string]string{}
	raw, err := recogFile("sysobjid.tsv")
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(raw), "\n") {
		if f := strings.Split(l, "\t"); len(f) == 7 && !strings.HasPrefix(l, "#") {
			out[f[0]] = f[6][strings.LastIndex(f[6], " ")+1:]
		}
	}
	return out
}()

func recogFile(name string) ([]byte, error) { return fs.ReadFile(recogdata.Files, name) }

// embeddedPlus is the embedded data with one file replaced.
func embeddedPlus(t testing.TB, name, content string) fstest.MapFS {
	t.Helper()
	m := fstest.MapFS{}
	ents, err := fs.ReadDir(recogdata.Files, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := fs.ReadFile(recogdata.Files, e.Name())
		if err != nil {
			t.Fatal(err)
		}
		m[e.Name()] = &fstest.MapFile{Data: b}
	}
	m[name] = &fstest.MapFile{Data: []byte(content)}
	return m
}

// A sign-in prompt that is a word every kind of device sends gives nothing: no maker, no type, nothing to confirm. Every prompt that
// is read states a maker, and a type is read only next to one.
func TestGenericRealmGivesNothing(t *testing.T) {
	s := loaded(t)
	for _, text := range []string{`Basic realm="access"`, `Basic realm="level_15_access"`, `Basic realm="level_15 or view_access"`, `Basic realm="ADSL Modem"`,
		`Basic realm="Broadband Router"`, `Basic realm="camera"`, `Basic realm="Wireless Access Point"`, `Basic realm="System Setup"`, `Basic realm="the Access Point"`} {
		if r, ok := s.ReadFile(HTTPWWWAuth, text); ok {
			t.Errorf("%s gave %+v", text, r)
		}
	}
	for _, fp := range s.Fingerprints(HTTPWWWAuth) {
		for _, ex := range fp.Examples {
			if r, ok := s.ReadFile(HTTPWWWAuth, ex.Text); ok && !ex.Negative && r.Vendor == "" {
				t.Errorf("%q gave %+v without a maker", ex.Text, r)
			}
		}
	}
	if r, ok := s.ReadFile(HTTPWWWAuth, `Basic realm="DCS-930L"`); !ok || r.Vendor != "D-Link" {
		t.Errorf("a prompt that names a product is still read: %+v %v", r, ok)
	}
}
