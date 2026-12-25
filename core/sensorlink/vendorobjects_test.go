package sensorlink

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/knt048/vedette/internal/jsonstrict"
)

var dottedOID = regexp.MustCompile(`^1\.3\.6\.1\.(?:[0-9]{1,10}\.){1,30}[0-9]{1,10}$`)

func ids(rows []VendorObject) string {
	var out []string
	for _, r := range rows {
		out = append(out, r.ID)
	}
	return strings.Join(out, " ")
}

func TestVendorTableRowsAreWellFormed(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, r := range vendorTable {
		if r.ID == "" || seen[r.ID] || !dottedOID.MatchString(r.OID) || strings.HasPrefix(r.OID, ".") || !strings.HasSuffix(r.OID, ".0") || r.Object == "" || r.gate == nil {
			t.Errorf("row %+v", r)
		}
		if r.Field != VendorOS && r.Field != VendorModel {
			t.Errorf("row %s field %q", r.ID, r.Field)
		}
		seen[r.ID] = true
	}
	if len(fortiGateModels) != 206 {
		t.Errorf("the FortiGate model list has %d ids, the MIB (SHA-256 in the source) has 206", len(fortiGateModels))
	}
}

func TestVendorObjectsForTheGates(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]string{
		"1.3.6.1.4.1.12356.101.1.1000":   "fortigate", // FortiGate-100
		".1.3.6.1.4.1.12356.101.1.15000": "fortigate", // leading dot as the agent sends it
		"1.3.6.1.4.1.12356.101.1.445":    "fortigate", // FortiWiFi 40F is under the FortiGate models and is FortiOS
		"1.3.6.1.4.1.12356.106.1.2":      "fortiswitch",
		"1.3.6.1.4.1.12356.103.1.64":     "fortimanager",
		"1.3.6.1.4.1.12356.103.3.64":     "fortianalyzer",
		"1.3.6.1.4.1.12356.113.1.1":      "fortiauthenticator",
		"1.3.6.1.4.1.12356.112.1.1":      "fortiadc",
		"1.3.6.1.4.1.25461.2.3.30":       "panos",
		"1.3.6.1.4.1.11863.5.1":          "tplink tplink-model",
		"1.3.6.1.4.1.8072.3.2.10":        "dsm dsm-model gaia zyxel rutos", // a Net-SNMP agent: a DiskStation answers with it
		"1.3.6.1.4.1.2021.250.10":        "dsm dsm-model gaia rutos",
		"1.3.6.1.4.1.5951.1.1":           "netscaler",
		// not gated: FortiProxy under the FortiGate branch (its id is not a FortiGate model), FortiProxy's own branch, FortiAP,
		// a number that only starts like a prefix, other makers, nothing
		"1.3.6.1.4.1.12356.101.1.99999": "",
		"1.3.6.1.4.1.12356.101.2.1":     "",
		"1.3.6.1.4.1.12356.109.1.1":     "",
		"1.3.6.1.4.1.12356.120.1.1":     "",
		"1.3.6.1.4.1.12356.1060.1":      "",
		"1.3.6.1.4.1.257461.1":          "",
		"1.3.6.1.4.1.2636.1.1.1.2.31":   "",
		"1.3.6.1.4.1.2620.1.6":          "gaia",
		"1.3.6.1.4.1.2604.5":            "sfos",
		"1.3.6.1.4.1.890.1.15":          "zyxel",
		"1.3.6.1.4.1.674.10892.5":       "idrac idrac-cmc",
		"1.3.6.1.4.1.3375.2.1.3.4.43":   "f5",
		"1.3.6.1.4.1.1588.2.1.1.1":      "fabricos",
		"1.3.6.1.4.1.25053.3.1.5.15":    "zonedirector unleashed",
		"1.3.6.1.4.1.48690":             "rutos",
		"1.3.6.1.4.1.3097.1.5.49":       "fireware",
		"":                              "",
		"not an oid":                    "",
	} {
		if got := ids(VendorObjectsFor(id)); got != want {
			t.Errorf("%q: %q, want %q", id, got, want)
		}
	}
	for _, r := range vendorTable {
		for _, probe := range []string{"1.3.6.1.4.1.8072.3.2.10", "1.3.6.1.4.1.11863.1", "1.3.6.1.4.1.12356.101.1.1000"} {
			if n := len(VendorObjectsFor(probe)); n > MaxVendorObjects {
				t.Errorf("%s: %d objects for %s", r.ID, n, probe)
			}
		}
	}
}

func TestVendorKeyAllowedOnlyForTheAnswersOwnId(t *testing.T) {
	t.Parallel()
	fg := "1.3.6.1.4.1.12356.101.1.1000"
	if !VendorKeyAllowed(fg, "1.3.6.1.4.1.12356.101.4.1.1.0") || VendorKeyAllowed(fg, "1.3.6.1.4.1.25461.2.1.2.1.1.0") || VendorKeyAllowed("1.3.6.1.4.1.2636.1", "1.3.6.1.4.1.12356.101.4.1.1.0") ||
		VendorKeyAllowed(fg, "1.3.6.1.2.1.1.1.0") || VendorKeyAllowed("", "1.3.6.1.4.1.12356.101.4.1.1.0") {
		t.Error("a key outside the id's own rows was allowed")
	}
}

func TestSNMPJobCarriesVendorObjectsOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	asked := strings.Replace(snmpJobJSON, `"rate":10,`, `"rate":10,"vendor_objects":true,`, 1)
	var j Job
	if err := json.Unmarshal([]byte(asked), &j); err != nil || !j.SNMP.VendorObjects {
		t.Fatalf("%v %+v", err, j.SNMP)
	}
	b, err := json.Marshal(j)
	if err != nil || !strings.Contains(string(b), `"vendor_objects":true`) {
		t.Fatalf("marshal %v %s", err, b)
	}
	var plain Job
	if err := json.Unmarshal([]byte(snmpJobJSON), &plain); err != nil || plain.SNMP.VendorObjects {
		t.Fatalf("%v", err)
	}
	if b, _ := json.Marshal(plain); strings.Contains(string(b), "vendor_objects") {
		t.Fatalf("an unasked job names the field: %s", b)
	}
}

func TestActiveHeartbeatSNMPVendor(t *testing.T) {
	t.Parallel()
	base := `{"version":"1.2.3","nmap":{"present":true,"version":"7.94"},"nuclei":{"present":false,"version":"","pack":{"version":"","sha256":""}},"snmp":true`
	if h, err := decodeActiveHeartbeat([]byte(base + `}`)); err != nil || h.SNMPVendor {
		t.Fatalf("without: %v %+v", err, h)
	}
	if h, err := decodeActiveHeartbeat([]byte(base + `,"snmp_vendor":true}`)); err != nil || !h.SNMPVendor {
		t.Fatalf("with: %v %+v", err, h)
	}
}

func TestSNMPResultVendorValues(t *testing.T) {
	t.Parallel()
	const fgID, fgOID = ".1.3.6.1.4.1.12356.101.1.1000", "1.3.6.1.4.1.12356.101.4.1.1.0"
	build := func(status, sysID string, vendor map[string]string) string {
		v, _ := json.Marshal(vendor)
		return `{"status":"done","reason":"","exit_code":0,"truncated":false,"xml_b64":"","snmp":[{"target":"10.0.0.7","status":"` + status + `","values":{"sys_descr":"","sys_object_id":"` + sysID +
			`","sys_name":"","ent_class":"","ent_model":"","ent_software":"","ent_serial":"","vendor":` + string(v) + `}}]}`
	}
	good := map[string]string{fgOID: "v7.4.13,build2933,260929 (GA.M)"}
	if r, err := decodeJobResult([]byte(build("ok", fgID, good))); err != nil || r.SNMP[0].Values.Vendor[fgOID] == "" {
		t.Fatalf("a good one: %v", err)
	}
	if _, err := decodeJobResult([]byte(build("ok", fgID, nil))); err != nil {
		t.Fatalf("no vendor values: %v", err)
	}
	for name, body := range map[string]string{
		"a key outside the table":      build("ok", fgID, map[string]string{"1.3.6.1.2.1.1.6.0": "x"}),
		"another maker's key":          build("ok", fgID, map[string]string{"1.3.6.1.4.1.25461.2.1.2.1.1.0": "10.1.14"}),
		"a key under an unlisted id":   build("ok", ".1.3.6.1.4.1.2636.1.1.1.2.31", good),
		"a key with no sysObjectID":    build("ok", "", good),
		"a FortiProxy-shaped id":       build("ok", ".1.3.6.1.4.1.12356.101.1.99999", good),
		"a value over 255 bytes":       build("ok", fgID, map[string]string{fgOID: strings.Repeat("v", MaxVendorValue+1)}),
		"on an answer that is no 'ok'": build("no_answer", fgID, good),
		"a leading dot in the key":     build("ok", fgID, map[string]string{"." + fgOID: "v7.4.13,build1"}),
	} {
		if _, err := decodeJobResult([]byte(body)); !errors.Is(err, errInvalid) {
			t.Errorf("%s: %v, want errInvalid", name, err)
		}
	}
	// the strict decoder still refuses a field of an older shape it does not know
	if err := jsonstrict.Decode([]byte(strings.Replace(build("ok", fgID, good), `"vendor"`, `"vendors"`, 1)), &JobResult{}); err == nil {
		t.Error("an unknown field decoded")
	}
}
