package inventory_test

import (
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// A person's OS of a vendor line lapses when SNMP reads a newer release of that line, ordered by the product's own scheme: the maker's
// hotfix, update and build, not the first run of digits in the text (INV-52). A reading that is the same, older, of another line or
// of a text no order reads leaves the person's OS.
func TestVendorObjectLapsesAPersonsOlderOS(t *testing.T) {
	t.Parallel()
	lines := []struct{ name, person, older, newer string }{
		{"FortiOS", "FortiOS 7.0.1", "FortiOS 6.4.8", "FortiOS 7.4.13"},
		{"FortiSwitchOS", "FortiSwitchOS 7.0.2", "FortiSwitchOS 6.4.1", "FortiSwitchOS 7.4.1"},
		{"FortiManager", "FortiManager 7.0.2", "FortiManager 6.4.1", "FortiManager 7.6.4"},
		{"FortiAnalyzer", "FortiAnalyzer 7.0.2", "FortiAnalyzer 6.4.1", "FortiAnalyzer 7.6.4"},
		{"FortiAuthenticator", "FortiAuthenticator 6.0.3", "FortiAuthenticator 5.5.0", "FortiAuthenticator 6.6.1"},
		{"FortiADC", "FortiADC 7.0.1", "FortiADC 6.2.0", "FortiADC 7.4.2"},
		{"PAN-OS as a suggestion writes it", "Palo Alto Networks PAN-OS 10.1.14", "Palo Alto Networks PAN-OS 10.1.9", "PAN-OS 10.1.14-h6"},
		{"DSM as the maker writes it", "Synology DSM 7.2.1-69057-3", "DSM 7.1-42962", "DSM 7.2.1-69057 Update 5"},
		{"PAN-OS hotfix", "PAN-OS 10.1.14-h2", "PAN-OS 10.1.14", "PAN-OS 10.1.14-h6"},
		{"PAN-OS release", "PAN-OS 10.1.14-h6", "PAN-OS 10.1.13-h9", "PAN-OS 10.2.3"},
		{"PAN-OS first hotfix", "PAN-OS 10.2.3", "PAN-OS 10.2.2-h4", "PAN-OS 10.2.3-h11"},
		{"DSM update", "DSM 7.2.1-69057 Update 3", "DSM 7.2.1-69057 Update 1", "DSM 7.2.1-69057 Update 5"},
		{"DSM line", "DSM 7.1-42962", "DSM 6.2-25426", "DSM 7.2.1-69057"},
		{"NetScaler", "NetScaler 13.1-49.13", "NetScaler 13.0-91.13", "NetScaler 13.1-49.15"},
		{"TP-Link", "TP-Link firmware 3.0.6 Build 20200805 Rel.55968", "TP-Link firmware 3.0.5 Build 20190101 Rel.10000", "TP-Link firmware 3.0.6 Build 20210105 Rel.12000"},
		{"AOS-CX", "AOS-CX 10.07.0005", "AOS-CX 10.06.0001", "AOS-CX 10.10.0002"},
		{"D-Link", "D-Link firmware 1.50.021", "D-Link firmware 1.40.000", "D-Link firmware 1.60.001"},
	}
	for i, l := range lines {
		t.Run(l.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			ip := netip.MustParseAddr("192.0.2." + strconv.Itoa(i+1))
			rec := func(v string) {
				t.Helper()
				e.tick(time.Minute)
				if err := e.svc.Record(e.ctx(), []observe.Observation{{AssetHint: observe.AssetHint{IP: ip}, Field: observe.OS, Value: v, Source: observe.SNMP, Confidence: 0.9}}); err != nil {
					t.Fatal(err)
				}
			}
			rec(l.older)
			dev := deviceAt(t, e, ip)
			e.tick(time.Minute)
			if err := e.svc.PatchDevice(e.ctx(), "op@example.com", dev, inventory.Patch{OS: ptr(l.person)}); err != nil {
				t.Fatal(err)
			}
			state := func() (string, bool) {
				d, err := e.svc.Detail(e.ctx(), dev)
				if err != nil {
					t.Fatal(err)
				}
				return d.Asset.OS.Value, d.Asset.OSCorrection != nil
			}
			for _, keep := range []string{l.older, l.person} {
				rec(keep)
				if v, corrected := state(); v != l.person || !corrected {
					t.Fatalf("%q must keep the person's %q, the device says %q", keep, l.person, v)
				}
			}
			rec(l.newer)
			if v, corrected := state(); v != l.newer || corrected {
				t.Fatalf("%q must end the correction %q: %q %v", l.newer, l.person, v, corrected)
			}
			if countOf(e.auditActions(), "inventory.os_correction_lapsed") != 1 {
				t.Fatalf("history: %v", e.auditActions())
			}
		})
	}
}

// Another product's line and a text no scheme orders never lapse a person's OS; INV-47 shows the difference.
func TestVendorObjectKeepsAPersonsOSAgainstWhatItCannotOrder(t *testing.T) {
	t.Parallel()
	for i, c := range []struct{ person, reading string }{
		{"PAN-OS 10.1.14", "FortiOS 7.4.13"},
		{"DSM 7.2.1-69057 Update 5", "PAN-OS 10.2.3"},
		{"DSM 7.2", "DSM 7.2.1-69057"},                         // the start of a line is no release
		{"NetScaler 13.1-49.13", "NetScaler 13.1-37.159 FIPS"}, // another variant never compares
		{"Debian GNU/Linux 12", "PAN-OS 10.2.3"},
	} {
		e := newEnv(t)
		ip := netip.MustParseAddr("192.0.2." + strconv.Itoa(100+i))
		rec := func(v string) {
			t.Helper()
			e.tick(time.Minute)
			if err := e.svc.Record(e.ctx(), []observe.Observation{{AssetHint: observe.AssetHint{IP: ip}, Field: observe.OS, Value: v, Source: observe.SNMP, Confidence: 0.9}}); err != nil {
				t.Fatal(err)
			}
		}
		rec("Linux")
		dev := deviceAt(t, e, ip)
		e.tick(time.Minute)
		if err := e.svc.PatchDevice(e.ctx(), "op@example.com", dev, inventory.Patch{OS: ptr(c.person)}); err != nil {
			t.Fatal(err)
		}
		rec(c.reading)
		d, err := e.svc.Detail(e.ctx(), dev)
		if err != nil {
			t.Fatal(err)
		}
		if d.Asset.OS.Value != c.person || d.Asset.OSCorrection == nil {
			t.Errorf("person %q, reading %q: the device says %q", c.person, c.reading, d.Asset.OS.Value)
			continue
		}
		if cor := d.Asset.OSCorrection; cor.Detected == nil || cor.Detected.Value != c.reading || cor.Detected.Source != "snmp" {
			t.Errorf("person %q, reading %q: %+v", c.person, c.reading, cor)
		}
	}
}

// A difference between a person's OS and what a vendor object states is shown as any detected difference is (INV-47): "You set X; the
// device states Y over SNMP".
func TestVendorObjectDifferenceIsShown(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.0.2.77")
	rec := func(v string) {
		t.Helper()
		e.tick(time.Minute)
		if err := e.svc.Record(e.ctx(), []observe.Observation{{AssetHint: observe.AssetHint{IP: ip}, Field: observe.OS, Value: v, Source: observe.SNMP, Confidence: 0.9}}); err != nil {
			t.Fatal(err)
		}
	}
	rec("Linux")
	dev := deviceAt(t, e, ip)
	if err := e.svc.PatchDevice(e.ctx(), "op@example.com", dev, inventory.Patch{OS: ptr("Debian GNU/Linux 12")}); err != nil {
		t.Fatal(err)
	}
	rec("FortiOS 7.4.13")
	d, err := e.svc.Detail(e.ctx(), dev)
	if err != nil {
		t.Fatal(err)
	}
	if c := d.Asset.OSCorrection; c == nil || !c.Disagrees || c.Detected == nil || c.Detected.Value != "FortiOS 7.4.13" || c.Detected.Source != "snmp" {
		t.Fatalf("%+v", c)
	}
}
