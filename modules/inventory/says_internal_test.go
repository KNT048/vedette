package inventory

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/recog"
)

// The Recog examples that carry a serial number, a MAC, a host name or a location: what is kept of such a text never holds them.
func TestNoSerialInSays(t *testing.T) {
	t.Parallel()
	set, err := recog.Load()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, f := range recog.Files {
		if f == recog.HTTPWWWAuth || f == recog.DHCPVendorClass {
			continue // a sign-in prompt and a DHCP vendor class are read and never kept
		}
		for _, fp := range set.Fingerprints(f) {
			for _, ex := range fp.Examples {
				for _, key := range []string{"hw.serial_number", "host.mac", "host.name"} {
					v := ex.Attrs[key]
					if len(v) < 5 || !strings.Contains(ex.Text, v) {
						continue
					}
					checked++
					red := set.Redact(f, ex.Text) // as RecordSays does it: the file of the kind, then what names a machine, then what any text can hold
					if f == recog.HTTPServers || f == recog.RTSPServers {
						red = redactBanner(red)
					}
					got := redactSays(red)
					if f == recog.HTTPServers || f == recog.RTSPServers {
						got = red // as RecordSays does: a Server line's own redaction already ran
					}
					if key == "host.name" && strings.Count(ex.Text, v) > 1 {
						continue // a host name that is also a word of the product ("GigaVUE-TA1")
					}
					if strings.Contains(got, v) {
						t.Errorf("%s: %s %q survives in %q", fp.ID, key, v, got)
					}
				}
			}
		}
	}
	if checked < 3 {
		t.Fatalf("only %d examples with a serial or name: the test does not look at the data", checked)
	}
	for in, want := range map[string]string{
		"Mfg=Xerox;Typ=MFP;Mod=VersaLink C405;Ser=ABC123456;Loc=Print Room":       "Mfg=Xerox;Typ=MFP;Mod=VersaLink C405",
		"Acme Router 1.2 S/N: AB12CD34EF56 build 7":                               "Acme Router 1.2 build 7",
		"Acme Router 1.2, Serial Number: 99887766":                                "Acme Router 1.2",
		"Acme Router 1.2 SN=XYZ;":                                                 "Acme Router 1.2",
		"FreeBSD pfsense-hq.corp.example 14.0-CURRENT FreeBSD 14.0-CURRENT amd64": "FreeBSD - 14.0-CURRENT FreeBSD 14.0-CURRENT amd64",
		"Darwin macbook-of-alice.local 23.1.0 Darwin Kernel Version 23.1.0":       "Darwin - 23.1.0 Darwin Kernel Version 23.1.0",
		"Linux gw1 5.4.0-100-generic #113-Ubuntu SMP x86_64":                      "Linux - 5.4.0-100-generic #113-Ubuntu SMP x86_64",
		"Linux 10.20.30.40 5.4.0-100-generic #113-Ubuntu SMP x86_64":              "Linux - 5.4.0-100-generic #113-Ubuntu SMP x86_64",
		"Linux 5.4.0-100-generic #113-Ubuntu SMP x86_64":                          "Linux 5.4.0-100-generic #113-Ubuntu SMP x86_64",
		"Acme Router 1.2 S/N ABC123456":                                           "Acme Router 1.2",
		"Acme Router 1.2 Serial No. ABC123456 rev B":                              "Acme Router 1.2 rev B",
		"Acme Router 1.2 SerialNum: ABC123456":                                    "Acme Router 1.2",
		"Acme Router 1.2 Serial 01010101010":                                      "Acme Router 1.2",
		"Acme serial console server 2.0, SN 5000 series":                          "Acme serial console server 2.0, SN 5000 series",
		"Cisco IOS Software, Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)":         "Cisco IOS Software, Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)",
		"Linux router 4.19.0-21 #1 SMP":                                           "Linux - 4.19.0-21 #1 SMP",
	} {
		if got := redactSays(in); got != want {
			t.Errorf("redactSays(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzRedactSays(f *testing.F) {
	for _, s := range []string{"", "Ser=ABC;Loc=x", "S/N: 12345", "Serial Number:", "sn=;;;", "Acme 1.2 uuid=1234", "\xff\xfeSer=1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out := redactSays(in)
		if len(out) > len(in) {
			t.Fatalf("redaction grew %q into %q", in, out)
		}
		if utf8.ValidString(in) && !utf8.ValidString(out) {
			t.Fatalf("redaction broke UTF-8: %q", out)
		}
		if again := redactSays(out); again != out {
			t.Fatalf("redaction is not stable: %q then %q", out, again)
		}
		_ = observe.ValidSaysText(out)
	})
}

// A bare serial number ("S/N ABC123456789", "serial 0123456789") leaves a Server line like a labelled one; a word that only looks like
// the label ("serial console") and a version stay.
func TestRedactBannerSerials(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"Boa/0.94.14 S/N ABC123456789":              "Boa/0.94.14 S/N -",
		"Xerox serial 0123456789":                   "Xerox serial -",
		"Serial ABC123456789 httpd":                 "Serial - httpd",
		"Hikvision-Webs SN:DS-2CD2142FWD-I2017":     "Hikvision-Webs SN: -",
		"Acme serial console server 2.0":            "Acme serial console server 2.0",
		"Acme SN 5000 series":                       "Acme SN 5000 series",
		"Boa/0.94.14rc21 mini_httpd/1.27 07Mar2017": "Boa/0.94.14rc21 mini_httpd/1.27 07Mar2017",
	} {
		if got := redactBanner(in); got != want {
			t.Errorf("redactBanner(%q) = %q, want %q", in, got, want)
		}
	}
}

// The rule for an IPv4 address in a Server line (maskIPv4, versionQuad): an address is taken out wherever it stands unless its place
// shows a version (glued to a letter, after a model token or a version word, or a public number after a product word and "/", "-",
// "_"); TestRedactBannerIPv4Positions holds the rest of the cases.
func TestRedactBannerIPv4(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"see 192.168.1.5.":                   "see -.",
		"GoAhead http://192.168.1.5/login":   "GoAhead http://-/login",
		"GoAhead https://user@10.0.0.7:8443": "GoAhead https://user@-:8443",
		"proxy/192.168.1.5":                  "proxy/-",
		"dev-192.168.1.5":                    "dev--",
		"dev_10.1.2.3 x":                     "dev_- x",
		"gw=172.16.0.1;":                     "gw=-;",
		"Acme-Cam/1.2.3.4":                   "Acme-Cam/1.2.3.4",
		"Boa/0.94.14.21":                     "Boa/0.94.14.21",
		"SMA 210 (v10.2.1.9-57sv)":           "SMA 210 (v10.2.1.9-57sv)",
		"Mathopd-1.5.2.1":                    "Mathopd-1.5.2.1",
		"x 8.8.8.8 y":                        "x - y",
		"version 1.2.3.4.5 here":             "version 1.2.3.4.5 here",
		"x 999.1.1.1 y":                      "x 999.1.1.1 y",
		"(169.254.1.1)":                      "(-)",
		"Acme/100.64.2.3":                    "Acme/-",
	} {
		if got := maskIPv4(in); got != want {
			t.Errorf("maskIPv4(%q) = %q, want %q", in, got, want)
		}
	}
}
