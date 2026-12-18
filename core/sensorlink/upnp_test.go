package sensorlink

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

// The LOCATION grammar: an IPv4 literal, http or https, an optional port, an absolute path; nothing else.
func TestParseUPnPLocation(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ in, want string }{
		{"http://192.168.1.20:49153/upnpdevicedesc.xml", "http://192.168.1.20:49153/upnpdevicedesc.xml"},
		{"http://192.168.1.20/upnp/BasicDevice.xml", "http://192.168.1.20:80/upnp/BasicDevice.xml"},
		{"HTTP://192.168.1.20:80/", "http://192.168.1.20:80/"},
		{"https://10.0.0.7/desc.xml?x=1", "https://10.0.0.7:443/desc.xml?x=1"},
		{"http://10.0.0.7:5000/ssdp/desc-DSM-eth0.xml", "http://10.0.0.7:5000/ssdp/desc-DSM-eth0.xml"},
	} {
		l, err := ParseUPnPLocation(c.in)
		if err != nil || l.String() != c.want {
			t.Errorf("%q: %v %q, want %q", c.in, err, l.String(), c.want)
		}
	}
	for _, bad := range []string{
		"", "http://", "ftp://10.0.0.7/", "//10.0.0.7/x", "http://printer.local/desc.xml", "http://user:pw@10.0.0.7/x",
		"http://10.0.0.7@192.168.1.1/x", "http://[fe80::1]/x", "http://010.0.0.7/x", "http://10.0.0.7:0/x", "http://10.0.0.7:070/x",
		"http://10.0.0.7:65536/x", "http://10.0.0.7:/x", "http://10.0.0.7", "http://10.0.0.7:80", "http://10.0.0.7/x#frag",
		"http://10.0.0.7/a b", "http://10.0.0.7/a\\b", "http://10.0.0.7/\x01", "http://10.0.0.7/é", "http://10.0.0.7/" + strings.Repeat("a", MaxUPnPPath),
		"http://10.0.0.7 /x", "http://1.2.3/x", "http://0x0a.0.0.7/x",
	} {
		if l, err := ParseUPnPLocation(bad); err == nil {
			t.Errorf("%q was read as %q", bad, l.String())
		}
	}
}

// A port of another protocol (raw printing, an industrial or a database port, a port under 1024 that is not 80 or 443) is never asked.
func TestUPnPPortAllowed(t *testing.T) {
	t.Parallel()
	for _, p := range []int{80, 443, 1024, 1900, 2869, 5000, 8080, 49152, 49153, 65535} {
		if !UPnPPortAllowed(p) {
			t.Errorf("port %d refused", p)
		}
	}
	for _, p := range []int{0, 21, 22, 23, 25, 102, 502, 515, 631, 1023, 1883, 2404, 3389, 5900, 9100, 9101, 9102, 20000, 44818, 6667, 10080, 65536} {
		if UPnPPortAllowed(p) {
			t.Errorf("port %d allowed", p)
		}
	}
}

func TestUPnPLocationValue(t *testing.T) {
	t.Parallel()
	l, err := ParseUPnPLocation("http://192.168.1.20:49153/upnpdevicedesc.xml")
	if err != nil {
		t.Fatal(err)
	}
	key := UPnPKey(l.String(), "Linux/3.0 UPnP/1.0 x/1", "", "")
	if len(key) != 16 || UPnPKey(l.String(), "Linux/3.0 UPnP/1.0 x/1", "", "2") == key {
		t.Fatalf("key %q does not follow the announcement", key)
	}
	got, k, err := ParseUPnPLocationValue(UPnPLocationValue(l, key))
	if err != nil || got != l || k != key {
		t.Fatalf("round trip: %v %+v %q", err, got, k)
	}
	for _, bad := range []string{
		l.String(), l.String() + "#", l.String() + "#" + strings.ToUpper(key), "http://192.168.1.20/upnpdevicedesc.xml#" + key, // not canonical
		"http://printer.local:80/x#" + key,
	} {
		if _, _, err := ParseUPnPLocationValue(bad); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

func upnpJob(ts ...UPnPTarget) *UPnPJob { return &UPnPJob{Targets: ts} }

func target(ip string) UPnPTarget {
	return UPnPTarget{IP: ip, MAC: "02:00:5e:10:00:50", Scheme: "http", Port: 49153, Path: "/desc.xml"}
}

func TestCheckUPnPJob(t *testing.T) {
	t.Parallel()
	if err := CheckUPnPJob(upnpJob(target("192.168.1.20"), target("192.168.1.21"))); err != nil {
		t.Fatal(err)
	}
	many := make([]UPnPTarget, MaxUPnPTargets+1)
	for i := range many {
		many[i] = target("10.0.0." + strconv.Itoa(i+1))
	}
	bad := func(f func(*UPnPTarget)) *UPnPJob { x := target("192.168.1.20"); f(&x); return upnpJob(x) }
	for name, j := range map[string]*UPnPJob{
		"nil": nil, "none": upnpJob(), "too many": {Targets: many}, "twice": upnpJob(target("192.168.1.20"), target("192.168.1.20")),
		"name":       bad(func(x *UPnPTarget) { x.IP = "printer.local" }),
		"scheme":     bad(func(x *UPnPTarget) { x.Scheme = "ftp" }),
		"print port": bad(func(x *UPnPTarget) { x.Port = 9100 }),
		"low port":   bad(func(x *UPnPTarget) { x.Port = 515 }),
		"path":       bad(func(x *UPnPTarget) { x.Path = "desc.xml" }),
		"fragment":   bad(func(x *UPnPTarget) { x.Path = "/d#x" }),
		"group mac":  bad(func(x *UPnPTarget) { x.MAC = "01:00:5e:00:00:fb" }),
		"zero mac":   bad(func(x *UPnPTarget) { x.MAC = "00:00:00:00:00:00" }),
		"upper mac":  bad(func(x *UPnPTarget) { x.MAC = "02:00:5E:10:00:50" }),
		"ip form":    bad(func(x *UPnPTarget) { x.IP = "192.168.001.020" }),
	} {
		if CheckUPnPJob(j) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A upnp job crosses the wire in its own shape and is decoded strictly; a field it does not have is refused.
func TestUPnPJobRoundTrip(t *testing.T) {
	t.Parallel()
	j := Job{ID: "abc", Kind: KindUPnP, TimeoutS: 60, UPnP: upnpJob(target("192.168.1.20"))}
	raw, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "http://") {
		t.Fatalf("a URL string is on the wire: %s", raw)
	}
	var back Job
	if err := json.Unmarshal(raw, &back); err != nil || back.UPnP == nil || back.UPnP.Targets[0] != j.UPnP.Targets[0] || back.TimeoutS != 60 {
		t.Fatalf("%v %+v", err, back)
	}
	extra := strings.Replace(string(raw), `"targets"`, `"url":"http://x/","targets"`, 1)
	if err := json.Unmarshal([]byte(extra), &back); err == nil {
		t.Fatal("an unknown field was accepted")
	}
}

// A result's upnp answers: only on a done result, for distinct canonical targets, a known outcome, fields only on ok, each value
// bounded and without a control character.
func TestUPnPAnswersOfAResult(t *testing.T) {
	t.Parallel()
	ok := `{"status":"done","reason":"","exit_code":0,"truncated":false,"xml_b64":"","upnp":[{"target":"192.168.1.20","outcome":"ok","desc":{"manufacturer":"Sonos, Inc.","model_name":"Sonos Port"}},{"target":"192.168.1.21","outcome":"timeout"}]}`
	r, err := decodeJobResult([]byte(ok))
	if err != nil || len(r.UPnP) != 2 || r.UPnP[0].Desc.ModelName != "Sonos Port" {
		t.Fatalf("%v %+v", err, r)
	}
	if _, err := decodeJobResult([]byte(strings.Replace(ok, `"model_name"`, `"serial_number":"1","model_name"`, 1))); err == nil {
		t.Error("an unknown field was accepted") // the shape of the wire stays strict
	}
}

// One bad value or answer never rejects the whole result (the GETs were sent: core must see every answer it can): a value core's
// check refuses (a control character, DEL, over the cap) is emptied, an answer of an unknown outcome or with fields on a failure loses
// its fields and reads as error, an answer for a name or a target named twice is dropped; the good answers stay as they are.
func TestUPnPOneBadValueNeverRejectsTheResult(t *testing.T) {
	t.Parallel()
	ok := `{"status":"done","reason":"","exit_code":0,"truncated":false,"xml_b64":"","upnp":[{"target":"192.168.1.20","outcome":"ok","desc":{"manufacturer":"Sonos, Inc.","model_name":"Sonos Port"}},{"target":"192.168.1.21","outcome":"timeout"}]}`
	for name, c := range map[string]struct {
		body  string
		check func(r *JobResult) bool
	}{
		"DEL": {strings.Replace(ok, `Sonos, Inc.`, `Sonos\u007f`, 1), func(r *JobResult) bool {
			return len(r.UPnP) == 2 && r.UPnP[0].Outcome == UPnPOK && r.UPnP[0].Desc.Manufacturer == "" && r.UPnP[0].Desc.ModelName == "Sonos Port"
		}},
		"control": {strings.Replace(ok, `Sonos Port`, `Sonos\u0007Port`, 1), func(r *JobResult) bool {
			return len(r.UPnP) == 2 && r.UPnP[0].Desc.ModelName == "" && r.UPnP[0].Desc.Manufacturer == "Sonos, Inc."
		}},
		"long": {strings.Replace(ok, `Sonos Port`, strings.Repeat("a", MaxUPnPValue+1), 1), func(r *JobResult) bool {
			return len(r.UPnP) == 2 && r.UPnP[0].Desc.ModelName == ""
		}},
		"unknown outcome": {strings.Replace(ok, `"timeout"`, `"lost"`, 1), func(r *JobResult) bool {
			return len(r.UPnP) == 2 && r.UPnP[1].Outcome == UPnPError
		}},
		"fields on a failure": {strings.Replace(ok, `"outcome":"timeout"`, `"outcome":"timeout","desc":{"manufacturer":"x"}`, 1), func(r *JobResult) bool {
			return len(r.UPnP) == 2 && r.UPnP[1].Desc == nil && r.UPnP[1].Outcome == UPnPTimeout
		}},
		"target twice": {strings.Replace(ok, `192.168.1.21`, `192.168.1.20`, 1), func(r *JobResult) bool {
			return len(r.UPnP) == 1 && r.UPnP[0].Desc.ModelName == "Sonos Port"
		}},
		"a name":             {strings.Replace(ok, `192.168.1.21`, `printer.local`, 1), func(r *JobResult) bool { return len(r.UPnP) == 1 }},
		"on a failed result": {strings.Replace(ok, `"done"`, `"failed"`, 1), func(r *JobResult) bool { return len(r.UPnP) == 0 }},
	} {
		r, err := decodeJobResult([]byte(c.body))
		if err != nil || !c.check(r) {
			t.Errorf("%s: %v %+v", name, err, r)
			continue
		}
		for _, a := range r.UPnP {
			if a.Desc != nil {
				for _, v := range a.Desc.Values() {
					if !ValidUPnPValue(v) {
						t.Errorf("%s: %q kept", name, v)
					}
				}
			}
		}
	}
}

// The worker's heartbeat says upnp; an older one leaves it out and decodes to false.
func TestUPnPHeartbeatField(t *testing.T) {
	t.Parallel()
	var hb ActiveHeartbeat
	if err := json.Unmarshal([]byte(`{"version":"1","nmap":{"present":true,"version":"7.95"},"nuclei":{"present":false,"version":"","pack":{"version":"","sha256":""}},"upnp":true}`), &hb); err != nil || !hb.UPnP {
		t.Fatalf("%v %+v", err, hb)
	}
	raw, _ := json.Marshal(ActiveHeartbeat{Version: "1"})
	if strings.Contains(string(raw), "upnp") {
		t.Fatalf("an older shape grew a field: %s", raw)
	}
}

// FuzzUPnPLocation: whatever the text, a LOCATION read is canonical, its host an IPv4 literal of the text, its path in the grammar,
// and reading its canonical form again gives the same.
func FuzzUPnPLocation(f *testing.F) {
	for _, s := range []string{"http://192.168.1.20:49153/upnpdevicedesc.xml", "https://10.0.0.7/x?y", "http://a@b/", "http://1.2.3.4:080/", "http://[::1]/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		l, err := ParseUPnPLocation(s)
		if err != nil {
			return
		}
		if !l.IP.Is4() || !strings.Contains(s, l.IP.String()) || !validUPnPPath(l.Path) || l.Port < 1 || l.Port > 65535 || (l.Scheme != "http" && l.Scheme != "https") {
			t.Fatalf("%q read as %+v", s, l)
		}
		again, err := ParseUPnPLocation(l.String())
		if err != nil || again != l {
			t.Fatalf("%q: canonical %q read again as %+v, %v", s, l.String(), again, err)
		}
		if strings.ContainsAny(l.Path, "#\\ ") || strings.Contains(s[:strings.Index(s, l.IP.String())], "@") {
			t.Fatalf("%q: %+v", s, l)
		}
		if _, err := netip.ParseAddr(l.IP.String()); err != nil {
			t.Fatal(err)
		}
	})
}
