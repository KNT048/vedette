package sensoractive

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/sensor-active/nmapargv"
)

// scanXML is a run as nmap prints it for a LAN device: a web port with http-server-header, a second with only fingerprint-strings,
// a stream port, a port with a sign-in prompt, a closed port whose script output must not count, and a port nothing was read on.
const scanXML = `<?xml version="1.0"?><nmaprun scanner="nmap" args="x" start="1" version="7.95"><scaninfo type="syn" protocol="tcp" numservices="3" services="1-1000"/>
<host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Embedthis-Appweb" version="3.2.3" method="probed" conf="10"/>
<script id="http-server-header" output="Zeta/1&#xa;Acme-Cam/1.2.3.4&#xa;&lt;empty&gt;&#xa;Acme-Cam/1.2.3.4"/>
<script id="http-auth" output="&#xa;  HTTP/1.1 401 Unauthorized&#xa;    Basic realm=DCS-930L&#xa;    Digest realm=&quot;Camera 1&quot;, qop=&quot;auth&quot;"/></port>
<port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy" method="table" conf="3"/>
<script id="fingerprint-strings" output="&#xa;  GetRequest: &#xa;    HTTP/1.1 200 OK&#xa;    Server: Mini\x20Web/2.0 (A\xc3\xa9)&#xa;    Content-Length: 0"/></port>
<port protocol="tcp" portid="554"><state state="open"/><service name="rtsp" method="table" conf="3"/>
<script id="fingerprint-strings" output="&#xa;  RTSPRequest: &#xa;    RTSP/1.0 200 OK&#xa;    Server: Hipcam RealServer/V1.0&#xa;    CSeq: 1"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" method="table" conf="3"/>
<script id="fingerprint-strings" output="&#xa;  FourOhFourRequest: &#xa;    HTTP/1.1 404&#xa;    Server: \x00\xff"/></port>
<port protocol="tcp" portid="8443"><state state="closed"/><service name="http"/><script id="http-server-header" output="Closed/1"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/><script id="banner" output="SSH-2.0-OpenSSH_9.2"/></port>
</ports></host></nmaprun>`

func TestScanSaysOf(t *testing.T) {
	t.Parallel()
	hosts, err := parseNmapXML([]byte(scanXML))
	if err != nil || len(hosts) != 1 {
		t.Fatalf("%v %d", err, len(hosts))
	}
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	got := scanSaysOf("dev-1", hosts[0], at)
	type row struct{ kind, text string }
	var rows []row
	for _, x := range got {
		if x.Role != observe.SaysFromScan || x.Device != "dev-1" || x.MAC != "" || !x.HeardAt.Equal(at) || !observe.SaysAllowed(x.Kind, x.Role) {
			t.Errorf("says %+v", x)
		}
		rows = append(rows, row{string(x.Kind), x.Text})
	}
	// two distinct Server lines of the device's web ports (sorted: "<empty>" is nothing, a repeated line once), the stream's, the prompts
	want := []row{{"httpserver", "Acme-Cam/1.2.3.4"}, {"httpserver", "Mini Web/2.0 (Aé)"}, {"rtspserver", "Hipcam RealServer/V1.0"},
		{"httprealm", `Basic realm="DCS-930L"`}, {"httprealm", `Digest realm="Camera 1"`}}
	if len(rows) != len(want) {
		t.Fatalf("rows %+v", rows)
	}
	for i := range want {
		if rows[i] != want[i] {
			t.Errorf("row %d = %+v, want %+v", i, rows[i], want[i])
		}
	}
}

func TestScanSaysRefuseWhatIsNotWhole(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("A", maxScanLine+1)
	h := host{ports: []portInfo{{number: 80, proto: "tcp", name: "http"}, {number: 81, proto: "tcp", name: "http"}, {number: 82, proto: "udp", name: "http"}},
		scripts: []nseScript{
			{port: 80, id: "http-server-header", output: long + "\nOk/1"},
			{port: 81, id: "fingerprint-strings", output: "Server: " + strings.Repeat("B", maxScriptText)}, // an output at the cap may have lost the line
			{port: 82, id: "http-server-header", output: "Udp/1"},
		}}
	got := scanSaysOf("d", h, time.Now())
	if len(got) != 1 || got[0].Text != "Ok/1" {
		t.Errorf("%+v", got)
	}
	if got := scanSaysOf("d", host{}, time.Now()); len(got) != 0 {
		t.Errorf("a host with no port: %+v", got)
	}
}

func FuzzScanTexts(f *testing.F) {
	f.Add("Server: a\n\\x00", "Basic realm=\"x\"")
	f.Fuzz(func(t *testing.T, out, auth string) {
		h := host{ports: []portInfo{{number: 80, proto: "tcp", name: "http"}}, scripts: []nseScript{{port: 80, id: "fingerprint-strings", output: out}, {port: 80, id: "http-auth", output: auth}}}
		for _, x := range scanSaysOf("d", h, time.Now()) {
			if !observe.ValidSaysText(x.Text) || !observe.SaysAllowed(x.Kind, x.Role) {
				t.Fatalf("a text the inventory refuses: %+v", x)
			}
		}
	})
}

// TestScanXMLSaysOnly: handing the texts over changes nothing of what the scan records of the same host: services, software and
// observations are what they were, and the host itself is not touched.
func TestScanXMLSaysOnly(t *testing.T) {
	t.Parallel()
	hosts, err := parseNmapXML([]byte(scanXML))
	if err != nil {
		t.Fatal(err)
	}
	h := hosts[0]
	svc, sw, obs := servicesOf(h), softwareOf(h), deviceObservations(h, nmapargv.Normal)
	before := reflect.ValueOf(h).Interface()
	if len(scanSaysOf("d", h, time.Now())) == 0 {
		t.Fatal("no texts")
	}
	if !reflect.DeepEqual(before, h) || !reflect.DeepEqual(svc, servicesOf(h)) || !reflect.DeepEqual(sw, softwareOf(h)) || !reflect.DeepEqual(obs, deviceObservations(h, nmapargv.Normal)) {
		t.Error("reading the texts changed what the scan records")
	}
	for _, s := range svc {
		if strings.Contains(s.Detail, "Acme-Cam") || strings.Contains(s.Product, "Hipcam") {
			t.Errorf("a Server line reached a service row: %+v", s)
		}
	}
	for _, s := range sw {
		if strings.Contains(s.Display, "Acme-Cam") || strings.Contains(s.Display, "Hipcam") {
			t.Errorf("a Server line reached a software row: %+v", s)
		}
	}
}
