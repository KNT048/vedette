package worker

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/sensorlink"
)

const (
	devIP  = "192.168.10.50"
	devMAC = "02:00:5e:10:00:50"
)

// miniDLNADesc is MiniDLNA's root description with its defaults (configure.ac: manufacturer "Justin Maggard", model name "Windows
// Media Connect compatible (MiniDLNA)", its version as the model number), the friendly name and serial a NAS gives it.
const miniDLNADesc = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion><device>
<deviceType>urn:schemas-upnp-org:device:MediaServer:1</deviceType><friendlyName>nas-anna: minidlna</friendlyName>
<manufacturer>Justin Maggard</manufacturer><manufacturerURL>http://www.netgear.com/</manufacturerURL>
<modelDescription>MiniDLNA on Linux</modelDescription><modelName>Windows Media Connect compatible (MiniDLNA)</modelName>
<modelNumber>1.3.3</modelNumber><modelURL>http://www.netgear.com</modelURL><serialNumber>00000000</serialNumber>
<UDN>uuid:4d696e69-444c-164e-9d41-b827eb0c2a7f</UDN><presentationURL>http://192.168.10.50:8200/</presentationURL>
</device></root>`

// sonosDesc is the shape of a Sonos player's description: the vendor's version elements in the device namespace.
const sonosDesc = `<?xml version="1.0" encoding="utf-8" ?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion><device>
<deviceType>urn:schemas-upnp-org:device:ZonePlayer:1</deviceType><friendlyName>192.168.10.51 - Sonos Port - RINCON_000E58A0B1C201400</friendlyName>
<manufacturer>Sonos, Inc.</manufacturer><manufacturerURL>http://www.sonos.com</manufacturerURL><modelNumber>S23</modelNumber>
<modelDescription>Sonos Port</modelDescription><modelName>Sonos Port</modelName><softwareVersion>79.1-55010</softwareVersion>
<swGen>2</swGen><hardwareVersion>1.32.1.12-1.2</hardwareVersion><displayVersion>15.9</displayVersion><serialNum>00-0E-58-A0-B1-C2:5</serialNum>
<UDN>uuid:RINCON_000E58A0B1C201400</UDN><deviceList><device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
<manufacturer>Other Maker</manufacturer><modelName>Embedded</modelName></device></deviceList></device></root>`

func TestParseUPnPDescriptionReadsTheRootDevice(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		doc  string
		want sensorlink.UPnPDesc
	}{
		"minidlna": {miniDLNADesc, sensorlink.UPnPDesc{DeviceType: "urn:schemas-upnp-org:device:MediaServer:1", Manufacturer: "Justin Maggard",
			ModelName: "Windows Media Connect compatible (MiniDLNA)", ModelNumber: "1.3.3"}},
		"sonos, embedded device ignored, display version first": {sonosDesc, sensorlink.UPnPDesc{DeviceType: "urn:schemas-upnp-org:device:ZonePlayer:1",
			Manufacturer: "Sonos, Inc.", ModelName: "Sonos Port", ModelNumber: "S23", Version: "15.9"}},
		"prefix rebound": {`<u:root xmlns:u="urn:schemas-upnp-org:device-1-0"><u:device><u:manufacturer>Acme</u:manufacturer></u:device></u:root>`,
			sensorlink.UPnPDesc{Manufacturer: "Acme"}},
		"another namespace at the same place": {`<root xmlns="urn:schemas-upnp-org:device-1-0" xmlns:x="urn:x"><device><x:manufacturer>Forged</x:manufacturer><modelName>M1</modelName></device></root>`,
			sensorlink.UPnPDesc{ModelName: "M1"}},
		"version of no shape": {`<root xmlns="urn:schemas-upnp-org:device-1-0"><device><firmwareVersion>see the label</firmwareVersion><modelName>M1</modelName></device></root>`,
			sensorlink.UPnPDesc{ModelName: "M1"}},
		"version in a vendor namespace": {`<root xmlns="urn:schemas-upnp-org:device-1-0" xmlns:v="urn:vendor"><device><v:firmwareVersion>V5.4.0 build 160530</v:firmwareVersion><modelName>M1</modelName></device></root>`,
			sensorlink.UPnPDesc{ModelName: "M1"}},
		"a bom and spaces": {"\xef\xbb\xbf<root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device><modelName>  Model\n   One </modelName></device></root>",
			sensorlink.UPnPDesc{ModelName: "Model One"}},
	} {
		got, err := ParseUPnPDescription([]byte(c.doc))
		if err != nil || got != c.want {
			t.Errorf("%s: %v\n got %+v\nwant %+v", name, err, got, c.want)
		}
	}
}

// A value core's check would refuse (DEL, which XML allows, or any control character) drops that field only: the answer stays one
// core takes.
func TestParseUPnPDescriptionDropsAFieldCoreRefuses(t *testing.T) {
	t.Parallel()
	d, err := ParseUPnPDescription([]byte(`<root xmlns="urn:schemas-upnp-org:device-1-0"><device><manufacturer>Acme&#127;</manufacturer><modelName>M1&#x85;x</modelName><modelNumber>N1</modelNumber></device></root>`))
	if err != nil || d.Manufacturer != "" || d.ModelNumber != "N1" {
		t.Fatalf("%v %+v", err, d)
	}
	for _, v := range d.Values() {
		if !sensorlink.ValidUPnPValue(v) {
			t.Fatalf("%q would be refused by core", v)
		}
	}
}

// What the document says beyond the five fields is never read: the result has no field for it, and a document full of identifiers
// gives the five fields only.
func TestParseUPnPDescriptionNeverReadsIdentifiers(t *testing.T) {
	t.Parallel()
	var names []string
	for _, f := range reflect.VisibleFields(reflect.TypeFor[sensorlink.UPnPDesc]()) {
		names = append(names, f.Name)
	}
	if !slices.Equal(names, []string{"DeviceType", "Manufacturer", "ModelName", "ModelNumber", "Version"}) {
		t.Fatalf("the answer has fields %v", names)
	}
	d, err := ParseUPnPDescription([]byte(miniDLNADesc))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range d.Values() {
		for _, secret := range []string{"nas-anna", "00000000", "uuid:", "8200", "netgear.com", "MiniDLNA on Linux"} {
			if strings.Contains(v, secret) {
				t.Errorf("%q holds %q", v, secret)
			}
		}
	}
}

func TestParseUPnPDescriptionRefuses(t *testing.T) {
	t.Parallel()
	deep := `<root xmlns="urn:schemas-upnp-org:device-1-0"><device>` + strings.Repeat("<a>", 11) + strings.Repeat("</a>", 11) + `</device></root>`
	many := `<root xmlns="urn:schemas-upnp-org:device-1-0"><device>` + strings.Repeat("<a/>", upnpMaxTokens) + `</device></root>`
	for name, c := range map[string]struct {
		doc  string
		want error
	}{
		"billion laughs":     {`<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;">]><root xmlns="urn:schemas-upnp-org:device-1-0"><device><manufacturer>&lol2;</manufacturer></device></root>`, errUPnPParse},
		"external entity":    {`<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><root xmlns="urn:schemas-upnp-org:device-1-0"><device><manufacturer>&x;</manufacturer></device></root>`, errUPnPParse},
		"unknown entity":     {`<root xmlns="urn:schemas-upnp-org:device-1-0"><device><manufacturer>&x;</manufacturer></device></root>`, errUPnPParse},
		"latin1":             {`<?xml version="1.0" encoding="ISO-8859-1"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><manufacturer>Acme</manufacturer></device></root>`, errUPnPCharset},
		"no namespace":       {`<root><device><manufacturer>Acme</manufacturer></device></root>`, errUPnPNotXML},
		"html":               {`<html><body>Router login</body></html>`, errUPnPNotXML},
		"json":               {`{"manufacturer":"Acme"}`, errUPnPNotXML},
		"empty":              {``, errUPnPNotXML},
		"no device":          {`<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion/></root>`, errUPnPNotXML},
		"two root devices":   {`<root xmlns="urn:schemas-upnp-org:device-1-0"><device><manufacturer>A</manufacturer></device><device><manufacturer>B</manufacturer></device></root>`, errUPnPParse},
		"manufacturer twice": {`<root xmlns="urn:schemas-upnp-org:device-1-0"><device><manufacturer>A</manufacturer><manufacturer>B</manufacturer></device></root>`, errUPnPParse},
		"element in a field": {`<root xmlns="urn:schemas-upnp-org:device-1-0"><device><manufacturer>A<b>c</b></manufacturer></device></root>`, errUPnPParse},
		"long field":         {`<root xmlns="urn:schemas-upnp-org:device-1-0"><device><modelName>` + strings.Repeat("M", upnpMaxField+1) + `</modelName></device></root>`, errUPnPParse},
		"too deep":           {deep, errUPnPParse},
		"too many tokens":    {many, errUPnPParse},
		"second top element": {`<root xmlns="urn:schemas-upnp-org:device-1-0"><device/></root><root xmlns="urn:schemas-upnp-org:device-1-0"/>`, errUPnPParse},
		"late instruction":   {`<root xmlns="urn:schemas-upnp-org:device-1-0"><?php x?><device/></root>`, errUPnPParse},
		"cut":                {`<root xmlns="urn:schemas-upnp-org:device-1-0"><device><manufacturer>A</manufacturer>`, errUPnPParse},
	} {
		if _, err := ParseUPnPDescription([]byte(c.doc)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

// FuzzUPnPDescription: whatever the bytes, the parser returns in bounds, and what it reads is clean text within the caps.
func FuzzUPnPDescription(f *testing.F) {
	for _, s := range []string{miniDLNADesc, sonosDesc, `<root xmlns="urn:schemas-upnp-org:device-1-0"><device><manufacturer>&amp;</manufacturer></device></root>`, `<!DOCTYPE x>`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := ParseUPnPDescription(b)
		if err != nil {
			if d != (sensorlink.UPnPDesc{}) && !errors.Is(err, errUPnPParse) && !errors.Is(err, errUPnPNotXML) && !errors.Is(err, errUPnPCharset) {
				t.Fatalf("an unnamed error %v", err)
			}
			return
		}
		for _, v := range d.Values() {
			if len(v) > upnpMaxField || strings.TrimSpace(v) != v || strings.ContainsAny(v, "\n\t\r") {
				t.Fatalf("value %q out of bounds", v)
			}
		}
		if d.Version != "" && !upnpVersionRE.MatchString(d.Version) {
			t.Fatalf("version %q", d.Version)
		}
	})
}

func TestARPLookup(t *testing.T) {
	t.Parallel()
	table := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.168.10.50    0x1         0x2         02:00:5E:10:00:50     *        eth0\n" +
		"192.168.10.51    0x1         0x0         00:00:00:00:00:00     *        eth0\n"
	if m, ok := arpLookup(strings.NewReader(table), netip.MustParseAddr("192.168.10.50")); !ok || m != devMAC {
		t.Fatalf("%q %v", m, ok)
	}
	if _, ok := arpLookup(strings.NewReader(table), netip.MustParseAddr("192.168.10.51")); ok {
		t.Fatal("an incomplete entry was read")
	}
}

// device is a fake device behind the target's address: the worker's connections to the target go to it.
type device struct {
	srv   *httptest.Server
	hits  atomic.Int32
	mu    sync.Mutex
	reqs  []*http.Request
	dials atomic.Int32
	sni   atomic.Pointer[string]
}

func newDevice(t *testing.T, tlsOn bool, h http.HandlerFunc) *device {
	t.Helper()
	d := &device{}
	d.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.hits.Add(1)
		d.mu.Lock()
		d.reqs = append(d.reqs, r.Clone(r.Context()))
		d.mu.Unlock()
		h(w, r)
	}))
	if tlsOn {
		d.srv.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			n := hello.ServerName
			d.sni.Store(&n)
			return nil, nil
		}}
		d.srv.StartTLS()
	} else {
		d.srv.Start()
	}
	t.Cleanup(d.srv.Close)
	return d
}

// net is the worker's view: the target on its own /24, its card the job's, every connection to the fake device.
func (d *device) net(arpMAC string) UPnPNet {
	return UPnPNet{
		Prefixes: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("192.168.10.2/24")}, nil },
		ARP:      func(netip.Addr) (string, bool) { return arpMAC, true },
		Dial: func(ctx context.Context, _ string) (net.Conn, error) {
			d.dials.Add(1)
			var nd net.Dialer
			return nd.DialContext(ctx, "tcp", d.srv.Listener.Addr().String())
		},
		Timeout: 500 * time.Millisecond,
	}
}

func loc(scheme string) sensorlink.UPnPLocation {
	l, err := sensorlink.ParseUPnPLocation(scheme + "://" + devIP + ":49153/upnpdevicedesc.xml")
	if err != nil {
		panic(err)
	}
	return l
}

func serveDoc(doc string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(doc))
	}
}

// One plain GET: the target's own Host, a fixed User-Agent, identity encoding, no cookie, no credential, the connection closed.
func TestUPnPFetchSendsOnePlainGET(t *testing.T) {
	t.Parallel()
	d := newDevice(t, false, serveDoc(miniDLNADesc))
	body, outcome := fetchUPnP(t.Context(), loc("http"), devMAC, d.net(devMAC))
	if outcome != sensorlink.UPnPOK || !bytes.Contains(body, []byte("Justin Maggard")) {
		t.Fatalf("%s %q", outcome, body)
	}
	r := d.reqs[0]
	if r.Method != http.MethodGet || r.Host != devIP+":49153" || r.URL.Path != "/upnpdevicedesc.xml" || r.Header.Get("User-Agent") != upnpUserAgent ||
		r.Header.Get("Accept-Encoding") != "identity" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || !r.Close {
		t.Fatalf("request %s %s %v close=%v", r.Method, r.Host, r.Header, r.Close)
	}
}

// A redirect is never followed, to another host or the same one.
func TestUPnPFetchNeverFollowsARedirect(t *testing.T) {
	t.Parallel()
	other := newDevice(t, false, serveDoc(miniDLNADesc))
	for _, code := range []int{301, 302, 303, 307, 308} {
		d := newDevice(t, false, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.srv.URL+"/x", code) })
		if _, outcome := fetchUPnP(t.Context(), loc("http"), devMAC, d.net(devMAC)); outcome != sensorlink.UPnPRedirect || d.hits.Load() != 1 {
			t.Errorf("%d: %s, %d requests", code, outcome, d.hits.Load())
		}
	}
	if other.hits.Load() != 0 {
		t.Fatal("a redirect was followed")
	}
}

func TestUPnPFetchOutcomes(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		want string
	}{
		"over the cap": {serveDoc(strings.Repeat("a", upnpMaxBody+1)), sensorlink.UPnPTooBig},
		"at the cap":   {serveDoc(strings.Repeat("a", upnpMaxBody)), sensorlink.UPnPOK},
		"gzip": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			_, _ = z.Write([]byte(miniDLNADesc))
			_ = z.Close()
		}, sensorlink.UPnPEncoding},
		"401 with a cookie": {func(w http.ResponseWriter, _ *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "1", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
			w.WriteHeader(http.StatusUnauthorized)
		}, sensorlink.UPnPStatus},
		"a body that trickles": {func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("<root"))
			w.(http.Flusher).Flush()
			<-r.Context().Done() // until the worker gives up and closes the connection
		}, sensorlink.UPnPTimeout},
		"no headers": {func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, sensorlink.UPnPTimeout},
	} {
		d := newDevice(t, false, c.h)
		if _, outcome := fetchUPnP(t.Context(), loc("http"), devMAC, d.net(devMAC)); outcome != c.want || d.hits.Load() != 1 {
			t.Errorf("%s: %s, want %s (%d requests)", name, outcome, c.want, d.hits.Load())
		}
	}
}

// HTTPS is read without checking the certificate, at TLS 1.2 or later, and the device is never named: no server name (SNI).
func TestUPnPFetchTLSSendsNoServerName(t *testing.T) {
	t.Parallel()
	d := newDevice(t, true, serveDoc(miniDLNADesc))
	if _, outcome := fetchUPnP(t.Context(), loc("https"), devMAC, d.net(devMAC)); outcome != sensorlink.UPnPOK {
		t.Fatal(outcome)
	}
	if p := d.sni.Load(); p == nil || *p != "" {
		t.Fatalf("server name %v", p)
	}
}

// A proxy in the environment is never used.
func TestUPnPFetchIgnoresAProxy(t *testing.T) {
	proxy := newDevice(t, false, serveDoc("proxied"))
	t.Setenv("HTTP_PROXY", proxy.srv.URL)
	t.Setenv("HTTPS_PROXY", proxy.srv.URL)
	d := newDevice(t, false, serveDoc(miniDLNADesc))
	nw := d.net(devMAC)
	nw.Dial = nil // the system's connect: only the target's address is allowed, the proxy's is refused
	_, _ = fetchUPnP(t.Context(), loc("http"), devMAC, nw)
	if proxy.hits.Load() != 0 {
		t.Fatal("the request went through the proxy")
	}
}

// The address must be the job's card once the connection is open: another card's, and nothing is sent.
func TestUPnPFetchMACMoved(t *testing.T) {
	t.Parallel()
	d := newDevice(t, false, serveDoc(miniDLNADesc))
	if _, outcome := fetchUPnP(t.Context(), loc("http"), devMAC, d.net("02:00:5e:99:99:99")); outcome != sensorlink.UPnPMACMoved {
		t.Fatal(outcome)
	}
	if d.hits.Load() != 0 || d.dials.Load() != 0 {
		t.Fatalf("%d requests, %d connections to an address the ARP table gives to another card", d.hits.Load(), d.dials.Load())
	}
}

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

func testWorker(nw UPnPNet) *Worker {
	return &Worker{log: discard(), sleep: func(context.Context, time.Duration) error { return nil }, upnpNet: nw}
}

func upnpJobOf(ts ...sensorlink.UPnPTarget) *activeJob {
	return &activeJob{kind: kindUPnP, job: sensorlink.Job{ID: "job-1", Kind: sensorlink.KindUPnP, TimeoutS: 30, UPnP: &sensorlink.UPnPJob{Targets: ts}}}
}

func tgt(ip string) sensorlink.UPnPTarget {
	return sensorlink.UPnPTarget{IP: ip, MAC: devMAC, Scheme: "http", Port: 49153, Path: "/upnpdevicedesc.xml"}
}

// An address off the worker's own networks, or one of its own, is never connected to, whatever core asked.
func TestUPnPOffLinkRefused(t *testing.T) {
	t.Parallel()
	d := newDevice(t, false, serveDoc(miniDLNADesc))
	w := testWorker(d.net(devMAC))
	res := w.executeUPnP(t.Context(), t.Context(), upnpJobOf(tgt("192.168.20.50"), tgt("192.168.10.2"), tgt("192.168.10.255"), tgt(devIP)))
	want := []string{sensorlink.UPnPOffLink, sensorlink.UPnPOffLink, sensorlink.UPnPOffLink, sensorlink.UPnPOK}
	var got []string
	for _, a := range res.UPnP {
		got = append(got, a.Outcome)
	}
	if res.Status != "done" || !slices.Equal(got, want) || d.dials.Load() != 1 {
		t.Fatalf("%+v %v, %d connections", res, got, d.dials.Load())
	}
	if res.UPnP[3].Desc == nil || res.UPnP[3].Desc.Manufacturer != "Justin Maggard" || res.UPnP[0].Desc != nil {
		t.Fatalf("answers %+v", res.UPnP)
	}
}

// A job out of the grammar (a print port, a public address) is refused before anything is sent.
func TestUPnPJobOutOfTheGrammarIsRefused(t *testing.T) {
	t.Parallel()
	d := newDevice(t, false, serveDoc(miniDLNADesc))
	w := testWorker(d.net(devMAC))
	bad := tgt(devIP)
	bad.Port = 9100
	for _, j := range []*activeJob{upnpJobOf(bad), upnpJobOf(tgt("8.8.8.8"))} {
		if res := w.executeUPnP(t.Context(), t.Context(), j); res.Status != "refused" || res.Reason != "invalid_job" {
			t.Errorf("%+v", res)
		}
	}
	if d.dials.Load() != 0 {
		t.Fatal("a refused job connected")
	}
}

// With no ARP entry yet the connection is opened (it makes one), and the card is checked before the first byte of the request: another
// card's closes it unused; the job's card gets the request.
func TestUPnPFetchChecksTheCardTheConnectionLearnt(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		learnt  string
		outcome string
		hits    int32
	}{{"02:00:5e:99:99:99", sensorlink.UPnPMACMoved, 0}, {devMAC, sensorlink.UPnPOK, 1}} {
		d := newDevice(t, false, serveDoc(miniDLNADesc))
		nw := d.net(devMAC)
		var calls atomic.Int32
		nw.ARP = func(netip.Addr) (string, bool) {
			if calls.Add(1) == 1 {
				return "", false // before the connect: no entry
			}
			return c.learnt, true
		}
		if _, outcome := fetchUPnP(t.Context(), loc("http"), devMAC, nw); outcome != c.outcome || d.dials.Load() != 1 || d.hits.Load() != c.hits {
			t.Errorf("learnt %s: %s, %d connections, %d requests", c.learnt, outcome, d.dials.Load(), d.hits.Load())
		}
	}
}
