package capture

import (
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

var (
	upnpCam   = pktgen.MAC{0x02, 0x00, 0x5e, 0x10, 0x00, 0x50}
	upnpCamIP = netip.MustParseAddr("192.168.10.50")
)

// locations lists the LOCATION items of obs as "mac ip url" (the key left out).
func locations(obs []observe.Observation) []string {
	var out []string
	for _, o := range obs {
		if isLocation(o.Field) {
			url, _, _ := strings.Cut(o.Value, "#")
			out = append(out, o.AssetHint.MAC+" "+o.AssetHint.IP.String()+" "+url)
		}
	}
	sort.Strings(out)
	return out
}

func notifyFrom(src pktgen.MAC, ip netip.Addr, nt, location string) Packet {
	return udpTTL(src, ip, ssdpGroup, 1900, 1900, 4, pktgen.SSDPNotify("Linux/3.10 UPnP/1.0 Acme-Cam/2.1", nt, "uuid:1", location))
}

// A root device's LOCATION naming its own address goes to core, once an hour, about the card and the address it came from.
func TestUPnPLocationOfARootDevice(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	e.Handle(notifyFrom(upnpCam, upnpCamIP, "upnp:rootdevice", "http://192.168.10.50:49153/upnpdevicedesc.xml"))
	e.Handle(at(notifyFrom(upnpCam, upnpCamIP, "upnp:rootdevice", "http://192.168.10.50:49153/upnpdevicedesc.xml"), time.Minute)) // dedupe
	obs, _ := e.Drain(pktgen.T0.Add(time.Minute), true)
	got := locations(obs)
	if len(got) != 1 || got[0] != upnpCam.String()+" 192.168.10.50 http://192.168.10.50:49153/upnpdevicedesc.xml" {
		t.Fatalf("%q", got)
	}
	for _, o := range obs {
		if isLocation(o.Field) {
			if _, key, err := sensorlink.ParseUPnPLocationValue(o.Value); err != nil || len(key) != 16 {
				t.Fatalf("%q: %v", o.Value, err)
			}
		}
	}
}

// Anything but a root device's own LOCATION is never handed over: another on-link host, a name, a port of another protocol, a
// user name, a non-root type, a goodbye, a router's forwarded copy, another network's device.
func TestUPnPLocationRefused(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		p       Packet
		counter string
	}{
		"forged host":  {notifyFrom(upnpCam, upnpCamIP, "upnp:rootdevice", "http://192.168.10.1:80/desc.xml"), "upnp_bad_location"},
		"host name":    {notifyFrom(upnpCam, upnpCamIP, "upnp:rootdevice", "http://cam.local:80/desc.xml"), "upnp_bad_location"},
		"user info":    {notifyFrom(upnpCam, upnpCamIP, "upnp:rootdevice", "http://x@192.168.10.50/desc.xml"), "upnp_bad_location"},
		"print port":   {notifyFrom(upnpCam, upnpCamIP, "upnp:rootdevice", "http://192.168.10.50:9100/desc.xml"), "upnp_bad_location"},
		"low port":     {notifyFrom(upnpCam, upnpCamIP, "upnp:rootdevice", "http://192.168.10.50:515/desc.xml"), "upnp_bad_location"},
		"not root":     {notifyFrom(upnpCam, upnpCamIP, "urn:schemas-upnp-org:service:HPFederation:1", "http://192.168.10.50/(null)"), "upnp_not_root"},
		"off link":     {notifyFrom(upnpCam, offLinkIP, "upnp:rootdevice", "http://198.51.100.214/desc.xml"), "upnp_off_link"},
		"by router":    {notifyFrom(pktgen.Router, offLinkIP, "upnp:rootdevice", "http://198.51.100.214/desc.xml"), ""},
		"goodbye":      {udpTTL(upnpCam, upnpCamIP, ssdpGroup, 1900, 1900, 4, []byte(strings.Replace(string(pktgen.SSDPNotify("x", "upnp:rootdevice", "uuid:1", "http://192.168.10.50/d.xml")), "ssdp:alive", "ssdp:byebye", 1))), ""},
		"the box":      {notifyFrom(pktgen.Box, pktgen.BoxIP, "upnp:rootdevice", "http://"+pktgen.BoxIP.String()+"/d.xml"), ""},
	} {
		e, _ := newEngine(own)
		if name == "by router" {
			e.Handle(Packet{At: pktgen.T0, Data: arpFrom(pktgen.Router, pktgen.RouterIP)})
		}
		e.Handle(c.p)
		obs, _ := e.Drain(pktgen.T0, true)
		if got := locations(obs); len(got) != 0 {
			t.Errorf("%s: %q", name, got)
		}
		if c.counter != "" && e.Counters()[c.counter] != 1 {
			t.Errorf("%s: %s = %d (%v)", name, c.counter, e.Counters()[c.counter], e.Counters())
		}
	}
}

// A new announcement (a changed SERVER, CONFIGID or LOCATION) is a new key, handed over within the hour; the same is not.
func TestUPnPLocationKeyFollowsTheAnnouncement(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	const loc = "http://192.168.10.50:49153/upnpdevicedesc.xml"
	e.Handle(notifyFrom(upnpCam, upnpCamIP, "upnp:rootdevice", loc))
	changed := strings.Replace(string(pktgen.SSDPNotify("Linux/3.10 UPnP/1.0 Acme-Cam/2.2", "upnp:rootdevice", "uuid:1", loc)), "\r\n\r\n", "\r\nCONFIGID.UPNP.ORG: 7\r\n\r\n", 1)
	e.Handle(at(udpTTL(upnpCam, upnpCamIP, ssdpGroup, 1900, 1900, 4, []byte(changed)), time.Minute))
	obs, _ := e.Drain(pktgen.T0.Add(time.Minute), true)
	if got := locations(obs); len(got) != 2 {
		t.Fatalf("%q", got)
	}
}

// An answer to the box's own search (ST upnp:rootdevice) is read like a NOTIFY.
func TestUPnPLocationOfASearchAnswer(t *testing.T) {
	t.Parallel()
	answer := "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=3600\r\nST: upnp:rootdevice\r\nUSN: uuid:1::upnp:rootdevice\r\nLOCATION: http://192.168.10.50:49153/upnpdevicedesc.xml\r\nSERVER: Linux/3.10 UPnP/1.0 Acme-Cam/2.1\r\n\r\n"
	e, _ := newEngine(own)
	e.Handle(udpTTL(upnpCam, upnpCamIP, pktgen.BoxIP, 1900, 1900, 64, []byte(answer)))
	obs, _ := e.Drain(pktgen.T0, true)
	if got := locations(obs); len(got) != 1 {
		t.Fatalf("%q", got)
	}
}
