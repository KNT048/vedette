package inventory_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
)

func upnpSay(id, text string, at time.Time) observe.Says {
	return observe.Says{Role: observe.SaysFromScan, Kind: observe.SaysUPnPDesc, Device: id, Text: text, HeardAt: at}
}

// A router's UPnP description: maker (its company form left out), model with its number, firmware, and the type its device type names;
// a suggestion only, confirmed like any other.
func TestUPnPDescriptionIsASuggestion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice("52:54:00:76:6e:01", "192.168.30.1")
	e.say(upnpSay(id, "manufacturer=AVM Berlin GmbH; modelName=FRITZ!Box 7590; modelNumber=avm; version=154.07.57; deviceType=InternetGatewayDevice:2", e.now))
	g := e.suggestions(id)
	if len(g) != 1 || g[0].SourceKind != "upnpdesc" || g[0].Vendor != "AVM Berlin" || g[0].Model != "FRITZ!Box 7590 avm" ||
		g[0].OS != "FRITZ!Box 7590 avm firmware 154.07.57" || !g[0].OSConfirmable || g[0].Type != "router" || g[0].Certainty != 0.9 {
		t.Fatalf("%+v", g)
	}
	if n := e.count(`SELECT count(*) FROM inv_observation WHERE asset_id = ? AND field IN ('vendor', 'model', 'kind', 'os')`, id); n != 0 {
		t.Errorf("a description made %d observations", n)
	}
	if err := e.svc.DismissSuggestion(e.ctx(), admin, id, "upnpdesc"); err != nil {
		t.Fatal(err)
	}
	if g := e.suggestions(id); len(g) != 0 {
		t.Errorf("dismissed: %+v", g)
	}
}

// A NAS that serves media through MiniDLNA, or a PC through Windows Media Player's sharing, says the software's name as its maker: no
// maker, model or firmware is offered, whatever the stack (one row of the table each).
func TestUPnPSoftwareStackNamesNoMaker(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for i, text := range []string{
		"manufacturer=Justin Maggard; modelName=Windows Media Connect compatible (MiniDLNA); modelNumber=1.3.3; deviceType=MediaServer:1",
		"manufacturer=Microsoft Corporation; modelName=Windows Media Player Sharing; modelNumber=12.0; deviceType=MediaServer:1",
		"manufacturer=Microsoft Corporation; modelName=Windows Media Connect; deviceType=MediaServer:1",
		"manufacturer=XBMC Foundation; modelName=Kodi; modelNumber=21.1; deviceType=MediaRenderer:1",
		"manufacturer=Plex, Inc.; modelName=Plex Media Server; deviceType=MediaServer:1",
		"manufacturer=Jellyfin; modelName=Jellyfin Server; deviceType=MediaServer:1",
		"manufacturer=Gerbera Developers; modelName=Gerbera; deviceType=MediaServer:1",
		"manufacturer=Rygel Developers.; modelName=Rygel; deviceType=MediaServer:2",
		"manufacturer=Petr Nejedly; modelName=Serviio; deviceType=MediaServer:1",
		"manufacturer=PacketVideo; modelName=TwonkyServer; version=8.5.1; deviceType=MediaServer:1",
		"manufacturer=Universal Media Server; modelName=UMS; deviceType=MediaServer:1",
		"manufacturer=NETGEAR; modelName=ReadyDLNA; modelNumber=1.1.5; deviceType=MediaServer:1", // a ReadyNAS's media server
		"manufacturer=NETGEAR; modelName=Windows Media Connect compatible (ReadyDLNA); deviceType=MediaServer:1",
	} {
		id := e.nakedDevice(fmt.Sprintf("52:54:00:76:6e:%02x", 0xa0+i), fmt.Sprintf("192.168.30.%d", 101+i))
		e.say(upnpSay(id, text, e.now))
		if g := e.suggestions(id); len(g) != 0 {
			t.Errorf("%q: %+v", text, g)
		}
	}
	// miniupnpd's defaults: the OS as the maker and "<OS> router": the type, nothing else
	id := e.nakedDevice("52:54:00:76:6e:f0", "192.168.30.200")
	e.say(upnpSay(id, "manufacturer=OpenWrt; modelName=OpenWrt router; modelNumber=1; deviceType=InternetGatewayDevice:1", e.now))
	if g := e.suggestions(id); len(g) != 1 || g[0].Vendor != "" || g[0].Model != "" || g[0].OS != "" || g[0].Type != "router" {
		t.Errorf("miniupnpd: %+v", g)
	}
}

// A value that redaction would change (it holds the device's own name, an address, a serial) is dropped whole, the rest kept; the
// redaction of what is kept changes nothing when applied again.
func TestUPnPDescriptionDropsAValueRedactionWouldChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice("52:54:00:76:6e:10", "192.168.30.10")
	e.record(observe.Observation{AssetHint: observe.AssetHint{MAC: "52:54:00:76:6e:10"}, Field: observe.Hostname, Value: "anna-nas", Source: observe.Passive, Confidence: 0.5})
	e.say(upnpSay(id, "manufacturer=Synology; modelName=anna-nas DS918+; modelNumber=192.168.30.10; version=7.1-42661", e.now))
	var text string
	if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT text FROM inv_says WHERE asset_id = ? AND kind = 'upnpdesc'`, id).Scan(&text); err != nil {
		t.Fatal(err)
	}
	if text != "manufacturer=Synology; version=7.1-42661" {
		t.Fatalf("kept %q", text)
	}
	g := e.suggestions(id)
	if len(g) != 1 || g[0].Vendor != "Synology" || g[0].Model != "" || g[0].OS != "Synology firmware 7.1-42661" {
		t.Fatalf("%+v", g)
	}
}

func okUPnPSettings(e *env, excl ...string) {
	e.t.Helper()
	in := okSettings("192.168.30.0/24")
	in.Active.Enabled, in.ScopeConfirmed = true, true
	in.Active.Exclusions = excl
	if _, err := e.svc.SaveSettings(e.ctx(), "admin@acme.example", in); err != nil {
		e.t.Fatal(err)
	}
}

// The box asks a device for its description when it is not excluded, not ignored, not set to never and its network scan is not turned
// off, fragile or not, of a known kind or not, while network scanning is on; the window does not matter.
func TestUPnPPolicy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	okUPnPSettings(e, "192.168.30.99")
	dev := func(n int, kind string) string {
		id := e.nakedDevice(fmt.Sprintf("52:54:00:76:6f:%02d", n), fmt.Sprintf("192.168.30.%d", n))
		if kind != "" {
			e.exec(`UPDATE inv_asset SET kind = ? WHERE id = ?`, kind, id)
		}
		return id
	}
	plain := dev(10, "server")
	unknown := dev(11, "")
	fragileMark := dev(12, "server")
	e.exec(`UPDATE inv_asset SET fragile = 1 WHERE id = ?`, fragileMark)
	camera := dev(13, "camera")
	e.exec(`UPDATE inv_asset SET fragile = 1 WHERE id = ?`, camera) // a fragile kind: the inventory keeps the flag with the kind
	never := dev(14, "server")
	e.exec(`UPDATE inv_asset SET regular_scan = 'never' WHERE id = ?`, never)
	excluded := dev(99, "server")
	ignored := dev(15, "server")
	e.exec(`UPDATE inv_asset SET ignored_at = ? WHERE id = ?`, "2026-11-09T10:00:00.000Z", ignored)
	off := dev(16, "server")
	e.exec(`UPDATE inv_asset SET scan_source = 'off' WHERE id = ?`, off)
	// reading a device's firmware is no scan (decision of 19/12): a fragile device and one of unknown kind are read too
	want := map[string]string{plain: "", unknown: "", fragileMark: "", camera: "", never: "never", excluded: "excluded", ignored: "ignored", off: "turned_off"}
	for id, reason := range want {
		d, err := e.svc.UPnPPolicy(e.ctx(), id)
		if err != nil {
			t.Fatal(err)
		}
		if d.Allowed != (reason == "") || d.Reason != reason {
			t.Errorf("%s: %+v, want %q", id, d, reason)
		}
	}
	if d, _ := e.svc.UPnPPolicy(e.ctx(), unknown); !d.Allowed || d.MAC != "52:54:00:76:6f:11" || d.IP.String() != "192.168.30.11" {
		t.Errorf("unknown kind: %+v", d)
	}
	if err := e.svc.SetRecogEnabled(e.ctx(), admin, false); err != nil {
		t.Fatal(err)
	}
	if d, _ := e.svc.UPnPPolicy(e.ctx(), plain); d.Allowed || d.Reason != "suggestions_off" {
		t.Errorf("suggestions off: %+v", d)
	}
	if err := e.svc.SetRecogEnabled(e.ctx(), admin, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SaveSettings(e.ctx(), "admin@acme.example", okSettings("192.168.30.0/24")); err != nil {
		t.Fatal(err)
	}
	if d, _ := e.svc.UPnPPolicy(e.ctx(), camera); d.Allowed || d.Reason != "scanning_off" {
		t.Errorf("network scanning off: %+v", d)
	}
	// the device of a card, and the address the inventory bound to it
	if id, ip, err := e.svc.DeviceOfCard(e.ctx(), "52:54:00:76:6F:10"); err != nil || id != plain || ip.String() != "192.168.30.10" {
		t.Errorf("DeviceOfCard: %q %v %v", id, ip, err)
	}
	if id, _, err := e.svc.DeviceOfCard(e.ctx(), "52:54:00:76:6f:77"); err != nil || id != "" {
		t.Errorf("unknown card: %q %v", id, err)
	}
}
