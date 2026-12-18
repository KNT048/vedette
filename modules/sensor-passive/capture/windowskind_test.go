package capture

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// Only the vendor class Windows' DHCP client sends, exactly, says a Windows computer: an Xbox or an older stack adds to it or
// differs, and nothing is read from a near miss.
func TestDHCPWindowsKindNeedsTheExactVendorClass(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"MSFT 5.0":        "pc",
		"MSFT 5.0 XBOX":   "",
		"MSFT 98":         "",
		"msft 5.0":        "",
		"MSFT 5.0 ":       "",
		" MSFT 5.0":       "",
		"android-dhcp-14": "",
		"":                "",
	} {
		if got := dhcpWindowsKind(in); got != want {
			t.Errorf("dhcpWindowsKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// A browse announcement of Windows NT (the NT bit, no Unix bit: Samba sets both) says a Windows computer; the NT Server, domain
// controller and backup domain controller bits (MS-RAP 5.1.1 server types) say a Windows server.
func TestWindowsKindOfTheBrowseServerType(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		major      byte
		serverType uint32
		want       string
	}{
		{10, 0x00001003, "pc"},     // workstation, server, NT (a Windows 10/11 PC)
		{10, 0x00001203, "pc"},     // with a print queue
		{10, 0x00051003, "pc"},     // a potential and a master browser
		{10, 0x00009003, "server"}, // NT Server
		{10, 0x00001013, "server"}, // backup domain controller
		{10, 0x0000100b, "server"}, // domain controller
		{6, 0x00009003, "server"},
		{10, 0x00001803, ""}, // Samba: the Unix bit
		{10, 0x00009803, ""}, // Samba saying NT Server
		{10, 0x00000003, ""}, // no NT bit
		{4, 0x00001003, ""},  // NT 4 and older: no NT version of today
		{11, 0x00001003, ""},
	} {
		a := browseAnnouncement{osMajor: c.major, serverType: c.serverType}
		if got := a.windowsKind(); got != c.want {
			t.Errorf("os %d, type %#08x: kind %q, want %q", c.major, c.serverType, got, c.want)
		}
	}
}

// From the wire: a Windows DHCP client and a Windows browse announcement each give the kind at ConfWindowsKind, only for the sender
// itself (a DHCP message whose client is another MAC, a relayed announcement give nothing).
func TestWindowsStatementsGiveAKindFromTheWire(t *testing.T) {
	t.Parallel()
	kinds := func(obs []observe.Observation) map[string]string {
		out := map[string]string{}
		for _, o := range obs {
			if o.Field == observe.Kind {
				out[o.AssetHint.MAC] = o.Value
				if o.Confidence != ConfWindowsKind {
					t.Errorf("%s kind %s at %v, want %v", o.AssetHint.MAC, o.Value, o.Confidence, ConfWindowsKind)
				}
			}
		}
		return out
	}
	// DHCP
	e, _ := newEngine(own)
	req := pktgen.DHCP(1, pktgen.Laptop, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 1, Hostname: "desk-1", VendorClass: "MSFT 5.0"})
	e.Handle(frameDHCP(pktgen.Laptop, pktgen.Bcast, zeroIP, bcastIP, 68, 67, req))
	obs, _ := e.Drain(pktgen.T0, true)
	if got := kinds(obs); got[pktgen.Laptop.String()] != "pc" || len(got) != 1 {
		t.Errorf("Windows DHCP client: kinds %v, want pc for the client", got)
	}
	e, _ = newEngine(own)
	relayed := pktgen.DHCP(1, pktgen.Laptop, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 1, VendorClass: "MSFT 5.0"})
	e.Handle(frameDHCP(pktgen.Router, pktgen.Bcast, pktgen.RouterIP, bcastIP, 67, 67, relayed))
	if obs, _ := e.Drain(pktgen.T0, true); len(kinds(obs)) != 0 {
		t.Errorf("a DHCP message of another client gave a kind: %v", kinds(obs))
	}
	e, _ = newEngine(own)
	xbox := pktgen.DHCP(1, pktgen.Laptop, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 1, VendorClass: "MSFT 5.0 XBOX"})
	e.Handle(frameDHCP(pktgen.Laptop, pktgen.Bcast, zeroIP, bcastIP, 68, 67, xbox))
	if obs, _ := e.Drain(pktgen.T0, true); len(kinds(obs)) != 0 {
		t.Errorf("a near-miss vendor class gave a kind: %v", kinds(obs))
	}

	// browse: the real frame of a Windows PC, as its own announcement, as a relayed one, and with the NT Server bit
	recorded := realUDP(t, realPC, browsePort)
	smbAt := 14 + 34 + 34
	dataAt := smbAt + int(binary.LittleEndian.Uint16(recorded[smbAt+33+24:]))
	frame := func(serverType uint32, from netip.Addr) []byte {
		b := append([]byte{}, recorded...)
		copy(b[4:8], from.AsSlice())
		binary.LittleEndian.PutUint32(b[dataAt+24:], serverType)
		return b
	}
	pc := pktgen.PC.String()
	for _, c := range []struct {
		name       string
		serverType uint32
		from       netip.Addr
		want       string
	}{
		{"a Windows PC", 0x00051003, pktgen.PCIP, "pc"},
		{"a Windows server", 0x00059003, pktgen.PCIP, "server"},
		{"Samba", 0x00051803, pktgen.PCIP, ""},
		{"relayed", 0x00051003, netip.MustParseAddr("192.168.10.99"), ""},
	} {
		e, _ := newEngine(own)
		e.Handle(udpTTL(pktgen.PC, pktgen.PCIP, subnetBC, 138, 138, 128, frame(c.serverType, c.from)))
		obs, _ := e.Drain(pktgen.T0, true)
		if got := kinds(obs); got[pc] != c.want || len(got) > 1 {
			t.Errorf("%s: kinds %v, want %q for the sender", c.name, got, c.want)
		}
	}
}

// The Windows kind is a hint below every other type the sensor reads (inventory INV-44 orders passive types by confidence): any
// other statement of a type, a fragile one first, wins over it, so it never makes a device's scanning less careful than another
// statement does.
func TestWindowsKindIsTheLowestPassiveKind(t *testing.T) {
	t.Parallel()
	if ConfWindowsKind != 0.2 {
		t.Errorf("ConfWindowsKind = %v, the contract says 0.2", ConfWindowsKind)
	}
	others := map[string]float64{"lldp": ConfLLDPKind, "mdns": ConfMDNSKind, "mdns iot": ConfMDNSIotKind, "ssdp": ConfSSDPKind,
		"wsd": ConfWSDKind, "vendor": ConfVendorKind}
	for svc, k := range mdnsKinds {
		others["mdns "+svc] = k.conf
	}
	for name, c := range others {
		if ConfWindowsKind >= c {
			t.Errorf("the Windows kind (%v) is not below the %s kind (%v)", ConfWindowsKind, name, c)
		}
	}
}
