package capture

import (
	"encoding/binary"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// A browse announcement names the computer at its IP source. Only that computer's own frame may put the name and "Microsoft Windows"
// on a MAC: a switch or router that relays UDP 138 (ip helper-address, a directed broadcast) keeps the PC's addresses under its own
// MAC, and taking its words would give the switch the PC's name, OS and address (two devices on Devices with one computer name). A relayed copy
// is one hop below an initial TTL, or not to the Ethernet broadcast, or (where the box keeps ARP bindings) comes from a MAC other than
// the one ARP binds the PC's address to; any of them gives the frame's MAC nothing.
func TestBrowseNameGoesOnlyToTheComputerThatSentIt(t *testing.T) {
	t.Parallel()
	recorded := realUDP(t, realPC, browsePort)
	payload := func() []byte {
		b := append([]byte{}, recorded...)
		copy(b[4:8], pktgen.PCIP.AsSlice()) // the datagram's own source: the PC
		smbAt := 14 + 34 + 34
		dataAt := smbAt + int(binary.LittleEndian.Uint16(b[smbAt+33+24:]))
		binary.LittleEndian.PutUint32(b[dataAt+24:], 0x00051003) // a Windows PC
		return b
	}
	named := func(obs []observe.Observation) map[string][]string {
		out := map[string][]string{}
		for _, o := range obs {
			if o.Field == observe.Hostname || o.Field == observe.OS || o.Field == observe.SelfIP {
				out[o.AssetHint.MAC] = append(out[o.AssetHint.MAC], string(o.Field)+"="+o.Value)
			}
		}
		return out
	}
	frame := func(src, dst pktgen.MAC, ttl byte) Packet {
		b := pktgen.UDPFrame(dst, src, pktgen.PCIP, subnetBC, browsePort, browsePort, payload())
		b[14+8] = ttl
		return Packet{At: pktgen.T0, Data: b}
	}
	// a NetBIOS name service datagram (port 137) to the subnet broadcast: it gives only the sender's own address
	nbns := func(src, dst pktgen.MAC, ttl byte) Packet {
		b := pktgen.UDPFrame(dst, src, pktgen.PCIP, subnetBC, 137, 137, nil)
		b[14+8] = ttl
		return Packet{At: pktgen.T0, Data: b}
	}
	arpOfPC := Packet{At: pktgen.T0, Data: pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, pktgen.PCIP, pktgen.MAC{}, pktgen.RouterIP)}
	pc, sw := pktgen.PC.String(), pktgen.Router.String()
	for _, c := range []struct {
		name  string
		arp   bool
		frame Packet
		want  string // the MAC that gets the name, OS or own address; "" for none
	}{
		{"the PC's own announcement", false, frame(pktgen.PC, pktgen.Bcast, 128), pc},
		{"the PC's own, its address bound by ARP", true, frame(pktgen.PC, pktgen.Bcast, 128), pc},
		{"Samba's own (TTL 64)", false, frame(pktgen.PC, pktgen.Bcast, 64), pc},
		{"relayed to the box by a switch", false, frame(pktgen.Router, pktgen.Box, 127), ""},
		{"relayed as a directed broadcast", false, frame(pktgen.Router, pktgen.Bcast, 127), ""},
		{"relayed unicast, TTL kept", false, frame(pktgen.Router, pktgen.Box, 128), ""},
		{"relayed broadcast, TTL kept, the PC's address bound to the PC", true, frame(pktgen.Router, pktgen.Bcast, 128), ""},
		{"name service, the PC's own", false, nbns(pktgen.PC, pktgen.Bcast, 128), pc},
		{"name service relayed as a directed broadcast", false, nbns(pktgen.Router, pktgen.Bcast, 127), ""},
		{"name service relayed, TTL kept, the PC's address bound to the PC", true, nbns(pktgen.Router, pktgen.Bcast, 128), ""},
	} {
		cfg := own
		if c.arp {
			cfg = headersCfg() // the box keeps ARP bindings while it reads a SPAN port's headers
		}
		e, _ := newEngine(cfg)
		if c.arp {
			e.Handle(arpOfPC)
		}
		e.Handle(c.frame)
		obs, _ := e.Drain(pktgen.T0, true)
		got := named(obs)
		if len(got[sw]) != 0 {
			t.Errorf("%s: the relaying switch got %v", c.name, got[sw])
		}
		switch {
		case c.want == "" && len(got) != 0:
			t.Errorf("%s: names %v, want none", c.name, got)
		case c.want != "" && len(got[c.want]) == 0:
			t.Errorf("%s: no name for %s (got %v)", c.name, c.want, got)
		}
	}
}
