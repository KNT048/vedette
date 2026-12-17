package core

import (
	"slices"
	"testing"

	"github.com/knt048/vedette/host/api"
)

func cardNames(in []api.NetInterface) []string {
	var out []string
	for _, i := range in {
		out = append(out, i.Name)
	}
	return out
}

// A Proxmox host: the bridge that holds the address, its uplink NIC and a VLAN are the cards; the guests' links, the firewall bridges
// and the private bridge are listed because they hold an address or are the box's own, but are not offered.
func TestProxmoxHostCards(t *testing.T) {
	t.Parallel()
	st := api.NetState{Interfaces: []api.NetInterface{
		{Name: "vmbr0", Kind: "bridge", Role: api.NetRoleManagement, Addresses: []string{"192.168.1.10/24"}},
		{Name: "eno1", Kind: "ethernet"},
		{Name: "vmbr0.20", Kind: "vlan", Addresses: []string{"10.20.0.5/24"}},
		{Name: "vmbr1", Addresses: []string{"10.99.0.1/24"}}, // a private bridge: no kind
		{Name: "fwbr100i0", Addresses: []string{"169.254.1.1/24"}},
		{Name: "tap100i0"},
	}}
	if got, want := cardNames(cardsOf(st)), []string{"vmbr0", "eno1", "vmbr0.20"}; !slices.Equal(got, want) {
		t.Errorf("cards %v, want %v", got, want)
	}
}

// An older host sends no kind on any link: the cards are the links it did not mark "not_physical", as before.
func TestCardsOfOldHostKeepsPhysicalCards(t *testing.T) {
	t.Parallel()
	st := api.NetState{Interfaces: []api.NetInterface{
		{Name: "eth0", Role: api.NetRoleManagement},
		{Name: "eth1"},
		{Name: "docker0", SpanBlock: api.SpanBlockNotPhysical, Addresses: []string{"172.17.0.1/16"}},
		{Name: "br0", SpanBlock: api.SpanBlockNotPhysical},
	}}
	if got, want := cardNames(cardsOf(st)), []string{"eth0", "eth1"}; !slices.Equal(got, want) {
		t.Errorf("cards %v, want %v", got, want)
	}
}

// The management role makes a link a card whatever its kind: the box reaches its network by it.
func TestRoleMakesACard(t *testing.T) {
	t.Parallel()
	st := api.NetState{Interfaces: []api.NetInterface{{Name: "wg0", Role: api.NetRoleManagement}, {Name: "eno1", Kind: "ethernet"}, {Name: "x0", Role: api.NetRoleSPAN}}}
	if got := cardNames(cardsOf(st)); !slices.Equal(got, []string{"wg0", "eno1", "x0"}) {
		t.Errorf("cards %v", got)
	}
}
