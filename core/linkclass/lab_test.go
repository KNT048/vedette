//go:build lab && linux

package linkclass_test

// The lab test of the classifier: run on a machine (a VM) whose links were built by a distribution's own tool, with the real /sys and
// the real netlink. Never part of CI (the tag). LAB_EXPECT is a list name=kind (kind empty or "none": not a card), for example
// LAB_EXPECT=br0=bridge,eno1=ethernet,veth0=none; LAB_CHAIN=br0 prints the chain; LAB_SPAN names a link whose presence under
// LAB_CHAIN must be reported (LAB_CHAIN_HAS=yes|no).

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/linkclass"
)

func TestLabClassifyThisMachine(t *testing.T) {
	c := linkclass.New(linkclass.Config{Netlink: linkclass.SystemNetlink})
	in := map[string]linkclass.AddrInfo{}
	all, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range all {
		a := linkclass.AddrInfo{}
		addrs, _ := i.Addrs()
		for _, x := range addrs {
			p, err := netip.ParsePrefix(x.String())
			if err != nil || !p.Addr().Is4() || p.Addr().IsLoopback() {
				continue
			}
			a.AnyIPv4 = true
			a.InternalIPv4 = a.InternalIPv4 || p.Addr().IsPrivate()
		}
		in[i.Name] = a
	}
	res, err := c.Classify(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.NetlinkErr != nil {
		t.Errorf("netlink: %v", res.NetlinkErr)
	}
	for _, i := range all {
		cl := res.Links[i.Name]
		t.Logf("%-16s kind=%-9q master=%q upper=%v addr=%v", i.Name, cl.Kind, cl.Master, cl.Upper, in[i.Name])
	}
	for _, kv := range strings.Split(os.Getenv("LAB_EXPECT"), ",") {
		name, want, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok {
			continue
		}
		if want == "none" {
			want = ""
		}
		if got := string(res.Links[name].Kind); got != want {
			t.Errorf("%s: kind %q, want %q", name, got, want)
		}
	}
	if name := os.Getenv("LAB_CHAIN"); name != "" {
		ch, err := c.Chain(name)
		t.Logf("chain of %s: %+v err=%v", name, ch, err)
		if span := os.Getenv("LAB_SPAN"); span != "" {
			has := err == nil && ch.Contains(span)
			if want := os.Getenv("LAB_CHAIN_HAS"); (want == "yes") != has && want != "" {
				t.Errorf("chain of %s holds %s = %v, want %s", name, span, has, want)
			}
		}
	}
}
