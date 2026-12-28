package main

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/knt048/vedette/core/outproxy"
	hostclient "github.com/knt048/vedette/host/client"
	"github.com/knt048/vedette/modules/core"
)

// internetLoadWait bounds the first read of the box's proxy, before any job may connect: a job that starts before it is known tries the
// direct way once and is tried again when it is (InternetConfig.Changed).
const internetLoadWait = 5 * time.Second

// newRouter is the router of the box's own Internet connections (core/outproxy). The proxy may be any machine but Vedette itself: its
// ports on the box, core's own container and the decoys.
func newRouter(d *deps) *outproxy.Router {
	machine, self := machineAddrs(d), vedetteSelf(d)
	return outproxy.New(func(a netip.AddrPort) string {
		const itself = "The proxy address is Vedette itself. Enter the address and port of your network's proxy."
		if slices.Contains(self(), a.Addr()) {
			return itself
		}
		if !slices.Contains(vedettePorts, a.Port()) {
			return ""
		}
		if addrs, known := machine(); !known || slices.ContainsFunc(addrs, func(m netip.Addr) bool { return m.Unmap().WithZone("") == a.Addr() }) {
			return itself
		}
		return ""
	})
}

// vedettePorts are the ports Vedette itself answers on at the machine's addresses; same list in feeds, notify, logs and ai.
var vedettePorts = []uint16{514, 6514, 8443, 8444, 8765}

// newInternet builds Settings > Internet access and reads the proxy once.
func newInternet(ctx context.Context, d *deps) (*core.InternetHandlers, error) {
	var h core.InternetHost
	if d.HostSocket != "" {
		h = hostclient.New(d.HostSocket)
	}
	in, err := core.NewInternetHandlers(core.InternetConfig{DB: d.DB, Audit: d.Audit, Log: d.Log, Router: d.Proxy, Host: h,
		Sites: func(ctx context.Context) ([]core.InternetSite, error) { return internetSites(ctx, *d) },
		Changed: func(ctx context.Context) {
			if s, err := feedsService(*d); err == nil {
				s.TryAgain(ctx)
			}
		}})
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, internetLoadWait)
	defer cancel()
	if _, err := in.Load(rctx); err != nil {
		d.Log.WarnContext(ctx, "the box's proxy settings could not be read yet; connections are direct until they are", "error", err)
	}
	return in, nil
}

// internetSites are the sites the box needs whatever is switched on: the CISA list first (the one that matters most), the other sources
// that are on, then the releases of Vedette and their images.
func internetSites(ctx context.Context, d deps) ([]core.InternetSite, error) {
	s, err := feedsService(d)
	if err != nil {
		return nil, err
	}
	hosts, err := s.Hosts(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]core.InternetSite, 0, len(hosts)+4)
	for _, h := range hosts {
		out = append(out, core.InternetSite{Host: h.Host, Use: h.Use, Trust: h.Trust})
	}
	for _, x := range []core.InternetSite{
		{Host: "github.com", Use: "Software updates"}, {Host: "release-assets.githubusercontent.com", Use: "Files of the software updates"},
		{Host: "ghcr.io", Use: "Container images of the updates"}, {Host: "pkg-containers.githubusercontent.com", Use: "Files of the container images"},
	} {
		if i := slices.IndexFunc(out, func(y core.InternetSite) bool { return y.Host == x.Host }); i >= 0 {
			out[i].Use += ", " + lowerFirst(x.Use)
			continue
		}
		out = append(out, x)
	}
	return out, nil
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return string(s[0]|0x20) + s[1:]
}
