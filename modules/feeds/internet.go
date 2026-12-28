package feeds

import (
	"context"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/outproxy"
)

// The one answer to "every source fails": the box cannot reach the Internet. It is worked out from what the pulls stored, never by a
// connection of its own, and it is shown once (Readiness.Internet, the system log) in place of the same error on every source.

// InternetDown says since when the box is cut off, why, and which sources wait for the connection.
type InternetDown struct {
	Since time.Time `json:"since"`
	Cause string    `json:"cause"`
	Feeds []string  `json:"feeds"`
}

// causes that are not the proxy's own words
const (
	causeNames  = "No name on the Internet can be looked up (DNS). If your network reaches the Internet only through a proxy, enter the proxy."
	causeSilent = "Nothing on the Internet answers this box. If your network reaches the Internet only through a proxy, enter the proxy."
)

// noConnection says whether a stored pull error is the network or the proxy, not the source's answer (userError). Every sentence of
// core/outproxy starts with "The proxy".
func noConnection(msg string) bool {
	return strings.HasPrefix(msg, "Could not reach ") || strings.HasPrefix(msg, "Could not resolve ") || strings.HasPrefix(msg, "The proxy") || msg == "The source did not answer in time."
}

// cutOff reads the sources: down is nil unless sources on two unrelated sites could not connect at their latest pull and nothing has been
// pulled since the first of them. last is the newest of those pulls, again says one of them failed more than once.
func cutOff(rows []sourceRow) (down *InternetDown, last time.Time, again bool) {
	sites := map[string]bool{}
	// a proxy that lets some sites through and not others is no lost connection: those sources say so themselves
	reached := slices.ContainsFunc(rows, func(r sourceRow) bool { return r.Enabled && r.Status == "ok" })
	d := InternetDown{Feeds: []string{}}
	proxy, names := "", true
	for _, r := range rows {
		if !r.Enabled || r.Status != "error" || r.Error == nil || r.LastFetch == nil || !noConnection(*r.Error) || reached && outproxy.OneSite(*r.Error) {
			continue
		}
		sites[siteOf(r.URL)] = true
		d.Feeds = append(d.Feeds, r.ID)
		again = again || r.Failures > 1
		if d.Since.IsZero() || r.LastFetch.Before(d.Since) {
			d.Since = *r.LastFetch
		}
		if r.LastFetch.After(last) {
			last = *r.LastFetch
			if strings.HasPrefix(*r.Error, "The proxy") { // the newest word of the proxy: a corrected setting changes it
				proxy = *r.Error
			}
		}
		names = names && strings.HasPrefix(*r.Error, "Could not resolve ")
	}
	if len(sites) < 2 {
		return nil, last, again
	}
	for _, r := range rows {
		if r.LastSuccess != nil && r.LastSuccess.After(d.Since) {
			return nil, last, again
		}
	}
	switch {
	case proxy != "":
		d.Cause = proxy
	case names:
		d.Cause = causeNames
	default:
		d.Cause = causeSilent
	}
	return &d, last, again
}

// TryAgain asks for a pull, now, of every source whose latest pull could not connect: the way to the Internet changed.
func (s *Service) TryAgain(ctx context.Context) {
	rows, err := s.sources(ctx)
	if err != nil {
		s.Log.Log(ctx, failLevel(ctx), "reading the sources to try again failed", "error", err)
		return
	}
	for _, r := range rows {
		if r.Enabled && r.Status == "error" && r.Error != nil && noConnection(*r.Error) {
			s.request(r.ID, false)
		}
	}
	if s.Wake != nil {
		for _, job := range []string{JobPull, JobPullHeavy, JobPack} {
			s.Wake(job)
		}
	}
}

// Host is a host the sources that are on are read from (with its port when that is not 443), which source it is for,
// and how the pulls trust its name.
type Host struct {
	Host, Use string
	Trust     outproxy.Trust
}

// Hosts lists every host the sources that are on need, the CISA list's first.
func (s *Service) Hosts(ctx context.Context) ([]Host, error) {
	rows, err := s.sources(ctx)
	if err != nil {
		return nil, err
	}
	var out []Host
	more := map[string]int{}
	add := func(raw, use string) {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return
		}
		h := strings.ToLower(u.Hostname())
		if p := u.Port(); p != "" && p != "443" {
			h = net.JoinHostPort(h, p)
		}
		if slices.ContainsFunc(out, func(x Host) bool { return x.Host == h }) {
			more[h]++
			return
		}
		out = append(out, Host{h, use, trustOf(strings.ToLower(u.Hostname()))})
	}
	for _, first := range []bool{true, false} {
		for _, r := range rows {
			if r.Enabled && (r.ID == kevFeedID) == first {
				add(r.URL, r.Name)
			}
		}
	}
	for i, h := range out {
		if n := more[h.Host]; n > 0 {
			out[i].Use += " and " + grouped(n) + " more"
		}
	}
	return out, nil
}
