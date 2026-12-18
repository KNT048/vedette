package capture

import (
	"net/netip"
	"strings"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
)

// The LOCATION of a root device (INV-14). An SSDP announcement, or an answer to the box's own search, says where the device's UPnP
// description is. The engine never fetches it: it hands core the LOCATION of a root device (NT or ST upnp:rootdevice) heard from an
// on-link sender whose LOCATION names that sender's own address, as an item of field sensorlink.UPnPLocationField about the sender's
// MAC and address. Core checks it again and sensor-active decides whether the scan worker asks that address for the document. A
// LOCATION that names another host, a name, a port of another protocol, or that a router forwarded, is never handed over: an
// announcement is text anyone on the wire can send.

// upnpLocKind is the key of a LOCATION in the says state: the same memory of the hour as a text (one item per MAC and value an hour).
const upnpLocKind = observe.SaysKind(sensorlink.UPnPLocationField)

// upnpRoot is the NT (NOTIFY) or ST (search answer) of a root device: the one announcement whose LOCATION is the device's own
// description (a stack announces broken LOCATIONs for its other types: measured "/(null)").
const upnpRoot = "upnp:rootdevice"

// isLocation reports whether f is the field of a LOCATION item.
func isLocation(f observe.Field) bool { return string(f) == sensorlink.UPnPLocationField }

// locate queues the LOCATION of msg, an SSDP message of the on-link sender src with MAC m, when it is a root device's own. The caller
// has applied the exclusions (INV-7) and the on-link rule.
func (e *Engine) locate(now time.Time, m mac, src netip.Addr, msg ssdpMessage) {
	if msg.location == "" || strings.EqualFold(msg.nts, "ssdp:byebye") || !m.usable() || e.own(m, src) {
		return
	}
	if !strings.EqualFold(msg.nt, upnpRoot) {
		e.drop("upnp_not_root")
		return
	}
	loc, err := sensorlink.ParseUPnPLocation(msg.location)
	if err != nil || loc.IP != src.Unmap() || !sensorlink.UPnPPortAllowed(loc.Port) {
		e.drop("upnp_bad_location") // another host, a name, a scheme or port that is not asked, a path out of the grammar
		return
	}
	value := sensorlink.UPnPLocationValue(loc, sensorlink.UPnPKey(loc.String(), msg.server, msg.bootID, msg.configID))
	k := e.says.key(m, upnpLocKind, value)
	if within(e.says.sent[k], now) {
		return
	}
	switch e.book.admit(m, now) {
	case admitKnown, admitNew:
	case admitWait:
		e.drop("new_macs_unconfirmed")
		return
	default:
		e.drop("new_macs_dropped")
		return
	}
	if len(e.obs) >= maxPending && e.saysQueued == 0 {
		e.drop("observations_dropped")
		return
	}
	if !e.says.spend(m, now) {
		e.drop("says_budget")
		return
	}
	e.says.mark(k, now)
	if len(e.obs) >= maxPending {
		e.discardOldest(1)
	}
	e.obs = append(e.obs, observe.Observation{AssetHint: observe.AssetHint{MAC: m.String(), IP: src.Unmap()}, Field: observe.Field(sensorlink.UPnPLocationField),
		Value: value, Source: observe.Passive, SeenAt: now})
	e.saysQueued++
}
