package observe

import (
	"context"
	"net/netip"
	"time"
)

// Location is where a device on the box's own network said its UPnP device description is: the LOCATION of an SSDP announcement
// (or of an answer to the box's own search) for the device's root (upnp:rootdevice), heard by the passive sensor, about the card that
// sent it. It is no observation and no says row: core checks it and hands it to the LocationSink (sensor-active), which decides
// whether the box asks that address for the description. URL is the canonical form of sensorlink.ParseUPnPLocation, whose host is
// IP; Key names the announcement (16 hex digits of a hash of the URL and the headers that say the description changed), so a
// device that announces the same thing again is not asked again.
type Location struct {
	MAC     string
	IP      netip.Addr
	URL     string
	Key     string
	HeardAt time.Time
}

// LocationSink receives the checked locations of a batch. A location it cannot use (an unknown card, an address that is not the
// card's) is dropped and counted, never an error; an error is a store failure and does not fail the batch the locations came in.
type LocationSink interface {
	RecordLocations(ctx context.Context, locs []Location) error
}
