package main

import (
	"context"
	"errors"
	"net/netip"

	"github.com/knt048/vedette/core/linkclass"

	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/core"
	sensorpassive "github.com/knt048/vedette/modules/sensor-passive"
	"github.com/knt048/vedette/modules/sensor-passive/capture"
)

// newSensorPassive builds the passive sensor service once, in buildServices (deps.SensorPassive): the sensor
// link (sensorBackend) and the HTTP handler must share it. The mirror-port metadata a sensor posts goes to the logs module's
// bad-address matching (logsMirror).
func newSensorPassive(d deps) (*sensorpassive.Service, error) {
	var sink observe.Sink // a nil *inventory.Service must stay a nil interface so New reports it
	if d.Inventory != nil {
		sink = d.Inventory
	}
	// Name: the box's name (#471), not the container's; Cached never asks the host (ensureSensor runs on every batch, beat and GET).
	cfg := sensorpassive.Config{Zone: orgTimeZone(&d), DB: d.DB, Audit: d.Audit, Sink: sink, Host: netHost{box: d.Network}, Clock: d.Clock, Log: d.Log, Version: version, Name: d.BoxName.Cached,
		Mirror: logsMirror(d)}
	if d.Reg != nil { // SYS-5: asked again under the lock of a batch, after the listener let it in
		cfg.Enabled = func() bool { return d.Reg.Enabled("sensor-passive") }
	}
	if d.SensorStart != nil { // an appliance: the box starts the container, so it can say it is still doing so
		cfg.Starting = d.SensorStart.Starting
	}
	if d.Inventory != nil { // the devices that exist do not count as new ones for the budget
		cfg.KnownMACs = d.Inventory.KnownMACs // uncapped
		cfg.Says = d.Inventory                // the texts devices state about themselves, for suggestions a person confirms
	}
	cfg.Locations = activeLocations{db: d.DB, reg: d.Reg} // root devices' own LOCATIONs: sensor-active decides on a request (INV-47)
	cfg.UPnPReads = func() sensorpassive.UPnPReads {      // what became of those requests, for the sensor's card
		saMu.Lock()
		s := saServices[d.DB]
		saMu.Unlock()
		if s == nil {
			return sensorpassive.UPnPReads{}
		}
		st := s.UPnPStats()
		return sensorpassive.UPnPReads{Pending: st.Pending, Asked: st.Asked, Answered: st.Answered, Failed: st.Failed, NotAsked: st.NotAsked}
	}
	return sensorpassive.New(cfg)
}

// activeLocations hands the LOCATIONs the passive sensor heard to sensor-active, the one service of this database, while its module is
// on. The service is built after this one (it needs the dispatcher of the sensor link); until it is, and without it, nothing is kept and
// nothing is asked.
type activeLocations struct {
	db  *store.DB
	reg *modreg.Registry
}

func (a activeLocations) RecordLocations(ctx context.Context, locs []observe.Location) error {
	if a.reg != nil && !a.reg.Enabled("sensor-active") {
		return nil
	}
	saMu.Lock()
	s := saServices[a.db]
	saMu.Unlock()
	if s == nil {
		return nil
	}
	return s.RecordLocations(ctx, locs)
}

// There is no capture job in core: packets are read only by the `sensor` container, which reaches
// the Service through the sensor link (sensorBackend). The module has no jobs of its own here.

// netHost is the host module's answer to sensor-passive (Box network). The cards come from vedette-host
// (core runs in a container and cannot see them); the extraction switches and exclusion filters are the admin's
// settings of Settings, Box network. Without a host core never reads its own interfaces for the box's cards: the core
// container sees only its bridge link, and the box's real cards come from the sensor's heartbeat.
type netHost struct{ box *core.NetworkHandlers }

// Interfaces is only for Service.Run, the in-process capture of the module's tests; cmd/vedette never starts it.
// It is HostCards without the "no host" flag: no cards without a host.
func (n netHost) Interfaces(ctx context.Context) ([]capture.Interface, error) {
	cards, _, err := n.HostCards(ctx)
	return cards, err
}

// HostCards is the list vedette-host reports. ok is false only when core runs without a host socket (container-only
// install): SetInterface and the refusal of items about the box then use the cards of the sensor's
// heartbeat of the last 90 s. A host that is configured but gives
// no list (down, socket absent, nothing cached yet) is an error: fail closed, the heartbeat never decides on an appliance.
func (n netHost) HostCards(ctx context.Context) ([]capture.Interface, bool, error) {
	cards, ok, err := n.box.Cards(ctx)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		if n.box.HasHost() {
			return nil, false, errors.New("vedette-host gave no list of cards; try again when it answers")
		}
		return nil, false, nil
	}
	return capInterfaces(cards), true, nil
}

// ManagementCard is where the sensor listens while no SPAN port is chosen; ok is false only without a host.
func (n netHost) ManagementCard(ctx context.Context) (string, bool) { return n.box.ManagementCard(ctx) }

func capInterfaces(cards []core.Card) []capture.Interface {
	out := make([]capture.Interface, 0, len(cards))
	for _, c := range cards {
		h := capture.Interface{Name: c.Name, MAC: c.MAC, Link: c.Link}
		if !c.Extra { // a card the host names (an older host names no kind: an Ethernet-class card); a link that only holds an address of the box is none
			h.Kind = linkclass.Kind(c.Kind)
			if h.Kind == linkclass.None {
				h.Kind = linkclass.Ethernet
			}
		}
		for _, a := range c.Addresses {
			if a.Is4() {
				h.Addresses = append(h.Addresses, netip.PrefixFrom(a, 32)) // the host module reports addresses without a mask
			}
		}
		out = append(out, h)
	}
	return out
}

func (n netHost) SpanOptions(ctx context.Context) (sensorlink.Extract, []sensorlink.Filter, error) {
	s, err := n.box.SpanSettings(ctx)
	if err != nil {
		return sensorlink.Extract{}, nil, err
	}
	x := sensorlink.Extract{DNS: s.Extract.DNS, SNI: s.Extract.TLSSNI, HTTP: s.Extract.HTTPHost, Flows: s.Extract.Flows, Headers: s.Extract.Headers}
	f := make([]sensorlink.Filter, len(s.Filters))
	for i, v := range s.Filters {
		f[i] = sensorlink.Filter{Type: v.Type, Value: v.Value}
	}
	return x, f, nil
}

// spanSensor is core.SpanSensor on the passive sensor: what the Box network page needs of it. svc is set once the
// sensor exists; before that, and while the module is off, nothing is measured.
type spanSensor struct {
	reg *modreg.Registry
	svc *sensorpassive.Service
}

func (s *spanSensor) SpanStats(ctx context.Context) (core.SpanMeasure, error) {
	if s.svc == nil || !s.reg.Enabled("sensor-passive") {
		return core.SpanMeasure{}, core.ErrNoSensor
	}
	m, err := s.svc.SpanStats(ctx)
	if err != nil {
		return core.SpanMeasure{}, err
	}
	return core.SpanMeasure{Verdict: m.Verdict, PPS: m.PPS, OtherMACs: m.OtherMACs, LastPacket: m.LastPacket}, nil
}

func (s *spanSensor) SpanPort(ctx context.Context) (string, bool, error) {
	if s.svc == nil {
		return "", false, core.ErrNoSensor
	}
	return s.svc.SpanPort(ctx)
}

func (s *spanSensor) SetSpanPort(ctx context.Context, actor, iface string, span bool) error {
	if s.svc == nil {
		return core.ErrNoSensor
	}
	return s.svc.SetInterface(ctx, actor, sensorpassive.SensorID, iface, span)
}
