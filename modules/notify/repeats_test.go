package notify_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/notify"
)

type dev = map[string]string

func devicesOf(names ...string) []dev {
	out := []dev{}
	for _, n := range names {
		out = append(out, dev{"id": "a-" + n, "name": n})
	}
	return out
}

// badEvent is logs.bad_address.detected about one destination, for the devices named.
func badEvent(severity, what string, names ...string) map[string]any {
	return map[string]any{"source": "logs", "target": "ioc:198.51.100.47", "title": "A device connected to 198.51.100.47",
		"what": what, "action": "a", "severity": severity, "devices": devicesOf(names...)}
}

// logBench is a box past its first run, with Telegram, that takes logs events.
func logBench(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.firstRunAt(e.clock.Now().AddDate(0, -1, 0))
	e.telegram(notify.Low)
	e.plain()
	t.Cleanup(e.svc.Subscribe(e.bus))
	return e
}

// only is the one incident of the box.
func (e *env) only() notify.Incident {
	e.t.Helper()
	l, err := e.svc.Incidents(e.ctx())
	if err != nil {
		e.t.Fatal(err)
	}
	if len(l) != 1 {
		e.t.Fatalf("%d incidents, want 1: %+v", len(l), l)
	}
	return l[0]
}

func names(i notify.Incident) string {
	var out []string
	for _, d := range i.Devices {
		out = append(out, d.Name)
	}
	return strings.Join(out, ",")
}

func TestEveryDeviceOfARepeatJoinsTheIncident(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	for _, n := range []string{"pc-1", "pc-2", "pc-3"} {
		e.pubBadAddress(badEvent("medium", "w", n))
	}
	if i := e.only(); names(i) != "pc-1,pc-2,pc-3" || i.Count != 3 {
		t.Fatalf("devices %q count %d", names(i), i.Count)
	}
}

func TestAnIncidentHoldsAtMostAHundredDevices(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	for k := range 150 {
		e.pubBadAddress(badEvent("medium", "w", fmt.Sprintf("pc-%03d", k)))
	}
	if i := e.only(); len(i.Devices) != 100 || i.Count != 150 || i.Devices[99].Name != "pc-099" {
		t.Fatalf("%d devices, count %d", len(i.Devices), i.Count)
	}
}

func TestAHeldFirstRunIncidentAlsoTakesTheDevicesOfARepeat(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.firstRunAt(e.clock.Now())
	defer e.svc.Subscribe(e.bus)()
	e.pubBadAddress(badEvent("medium", "w", "pc-1"))
	e.pubBadAddress(badEvent("medium", "w", "pc-2"))
	if i := e.only(); !i.FirstRunSummary || names(i) != "pc-1,pc-2" {
		t.Fatalf("%+v", i)
	}
}

func TestARepeatFromAnUnknownAddressSaysAlsoFromIt(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	from := func(ip string) {
		ev := badEvent("medium", "192.0.2.150 connected to 198.51.100.47.")
		ev["src_ip"] = ip
		e.pubBadAddress(ev)
		e.clock.Add(time.Minute)
	}
	from("192.0.2.150")
	from("192.0.2.15") // a shorter address inside the first one is another address
	from("192.0.2.15")
	from("192.0.2.150")
	from("fe80::1%<b>") // not a plain address
	from("nonsense")
	want := "192.0.2.150 connected to 198.51.100.47.\nAlso from 192.0.2.15."
	if i := e.only(); i.What != want {
		t.Fatalf("what = %q, want %q", i.What, want)
	}
}
