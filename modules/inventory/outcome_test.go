package inventory_test

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/outcome"
	"github.com/knt048/vedette/modules/inventory"
)

// outcomeCall is one call of the MatchOutcome a test gives the service: the devices the person acts on, the devices the write asked
// findings to match, and whether, after the write, the software history showed someone else's change.
type outcomeCall struct {
	devices, matched []string
	others           bool
}

type outcomeFake struct {
	mu    sync.Mutex
	svc   func() *inventory.Service
	now   func() time.Time // the service's clock: a write starts at it
	calls []outcomeCall
	// after runs once the write is done, before the history is read (a sensor's report meanwhile)
	after func(ctx context.Context)
}

func (f *outcomeFake) run(ctx context.Context, actor string, devices []string, write func(context.Context) ([]string, error)) (outcome.Outcome, error) {
	since := f.now()
	matched, err := write(ctx)
	if err != nil {
		return outcome.Outcome{}, err
	}
	if f.after != nil {
		f.after(ctx)
	}
	others, err := f.svc().OthersChangedSoftware(ctx, append(slices.Clone(devices), matched...), since, actor)
	if err != nil {
		return outcome.Outcome{}, err
	}
	f.mu.Lock()
	f.calls = append(f.calls, outcomeCall{devices: devices, matched: matched, others: others})
	f.mu.Unlock()
	return outcome.Outcome{State: outcome.Settled, Since: outcome.Millis{Time: since}, Devices: matched, OtherChanges: others}, nil
}

func (f *outcomeFake) last(t *testing.T) outcomeCall {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		t.Fatal("no outcome was asked for")
	}
	return f.calls[len(f.calls)-1]
}

// A person's write runs through MatchOutcome with the device it acts on and the devices its events ask findings to match: the OS
// and a software row are matched, a note is not; the answer carries the outcome. The write's own software history is not someone
// else's change; a sensor's report on the device meanwhile is.
func TestOutcome_AWriteSaysWhichDevicesItAskedToMatch(t *testing.T) {
	t.Parallel()
	f := &outcomeFake{}
	a := newAPIWith(t, func(c *inventory.Config) { c.MatchOutcome = f.run })
	f.svc, f.now = func() *inventory.Service { return a.svc }, func() time.Time { return a.now }
	id := a.addDevice(inventory.AddInput{CatalogID: "fortigate", Version: "7.2.5", IP: "192.168.30.9"})
	a.tick(time.Minute) // each write below starts after the one before it

	m := a.want("PATCH", "/inventory/devices/"+id, "operator", `{"os":"FortiOS 7.2.5"}`, 200, "")
	if c := f.last(t); !slices.Equal(c.devices, []string{id}) || !slices.Equal(c.matched, []string{id}) || c.others {
		t.Fatalf("PATCH os: %+v", c)
	}
	if o, ok := m["outcome"].(map[string]any); !ok || o["state"] != "settled" || o["since"] != "2026-11-09T10:01:00.000Z" {
		t.Fatalf("PATCH os answer: %v", m)
	}
	a.tick(time.Minute)
	a.want("PATCH", "/inventory/devices/"+id, "operator", `{"notes":"rack 2"}`, 200, "")
	if c := f.last(t); len(c.matched) != 0 {
		t.Fatalf("a note asked for a match: %+v", c)
	}

	a.tick(time.Minute)
	c := a.want("POST", "/inventory/devices/"+id+"/software", "operator", `{"catalog_id":"openvpn-access-server","version":"2.13"}`, 201, "")
	if got := f.last(t); !slices.Contains(got.matched, id) || got.others || c["outcome"] == nil {
		t.Fatalf("POST software: %+v %v", got, c)
	}
	// a sensor reports the device's software while the person's write is matched: someone else's change
	f.after = func(context.Context) {
		// the sensor's own call, not the person's request: its rows are someone else's
		if err := a.svc.ReplaceSoftware(t.Context(), observe.AssetHint{IP: netip.MustParseAddr("192.168.30.9")}, observe.Nmap, nil, []observe.Software{
			{Display: "OpenSSH", Vendor: "OpenBSD", Product: "OpenSSH", Version: "9.6", Confidence: 0.9},
		}); err != nil {
			t.Error(err)
		}
	}
	a.tick(time.Minute)
	a.want("PATCH", "/inventory/devices/"+id, "operator", `{"os":"FortiOS 7.2.6"}`, 200, "")
	if got := f.last(t); !got.others {
		t.Fatalf("a sensor's report meanwhile is not told: %+v", got)
	}
}
