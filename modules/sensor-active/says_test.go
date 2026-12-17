package sensoractive_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
	sa "github.com/knt048/vedette/modules/sensor-active"
)

// saysSink is the inventory's texts a device said, as a test stands it in.
type saysSink struct {
	mu       sync.Mutex
	says     []observe.Says
	revision string // the pass of source snmp is needed while this is empty
	done     []string
}

func (s *saysSink) RecordSays(_ context.Context, says []observe.Says) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.says = append(s.says, says...)
	return nil
}

func (s *saysSink) RecogPassNeeded(_ context.Context, source string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return source == "snmp" && s.revision == "", nil
}

func (s *saysSink) RecogPassDone(_ context.Context, source string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revision = "now"
	s.done = append(s.done, source)
	return nil
}

func (s *saysSink) got() []observe.Says {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]observe.Says(nil), s.says...)
}

// What a device answers is handed to the inventory as says rows of the SNMP role, named by the device (an answer of its read address),
// with the description cleaned: never as an observation, and never a text cut at the cap.
func TestSNMPAnswerIsHandedOverAsTextsTheDeviceSaid(t *testing.T) {
	t.Parallel()
	says := &saysSink{}
	w := newSNMPWorld(t, &fakeReader{}, func(c *sa.Config) { c.Says = says })
	w.set("a-sw", v2c("s3cret-community"))
	if _, err := w.svc.CheckSNMP(t.Context(), "admin@example.com", "a-sw"); err != nil {
		t.Fatal(err)
	}
	got := says.got()
	want := map[observe.SaysKind]string{observe.SaysSysDescr: junos, observe.SaysSysObjID: ".1.3.6.1.4.1.2636.1.1.1.2.31"}
	if len(got) != 2 {
		t.Fatalf("says %+v", got)
	}
	for _, x := range got {
		if x.Role != observe.SaysFromSNMP || x.Device != "a-sw" || x.MAC != "" || want[x.Kind] != x.Text || x.HeardAt.IsZero() || !observe.SaysAllowed(x.Kind, x.Role) {
			t.Errorf("says %+v", x)
		}
	}
	for _, o := range w.sink.observations() {
		if strings.Contains(string(o.Field), "says") {
			t.Errorf("a text became an observation: %+v", o)
		}
	}
}

// A description that cleaning cut at 200 characters reaches the inventory marked cut, where it is neither kept nor read: a version past the cut
// is never taken for the device's.
func TestSNMPLongDescriptionReachesTheInventoryAtTheCap(t *testing.T) {
	t.Parallel()
	says := &saysSink{}
	r := &fakeReader{answer: func(_ context.Context, j sensorlink.SNMPJob) ([]sensorlink.SNMPAnswer, error) {
		var out []sensorlink.SNMPAnswer
		for _, tg := range j.Targets {
			out = append(out, sensorlink.SNMPAnswer{Target: tg.IP, Status: sensorlink.SNMPStatusOK, Values: sensorlink.SNMPValues{SysDescr: "Acme OS " + strings.Repeat("x ", 300) + "Version 9.9.9"}})
		}
		return out, nil
	}}
	w := newSNMPWorld(t, r, func(c *sa.Config) { c.Says = says })
	w.set("a-sw", v2c("s3cret-community"))
	if _, err := w.svc.CheckSNMP(t.Context(), "admin@example.com", "a-sw"); err != nil {
		t.Fatal(err)
	}
	for _, x := range says.got() {
		if x.Kind == observe.SaysSysDescr {
			if !x.Cut || strings.Contains(x.Text, "9.9.9") {
				t.Errorf("a cut description is handed over as a text to read: %d bytes, cut %v", len(x.Text), x.Cut)
			}
		}
	}
}

// After an upgrade the stored answers are handed over again once (Tick), and the inventory is told when it was done.
func TestStoredSNMPAnswersAreHandedOverOnceAfterAnUpgrade(t *testing.T) {
	t.Parallel()
	w := newSNMPWorld(t, &fakeReader{})
	w.set("a-sw", v2c("s3cret-community"))
	if _, err := w.svc.CheckSNMP(t.Context(), "admin@example.com", "a-sw"); err != nil { // an answer is stored (the first service has no says sink)
		t.Fatal(err)
	}
	says := &saysSink{}
	svc2 := reopenWithSays(t, w, says)
	if err := svc2.Tick(t.Context()); err != nil {
		t.Logf("tick: %v", err) // the window is not what this test is about
	}
	first := len(says.got())
	if first != 2 || len(says.done) != 1 || says.done[0] != "snmp" {
		t.Fatalf("handed over %d texts, done %v", first, says.done)
	}
	if err := svc2.Tick(t.Context()); err != nil {
		t.Logf("tick: %v", err)
	}
	if n := len(says.got()); n != first {
		t.Errorf("a second tick handed the answers over again (%d -> %d)", first, n)
	}
}

// reopenWithSays is the same box after a restart: a second service over the same data, with a sink for the texts devices said.
func reopenWithSays(t *testing.T, w *snmpWorld, says *saysSink) *sa.Service {
	t.Helper()
	svc, err := sa.New(sa.Config{DB: w.db, Inventory: w.inv, Observe: w.sink, Software: w.sink, Services: w.sink, NmapPath: w.nm.path,
		Clock: time.Now, Secrets: w.sec, Audit: audit.New(time.Now), SNMP: &fakeReader{}, Says: says})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	return svc
}
