package sensoractive_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
	sa "github.com/knt048/vedette/modules/sensor-active"
)

// askInv is the test inventory with the ask part: the printers an admin switched on and the decision for each.
type askInv struct {
	*fakeInv
	mu    sync.Mutex
	cands []sa.AskCandidate
	dec   map[string]sa.UPnPDecision
	asked []string // AskPolicy calls, by device
	// learned: the cards LearnCard took, by device; refuse makes it refuse
	learned map[string]string
	refuse  bool
}

func (a *askInv) LearnCard(_ context.Context, id string, ip netip.Addr, mac string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.refuse {
		return errors.New("refused")
	}
	for i, c := range a.cands {
		if c.ID == id && c.IP == ip && c.MAC == "" {
			if a.learned == nil {
				a.learned = map[string]string{}
			}
			a.learned[id] = mac
			a.cands[i].MAC = mac
			return nil
		}
	}
	return errors.New("refused")
}

func (a *askInv) AskCandidates(context.Context, string) ([]sa.AskCandidate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.cands), nil
}

func (a *askInv) AskPolicy(_ context.Context, id, reader string) (sa.UPnPDecision, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if reader != "ipp" {
		return sa.UPnPDecision{}, fmt.Errorf("reader %q", reader)
	}
	a.asked = append(a.asked, id)
	d, ok := a.dec[id]
	if !ok {
		d = sa.UPnPDecision{Allowed: true}
	}
	for _, c := range a.cands {
		if c.ID == id {
			d.MAC, d.IP = c.MAC, c.IP
		}
	}
	return d, nil
}

// ippReader is the scan worker as a test stands it in.
type ippReader struct {
	mu      sync.Mutex
	jobs    []sensorlink.IPPJob
	answers map[string]sensorlink.IPPAnswer
	ready   bool
	err     error
	during  func() // runs while the job is with the worker, before its answers
}

func (r *ippReader) IPPReady() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.ready }

func (r *ippReader) RunIPP(_ context.Context, job sensorlink.IPPJob) ([]sensorlink.IPPAnswer, error) {
	if r.during != nil {
		r.during()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.jobs = append(r.jobs, job)
	if r.err != nil {
		return nil, r.err
	}
	var out []sensorlink.IPPAnswer
	for _, t := range job.Targets {
		a, ok := r.answers[t.IP]
		if !ok {
			a = sensorlink.IPPAnswer{Outcome: sensorlink.IPPTimeout}
		}
		a.Target = t.IP
		out = append(out, a)
	}
	return out, nil
}

func (r *ippReader) sent() []sensorlink.IPPJob {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.jobs)
}

type askEnv struct {
	*env
	inv       *askInv
	rd        *ippReader
	now       time.Time
	nowMu     sync.Mutex
	discovery bool
	svc       *sa.Service
}

func printer(i int) sa.AskCandidate {
	return sa.AskCandidate{ID: fmt.Sprintf("p-%02d", i), MAC: fmt.Sprintf("00:1b:a9:12:34:%02x", i), IP: netip.MustParseAddr(fmt.Sprintf("10.0.18.%d", 100+i))}
}

func newAskEnv(t *testing.T, n int) *askEnv {
	t.Helper()
	e := &askEnv{env: bareEnv(t, fakeOpts{}), now: time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC), discovery: true}
	e.inv = &askInv{fakeInv: e.env.inv, dec: map[string]sa.UPnPDecision{}}
	e.inv.fakeInv.mu.Lock()
	for i := range n {
		e.inv.cands = append(e.inv.cands, printer(i))
		e.inv.fakeInv.assets[printer(i).ID] = printer(i).IP // the address the inventory knows (askInFlight)
	}
	e.inv.fakeInv.mu.Unlock()
	e.rd = &ippReader{ready: true, answers: map[string]sensorlink.IPPAnswer{
		printer(0).IP.String(): {Outcome: sensorlink.IPPOK, Maker: "Brother", Model: "DCP-T720DW", Firmware: "1.23:7FC5"},
	}}
	svc, err := e.newService(sa.Config{DB: e.db, Inventory: e.inv, Observe: e.sink, Software: e.sink, NmapPath: e.nm.path, Audit: audit.New(nil),
		IPP: e.rd, LANDiscovery: func() bool { e.nowMu.Lock(); defer e.nowMu.Unlock(); return e.discovery },
		Clock: func() time.Time { e.nowMu.Lock(); defer e.nowMu.Unlock(); return e.now }})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	return e
}

func (e *askEnv) tick(d time.Duration) { e.nowMu.Lock(); e.now = e.now.Add(d); e.nowMu.Unlock() }

func (e *askEnv) round() {
	e.t.Helper()
	if err := e.svc.AskRound(e.ctx()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *askEnv) askObs() []observe.Observation {
	e.sink.mu.Lock()
	defer e.sink.mu.Unlock()
	var out []observe.Observation
	for _, o := range e.sink.obs {
		if o.Source == observe.Ask {
			out = append(out, o)
		}
	}
	return out
}

// A printer an admin allowed is asked once: one target (its address and card), one probe row, its maker, model and the firmware line
// the matcher reads (the build tag dropped) as observations of source ask on that device, never a kind; the raw version kept as it said.
func TestAskObservationsOnlyOnOK(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 2)
	e.round()
	jobs := e.rd.sent()
	if len(jobs) != 1 || len(jobs[0].Targets) != 2 || jobs[0].Targets[0] != (sensorlink.IPPTarget{IP: "10.0.18.100", MAC: "00:1b:a9:12:34:00"}) {
		t.Fatalf("%+v", jobs)
	}
	if n := e.count(`SELECT count(*) FROM sa_probe WHERE shape = 'ipp' AND flags = 'POST ipp port 631' AND targets = '10.0.18.100' AND result = 'ok'`); n != 1 {
		t.Fatalf("%d probe rows", n)
	}
	got := e.askObs()
	want := []observe.Observation{
		{AssetHint: observe.AssetHint{Device: "p-00"}, Field: observe.Vendor, Value: "Brother", Source: observe.Ask, Confidence: 0.9},
		{AssetHint: observe.AssetHint{Device: "p-00"}, Field: observe.Model, Value: "DCP-T720DW", Source: observe.Ask, Confidence: 0.9},
		{AssetHint: observe.AssetHint{Device: "p-00"}, Field: observe.OS, Value: "Brother DCP-T720DW firmware 1.23", Source: observe.Ask, Confidence: 0.9},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("observations\n got %+v\nwant %+v", got, want)
	}
	f, err := e.svc.AskOf(e.ctx(), "p-00")
	if err != nil || f.State != "working" || f.Said != "1.23:7FC5" || f.AnsweredAt.IsZero() {
		t.Fatalf("%v %+v", err, f)
	}
	if f, _ := e.svc.AskOf(e.ctx(), "p-01"); f.State != "not_answering" { // asked and no answer: never "not read yet"
		t.Fatalf("%+v", f)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.ask_read'`); n != 1 {
		t.Fatalf("%d audit rows", n)
	}
}

// An answer without a readable firmware, or a version core's check refuses, keeps nothing of the device; it still counts as answered.
func TestAskNoFirmwareWritesNothing(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 3)
	e.rd.answers = map[string]sensorlink.IPPAnswer{
		printer(0).IP.String(): {Outcome: sensorlink.IPPNoFirmware, Maker: "HP", Model: "Officejet Pro 6830"},
		printer(1).IP.String(): {Outcome: sensorlink.IPPOK, Maker: "Xerox", Model: "B235", Firmware: "MXLSG.230.090"}, // letter first: no firmware reader reads it
		printer(2).IP.String(): {Outcome: sensorlink.IPPOK, Maker: "Acme", Model: "P1", Firmware: "1.0"},
	}
	e.round()
	got := e.askObs()
	if len(got) != 3 || got[2].Value != "Acme P1 firmware 1.0" {
		t.Fatalf("%+v", got)
	}
	for _, id := range []string{"p-00", "p-01"} {
		if f, _ := e.svc.AskOf(e.ctx(), id); f.State != "no_version" {
			t.Errorf("%s: %+v", id, f)
		}
	}
	if n := e.count(`SELECT count(*) FROM sa_probe WHERE shape = 'ipp' AND result = 'no_firmware'`); n != 2 {
		t.Fatalf("%d no_firmware rows", n)
	}
}

// Every outcome and shape the module writes fits its migration's checks.
func TestAskOutcomesFitTheMigration(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, len(sensorlink.IPPOutcomes))
	e.rd.answers = map[string]sensorlink.IPPAnswer{}
	for i, o := range sensorlink.IPPOutcomes {
		a := sensorlink.IPPAnswer{Outcome: o}
		if o == sensorlink.IPPOK {
			a.Maker, a.Model, a.Firmware = "Brother", "DCP-T720DW", "1.23"
		}
		e.rd.answers[printer(i).IP.String()] = a
	}
	e.round()
	if n := e.count(`SELECT count(DISTINCT outcome) FROM sa_ask`); n != len(sensorlink.IPPOutcomes) {
		t.Fatalf("%d outcomes kept", n)
	}
}

// Nothing is asked while the network listener is off, the worker cannot take the job, or the module is off.
func TestAskNetworkListenerOff(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 1)
	e.nowMu.Lock()
	e.discovery = false
	e.nowMu.Unlock()
	e.round()
	e.nowMu.Lock()
	e.discovery = true
	e.nowMu.Unlock()
	e.rd.mu.Lock()
	e.rd.ready = false
	e.rd.mu.Unlock()
	e.round()
	if n := len(e.rd.sent()); n != 0 {
		t.Fatalf("%d jobs", n)
	}
	e.rd.mu.Lock()
	e.rd.ready = true
	e.rd.mu.Unlock()
	e.round()
	if n := len(e.rd.sent()); n != 1 {
		t.Fatalf("%d jobs once on", n)
	}
}

// The inventory's policy is read for every device right before the job: a refused one is not sent, its reason kept once.
func TestAskPolicyReadAtDispatch(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 2)
	e.inv.dec["p-01"] = sa.UPnPDecision{Reason: "excluded"}
	e.round()
	if jobs := e.rd.sent(); len(jobs) != 1 || len(jobs[0].Targets) != 1 || jobs[0].Targets[0].IP != "10.0.18.100" {
		t.Fatalf("%+v", jobs)
	}
	if n := e.count(`SELECT count(*) FROM sa_ask WHERE asset_id = 'p-01' AND refused = 'excluded' AND last_at IS NULL`); n != 1 {
		t.Fatal("the refusal was not kept")
	}
	e.tick(time.Minute)
	e.round()
	if n := e.count(`SELECT count(*) FROM sa_ask WHERE asset_id = 'p-01' AND refused = 'excluded'`); n != 1 {
		t.Fatal("the refusal went")
	}
}

// 20 printers: the first round asks 16, the next the 4 never asked; none is starved by the ones asked before.
func TestAskNoStarvationPast16(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 20)
	e.round()
	e.tick(time.Minute)
	e.round()
	jobs := e.rd.sent()
	if len(jobs) != 2 || len(jobs[0].Targets) != 16 || len(jobs[1].Targets) != 4 {
		t.Fatalf("%d jobs", len(jobs))
	}
	var all []string
	for _, j := range jobs {
		for _, t := range j.Targets {
			all = append(all, t.IP)
		}
	}
	slices.Sort(all)
	if len(slices.Compact(all)) != 20 {
		t.Fatalf("asked %v", all)
	}
}

// At most askPerHour questions an hour for the whole box.
func TestAskRateHour(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 70)
	for range 6 {
		e.round()
		e.tick(time.Minute)
	}
	if n := e.count(`SELECT count(*) FROM sa_probe WHERE shape = 'ipp'`); n != 60 {
		t.Fatalf("%d questions in an hour", n)
	}
	// a printer due within the hour while the hour is full is read when its oldest request leaves the hour, and the row says so
	e.nowMu.Lock()
	now := e.now
	e.nowMu.Unlock()
	e.exec(fmt.Sprintf(`UPDATE sa_ask SET last_at = '%s' WHERE asset_id = 'p-00'`, now.Add(-24*time.Hour+time.Minute).Format("2006-01-02T15:04:05.000Z")))
	if f, _ := e.svc.AskOf(e.ctx(), "p-00"); !f.NextAt.Equal(now.Add(-6 * time.Minute).Add(time.Hour)) {
		t.Errorf("hour full: next read %v, want when the hour's oldest request leaves it (%v)", f.NextAt, now.Add(-6*time.Minute).Add(time.Hour))
	}
	if f, _ := e.svc.AskOf(e.ctx(), "p-65"); !f.NextAt.IsZero() {
		t.Errorf("never asked: next read %v, want none", f.NextAt)
	}
}

// A printer's firmware is read once a day, never more: after an answer again a day later; within the day not at all.
func TestAskAtMostOnceADay(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 1)
	if f, _ := e.svc.AskOf(e.ctx(), "p-00"); !f.NextAt.IsZero() {
		t.Fatalf("before the first read: next read %v, want none", f.NextAt)
	}
	e.nowMu.Lock()
	first := e.now
	e.nowMu.Unlock()
	e.round()
	if f, _ := e.svc.AskOf(e.ctx(), "p-00"); !f.NextAt.Equal(first.Add(24 * time.Hour).UTC()) { // what the Sources row says
		t.Fatalf("after a read: next read %v, want a day after it (%v)", f.NextAt, first.Add(24*time.Hour))
	}
	e.rd.mu.Lock()
	e.rd.ready = false
	e.rd.mu.Unlock()
	if f, _ := e.svc.AskOf(e.ctx(), "p-00"); !f.NextAt.IsZero() {
		t.Errorf("no worker ready to send: next read %v, want none", f.NextAt)
	}
	e.rd.mu.Lock()
	e.rd.ready = true
	e.rd.mu.Unlock()
	e.tick(time.Minute)
	e.round()
	e.tick(23 * time.Hour)
	e.round()
	if n := len(e.rd.sent()); n != 1 {
		t.Fatalf("asked again within a day: %d", n)
	}
	e.tick(time.Hour)
	e.round()
	if n := len(e.rd.sent()); n != 2 {
		t.Fatalf("not asked again a day after an answer: %d", n)
	}
	e.tick(25 * time.Hour) // due, not read yet: no time in the past
	if f, _ := e.svc.AskOf(e.ctx(), "p-00"); !f.NextAt.IsZero() {
		t.Errorf("due now: next read %v, want none", f.NextAt)
	}
}

func TestAskFailureBackoff(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 1)
	e.rd.answers = map[string]sensorlink.IPPAnswer{}
	for range 3 {
		e.round()
		e.tick(time.Hour)
		e.round() // within the day: not again
		e.tick(24 * time.Hour)
	}
	if n := len(e.rd.sent()); n != 3 {
		t.Fatalf("%d questions", n)
	}
	e.round() // the third failure waits a week
	if n := len(e.rd.sent()); n != 3 {
		t.Fatalf("%d questions after three failures", n)
	}
	f, _ := e.svc.AskOf(e.ctx(), "p-00")
	if f.State != "not_answering" {
		t.Fatalf("%+v", f)
	}
	e.nowMu.Lock()
	now := e.now
	e.nowMu.Unlock()
	if want := now.Add(-25 * time.Hour).Add(7 * 24 * time.Hour).UTC(); !f.NextAt.Equal(want) { // the third failure (25 hours ago) waits a week, not a day
		t.Errorf("after three failures: next read %v, want %v", f.NextAt, want)
	}
}

// A job no worker took sent nothing: its probe rows say not sent and the devices' state is put back, so the next round asks them.
func TestAskNotSentRestoresState(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 1)
	e.rd.err = sa.ErrIPPUnavailable
	e.round()
	if n := e.count(`SELECT count(*) FROM sa_probe WHERE result LIKE 'not sent%'`); n != 1 {
		t.Fatalf("%d not-sent rows", n)
	}
	if n := e.count(`SELECT count(*) FROM sa_ask`); n != 0 {
		t.Fatal("a device never asked kept a state")
	}
	e.rd.err = nil
	e.round()
	if n := len(e.rd.sent()); n != 2 {
		t.Fatalf("%d jobs", n)
	}
}

// A job handed over that ended without a result still counts its devices as asked (an error each).
func TestAskRecordedAtSend(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 1)
	e.rd.err = errors.New("worker lost")
	e.round()
	if n := e.count(`SELECT count(*) FROM sa_ask WHERE outcome = 'error' AND failures = 1 AND next_at IS NOT NULL`); n != 1 {
		t.Fatal("the device was not counted as asked")
	}
}

// One printer whose observations the inventory refuses never loses the others' answers.
func TestAskOneBadTargetKeepsTheRest(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 2)
	e.rd.answers[printer(1).IP.String()] = sensorlink.IPPAnswer{Outcome: sensorlink.IPPOK, Maker: "Epson", Model: "XP-6000 Series", Firmware: "20.44.NU25M7"}
	e.sink.mu.Lock()
	e.sink.fail = errors.New("refused")
	e.sink.mu.Unlock()
	e.round()
	if n := e.count(`SELECT count(*) FROM sa_ask WHERE outcome = 'ok'`); n != 2 {
		t.Fatalf("%d answers kept", n)
	}
}

// A TLS answer says so in the probe log.
func TestAskProbeRowSaysIPPS(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 1)
	a := e.rd.answers[printer(0).IP.String()]
	a.TLS = true
	e.rd.answers[printer(0).IP.String()] = a
	e.round()
	if n := e.count(`SELECT count(*) FROM sa_probe WHERE result = 'ok (ipps)'`); n != 1 {
		t.Fatal("the probe row does not say ipps")
	}
}

// Core's own check: values cleaned again, a version that does not read as its maker's firmware is no firmware.
func TestCheckIPPAnswer(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		in   sensorlink.IPPAnswer
		want string
	}{
		"brother":           {sensorlink.IPPAnswer{Outcome: "ok", Maker: "Brother", Model: "DCP-T720DW", Firmware: "1.23:7FC5"}, "ok"},
		"kyocera":           {sensorlink.IPPAnswer{Outcome: "ok", Maker: "Kyocera", Model: "ECOSYS M2040dn", Firmware: "2S0_2000.001.828"}, "ok"},
		"hp datecode":       {sensorlink.IPPAnswer{Outcome: "ok", Maker: "HP", Model: "LaserJet Pro M402dn", Firmware: "20160608"}, "ok"},
		"no maker":          {sensorlink.IPPAnswer{Outcome: "ok", Model: "ECOSYS M2540dn", Firmware: "2.0"}, "ok"},
		"nothing":           {sensorlink.IPPAnswer{Outcome: "ok", Firmware: "2.0"}, "no_firmware"},
		"letter first":      {sensorlink.IPPAnswer{Outcome: "ok", Maker: "Xerox", Model: "B235", Firmware: "MXLSG.230.090"}, "no_firmware"},
		"unknown outcome":   {sensorlink.IPPAnswer{Outcome: "weird"}, "error"},
		"firmware on error": {sensorlink.IPPAnswer{Outcome: "timeout", Firmware: "1.0"}, "timeout"},
	} {
		got := sa.CheckIPPAnswer(c.in)
		if got.Outcome != c.want || (got.Outcome != "ok" && got.Firmware != "") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A printer the worker would not send to (its address is not on a network of the box's own cards) is said so, never "did not answer".
func TestAskOffLinkIsNotNotAnswering(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 1)
	e.rd.answers = map[string]sensorlink.IPPAnswer{printer(0).IP.String(): {Outcome: sensorlink.IPPOffLink}}
	for range 3 {
		e.round()
		e.tick(25 * time.Hour)
	}
	if f, _ := e.svc.AskOf(e.ctx(), "p-00"); f.State != "not_on_link" || !f.NextAt.IsZero() {
		t.Fatalf("%+v", f)
	}
}

// A printer a person added by hand has an address and no card: it is asked once with no card on the wire (the worker learns it from
// the ARP table), the card its address answered from becomes the device's (LearnCard) and its answer is kept; the next read goes to
// that card as for any printer. An answer whose card the inventory refuses is not the device's: nothing of it is kept.
func TestAskHandAddedPrinterLearnsItsCard(t *testing.T) {
	t.Parallel()
	const card = "00:1b:a9:aa:bb:cc"
	hand := sa.AskCandidate{ID: "p-hand", IP: netip.MustParseAddr("10.0.18.150")}
	for _, refuse := range []bool{false, true} {
		e := newAskEnv(t, 0)
		e.inv.cands = []sa.AskCandidate{hand}
		e.inv.refuse = refuse
		e.rd.answers[hand.IP.String()] = sensorlink.IPPAnswer{Outcome: sensorlink.IPPOK, Maker: "Brother", Model: "DCP-T720DW", Firmware: "1.23", MAC: card}
		e.round()
		jobs := e.rd.sent()
		if len(jobs) != 1 || len(jobs[0].Targets) != 1 || jobs[0].Targets[0] != (sensorlink.IPPTarget{IP: hand.IP.String(), Learn: true}) {
			t.Fatalf("refuse %v: %+v", refuse, jobs)
		}
		if refuse {
			if obs := e.askObs(); len(obs) != 0 || e.inv.learned["p-hand"] != "" {
				t.Fatalf("a refused card kept the answer: %+v", obs)
			}
			if n := e.count(`SELECT count(*) FROM sa_ask WHERE asset_id = 'p-hand' AND outcome = 'mac_moved'`); n != 1 {
				t.Fatal("the refused answer is not mac_moved")
			}
			continue
		}
		if e.inv.learned["p-hand"] != card || len(e.askObs()) == 0 || e.askObs()[0].AssetHint.Device != "p-hand" {
			t.Fatalf("learned %q, observations %+v", e.inv.learned["p-hand"], e.askObs())
		}
		if n := e.count(`SELECT count(*) FROM sa_probe WHERE shape = 'ipp' AND result = 'ok (card ` + card + ` learned)'`); n != 1 {
			t.Fatal("the probe row does not say the card was learned")
		}
		e.tick(25 * time.Hour)
		e.round()
		if jobs := e.rd.sent(); len(jobs) != 2 || jobs[1].Targets[0] != (sensorlink.IPPTarget{IP: hand.IP.String(), MAC: card}) {
			t.Fatalf("the next read: %+v", jobs)
		}
	}
}

// A printer the box asked that gave no answer says so from the first question on, with its next read a day later; while the question is
// with the worker the row still says what it said before (not read yet, not answering, or the firmware it stated), with no next time; a question that
// was not sent (another card holds the address) is not an ask.
func TestAskAPrinterAskedWithoutAnswerSaysSo(t *testing.T) {
	t.Parallel()
	e := newAskEnv(t, 2)
	var during []sa.AskFact
	e.rd.during = func() {
		for _, id := range []string{"p-00", "p-01"} {
			f, err := e.svc.AskOf(e.ctx(), id)
			if err != nil {
				t.Error(err)
			}
			during = append(during, f)
		}
	}
	e.round()
	for i, f := range during {
		if f.State != "waiting" || !f.NextAt.IsZero() {
			t.Errorf("printer %d during its first question: %+v, want not read yet with no next time", i, f)
		}
	}
	e.nowMu.Lock()
	first := e.now
	e.nowMu.Unlock()
	if f, _ := e.svc.AskOf(e.ctx(), "p-01"); f.State != "not_answering" || !f.NextAt.Equal(first.Add(24*time.Hour)) {
		t.Fatalf("a printer that did not answer its first question: %+v, want not answering, next read a day later", f)
	}
	e.tick(24 * time.Hour)
	during = nil
	e.round()
	if len(during) != 2 || during[0].State != "working" || during[1].State != "not_answering" || !during[0].NextAt.IsZero() || !during[1].NextAt.IsZero() {
		t.Errorf("during the second questions: %+v, want the first printer still working and the other one still not answering, no next time", during)
	}
	e.tick(10 * time.Minute) // a row the job left started is no question in flight once the job's time is over
	if err := e.db.Write(e.ctx(), func(tx dbTx) error {
		_, err := tx.ExecContext(e.ctx(), `UPDATE sa_probe SET result = 'started' WHERE shape = 'ipp'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if f, _ := e.svc.AskOf(e.ctx(), "p-01"); f.State != "not_answering" {
		t.Errorf("a started row after the job's time: %+v, want not answering", f)
	}
	if err := e.db.Write(e.ctx(), func(tx dbTx) error {
		_, err := tx.ExecContext(e.ctx(), `UPDATE sa_ask SET outcome = 'mac_moved', failures = 1, answered_at = NULL WHERE asset_id = 'p-01'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if f, _ := e.svc.AskOf(e.ctx(), "p-01"); f.State != "waiting" {
		t.Errorf("a question not sent: %+v, want not read yet", f)
	}
}

// A printer that answered the question with something no version can be read from (it wants a sign-in, it has no IPP printer at the
// standard path, an answer that is no IPP) reads no_version from its first question, never "not answering"; only no answer at all (a
// timeout, a refused connection, another error) is not_answering.
func TestAskAnAnswerWithoutAVersionIsNotNotAnswering(t *testing.T) {
	t.Parallel()
	outcomes := []string{sensorlink.IPPAuth, sensorlink.IPPNotFound, sensorlink.IPPNotIPP, sensorlink.IPPTimeout, sensorlink.IPPRefused, sensorlink.IPPError}
	e := newAskEnv(t, len(outcomes))
	e.rd.answers = map[string]sensorlink.IPPAnswer{}
	for i, o := range outcomes {
		e.rd.answers[printer(i).IP.String()] = sensorlink.IPPAnswer{Outcome: o}
	}
	e.round()
	for i, o := range outcomes {
		want := "no_version"
		if o == sensorlink.IPPTimeout || o == sensorlink.IPPRefused || o == sensorlink.IPPError {
			want = "not_answering"
		}
		if f, _ := e.svc.AskOf(e.ctx(), printer(i).ID); f.State != want || f.NextAt.IsZero() {
			t.Errorf("%s: %+v, want %s with a next read", o, f, want)
		}
	}
	// while the next day's questions are with the worker, each row keeps its state (grey stays grey, red stays red)
	var during []sa.AskFact
	e.rd.during = func() {
		for i := range outcomes {
			f, _ := e.svc.AskOf(e.ctx(), printer(i).ID)
			during = append(during, f)
		}
	}
	e.tick(24*time.Hour + time.Minute)
	e.round()
	if len(during) != len(outcomes) {
		t.Fatalf("%d rows read during the questions", len(during))
	}
	for i, o := range outcomes {
		want := "no_version"
		if o == sensorlink.IPPTimeout || o == sensorlink.IPPRefused || o == sensorlink.IPPError {
			want = "not_answering"
		}
		if f := during[i]; f.State != want || !f.NextAt.IsZero() {
			t.Errorf("%s during the next question: %+v, want %s with no next time", o, f, want)
		}
	}
}
