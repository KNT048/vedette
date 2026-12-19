package sensoractive_test

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
	sa "github.com/knt048/vedette/modules/sensor-active"
)

// upnpInv is the test inventory with the UPnP part: the card of each device, its bound address and its decision.
type upnpInv struct {
	*fakeInv
	mu   sync.Mutex
	card map[string]string // mac -> device
	ip   map[string]netip.Addr
	dec  map[string]sa.UPnPDecision
	hand map[netip.Addr]string // a device added by hand with no card, by its address
	// learned: the cards LearnCard took, by device; refuse makes it refuse
	learned map[string]string
	refuse  bool
}

func (u *upnpInv) HandDeviceAt(_ context.Context, ip netip.Addr) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hand[ip], nil
}

func (u *upnpInv) LearnCard(_ context.Context, id string, ip netip.Addr, mac string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.refuse || u.ip[id] != ip {
		return errors.New("refused")
	}
	if u.learned == nil {
		u.learned = map[string]string{}
	}
	u.learned[id] = mac
	delete(u.hand, ip)
	u.card[mac] = id
	return nil
}

func (u *upnpInv) DeviceOfCard(_ context.Context, mac string) (string, netip.Addr, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	id := u.card[mac]
	return id, u.ip[id], nil
}

func (u *upnpInv) UPnPPolicy(_ context.Context, id string) (sa.UPnPDecision, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	d := u.dec[id]
	for m, x := range u.card {
		if x == id {
			d.MAC = m
		}
	}
	d.IP = u.ip[id]
	return d, nil
}

// set is the inventory's decision about the test's device.
func (u *upnpInv) set(d sa.UPnPDecision) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.dec["a-nas"] = d
}

// upnpReader is the scan worker as a test stands it in: what each address answers, and every job it was given.
type upnpReader struct {
	mu      sync.Mutex
	jobs    []sensorlink.UPnPJob
	answers map[string]sensorlink.UPnPAnswer
	ready   bool
	err     error  // what RunUPnP returns instead of the answers (the job was handed to the worker unless ErrUPnPUnavailable)
	during  func() // runs inside RunUPnP, outside the lock (a test cancelling the round's context while the job runs)
}

func (r *upnpReader) UPnPReady() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.ready }

func (r *upnpReader) RunUPnP(_ context.Context, job sensorlink.UPnPJob) ([]sensorlink.UPnPAnswer, error) {
	r.mu.Lock()
	during := r.during
	r.mu.Unlock()
	if during != nil {
		during()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.jobs = append(r.jobs, job)
	if r.err != nil {
		return nil, r.err
	}
	var out []sensorlink.UPnPAnswer
	for _, t := range job.Targets {
		a, ok := r.answers[t.IP]
		if !ok {
			a = sensorlink.UPnPAnswer{Outcome: sensorlink.UPnPTimeout}
		}
		a.Target = t.IP
		out = append(out, a)
	}
	return out, nil
}

func (r *upnpReader) sent() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.jobs) }

type upnpEnv struct {
	*env
	inv       *upnpInv
	rd        *upnpReader
	says      *saysSink
	now       time.Time
	nowMu     sync.Mutex
	discovery bool
	svc       *sa.Service
}

const (
	nasMAC = "02:00:5e:10:00:50"
	nasLoc = "http://192.168.10.50:49153/upnpdevicedesc.xml"
	key1   = "0123456789abcdef"
	key2   = "fedcba9876543210"
)

var nasIP = netip.MustParseAddr("192.168.10.50")

func newUPnPEnv(t *testing.T) *upnpEnv {
	t.Helper()
	e := &upnpEnv{env: bareEnv(t, fakeOpts{}), now: time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC), discovery: true}
	e.inv = &upnpInv{fakeInv: e.env.inv, card: map[string]string{nasMAC: "a-nas"}, ip: map[string]netip.Addr{"a-nas": nasIP},
		dec: map[string]sa.UPnPDecision{"a-nas": {Allowed: true}}}
	e.rd = &upnpReader{ready: true, answers: map[string]sensorlink.UPnPAnswer{nasIP.String(): {Outcome: sensorlink.UPnPOK,
		Desc: &sensorlink.UPnPDesc{Manufacturer: "Synology", ModelName: "DS918+", ModelNumber: "DS918+", Version: "7.1-42661", DeviceType: "urn:schemas-upnp-org:device:Basic:1"}}}}
	e.says = &saysSink{revision: "now"}
	svc, err := e.newService(sa.Config{DB: e.db, Inventory: e.inv, Observe: e.sink, Software: e.sink, NmapPath: e.nm.path, Says: e.says, Audit: audit.New(nil),
		UPnP: e.rd, LANDiscovery: func() bool { e.nowMu.Lock(); defer e.nowMu.Unlock(); return e.discovery },
		Clock: func() time.Time { e.nowMu.Lock(); defer e.nowMu.Unlock(); return e.now }})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	return e
}

func (e *upnpEnv) tick(d time.Duration) { e.nowMu.Lock(); e.now = e.now.Add(d); e.nowMu.Unlock() }

func (e *upnpEnv) announce(key string) {
	e.t.Helper()
	e.nowMu.Lock()
	at := e.now
	e.nowMu.Unlock()
	if err := e.svc.RecordLocations(e.ctx(), []observe.Location{{MAC: nasMAC, IP: nasIP, URL: nasLoc, Key: key, HeardAt: at}}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *upnpEnv) round() {
	e.t.Helper()
	if err := e.svc.UPnPRound(e.ctx()); err != nil {
		e.t.Fatal(err)
	}
}

// A device the inventory allows is asked once: one target, its own address, card, scheme, port and path; one probe row with no
// path; one says row of the scan role with the fields' text; the LOCATION is gone once asked.
func TestUPnPRoundAsksOnceAndKeepsTheFields(t *testing.T) {
	t.Parallel()
	e := newUPnPEnv(t)
	e.announce(key1)
	e.round()
	if e.rd.sent() != 1 {
		t.Fatalf("%d jobs", e.rd.sent())
	}
	tg := e.rd.jobs[0].Targets
	if len(tg) != 1 || tg[0] != (sensorlink.UPnPTarget{IP: "192.168.10.50", MAC: nasMAC, Scheme: "http", Port: 49153, Path: "/upnpdevicedesc.xml"}) {
		t.Fatalf("%+v", tg)
	}
	if n := e.count(`SELECT count(*) FROM sa_probe WHERE shape = 'upnp' AND targets = '192.168.10.50' AND result = 'ok' AND flags = 'GET http port 49153' AND flags NOT LIKE '%xml%'`); n != 1 {
		t.Fatalf("%d probe rows", n)
	}
	if n := e.count(`SELECT count(*) FROM sa_upnp WHERE pending_url IS NULL AND keys = '` + key1 + `' AND outcome = 'ok'`); n != 1 {
		t.Fatal("the LOCATION was kept after it was asked")
	}
	if len(e.says.says) != 1 || e.says.says[0].Kind != observe.SaysUPnPDesc || e.says.says[0].Role != observe.SaysFromScan || e.says.says[0].Device != "a-nas" ||
		e.says.says[0].Text != "manufacturer=Synology; modelName=DS918+; modelNumber=DS918+; version=7.1-42661; deviceType=Basic:1" {
		t.Fatalf("%+v", e.says.says)
	}
	e.round()
	if e.rd.sent() != 1 {
		t.Fatal("asked twice")
	}
	if st := e.svc.UPnPStats(); st.Asked != 1 || st.Answered != 1 || st.Pending != 1 || len(st.Failed) != 0 {
		t.Fatalf("%+v", st)
	}
}

// A fragile device, an excluded one, one set to never: the box never asks, and keeps no LOCATION of it. A device that turned fragile
// after its announcement is refused at the job, its LOCATION dropped.
func TestUPnPNeverFragileNorExcluded(t *testing.T) {
	t.Parallel()
	for _, reason := range []string{"fragile", "excluded", "never", "turned_off", "ignored", "box"} {
		e := newUPnPEnv(t)
		e.inv.set(sa.UPnPDecision{Reason: reason})
		e.announce(key1)
		e.round()
		if e.rd.sent() != 0 || e.count(`SELECT count(*) FROM sa_upnp WHERE pending_url IS NOT NULL`) != 0 {
			t.Errorf("%s: asked or kept", reason)
		}
	}
	e := newUPnPEnv(t)
	e.announce(key1)
	e.inv.set(sa.UPnPDecision{Reason: "fragile"})
	e.round()
	if e.rd.sent() != 0 || e.count(`SELECT count(*) FROM sa_upnp WHERE pending_url IS NOT NULL`) != 0 {
		t.Error("turned fragile after the announcement: asked, or its LOCATION kept")
	}
	if e.count(`SELECT count(*) FROM sa_probe`) != 0 {
		t.Error("a probe row without a request")
	}
	if st := e.svc.UPnPStats(); st.NotAsked["fragile"] != 1 || st.Asked != 0 {
		t.Errorf("%+v", st)
	}
}

// The announced address must be the one the inventory bound to the card; an unknown card is nobody.
func TestUPnPIPMustBeInventoryIP(t *testing.T) {
	t.Parallel()
	e := newUPnPEnv(t)
	e.inv.mu.Lock()
	e.inv.ip["a-nas"] = netip.MustParseAddr("192.168.10.51")
	e.inv.mu.Unlock()
	e.announce(key1)
	if err := e.svc.RecordLocations(e.ctx(), []observe.Location{{MAC: "02:00:5e:10:00:99", IP: nasIP, URL: nasLoc, Key: key1}}); err != nil {
		t.Fatal(err)
	}
	e.round()
	if e.rd.sent() != 0 || e.count(`SELECT count(*) FROM sa_upnp`) != 0 {
		t.Fatal("asked an address that is not the card's")
	}
	if st := e.svc.UPnPStats(); st.NotAsked["ip_mismatch"] != 1 || st.NotAsked["unknown_card"] != 1 {
		t.Fatalf("%+v", st)
	}
}

// The same announcement is not asked again for a week; then it is (a firmware update rarely changes the announcement). A changed one
// is asked, but not within a day of the last request.
func TestUPnPNoChangeNoFetchAndTheDailyFloor(t *testing.T) {
	t.Parallel()
	e := newUPnPEnv(t)
	e.announce(key1)
	e.round()
	e.tick(time.Hour)
	e.announce(key1)
	e.announce(key2) // changed: due, but within the day's floor
	e.round()
	if e.rd.sent() != 1 {
		t.Fatalf("%d jobs within a day", e.rd.sent())
	}
	e.tick(24 * time.Hour)
	e.round()
	if e.rd.sent() != 2 {
		t.Fatalf("%d jobs after a day", e.rd.sent())
	}
	e.tick(time.Hour)
	e.announce(key2)
	e.announce(key1)
	e.round()
	if e.rd.sent() != 2 {
		t.Fatal("an announcement already read was asked again within the day")
	}
	// the firmware is read once a day (decision of 19/12): the same announcement a day later is read again, never sooner
	e.tick(24 * time.Hour)
	e.announce(key1)
	e.round()
	if e.rd.sent() != 3 {
		t.Fatal("not asked again after a day")
	}
}

// A failed request waits a day; the third in a row, a week.
func TestUPnPFailurePause(t *testing.T) {
	t.Parallel()
	e := newUPnPEnv(t)
	e.rd.answers = map[string]sensorlink.UPnPAnswer{}
	for i := 1; i <= 3; i++ {
		e.announce(key1)
		e.round()
		if e.rd.sent() != i {
			t.Fatalf("attempt %d: %d jobs", i, e.rd.sent())
		}
		e.tick(24*time.Hour + time.Minute)
	}
	for range 6 {
		e.announce(key1)
		e.round()
		e.tick(24 * time.Hour)
	}
	if e.rd.sent() != 3 {
		t.Fatalf("%d jobs during the week's pause", e.rd.sent())
	}
	e.tick(24 * time.Hour)
	e.announce(key1)
	e.round()
	if e.rd.sent() != 4 {
		t.Fatalf("%d jobs after the pause", e.rd.sent())
	}
	if st := e.svc.UPnPStats(); st.Asked != 4 || st.Failed[sensorlink.UPnPTimeout] != 4 {
		t.Fatalf("%+v", st)
	}
}

// The network listener off, suggestions off, the module off, a worker that cannot take the job: nothing is sent. A device of unknown
// kind waits (its LOCATION is kept) and is asked once settled.
func TestUPnPSwitchesOff(t *testing.T) {
	t.Parallel()
	e := newUPnPEnv(t)
	e.nowMu.Lock()
	e.discovery = false
	e.nowMu.Unlock()
	e.announce(key1)
	e.round()
	if e.rd.sent() != 0 {
		t.Fatal("asked with the network listener off")
	}
	e.nowMu.Lock()
	e.discovery = true
	e.nowMu.Unlock()
	e.inv.set(sa.UPnPDecision{Reason: sa.UPnPWaitSuggestions})
	e.announce(key1)
	e.round()
	if e.rd.sent() != 0 || e.count(`SELECT count(*) FROM sa_upnp WHERE pending_url IS NOT NULL`) != 1 {
		t.Fatal("suggestions off: asked, or the LOCATION dropped")
	}
	e.inv.set(sa.UPnPDecision{Reason: sa.UPnPWaitSettling})
	e.round()
	if e.rd.sent() != 0 {
		t.Fatal("asked an unsettled device")
	}
	e.rd.mu.Lock()
	e.rd.ready = false
	e.rd.mu.Unlock()
	e.inv.set(sa.UPnPDecision{Allowed: true})
	e.round()
	if e.rd.sent() != 0 {
		t.Fatal("sent to a worker that is not ready")
	}
	e.rd.mu.Lock()
	e.rd.ready = true
	e.rd.mu.Unlock()
	e.svc.Stop()
	e.round()
	if e.rd.sent() != 0 {
		t.Fatal("asked with the module off")
	}
	e.svc.Resume()
	e.round()
	if e.rd.sent() != 1 {
		t.Fatalf("%d jobs once everything is on", e.rd.sent())
	}
}

// At most 60 requests an hour for the whole box, counted from the probe log.
func TestUPnPHourlyRate(t *testing.T) {
	t.Parallel()
	e := newUPnPEnv(t)
	if err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		for range 60 {
			if _, err := tx.ExecContext(e.ctx(), `INSERT INTO sa_probe (time, shape, rate, hosts, flags, targets, result) VALUES ('2026-12-18T13:30:00.000Z', 'upnp', 1, 1, 'GET http port 80', '192.168.10.9', 'ok')`); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.announce(key1)
	e.round()
	if e.rd.sent() != 0 {
		t.Fatal("over the hour's rate")
	}
	e.tick(31 * time.Minute)
	e.round()
	if e.rd.sent() != 1 {
		t.Fatal("not asked once the hour moved on")
	}
}

// A LOCATION not asked within a week goes.
func TestUPnPPendingURLExpires(t *testing.T) {
	t.Parallel()
	e := newUPnPEnv(t)
	e.inv.set(sa.UPnPDecision{Reason: sa.UPnPWaitSettling})
	e.announce(key1)
	e.tick(7*24*time.Hour + time.Minute)
	e.round()
	if e.count(`SELECT count(*) FROM sa_upnp WHERE pending_url IS NOT NULL`) != 0 {
		t.Fatal("a LOCATION outlived its week")
	}
}

// The says text: only the checked fields, in a fixed order, under the cap.
func TestUPnPText(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		d    sensorlink.UPnPDesc
		want string
	}{
		{sensorlink.UPnPDesc{Manufacturer: "Sonos, Inc.", ModelName: "Sonos Port", ModelNumber: "S23", Version: "15.9", DeviceType: "urn:schemas-upnp-org:device:ZonePlayer:1"},
			"manufacturer=Sonos, Inc.; modelName=Sonos Port; modelNumber=S23; version=15.9; deviceType=ZonePlayer:1"},
		{sensorlink.UPnPDesc{Manufacturer: "A;B", ModelName: "M", Version: "see label", DeviceType: "urn:vendor:device:X:1"}, "modelName=M"},
		{sensorlink.UPnPDesc{}, ""},
		{sensorlink.UPnPDesc{Manufacturer: string(make([]byte, 70))}, ""},
	} {
		if got := sa.UPnPTextOf(c.d); got != c.want {
			t.Errorf("%+v: %q, want %q", c.d, got, c.want)
		}
	}
	long := sensorlink.UPnPDesc{Manufacturer: string(repeat('m', 60)), ModelName: string(repeat('n', 60)), ModelNumber: string(repeat('1', 30)), Version: "1.2.3.4.5.6.7.8.9.10", DeviceType: "urn:schemas-upnp-org:device:InternetGatewayDevice:2"}
	if got := sa.UPnPTextOf(long); got == "" || len(got) >= observe.MaxSaysText-1 {
		t.Errorf("%d bytes: %q", len(got), got)
	}
}

func repeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// A GET that was sent uses up the device's day whatever became of its result: a result core refused, a worker lost in the middle of
// the job, a job stopped. The next rounds do not ask those devices again within the day; the counters and the audit row show it.
func TestUPnPASentJobUsesUpTheDayWhateverItsResult(t *testing.T) {
	t.Parallel()
	for name, err := range map[string]error{"result refused": sa.ErrResultRejected, "worker lost": sa.ErrWorkerLost, "stopped": sa.ErrStopped} {
		e := newUPnPEnv(t)
		e.rd.err = err
		e.announce(key1)
		e.round()
		for range 4 {
			e.tick(time.Minute)
			e.announce(key1)
			e.round()
		}
		if e.rd.sent() != 1 {
			t.Errorf("%s: %d jobs, want 1", name, e.rd.sent())
		}
		if st := e.svc.UPnPStats(); st.Asked != 1 || st.Failed[sensorlink.UPnPError] != 1 {
			t.Errorf("%s: %+v", name, st)
		}
		if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.upnp_read'`); n != 1 {
			t.Errorf("%s: %d audit rows", name, n)
		}
		if n := e.count(`SELECT count(*) FROM sa_upnp WHERE failures = 1 AND next_at IS NOT NULL AND last_get_at IS NOT NULL AND outcome = 'error'`); n != 1 {
			t.Errorf("%s: no back-off recorded", name)
		}
		e.tick(24 * time.Hour)
		e.rd.err = nil
		e.announce(key1)
		e.round()
		if e.rd.sent() != 2 {
			t.Errorf("%s: not asked again after the day: %d jobs", name, e.rd.sent())
		}
	}
}

// A job never handed to a worker (none could take it) sent nothing: the request stays pending, nothing is counted, and its probe rows
// do not count against the hour's cap.
func TestUPnPAJobNeverHandedOverKeepsTheRequest(t *testing.T) {
	t.Parallel()
	e := newUPnPEnv(t)
	e.rd.err = sa.ErrUPnPUnavailable
	e.announce(key1)
	e.round()
	if st := e.svc.UPnPStats(); st.Asked != 0 || len(st.Failed) != 0 {
		t.Fatalf("%+v", st)
	}
	if n := e.count(`SELECT count(*) FROM sa_upnp WHERE pending_url IS NOT NULL AND last_get_at IS NULL AND failures = 0`); n != 1 {
		t.Fatal("the request was not kept as it was")
	}
	if err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		for range 59 { // with the one "not sent" row: 60 rows in the hour, 59 of them requests
			if _, err := tx.ExecContext(e.ctx(), `INSERT INTO sa_probe (time, shape, rate, hosts, flags, targets, result) VALUES ('2026-12-18T13:50:00.000Z', 'upnp', 1, 1, 'GET http port 80', '192.168.10.9', 'ok')`); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.rd.err = nil
	e.tick(time.Minute)
	e.round()
	if e.rd.sent() != 2 || e.svc.UPnPStats().Asked != 1 {
		t.Fatalf("%d jobs: the request was lost, or a job never sent counted against the hour", e.rd.sent())
	}
}

// The round's context ends while the job runs (the module turned off, core stopping): what the job used up is still written, with a
// context of its own: one audit row, the counters, the back-off. A job no worker took, ending the same way, puts the state back.
func TestUPnPACancelledRoundStillRecordsTheJob(t *testing.T) {
	t.Parallel()
	for _, notSent := range []bool{false, true} {
		e := newUPnPEnv(t)
		ctx, cancel := context.WithCancel(e.ctx())
		e.rd.during = cancel
		e.rd.err = sa.ErrStopped
		if notSent {
			e.rd.err = sa.ErrUPnPUnavailable
		}
		e.announce(key1)
		_ = e.svc.UPnPRound(ctx)
		audits := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.upnp_read'`)
		asked := e.count(`SELECT count(*) FROM sa_upnp WHERE last_get_at IS NOT NULL OR failures > 0 OR pending_url IS NULL`)
		st := e.svc.UPnPStats()
		switch {
		case !notSent && (audits != 1 || asked != 1 || st.Asked != 1 || st.Failed[sensorlink.UPnPError] != 1 || e.count(`SELECT count(*) FROM sa_upnp WHERE next_at IS NOT NULL AND failures = 1`) != 1):
			t.Errorf("sent: %d audit rows, %d asked, %+v", audits, asked, st)
		case notSent && (audits != 0 || asked != 0 || st.Asked != 0):
			t.Errorf("not sent: %d audit rows, %d devices left as asked, %+v", audits, asked, st)
		}
	}
}

// Two devices at one address (a DHCP lease that moved): one job never holds the address twice; the oldest request goes, the other
// stays pending for a later round.
func TestUPnPDuplicateAddressInOneRound(t *testing.T) {
	t.Parallel()
	e := newUPnPEnv(t)
	const otherMAC = "02:00:5e:10:00:51"
	e.inv.mu.Lock()
	e.inv.card[otherMAC] = "a-old"
	e.inv.ip["a-old"] = nasIP
	e.inv.dec["a-old"] = sa.UPnPDecision{Allowed: true}
	e.inv.mu.Unlock()
	e.announce(key1)
	e.tick(time.Second)
	if err := e.svc.RecordLocations(e.ctx(), []observe.Location{{MAC: otherMAC, IP: nasIP, URL: nasLoc, Key: key2, HeardAt: e.now}}); err != nil {
		t.Fatal(err)
	}
	e.round()
	if e.rd.sent() != 1 || len(e.rd.jobs[0].Targets) != 1 || e.rd.jobs[0].Targets[0].MAC != nasMAC {
		t.Fatalf("%+v", e.rd.jobs)
	}
	if n := e.count(`SELECT count(*) FROM sa_upnp WHERE asset_id = 'a-old' AND pending_url IS NOT NULL AND last_get_at IS NULL`); n != 1 {
		t.Fatal("the second device's request did not wait")
	}
}

// A device a person added by hand at the announcing address, with no card yet: its LOCATION is kept for it, the GET goes to the
// announcement's card only (the worker checks the ARP table), and once it answered that card is the device's; refused, the description
// is not kept.
func TestUPnPHandAddedDeviceLearnsItsCard(t *testing.T) {
	t.Parallel()
	for _, refuse := range []bool{false, true} {
		e := newUPnPEnv(t)
		e.inv.mu.Lock()
		delete(e.inv.card, nasMAC)
		e.inv.hand = map[netip.Addr]string{nasIP: "a-nas"}
		e.inv.refuse = refuse
		e.inv.mu.Unlock()
		e.announce(key1)
		e.round()
		if e.rd.sent() != 1 || e.rd.jobs[0].Targets[0].MAC != nasMAC {
			t.Fatalf("refuse %v: %d jobs %+v", refuse, e.rd.sent(), e.rd.jobs)
		}
		e.inv.mu.Lock()
		learned := e.inv.learned["a-nas"]
		e.inv.mu.Unlock()
		if refuse {
			if learned != "" || len(e.says.says) != 0 {
				t.Fatalf("a refused card kept the description: %+v", e.says.says)
			}
			continue
		}
		if learned != nasMAC || len(e.says.says) != 1 || e.says.says[0].Device != "a-nas" {
			t.Fatalf("learned %q, says %+v", learned, e.says.says)
		}
	}
}
