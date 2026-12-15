package scan

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeIdentify is sensor-active's identification in tests: what it answers per device, and an action it takes (the finding the
// findings module would match from the software it recorded).
type fakeIdentify struct {
	mu     sync.Mutex
	answer map[string]Identification
	errs   map[string]error
	then   func(assetID string)
	asked  []string
}

func (f *fakeIdentify) Identify(_ context.Context, assetID string) (Identification, error) {
	f.mu.Lock()
	f.asked = append(f.asked, assetID)
	a, err, then := f.answer[assetID], f.errs[assetID], f.then
	f.mu.Unlock()
	if then != nil {
		then(assetID)
	}
	return a, err
}

func (f *fakeIdentify) askedIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.asked)
}

// Review M2: sensor-active stopping an identification by itself (the device or the settings changed) skips that device with its
// reason and the run goes on; a device whose identifier answered busy says so, and the devices after it are still asked
// (TestIdentificationNeverLatchesBusy).
func TestScanNowInterruptedIdentification(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.giveCheck("a-srv")
	id := &fakeIdentify{errs: map[string]error{"a-web01": ErrIdentifyInterrupted}, answer: map[string]Identification{"a-srv": {Why: "busy"}}}
	r.svc.cfg.Identify = id
	v := r.start("a-web01", "a-srv", "a-nas02")
	r.wait()
	v = r.run(v.ID)
	if v.Status != "done" {
		t.Fatalf("status %s, want the run to go on after the interrupted device", v.Status)
	}
	if row := rowOf(v, "a-web01", ""); row == nil || row.Result != "skipped" || row.Note != noteIdentInterrupted {
		t.Errorf("a-web01 result = %+v, want skipped with the interruption note", row)
	}
	if got := identOf(v, "a-web01"); got == nil || got.Reason == nil || *got.Reason != "not_scanned" || got.Note != noteIdentInterrupted {
		t.Errorf("a-web01 identification = %+v", got)
	}
	if got := identOf(v, "a-srv"); got == nil || got.Reason == nil || *got.Reason != "busy" {
		t.Errorf("a-srv identification = %+v, want busy", got)
	}
}

// One device's identification that answered busy (an identifier that does not wait yet) never makes the rest of the run skip
// theirs: each device is asked and says its own outcome.
func TestIdentificationNeverLatchesBusy(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.giveCheck("a-srv")
	id := &fakeIdentify{answer: map[string]Identification{"a-web01": {Why: "busy"}, "a-srv": {Why: "no_version"}, "a-nas02": {Why: "gentle_only"}}}
	r.svc.cfg.Identify = id
	v := r.start("a-web01", "a-srv", "a-nas02")
	r.wait()
	v = r.run(v.ID)
	if asked := id.askedIDs(); !slices.Equal(asked, []string{"a-web01", "a-srv", "a-nas02"}) {
		t.Fatalf("asked %v, want every device", asked)
	}
	for dev, want := range map[string]string{"a-web01": "busy", "a-srv": "no_version", "a-nas02": "gentle_only"} {
		if got := identOf(v, dev); got == nil || got.Reason == nil || *got.Reason != want {
			t.Errorf("%s identification = %+v, want %s", dev, got, want)
		}
	}
}

func identOf(v RunView, id string) *IdentRow {
	for i := range v.Identification {
		if v.Identification[i].TargetID == id {
			return &v.Identification[i]
		}
	}
	return nil
}

// Scan now identifies each device before it checks it. The device's findings are read again after its identification: the finding
// its identified software matched is checked too; each device says what was identified, or exactly why nothing was.
func TestScanNowIdentifiesBeforeItChecks(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.giveCheck("a-srv") // a device with nothing to check is not part of the run

	id := &fakeIdentify{answer: map[string]Identification{
		"a-srv":   {Found: []string{"Operating system: Microsoft Windows Server 2016", "Software: Microsoft Windows Server 2016"}},
		"a-web01": {Why: "no_version"},
		"a-nas02": {Why: "gentle_only"},
	}}
	id.then = func(assetID string) {
		if assetID == "a-srv" { // what the findings module does when the inventory announces the new software
			r.findings.mu.Lock()
			r.findings.list = append(r.findings.list, FindingRef{ID: "f-9", AssetID: "a-srv", CVE: "CVE-2024-3400", Status: "suspected"})
			r.findings.mu.Unlock()
		}
	}
	r.svc.cfg.Identify = id
	v := r.start("a-srv", "a-web01", "a-nas02")
	r.wait()
	v = r.run(v.ID)
	if !slices.ContainsFunc(v.Results, func(row RunRow) bool {
		return row.TargetID == "a-srv" && row.FindingID != nil && *row.FindingID == "f-9"
	}) {
		t.Fatalf("a-srv was not checked for what its identification matched: %+v", v.Results)
	}
	srv := identOf(v, "a-srv")
	if srv == nil || srv.Reason != nil || len(srv.Found) != 2 || srv.Note != identNote[""] {
		t.Errorf("a-srv identification = %+v", srv)
	}
	for dev, want := range map[string]string{"a-web01": "no_version", "a-nas02": "gentle_only"} {
		got := identOf(v, dev)
		if got == nil || got.Reason == nil || *got.Reason != want || got.Note != identNote[want] {
			t.Errorf("%s identification = %+v, want %s", dev, got, want)
		}
	}
	if len(v.Identification) != 3 {
		t.Errorf("%d identification rows, want one per device", len(v.Identification))
	}
}

// Without an Identifier (sensor-active off or not wired) a Scan now run still checks what is known, and each device says why it
// was not identified. A device the run skips says the run's own reason.
func TestScanNowWithoutIdentifierSaysWhy(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	v := r.start("a-web01")
	r.wait()
	v = r.run(v.ID)
	if got := identOf(v, "a-web01"); got == nil || got.Reason == nil || *got.Reason != "unavailable" {
		t.Errorf("a-web01 = %+v, want unavailable", got)
	}
	d := Device{ID: "a-x", Label: "X", IP: "192.168.10.9"}
	for why, want := range map[string]string{"unapproved": "not_approved", "excluded": "out_of_scope", reasonNoScope: "scope_not_confirmed", reasonBox: "box", reasonNever: "regular_scan_never", ReasonGone: "not_scanned"} {
		if got := skippedRow(d, why); got.Reason == nil || *got.Reason != want || got.Note != skipNote[why] {
			t.Errorf("skipped %s = %+v, want %s with the skip note", why, got, want)
		}
	}
}

// A note is stored with the run, so it says only what this one scan saw: never that the device has nothing to compare (its software
// may come from a person, an agent or SNMP), and never a to-do that may already be done. Every probe outcome of the contract has a
// note of its own, extra_only included (its device answered, only not to the main scan).
func TestIdentNotesSayOnlyWhatTheScanSaw(t *testing.T) {
	outcomes := []string{"host_down", "extra_only", "no_open_ports", "filtered", "no_version", "os_unconfirmed", "os_no_patch_level",
		"os_low_confidence", "gentle_only", "timed_out"}
	for _, code := range outcomes {
		note, ok := identNote[code]
		if !ok || identReason(code) != code {
			t.Errorf("%s has no note of its own (%q)", code, identReason(code))
			continue
		}
		low := strings.ToLower(note)
		for _, bad := range []string{"nothing is compared", "nothing to compare", "no service could be identified"} {
			if strings.Contains(low, bad) {
				t.Errorf("%s: %q claims %q of the whole device", code, note, bad)
			}
		}
		for _, s := range strings.Split(note, ". ") {
			if strings.HasPrefix(s, "Add ") || strings.HasPrefix(s, "Install ") {
				t.Errorf("%s: %q tells the person to do something that may be done already", code, note)
			}
		}
	}
}
