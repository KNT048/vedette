package findings

import (
	"errors"
	"testing"
)

// A skipped version prompt counts nowhere until an exploited CVE that was not on the line at the skip reaches it.
func TestSkipVersion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	waitingNAS(e)
	state := func() (skipped bool, badge int) {
		t.Helper()
		l, err := e.svc.Possible(t.Context(), PossibleFilter{}, Page{Limit: PageMax})
		if err != nil || len(l.Counts.VersionWaiting) != 1 {
			t.Fatalf("%+v %v", l.Counts.VersionWaiting, err)
		}
		dc, err := e.svc.deviceCounts(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return l.Counts.VersionWaiting[0].Skipped, dc["a-1"].VersionWaiting
	}
	if err := e.svc.SkipVersion(t.Context(), "ana@example.com", []versionLine{{"a-1", "s-2"}}, true); !errors.Is(err, ErrNoVersionPrompt) {
		t.Fatalf("skipping a line with a version: %v", err)
	}
	if err := e.svc.SkipVersion(t.Context(), "ana@example.com", []versionLine{{"a-1", "s-1"}}, true); err != nil {
		t.Fatal(err)
	}
	if in, err := e.svc.inputItems(t.Context(), "", false); err != nil || len(in) != 0 {
		t.Fatalf("after the skip Home still asks: %+v %v", in, err)
	}
	if skipped, badge := state(); !skipped || badge != 0 {
		t.Fatalf("after the skip: skipped %v, badge %d", skipped, badge)
	}
	// as if one of the line's exploited CVEs had not been there at the skip
	e.exec(`UPDATE fnd_version_skip SET exploited = '["CVE-2022-27593"]'`)
	if skipped, badge := state(); skipped || badge != 1 {
		t.Fatalf("after a new exploited CVE: skipped %v, badge %d", skipped, badge)
	}
	if err := e.svc.SkipVersion(t.Context(), "ana@example.com", []versionLine{{"a-1", "s-1"}}, false); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_version_skip`); n != 0 {
		t.Fatalf("%d skips left", n)
	}
}

// Home asks nothing about a device whose "can't check" marker is hidden, its version question included.
func TestMutedDeviceAsksNothingOnHome(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.approvedDevice("a-1", Asset{Name: "nas01", Software: []Software{
		{ID: "s-1", Display: "Photo Station", Vendor: "QNAP", Product: "Photo Station", KevKeys: []string{"qnap|photo station"}},
	}})
	e.feeds.vulns = []Vuln{everyQNAP()}
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if in, err := e.svc.inputItems(t.Context(), "", false); err != nil || len(in) == 0 {
		t.Fatalf("before hiding: %+v %v, want the version question", in, err)
	}
	if err := e.svc.MuteCheck(t.Context(), "ana@example.com", "a-1", true); err != nil {
		t.Fatal(err)
	}
	if in, err := e.svc.inputItems(t.Context(), "", false); err != nil || len(in) != 0 {
		t.Fatalf("after hiding Home still asks: %+v %v", in, err)
	}
}
