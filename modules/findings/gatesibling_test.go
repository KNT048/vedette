package findings

import (
	"testing"
	"time"

	"github.com/knt048/vedette/core/winrel"
)

// gateOfMatch is the closing gate's answer for the one "not affected" the matcher returns for entry v on the first line of device a,
// with the shadow on; ok is false when the matcher returned no such pair.
func gateOfMatch(t *testing.T, a Asset, v Vuln, now time.Time) (would string, cause GateCause, producer string, ok bool) {
	t.Helper()
	dm := newDevMatch(a, []Vuln{v}, now)
	dm.shadowGate()
	res := dm.result(nil, map[string]bool{v.CVE: true})
	for _, m := range res.NotAffected {
		if m.CVE != v.CVE || m.gate == nil {
			continue
		}
		s := a.Software[0]
		in := swInfoOn(s, a)
		in.shadow = true
		would, cause, producer = gateWould(a, s, in, v, []*gateShadow{m.gate})
		return would, cause, producer, true
	}
	return "", "", "", false
}

// A Windows release NVD does not list is read with a sibling release's rows (one code base, one monthly update). NVD states the fix
// of the sibling's build only: the gate proves the device's release fixed only where Microsoft's release information names one update
// (the same KB at the same revision) for both builds, at or past that fix, and the device runs it or later. Otherwise the pair stays
// undecided with line_not_stated: the rows name another release.
func TestGateSibling_ProvedOnlyByAnUpdateMicrosoftNamesForBothBuilds(t *testing.T) {
	t.Cleanup(func() { winrel.LearnUpdates(nil) })
	day := winDay("2025-10-14")
	shared := []winrel.Update{
		{Build: 26100, Rev: 4270, KB: "KB5060842", Day: winDay("2025-06-10")},
		{Build: 26100, Rev: 6899, KB: "KB5066835", Day: day}, {Build: 26200, Rev: 6899, KB: "KB5066835", Day: day},
	}
	otherKB := []winrel.Update{
		{Build: 26100, Rev: 6899, KB: "KB5066835", Day: day}, {Build: 26200, Rev: 6899, KB: "KB5066999", Day: day},
	}
	later := []winrel.Update{
		{Build: 26100, Rev: 7019, KB: "KB5067036", Day: winDay("2025-10-28")}, {Build: 26200, Rev: 7019, KB: "KB5067036", Day: winDay("2025-10-28")},
	}
	for _, c := range []struct {
		name    string
		updates []winrel.Update
		ubr     string
		would   string
		cause   GateCause
	}{
		{"no release information", nil, "6899", "undecided", CauseLineNotStated},
		{"one update for both builds past the fix", shared, "6899", "not_affected", ""},
		{"a later build of the device's release", shared, "7462", "not_affected", ""},
		{"two KBs at one revision", otherKB, "6899", "undecided", CauseLineNotStated},
		{"the shared update is later than the device's build", later, "6899", "undecided", CauseLineNotStated},
	} {
		winrel.LearnUpdates(c.updates)
		would, cause, producer, ok := gateOfMatch(t, winPC(26200, false, c.ubr, "x64"), cve33073, winNow)
		if !ok {
			t.Fatalf("%s: the matcher no longer rules 25H2 out with 24H2's rows", c.name)
		}
		if would != c.would || cause != c.cause || producer != prodWindowsSibling {
			t.Errorf("%s: gate %s (%s) by %s, want %s (%s)", c.name, would, cause, producer, c.would, c.cause)
		}
	}
}

// A sibling's rows pinned to targets: the proof is about the row's target, which the device's own row states; a device of another
// target is not read with that row, and a pinned row the device's target cannot be checked against proves nothing.
func TestGateSibling_PinnedRowSpeaksForItsTarget(t *testing.T) {
	t.Cleanup(func() { winrel.LearnUpdates(nil) })
	day := winDay("2025-05-13")
	winrel.LearnUpdates([]winrel.Update{
		{Build: 22621, Rev: 5335, KB: "KB5058405", Day: day}, {Build: 22631, Rev: 5335, KB: "KB5058405", Day: day},
	})
	// CVE-2025-29824 lists 22H2 per target (x64, arm64) ending at 10.0.22621.5189 and 23H2 rows too; a 23H2 device uses its own rows, so
	// read a 22H2-only entry from a 23H2 device: the rows of 22H2 are its sibling's
	v := nvdWindows("CVE-2099-0301", "2025-04-08",
		nvdRow{"windows_11_22h2", "*", "arm64", "10.0.22621.5189"}, nvdRow{"windows_11_22h2", "*", "x64", "10.0.22621.5189"})
	for _, c := range []struct {
		target, would string
		cause         GateCause
	}{
		{"x64", "not_affected", ""},
		{"arm64", "not_affected", ""},
	} {
		would, cause, _, ok := gateOfMatch(t, winPC(22631, false, "5335", c.target), v, winNow)
		if !ok {
			t.Fatalf("%s: not ruled out by the matcher", c.target)
		}
		if would != c.would || cause != c.cause {
			t.Errorf("%s: gate %s (%s), want %s (%s)", c.target, would, cause, c.would, c.cause)
		}
	}
	// the device's target is not stated: the matcher reads it outside every row, the gate cannot place it on one row's target
	would, cause, _, ok := gateOfMatch(t, winPC(22631, false, "5335", "*"), v, winNow)
	if !ok {
		t.Fatal("no target: not ruled out by the matcher")
	}
	if would != "undecided" || cause != CausePlatformUnknown {
		t.Errorf("no target: gate %s (%s), want undecided (platform_unknown)", would, cause)
	}
}
