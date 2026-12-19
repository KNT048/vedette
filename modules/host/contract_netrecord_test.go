package host_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/host/api"
)

// The record of the last confirmed network file, the drift report and net.restore (host CONTRACT INV-8, NET-17). The box is the fake
// of contract_netapply_test.go with the installer's hand-over marker: a box that was not handed over has no record and no drift.

type recordFile struct {
	V       int    `json:"v"`
	SHA     string `json:"sha"`
	Text    string `json:"text"`
	MAC     string `json:"mgmt_mac"`
	At      string `json:"at"`
	Via     string `json:"via"`
	Next    string `json:"next"`
	NextVia string `json:"next_via"`
}

func (n *netEnv) recordPath() string { return filepath.Join(n.m.State, "net", "confirmed.json") }

func (n *netEnv) record(t *testing.T) recordFile {
	t.Helper()
	b, err := os.ReadFile(n.recordPath())
	if err != nil {
		t.Fatalf("the record: %v", err)
	}
	var r recordFile
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatalf("the record: %v (%s)", err, b)
	}
	return r
}

func (n *netEnv) putRecord(t *testing.T, r recordFile) {
	t.Helper()
	b, _ := json.Marshal(r)
	if err := os.WriteFile(n.recordPath(), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (n *netEnv) hasRecord() bool {
	_, err := os.Lstat(n.recordPath())
	return err == nil
}

// handed is the box after the installer's hand-over: the marker exists.
func (n *netEnv) handed() { n.m.WriteRoot(handoverMarker, "") }

// startHanded is a handed-over box whose management (10.0.0.5/24) was confirmed through the window: the record exists.
func startHanded(t *testing.T) *netEnv {
	t.Helper()
	n := startNet(t)
	n.handed()
	n.establish(t)
	return n
}

func (n *netEnv) etc() string { s, _ := n.file(etcNetplan); return s }

func (n *netEnv) drift(t *testing.T) *api.NetDrift {
	t.Helper()
	return n.state(t).NetDrift
}

func (n *netEnv) restoreArgs(t *testing.T) api.NetRestoreArgs {
	t.Helper()
	d := n.drift(t)
	if d == nil {
		t.Fatal("no drift to restore")
	}
	return api.NetRestoreArgs{ExpectedSHA: d.ExpectedSHA, FoundSHA: d.FoundSHA}
}

func (n *netEnv) execCount() int {
	c := 0
	for _, b := range []string{"netplan", "networkctl", "ip", "systemctl", "udevadm", "nmcli"} {
		c += len(n.m.Calls(b))
	}
	return c
}

// removeEtc deletes the file while the box keeps running what it said (the addresses stay on the card).
func (n *netEnv) removeEtc(t *testing.T) {
	t.Helper()
	text := n.etc()
	n.box.held.Store(&text)
	if err := os.Remove(filepath.Join(n.m.Root, etcNetplan)); err != nil {
		t.Fatal(err)
	}
}

// --- the record ------------------------------------------------------------------------------------

func TestContract_NetRecord_AConfirmedWriteIsRecordedWithItsShaAndText(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	r := n.record(t)
	if r.V != 1 || r.SHA != shaOf(n.etc()) || r.Text != n.etc() || r.Via != "confirm" || r.Next != "" || r.NextVia != "" {
		t.Fatalf("record %+v", r)
	}
	if r.MAC != "02:00:00:00:00:01" {
		t.Fatalf("mgmt_mac %q", r.MAC)
	}
	if st, err := os.Stat(n.recordPath()); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("record mode %v %v", st, err)
	}
	if d := n.drift(t); d != nil {
		t.Fatalf("drift on a box that is as confirmed: %+v", d)
	}
}

func TestContract_NetRecord_ABoxThatWasNotHandedOverHasNoRecordAndNoDrift(t *testing.T) {
	t.Parallel()
	n := startNet(t)
	// No installer marker, only the host's own file of an earlier release (written where the netplan folders were empty): the host
	// still changes it, but keeps no record.
	n.m.RemoveRoot(handoverMarker)
	handOver(n.sysEnv)
	n.establish(t)
	if n.hasRecord() {
		t.Fatal("a record on a box that was not handed over")
	}
	n.removeEtc(t)
	if d := n.drift(t); d != nil {
		t.Fatalf("drift without the marker: %+v", d)
	}
}

func TestContract_NetRecord_ARevertAndATimeoutLeaveTheRecord(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	before, _ := os.ReadFile(n.recordPath())
	run := n.apply(t, staticArgs("10.0.0.9/24", "10.0.0.1"))
	n.ok(t, "net.revert", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, n.h, run.RunID, api.StatusReverted)
	run = n.apply(t, staticArgs("10.0.0.9/24", "10.0.0.1"))
	n.activeTimer(t).fire()
	waitStatus(t, n.h, run.RunID, api.StatusReverted)
	after, _ := os.ReadFile(n.recordPath())
	if string(before) != string(after) {
		t.Fatalf("the record changed:\n%s\n%s", before, after)
	}
}

func TestContract_NetRecord_ADNSChangeIsRecordedOnlyAfterTheEffectCheckPassed(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	old := n.record(t)
	dns := func(a *api.NetApplyArgs) { a.Mgmt.DNS = []string{"9.9.9.9"} }
	// a check that fails puts the old file back and forgets the write
	n.probe.set(func(p *fakeProber) { p.gwErr = errors.New("silent") })
	n.applyFinal(t, staticArgs("10.0.0.5/24", "10.0.0.1", dns), api.StatusReverted, api.CodeConnectivityCheckFail)
	if r := n.record(t); r.SHA != old.SHA || r.Next != "" || n.etc() != old.Text {
		t.Fatalf("after a failed DNS change: record %+v", r)
	}
	n.probe.set(func(p *fakeProber) { p.gwErr = nil })
	n.applyFinal(t, staticArgs("10.0.0.5/24", "10.0.0.1", dns), api.StatusSucceeded, "")
	r := n.record(t)
	if r.SHA != shaOf(n.etc()) || r.SHA == old.SHA || r.Via != "apply" || r.Next != "" || r.Text != n.etc() {
		t.Fatalf("after a DNS change: record %+v", r)
	}
	if d := n.drift(t); d != nil {
		t.Fatalf("drift after a recorded write: %+v", d)
	}
}

func TestContract_NetRecord_ACrashBetweenTheStepsOfAWriteIsNeverDrift(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	old := n.record(t)
	newText := strings.ReplaceAll(old.Text, "10.0.0.5/24", "10.0.0.7/24")
	// after step 1: next is saved, the file is the old one
	n.putRecord(t, recordFile{V: 1, SHA: old.SHA, Text: old.Text, MAC: old.MAC, At: old.At, Via: old.Via, Next: shaOf(newText), NextVia: "confirm"})
	if d := n.drift(t); d != nil {
		t.Fatalf("drift after step 1: %+v", d)
	}
	// after step 2: the file is the new one
	n.m.WriteRoot(etcNetplan, newText)
	if d := n.drift(t); d != nil {
		t.Fatalf("drift after step 2: %+v", d)
	}
	if r := n.record(t); r.SHA != old.SHA {
		t.Fatalf("a read promoted the record: %+v", r)
	}
	// the file is neither: that is an edit
	n.m.WriteRoot(etcNetplan, newText+"# by hand\n")
	if d := n.drift(t); d == nil || d.State != api.NetDriftEdited {
		t.Fatalf("drift %+v", d)
	}
}

func TestContract_NetRecord_ReadingTheStateNeverWritesAnythingDuringAWindow(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	n.apply(t, staticArgs("10.0.0.9/24", "10.0.0.1"))
	stat := func() string {
		var b strings.Builder
		for _, p := range []string{n.recordPath(), n.pendingPath(), filepath.Join(n.m.Root, etcNetplan), filepath.Join(n.m.Root, runNetplan)} {
			st, err := os.Stat(p)
			if err != nil {
				fmt.Fprintf(&b, "%s absent;", p)
				continue
			}
			c, _ := os.ReadFile(p) //nolint:gosec // test: a path under the fake root
			fmt.Fprintf(&b, "%s %d %s %s;", p, st.Size(), st.ModTime().Format(time.RFC3339Nano), shaOf(string(c)))
		}
		return b.String()
	}
	before := stat()
	for range 100 {
		if d := n.drift(t); d != nil {
			t.Fatalf("drift during a window: %+v", d)
		}
	}
	if after := stat(); after != before {
		t.Fatalf("a read wrote:\n%s\n%s", before, after)
	}
}

func TestContract_NetRecord_ACrashInsideConfirmAfterTheFileWasWrittenIsPromotedAtStart(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	old := n.record(t)
	run := n.apply(t, staticArgs("10.0.0.9/24", "10.0.0.1"))
	overlay, _ := n.file(runNetplan)
	// the host died inside net.confirm: step 1 and the file write happened, the record, the overlay and the note are as they were
	n.putRecord(t, recordFile{V: 1, SHA: old.SHA, Text: old.Text, MAC: old.MAC, At: old.At, Via: old.Via, Next: shaOf(overlay), NextVia: "confirm"})
	n.m.WriteRoot(etcNetplan, overlay)
	h2, _ := n.restart(t)
	waitStatus(t, h2, run.RunID, api.StatusSucceeded)
	if r := n.record(t); r.SHA != shaOf(overlay) || r.Text != overlay || r.Via != "confirm" || r.Next != "" {
		t.Fatalf("record after the recovery: %+v", r)
	}
	if st, err := h2.Client.StateNet(t.Context()); err != nil || st.NetDrift != nil {
		t.Fatalf("drift after the recovery: %+v %v", st.NetDrift, err)
	}
}

func TestContract_NetRecord_AWriteWhoseNextIsTheFileOnDiskTakesTheBytesOnDiskAsItsBaseline(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	old := n.record(t)
	mid := strings.ReplaceAll(old.Text, "10.0.0.5/24", "10.0.0.7/24")
	n.putRecord(t, recordFile{V: 1, SHA: old.SHA, Text: old.Text, MAC: old.MAC, At: old.At, Via: old.Via, Next: shaOf(mid), NextVia: "confirm"})
	n.m.WriteRoot(etcNetplan, mid)
	// a DNS change whose check fails: step 1 promoted the leftover next (the bytes that ran), the failed write is forgotten, and the
	// old file the run puts back is those bytes, not the record's older text
	n.probe.set(func(p *fakeProber) { p.gwErr = errors.New("silent") })
	n.applyFinal(t, staticArgs("10.0.0.7/24", "10.0.0.1", func(a *api.NetApplyArgs) { a.Mgmt.DNS = []string{"9.9.9.9"} }), api.StatusReverted, api.CodeConnectivityCheckFail)
	if r := n.record(t); r.SHA != shaOf(mid) || r.Text != mid || r.Next != "" || r.Via != "confirm" {
		t.Fatalf("record %+v", r)
	}
	if n.etc() != mid {
		t.Fatalf("file %q", n.etc())
	}
}

// failRecordCommit makes the record directory unwritable from inside the gateway check of the next write, which is after the file was
// written and before the record is committed: the failure is in the real writer, not a hand-built state.
func (n *netEnv) failRecordCommit(t *testing.T) {
	t.Helper()
	dir := filepath.Join(n.m.State, "net")
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // test: the directory of a fake root
	n.probe.set(func(p *fakeProber) {
		p.onGW = func() { _ = os.Chmod(dir, 0o500) } //nolint:gosec // test: make the commit fail
	})
}

func (n *netEnv) allowRecordCommit(t *testing.T) {
	t.Helper()
	n.probe.set(func(p *fakeProber) { p.onGW = nil })
	if err := os.Chmod(filepath.Join(n.m.State, "net"), 0o700); err != nil { //nolint:gosec // test
		t.Fatal(err)
	}
}

func TestContract_NetRecord_ARecordThatLostTheEndOfAWriteNeverRestoresOlderTextAndIsSettledAtStart(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	if os.Geteuid() == 0 {
		t.Skip("a directory mode does not stop root")
	}
	old := n.record(t)
	n.failRecordCommit(t)
	n.applyFinal(t, staticArgs("10.0.0.5/24", "10.0.0.1", func(a *api.NetApplyArgs) { a.Mgmt.DNS = []string{"9.9.9.9"} }), api.StatusSucceeded, "")
	n.allowRecordCommit(t)
	newText := n.etc()
	if newText == old.Text {
		t.Fatal("the write did not reach /etc")
	}
	if r := n.record(t); r.SHA != old.SHA || r.Next != shaOf(newText) {
		t.Fatalf("the commit did not fail: %+v", r)
	}
	if d := n.drift(t); d != nil {
		t.Fatalf("drift while the file is next: %+v", d)
	}
	// the file goes while the record is older than the last write: Restore must not offer the older text
	n.removeEtc(t)
	d := n.drift(t)
	if d == nil || d.Restorable || d.Reason != api.NetDriftUnsettled {
		t.Fatalf("drift %+v", d)
	}
	n.refused(t, "net.restore", n.restoreArgs(t), http.StatusPreconditionFailed, api.CodeNetRestoreRuntimeDiffers)
	n.gone(t, etcNetplan)
	// the file comes back as the write left it; the next start settles the record from the bytes on disk
	n.m.WriteRoot(etcNetplan, newText)
	h2, _ := n.restart(t)
	if r := n.record(t); r.SHA != shaOf(newText) || r.Text != newText || r.Next != "" {
		t.Fatalf("record after the start: %+v", r)
	}
	if err := os.Remove(filepath.Join(n.m.Root, etcNetplan)); err != nil {
		t.Fatal(err)
	}
	st, err := h2.Client.StateNet(t.Context())
	if err != nil || st.NetDrift == nil || !st.NetDrift.Restorable {
		t.Fatalf("drift %+v %v", st.NetDrift, err)
	}
	run, err := h2.Client.Run(t.Context(), "net.restore", api.NetRestoreArgs{ExpectedSHA: st.NetDrift.ExpectedSHA}, n.id(), "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if r := waitDone(t, h2.Client, run.RunID); r.Status != api.StatusSucceeded {
		t.Fatalf("run %+v", r)
	}
	if n.etc() != newText {
		t.Fatalf("Restore wrote %q, want the last written text", n.etc())
	}
}

func TestContract_NetRecord_AnEditedFileOverAnUnsettledRecordIsNotOfferedARestore(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	if os.Geteuid() == 0 {
		t.Skip("a directory mode does not stop root")
	}
	n.failRecordCommit(t)
	n.applyFinal(t, staticArgs("10.0.0.5/24", "10.0.0.1", func(a *api.NetApplyArgs) { a.Mgmt.DNS = []string{"9.9.9.9"} }), api.StatusSucceeded, "")
	n.allowRecordCommit(t)
	n.m.WriteRoot(etcNetplan, n.etc()+"# by hand\n")
	h2, _ := n.restart(t) // neither sha nor next is the file: the start leaves the record alone
	st, err := h2.Client.StateNet(t.Context())
	if err != nil || st.NetDrift == nil || st.NetDrift.State != api.NetDriftEdited || st.NetDrift.Restorable || st.NetDrift.Reason != api.NetDriftUnsettled {
		t.Fatalf("drift %+v %v", st.NetDrift, err)
	}
}

func TestContract_NetRecord_StartAdoptsTheFileTheOldInstallerWroteAndDropsARecordWithoutTheMarker(t *testing.T) {
	t.Parallel()
	n := startNet(t)
	// the old installer's hand-over: the marker and a file, no record
	n.handed()
	file := "# Written by vedette-host. Do not edit: the host rewrites this file.\nnetwork:\n  version: 2\n  renderer: networkd\n  ethernets:\n    eth0:\n      dhcp4: true\n"
	n.m.WriteRoot(etcNetplan, file)
	n.restart(t)
	if r := n.record(t); r.SHA != shaOf(file) || r.Via != "adopted" || r.MAC != "02:00:00:00:00:01" {
		t.Fatalf("adopted record %+v", r)
	}
	// a record without the marker is deleted at the next start
	n.m.RemoveRoot(handoverMarker)
	n.restart(t)
	if n.hasRecord() {
		t.Fatal("a record without the marker survived the start")
	}
}

func TestContract_NetRecord_StartAdoptsNothingWhileAChangeWaits(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	run := n.apply(t, staticArgs("10.0.0.9/24", "10.0.0.1"))
	if err := os.Remove(n.recordPath()); err != nil {
		t.Fatal(err)
	}
	h2, _ := n.restart(t)
	waitStatus(t, h2, run.RunID, api.StatusAwaitingConfirm)
	if n.hasRecord() {
		t.Fatal("a record was adopted while a change waited")
	}
}

func TestContract_NetRecord_AnUnknownVersionIsLeftAloneAndAuditedOnce(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	n.removeEtc(t)
	text := `{"v":2,"sha":"x","future":true}`
	if err := os.WriteFile(n.recordPath(), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	h2, _ := n.restart(t)
	if b, _ := os.ReadFile(n.recordPath()); string(b) != text {
		t.Fatalf("a record of a later release was changed: %s", b)
	}
	if st, err := h2.Client.StateNet(t.Context()); err != nil || st.NetDrift != nil {
		t.Fatalf("drift from an unknown version: %+v %v", st.NetDrift, err)
	}
	found := 0
	for _, r := range audit(t, h2) {
		if r.Code != nil && *r.Code == "unknown_version" {
			found++
		}
	}
	if found != 1 {
		t.Fatalf("%d audit lines", found)
	}
}

// --- drift -----------------------------------------------------------------------------------------

func TestContract_NetDrift_AMissingFileIsReportedWithWhatTheBoxWouldComeUpWithout(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	n.removeEtc(t)
	d := n.drift(t)
	if d == nil || d.State != api.NetDriftMissing || !d.Restorable || d.Reason != "" || d.FoundSHA != "" || d.ExpectedSHA != n.record(t).SHA {
		t.Fatalf("drift %+v", d)
	}
	if d.Expected == nil || d.Expected.Mgmt.Iface != "eth0" || d.Expected.Mgmt.Mode != api.NetModeStatic || d.Expected.Mgmt.Address != "10.0.0.5/24" || d.Expected.Mgmt.Gateway != "10.0.0.1" || d.Expected.SPAN != nil {
		t.Fatalf("expected %+v", d.Expected)
	}
	if len(d.Foreign) != 0 || d.Foreign == nil {
		t.Fatalf("foreign %v", d.Foreign)
	}
}

func TestContract_NetDrift_AnEditedFileNamesTheCopyRestoreWillKeep(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	edited := n.etc() + "      # added by hand\n"
	n.m.WriteRoot(etcNetplan, edited)
	d := n.drift(t)
	if d == nil || d.State != api.NetDriftEdited || !d.Restorable || d.FoundSHA != shaOf(edited) {
		t.Fatalf("drift %+v", d)
	}
	if want := filepath.Join(n.m.State, "net", "edited-"+shaOf(edited)[:12]+".yaml"); d.EditedCopy != want {
		t.Fatalf("edited copy %q, want %q", d.EditedCopy, want)
	}
}

func TestContract_NetDrift_AFileThatIsNotPlainIsNotRestorableAndNothingIsRemoved(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	n.removeEtc(t)
	if err := os.Mkdir(filepath.Join(n.m.Root, etcNetplan), 0o700); err != nil {
		t.Fatal(err)
	}
	d := n.drift(t)
	if d == nil || d.State != api.NetDriftNotPlain || d.Restorable || d.Reason != api.NetDriftNotPlainFile {
		t.Fatalf("drift %+v", d)
	}
	n.refused(t, "net.restore", api.NetRestoreArgs{ExpectedSHA: d.ExpectedSHA}, http.StatusPreconditionFailed, api.CodeNetBackendUnsupported)
	if st, err := os.Lstat(filepath.Join(n.m.Root, etcNetplan)); err != nil || !st.IsDir() {
		t.Fatalf("the directory was touched: %v %v", st, err)
	}
}

func TestContract_NetDrift_RestorableOnlyWhenNothingElseStandsInTheWay(t *testing.T) {
	t.Parallel()
	t.Run("a foreign netplan file", func(t *testing.T) {
		t.Parallel()
		n := startHanded(t)
		n.removeEtc(t)
		n.m.WriteRoot("etc/netplan/50-cloud-init.yaml", "network: {version: 2}\n")
		d := n.drift(t)
		if d == nil || d.Restorable || d.Reason != api.NetDriftForeignFile || len(d.Foreign) != 1 || d.Foreign[0] != "/etc/netplan/50-cloud-init.yaml" {
			t.Fatalf("drift %+v", d)
		}
		n.refused(t, "net.restore", n.restoreArgs(t), http.StatusPreconditionFailed, api.CodeNetBackendUnsupported)
		n.gone(t, etcNetplan)
	})
	t.Run("the card is gone", func(t *testing.T) {
		t.Parallel()
		n := startHanded(t)
		n.removeEtc(t)
		n.box.gone.Store(true)
		d := n.drift(t)
		if d == nil || d.Restorable || d.Reason != api.NetDriftCardGone {
			t.Fatalf("drift %+v", d)
		}
		n.refused(t, "net.restore", n.restoreArgs(t), http.StatusPreconditionFailed, api.CodeNetRestoreCardChanged)
		n.gone(t, etcNetplan)
	})
	t.Run("another card carries the name", func(t *testing.T) {
		t.Parallel()
		n := startHanded(t)
		n.removeEtc(t)
		n.box.swap.Store(true)
		d := n.drift(t)
		if d == nil || d.Restorable || d.Reason != api.NetDriftCardChanged {
			t.Fatalf("drift %+v", d)
		}
		n.refused(t, "net.restore", n.restoreArgs(t), http.StatusPreconditionFailed, api.CodeNetRestoreCardChanged)
		n.gone(t, etcNetplan)
	})
}

// --- net.restore -----------------------------------------------------------------------------------

func TestContract_NetRestore_AMissingFileComesBackByteForByteWithNothingApplied(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	rec := n.record(t)
	n.removeEtc(t)
	args := n.restoreArgs(t)
	execs := n.execCount()
	r := n.final(t, "net.restore", args, api.StatusSucceeded, "")
	if !result[api.NetRestoreResult](t, r).Changed {
		t.Fatalf("result %s", r.Result)
	}
	if n.etc() != rec.Text {
		t.Fatalf("the file after Restore: %q", n.etc())
	}
	if st, err := os.Stat(filepath.Join(n.m.Root, etcNetplan)); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st, err)
	}
	if n.execCount() != execs {
		t.Fatalf("Restore ran a program: %d calls before, %d after (netplan %v)", execs, n.execCount(), n.m.Calls("netplan"))
	}
	n.gone(t, runNetplan)
	if _, err := os.Lstat(n.pendingPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Restore left a pending note: %v", err)
	}
	if len(n.timers.active()) != 0 {
		t.Fatal("Restore armed a timer")
	}
	if got := n.record(t); got.SHA != rec.SHA {
		t.Fatalf("record %+v", got)
	}
	if d := n.drift(t); d != nil {
		t.Fatalf("drift after Restore: %+v", d)
	}
	// the gateway was asked once and nothing else was probed
	if p := n.probe.probes(); len(p) != 0 {
		t.Fatalf("probes %v", p)
	}
	// the same call again changes nothing and says so; a stale view is refused
	r = n.final(t, "net.restore", api.NetRestoreArgs{ExpectedSHA: rec.SHA, FoundSHA: rec.SHA}, api.StatusSucceeded, "")
	if result[api.NetRestoreResult](t, r).Changed {
		t.Fatalf("a second Restore changed something: %s", r.Result)
	}
	n.refused(t, "net.restore", args, http.StatusPreconditionFailed, api.CodeNetFileChanged)
	found := false
	for _, a := range audit(t, n.h) {
		if a.Command == api.CmdNetRestore && a.Code != nil && *a.Code == "restored" {
			found = true
		}
	}
	if !found {
		t.Fatal("no audit line for the restore")
	}
}

// A box handed over to the host that later gets NetworkManager (an admin tool pulls it in): the host's netplan file renders the
// cards for networkd, so the box stays the host's. Restore and a SPAN change still go through, and the state does not call it unmanaged.
// An ifupdown stanza of a card next to the host's file is two configurations of that card: Restore is refused, naming ifupdown.
func TestContract_NetRestore_OnAHandedOverBoxNetworkManagerDoesNotStandInTheWayButIfupdownDoes(t *testing.T) {
	t.Parallel()
	t.Run("NetworkManager runs and is enabled", func(t *testing.T) {
		t.Parallel()
		n := startHanded(t)
		n.m.WriteRoot("proc/731/comm", "NetworkManager\n")
		n.m.WriteRoot("etc/systemd/system/multi-user.target.wants/NetworkManager.service", "")
		rec := n.record(t)
		n.removeEtc(t)
		if st := n.state(t); st.Unmanaged != nil || st.SpanVia != api.NetSpanViaApply || st.NetDrift == nil || !st.NetDrift.Restorable {
			t.Fatalf("state/net unmanaged %+v span_via %q drift %+v", st.Unmanaged, st.SpanVia, st.NetDrift)
		}
		n.final(t, "net.restore", n.restoreArgs(t), api.StatusSucceeded, "")
		if n.etc() != rec.Text {
			t.Fatalf("the file after Restore: %q", n.etc())
		}
		n.applyFinal(t, staticArgs("10.0.0.5/24", "10.0.0.1", span("eth1")), api.StatusSucceeded, "")
		if etc := n.etc(); !strings.Contains(etc, "eth1:") {
			t.Fatalf("/etc after a SPAN change: %q", etc)
		}
	})
	t.Run("ifupdown lists the management card", func(t *testing.T) {
		t.Parallel()
		n := startHanded(t)
		n.m.WriteRoot("usr/sbin/ifup", "")
		n.m.WriteRoot("etc/network/interfaces", "auto lo\niface lo inet loopback\n\nallow-hotplug eth0\niface eth0 inet dhcp\n")
		n.removeEtc(t)
		d := n.drift(t)
		if d == nil || d.Restorable || d.Reason != api.NetDriftBackend {
			t.Fatalf("drift %+v", d)
		}
		ce := n.refusedWith(t, "net.restore", n.restoreArgs(t), http.StatusPreconditionFailed, api.CodeNetBackendUnsupported)
		if !strings.Contains(ce.Message, "ifupdown configures the network card eth0") || strings.Contains(ce.Message, "Another network file") {
			t.Fatalf("message %q", ce.Message)
		}
		n.gone(t, etcNetplan)
	})
}

func TestContract_NetRestore_AnEditedFileIsKeptAsACopyAndTheCopiesAreCappedAtThree(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	rec := n.record(t)
	var last string
	for i := range 5 {
		last = fmt.Sprintf("%s      # edit %d\n", rec.Text, i)
		n.m.WriteRoot(etcNetplan, last)
		if err := os.Chmod(filepath.Join(n.m.Root, etcNetplan), 0o644); err != nil { //nolint:gosec // a file of a foreign mode is the case under test
			t.Fatal(err)
		}
		n.final(t, "net.restore", n.restoreArgs(t), api.StatusSucceeded, "")
		if n.etc() != rec.Text {
			t.Fatalf("round %d: file %q", i, n.etc())
		}
		if st, err := os.Stat(filepath.Join(n.m.Root, etcNetplan)); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("a 0644 file was not replaced by a 0600 one: %v %v", st, err)
		}
		// the modification times of the copies must differ for the cap to know the oldest
		old := time.Now().Add(time.Duration(i-10) * time.Hour)
		_ = os.Chtimes(filepath.Join(n.m.State, "net", "edited-"+shaOf(last)[:12]+".yaml"), old, old)
	}
	copies, _ := filepath.Glob(filepath.Join(n.m.State, "net", "edited-*.yaml"))
	if len(copies) != 3 {
		t.Fatalf("%d copies: %v", len(copies), copies)
	}
	got, err := os.ReadFile(filepath.Join(n.m.State, "net", "edited-"+shaOf(last)[:12]+".yaml"))
	if err != nil || string(got) != last {
		t.Fatalf("the newest copy: %q %v", got, err)
	}
	if st, _ := os.Stat(copies[0]); st.Mode().Perm() != 0o600 {
		t.Fatalf("copy mode %v", st.Mode())
	}
}

func TestContract_NetRestore_EachRefusalAloneWritesNothing(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*netEnv, api.NetRestoreArgs) {
		t.Helper()
		n := startHanded(t)
		n.removeEtc(t)
		return n, n.restoreArgs(t)
	}
	t.Run("the record changed", func(t *testing.T) {
		t.Parallel()
		n, args := setup(t)
		args.ExpectedSHA = shaOf("other")
		n.refused(t, "net.restore", args, http.StatusPreconditionFailed, api.CodeNetRecordChanged)
		n.gone(t, etcNetplan)
	})
	t.Run("the file changed", func(t *testing.T) {
		t.Parallel()
		n, args := setup(t)
		args.FoundSHA = shaOf("other")
		n.refused(t, "net.restore", args, http.StatusPreconditionFailed, api.CodeNetFileChanged)
		n.gone(t, etcNetplan)
	})
	t.Run("the box does not run the address", func(t *testing.T) {
		t.Parallel()
		n, args := setup(t)
		n.box.noAddr.Store(true)
		n.refused(t, "net.restore", args, http.StatusPreconditionFailed, api.CodeNetRestoreRuntimeDiffers)
		n.gone(t, etcNetplan)
	})
	t.Run("the gateway does not answer", func(t *testing.T) {
		t.Parallel()
		n, args := setup(t)
		n.probe.set(func(p *fakeProber) { p.gwErr = errors.New("silent") })
		n.final(t, "net.restore", args, api.StatusFailed, api.CodeNetRestoreRuntimeDiffers)
		n.gone(t, etcNetplan)
	})
	t.Run("a change waits", func(t *testing.T) {
		t.Parallel()
		n := startHanded(t)
		rec := n.record(t)
		n.apply(t, staticArgs("10.0.0.9/24", "10.0.0.1"))
		n.refused(t, "net.restore", api.NetRestoreArgs{ExpectedSHA: rec.SHA, FoundSHA: rec.SHA}, http.StatusConflict, api.CodePendingConfirm)
	})
	t.Run("no marker", func(t *testing.T) {
		t.Parallel()
		n, args := setup(t)
		n.m.RemoveRoot(handoverMarker)
		n.refused(t, "net.restore", args, http.StatusPreconditionFailed, api.CodeNetRecordChanged)
		n.gone(t, etcNetplan)
	})
	t.Run("a malformed sha", func(t *testing.T) {
		t.Parallel()
		n, _ := setup(t)
		n.refused(t, "net.restore", api.NetRestoreArgs{ExpectedSHA: "zz"}, http.StatusBadRequest, "invalid_args")
	})
}

func TestContract_NetRestore_AnAdoptedRecordIsRewrittenThroughTheRecordedWrite(t *testing.T) {
	t.Parallel()
	n := startNet(t)
	n.handed()
	file := "# Written by vedette-host. Do not edit: the host rewrites this file.\nnetwork:\n  version: 2\n  renderer: networkd\n  ethernets:\n    eth0:\n      dhcp4: true\n"
	n.m.WriteRoot(etcNetplan, file)
	h2, _ := n.restart(t)
	n.removeEtc(t)
	run, err := h2.Client.Run(t.Context(), "net.restore", api.NetRestoreArgs{ExpectedSHA: shaOf(file)}, n.id(), "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if r := waitDone(t, h2.Client, run.RunID); r.Status != api.StatusSucceeded {
		t.Fatalf("run %+v", r)
	}
	if n.etc() != file {
		t.Fatalf("file %q", n.etc())
	}
	if r := n.record(t); r.SHA != shaOf(file) || r.Via != "apply" || r.Next != "" {
		t.Fatalf("record %+v", r)
	}
}

func TestContract_NetApply_IsRefusedOnADriftedFileOnlyWhenItCanBeRestored(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	n.removeEtc(t)
	ce := n.refusedWith(t, "net.apply", staticArgs("10.0.0.9/24", "10.0.0.1"), http.StatusPreconditionFailed, api.CodeNetFileDrifted)
	if !strings.Contains(ce.Message, "Restore it first") {
		t.Fatalf("message %q", ce.Message)
	}
	n.gone(t, runNetplan)
	// not restorable (another card carries the name now): net.apply goes on, the person has no other way in
	n.box.swap.Store(true)
	run := n.apply(t, staticArgs("10.0.0.9/24", "10.0.0.1"))
	n.ok(t, "net.revert", api.NetRunArgs{RunID: run.RunID})
}

func TestContract_NetApply_IsAllowedWhenTheBoxDoesNotRunWhatRestoreWouldWriteBack(t *testing.T) {
	t.Parallel()
	n := startHanded(t)
	text := n.etc()
	n.removeEtc(t)
	// the card holds the recorded address with another prefix length: Restore would write a file that is not what runs
	other := strings.ReplaceAll(text, "10.0.0.5/24", "10.0.0.5/16")
	n.box.held.Store(&other)
	d := n.drift(t)
	if d == nil || d.State != api.NetDriftMissing || d.Restorable || d.Reason != api.NetDriftRuntimeDiffers {
		t.Fatalf("drift %+v", d)
	}
	n.refused(t, "net.restore", n.restoreArgs(t), http.StatusPreconditionFailed, api.CodeNetRestoreRuntimeDiffers)
	n.gone(t, etcNetplan)
	run := n.apply(t, staticArgs("10.0.0.9/24", "10.0.0.1"))
	n.ok(t, "net.revert", api.NetRunArgs{RunID: run.RunID})
}

func TestContract_NetDrift_ADHCPRecordIsRestorableOnlyOnALeasedAddress(t *testing.T) {
	t.Parallel()
	n := startNet(t)
	n.handed()
	file := "# Written by vedette-host. Do not edit: the host rewrites this file.\nnetwork:\n  version: 2\n  renderer: networkd\n  ethernets:\n    eth0:\n      dhcp4: true\n"
	n.m.WriteRoot(etcNetplan, file)
	h2, _ := n.restart(t)
	n.removeEtc(t)
	st, err := h2.Client.StateNet(t.Context())
	if err != nil || st.NetDrift == nil || !st.NetDrift.Restorable {
		t.Fatalf("a leased address: %+v %v", st.NetDrift, err)
	}
	n.box.perm.Store(true) // the same address, set by hand: a reboot would not bring it
	st, err = h2.Client.StateNet(t.Context())
	if err != nil || st.NetDrift == nil || st.NetDrift.Restorable || st.NetDrift.Reason != api.NetDriftRuntimeDiffers {
		t.Fatalf("a permanent address: %+v %v", st.NetDrift, err)
	}
}
