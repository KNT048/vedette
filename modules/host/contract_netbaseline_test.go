package host_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/ops"
)

// The record of the box's network files, Restore and Keep, through the commands (NET-19).

const consentV2Text = `{"v":1,"first_start":"2026-11-09T11:00:00Z","consent":{"v":2,"at":"2026-11-09T11:00:00Z","via":"install"}}`

const personsNetplan = "network:\n  version: 2\n  ethernets:\n    eth0:\n      addresses: [192.168.1.50/24]\n      routes: [{to: default, via: 192.168.1.1}]\n"

// startRecorded starts the SPAN box (the person's netplan file sets eth0) with the consent of version 2, so the start records its files.
func startRecorded(t *testing.T) *sysEnv {
	t.Helper()
	e := startSpan(t)
	e.m.WriteRoot("etc/netplan/00-installer-config.yaml", personsNetplan)
	if err := os.Chmod(filepath.Join(e.m.Root, "etc/netplan/00-installer-config.yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.m.WriteRoot("etc/NetworkManager/system-connections/Office.nmconnection", "[wifi-security]\npsk=s3cret\n")
	e.m.WriteRoot("etc/cloud/cloud.cfg.d/90-installer-network.cfg", "network: {config: disabled}\n")
	if err := os.WriteFile(filepath.Join(e.m.State, "net-own.json"), []byte(consentV2Text), 0o600); err != nil {
		t.Fatal(err)
	}
	e.o.Start(context.Background(), e.h.Server)
	t.Cleanup(e.o.Close)
	return e
}

func managementOf(t *testing.T, e *sysEnv) *api.NetManagement {
	t.Helper()
	st := spanState(t, e)
	if st.Management == nil {
		t.Fatal("no management state")
	}
	return st.Management
}

func TestContract_NetBaseline_RestoreWritesTheRecordedFilesBackAndKeepsACopy(t *testing.T) {
	t.Parallel()
	e := startRecorded(t)
	m := managementOf(t, e)
	if m.State != api.NetManagementRecorded || m.Record == nil || m.Record.Files != 3 || !m.Record.Connection || m.Changed != nil {
		t.Fatalf("management %+v record %+v changed %+v", m, m.Record, m.Changed)
	}
	// The person edits the netplan file, adds one and edits cloud-init's: Restore writes the first back, removes the second and
	// leaves cloud-init's as it is.
	edited := strings.Replace(personsNetplan, "192.168.1.50/24", "192.168.1.60/24", 1)
	e.m.WriteRoot("etc/netplan/00-installer-config.yaml", edited)
	e.m.WriteRoot("etc/netplan/60-vlan.yaml", "network: {version: 2}\n")
	e.m.WriteRoot("etc/cloud/cloud.cfg.d/90-installer-network.cfg", "network: {version: 2}\n")
	c := managementOf(t, e).Changed
	if c == nil || !c.Restorable || len(c.Files) != 3 {
		t.Fatalf("changed %+v", c)
	}
	calls := len(e.m.AllCalls())
	e.refused(t, api.CmdNetRecordedRestore, api.NetRecordedArgs{Expected: c.Expected, Found: c.Expected}, http.StatusPreconditionFailed, api.CodeNetFileChanged)
	e.refused(t, api.CmdNetRecordedRestore, api.NetRecordedArgs{Expected: c.Found, Found: c.Found}, http.StatusPreconditionFailed, api.CodeNetRecordChanged)
	e.final(t, api.CmdNetRecordedRestore, api.NetRecordedArgs{Expected: c.Expected, Found: c.Found}, api.StatusSucceeded, "")
	if got, _ := e.m.ReadRoot("etc/netplan/00-installer-config.yaml"); got != personsNetplan {
		t.Fatalf("not written back: %q", got)
	}
	if st, _ := os.Stat(filepath.Join(e.m.Root, "etc/netplan/00-installer-config.yaml")); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	if _, err := e.m.ReadRoot("etc/netplan/60-vlan.yaml"); err == nil {
		t.Fatal("the new file stayed")
	}
	if got, _ := e.m.ReadRoot("etc/cloud/cloud.cfg.d/90-installer-network.cfg"); got != "network: {version: 2}\n" {
		t.Fatalf("cloud-init's file was restored: %q", got)
	}
	// A copy of each file Restore replaced or removed stays in the host's state, in one folder for the run, named in its index.
	runs, _ := os.ReadDir(filepath.Join(e.m.State, "net", "baseline", "replaced"))
	if len(runs) != 1 {
		t.Fatalf("runs %v", runs)
	}
	idx, _ := os.ReadFile(filepath.Join(e.m.State, "net", "baseline", "replaced", runs[0].Name(), "index.json"))
	if !strings.Contains(string(idx), `"path":"/etc/netplan/00-installer-config.yaml","sha":`) || !strings.Contains(string(idx), `"path":"/etc/netplan/60-vlan.yaml"`) {
		t.Fatalf("index %s", idx)
	}
	if got := e.m.AllCalls()[calls:]; len(got) != 0 {
		t.Fatalf("Restore ran programs: %v", got)
	}
	// Only cloud-init's file still differs: Keep only.
	if c := managementOf(t, e).Changed; c == nil || c.Restorable || c.Why != "keep_only" {
		t.Fatalf("after Restore: %+v", c)
	}
}

func TestContract_NetBaseline_KeepRecordsTheFilesAsTheyAreNow(t *testing.T) {
	t.Parallel()
	e := startRecorded(t)
	e.m.WriteRoot("etc/netplan/60-vlan.yaml", "network: {version: 2}\n")
	c := managementOf(t, e).Changed
	if c == nil {
		t.Fatal("no change seen")
	}
	before := treeState(t, e.m.Root)
	e.final(t, api.CmdNetRecordedKeep, api.NetRecordedArgs{Found: c.Found}, api.StatusSucceeded, "")
	if after := treeState(t, e.m.Root); !maps2Equal(before, after) {
		t.Fatal("Keep wrote a network file")
	}
	if m := managementOf(t, e); m.Changed != nil || m.Record.Files != 4 {
		t.Fatalf("after Keep: changed %+v record %+v", m.Changed, m.Record)
	}
}

// Restore and Keep are refused on a test machine, without the consent of version 2, on a box whose own file the host keeps, and
// while the box runs other settings than the recorded ones (Restore only).
func TestContract_NetBaseline_RefusalsChangeNothing(t *testing.T) {
	t.Parallel()
	change := func(e *sysEnv) *api.NetChanged {
		e.m.WriteRoot("etc/netplan/00-installer-config.yaml", strings.Replace(personsNetplan, "50/24", "61/24", 1))
		c := managementOf(t, e).Changed
		if c == nil {
			t.Fatal("no change seen")
		}
		return c
	}
	t.Run("the leave marker", func(t *testing.T) {
		t.Parallel()
		e := startRecorded(t)
		c := change(e)
		e.m.WriteRoot(leaveMarker, "")
		before := treeState(t, e.m.Root)
		for _, cmd := range []string{api.CmdNetRecordedRestore, api.CmdNetRecordedKeep} {
			e.refused(t, cmd, api.NetRecordedArgs{Expected: c.Expected, Found: c.Found}, http.StatusPreconditionFailed, api.CodeNetBackendUnsupported)
		}
		if after := treeState(t, e.m.Root); !maps2Equal(before, after) {
			t.Fatal("a refusal wrote a file")
		}
	})
	t.Run("consent of version 1", func(t *testing.T) {
		t.Parallel()
		e := startRecorded(t)
		c := change(e)
		if err := os.WriteFile(filepath.Join(e.m.State, "net-own.json"), []byte(strings.Replace(consentV2Text, `"v":2`, `"v":1`, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		e.refused(t, api.CmdNetRecordedRestore, api.NetRecordedArgs{Expected: c.Expected, Found: c.Found}, http.StatusPreconditionFailed, api.CodeNetRecordChanged)
	})
	t.Run("the box runs other settings", func(t *testing.T) {
		t.Parallel()
		e := startRecorded(t)
		c := change(e)
		e.m.Mark("mgmt-moved", true) // eth0 lost its address: the box no longer runs the recorded connection
		c2 := managementOf(t, e).Changed
		if c2.Restorable || c2.Why != "runtime_differs" {
			t.Fatalf("%+v", c2)
		}
		e.refused(t, api.CmdNetRecordedRestore, api.NetRecordedArgs{Expected: c.Expected, Found: c.Found}, http.StatusPreconditionFailed, api.CodeNetRestoreRuntimeDiffers)
		e.final(t, api.CmdNetRecordedKeep, api.NetRecordedArgs{Found: c.Found}, api.StatusSucceeded, "") // Keep is always possible
	})
}

// A box that has not agreed (no consent: a package installed by hand, no earlier release) gets no record.
func TestContract_NetBaseline_NoRecordWithoutTheConsentOfVersion2(t *testing.T) {
	t.Parallel()
	e := startSpan(t, func(_ *ops.Config, _ *ops.Deps) {})
	if err := os.WriteFile(filepath.Join(e.m.State, "net-own.json"), []byte(`{"v":1,"first_start":"2026-11-09T11:00:00Z","consent":null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e.o.Start(context.Background(), e.h.Server)
	t.Cleanup(e.o.Close)
	if m := managementOf(t, e); m.Record != nil || m.Changed != nil {
		t.Fatalf("record %+v", m.Record)
	}
	if _, err := os.Stat(filepath.Join(e.m.State, "net", "baseline.json")); err == nil {
		t.Fatal("a record was written")
	}
}

// A Restore keeps a copy of every file it replaces or removes, however many: its own copies are never pruned in the same run, and an
// index next to them names the file each copy was.
func TestContract_NetBaseline_ARestoreOfManyFilesKeepsACopyOfEach(t *testing.T) {
	t.Parallel()
	e := startRecorded(t)
	want := map[string]bool{}
	for i := range 12 {
		rel := fmt.Sprintf("etc/netplan/%02d-new.yaml", 60+i)
		e.m.WriteRoot(rel, fmt.Sprintf("network: {version: 2} # %d\n", i))
		want["/"+rel] = true
	}
	c := managementOf(t, e).Changed
	if c == nil || len(c.Files) != 12 {
		t.Fatalf("changed %+v", c)
	}
	e.final(t, api.CmdNetRecordedRestore, api.NetRecordedArgs{Expected: c.Expected, Found: c.Found}, api.StatusSucceeded, "")
	got := map[string]bool{}
	_ = filepath.WalkDir(filepath.Join(e.m.State, "net", "baseline", "replaced"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "index.json" {
			return nil //nolint:nilerr // only the indexes
		}
		b, _ := os.ReadFile(p) //nolint:gosec // a path under the test's state
		var idx []struct{ Path, SHA string }
		if err := json.Unmarshal(b, &idx); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		for _, x := range idx {
			if _, err := os.Stat(filepath.Join(filepath.Dir(p), x.SHA)); err != nil {
				t.Errorf("the copy of %s is gone", x.Path)
			}
			got[x.Path] = true
		}
		return nil
	})
	if len(got) != len(want) {
		t.Fatalf("copies of %d files, want %d: %v", len(got), len(want), got)
	}
	for p := range want {
		if !got[p] {
			t.Errorf("no copy of %s", p)
		}
	}
}
