package ops

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/host/api"
)

// consentBox is a box laid out as the installer of an earlier release leaves it at the host's first start: the state directory
// holds the installer's own files and the kept package, host.conf exists, and core's database does not.
func consentBox(t *testing.T) (*Ops, string) {
	t.Helper()
	o, root := newNetOps(t)
	o.cfg.CoreData = filepath.Join(filepath.Dir(root), "core_data")
	o.d.ChainTop = filepath.Dir(root) // core's tree is trusted from the test's own directory up, not from / (a sticky /tmp)
	o.cfg.Version = "1.4.0"
	if err := os.MkdirAll(o.cfg.CoreData, 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, root, "var/lib/vedette-install/owner", "root\n")
	put(t, root, "var/lib/vedette-install/installed-by-us", "chrony\n")
	put(t, root, "var/lib/vedette-install/asked-packages", "chrony\n")
	put(t, root, "etc/vedette/host.conf", "socket=/run/vedette/host.sock\n")
	if err := os.MkdirAll(o.stateFile("selfupdate", "packages"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(o.stateFile("selfupdate", "packages", "vedette-host_1.4.0_amd64.deb"), []byte("deb"), 0o600); err != nil {
		t.Fatal(err)
	}
	return o, root
}

func consentOf(t *testing.T, o *Ops) *ownConsent {
	t.Helper()
	n, st := o.readNetOwn()
	if st != intentOK {
		t.Fatalf("net-own.json state %v", st)
	}
	return n.Consent
}

func versionsJSON(version string) string {
	return `{"current":{"version":"` + version + `","sha256":"` + strings.Repeat("a", 64) + `","size":1000},"previous":null}`
}

func TestDecideNetOwnConsentRules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("the tree the old installer leaves gives no consent", func(t *testing.T) {
		o, _ := consentBox(t)
		o.decideNetOwn(ctx)
		if c := consentOf(t, o); c != nil {
			t.Fatalf("consent %+v on a fresh install", c)
		}
		// core creates its database afterwards: the decision is made, a second start does not turn it into an update
		if err := os.WriteFile(filepath.Join(o.cfg.CoreData, coreDBFile), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
		o.decideNetOwn(ctx)
		if c := consentOf(t, o); c != nil {
			t.Fatalf("consent %+v after core's database appeared", c)
		}
	})
	t.Run("core's database is the proof of an earlier release", func(t *testing.T) {
		o, _ := consentBox(t)
		if err := os.WriteFile(filepath.Join(o.cfg.CoreData, coreDBFile), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
		o.decideNetOwn(ctx)
		if c := consentOf(t, o); c == nil || c.Via != api.NetConsentUpdate || c.Noticed || c.V != netConsentMgmtV {
			t.Fatalf("consent %+v", c)
		}
		if v := o.consentView(); v == nil || v.Via != api.NetConsentUpdate {
			t.Fatalf("view %+v", v)
		}
	})
	t.Run("an older versions.json is the proof too", func(t *testing.T) {
		o, _ := consentBox(t)
		if err := os.WriteFile(o.stateFile("selfupdate", "versions.json"), []byte(versionsJSON("1.3.0")), 0o600); err != nil {
			t.Fatal(err)
		}
		o.decideNetOwn(ctx)
		if c := consentOf(t, o); c == nil || c.Via != api.NetConsentUpdate {
			t.Fatalf("consent %+v", c)
		}
	})
	t.Run("a versions.json of the running version proves nothing", func(t *testing.T) {
		o, _ := consentBox(t)
		if err := os.WriteFile(o.stateFile("selfupdate", "versions.json"), []byte(versionsJSON("1.4.0")), 0o600); err != nil {
			t.Fatal(err)
		}
		o.decideNetOwn(ctx)
		if c := consentOf(t, o); c != nil {
			t.Fatalf("consent %+v", c)
		}
	})
	t.Run("the installer's marker is consent by install, even with the proof of an update", func(t *testing.T) {
		o, root := consentBox(t)
		put(t, root, installConsentMarker, "2\n")
		if err := os.WriteFile(filepath.Join(o.cfg.CoreData, coreDBFile), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
		o.decideNetOwn(ctx)
		if c := consentOf(t, o); c == nil || c.Via != api.NetConsentInstall {
			t.Fatalf("consent %+v", c)
		}
	})
	t.Run("a marker that appears later grants it while consent is null", func(t *testing.T) {
		o, root := consentBox(t)
		o.decideNetOwn(ctx)
		put(t, root, installConsentMarker, "2\n")
		o.decideNetOwn(ctx)
		if c := consentOf(t, o); c == nil || c.Via != api.NetConsentInstall {
			t.Fatalf("consent %+v", c)
		}
	})
	t.Run("the current installer's marker is consent version 2 by install", func(t *testing.T) {
		o, root := consentBox(t)
		put(t, root, installConsentMarker, "2\n")
		o.decideNetOwn(ctx)
		if c := consentOf(t, o); c == nil || c.Via != api.NetConsentInstall || c.V != netConsentMgmtV {
			t.Fatalf("consent %+v", c)
		}
	})
	t.Run("a consent of version 1 is raised by install when install.sh of this release ran", func(t *testing.T) {
		o, root := consentBox(t)
		if err := os.WriteFile(o.stateFile(netOwnName), []byte(`{"v":1,"first_start":"2026-11-01T00:00:00Z","consent":{"v":1,"at":"2026-11-01T00:00:00Z","via":"install","noticed":true},"taken":[{"keep":1}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		put(t, root, installConsentMarker, "2\n")
		o.decideNetOwn(ctx)
		n, _ := o.readNetOwn()
		if c := n.Consent; c == nil || c.V != netConsentMgmtV || c.Via != api.NetConsentInstall || c.Noticed || n.FirstStart != "2026-11-01T00:00:00Z" || len(n.Taken) != 1 {
			t.Fatalf("file %+v consent %+v", n, n.Consent)
		}
	})
	t.Run("a consent of version 1 is raised by update after an in-app update (the old installer's empty marker)", func(t *testing.T) {
		o, root := consentBox(t)
		if err := os.WriteFile(o.stateFile(netOwnName), []byte(`{"v":1,"first_start":"2026-11-01T00:00:00Z","consent":{"v":1,"at":"2026-11-01T00:00:00Z","via":"install","noticed":true}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		put(t, root, installConsentMarker, "")
		o.decideNetOwn(ctx)
		c := consentOf(t, o)
		if c == nil || c.V != netConsentMgmtV || c.Via != api.NetConsentUpdate || c.Noticed {
			t.Fatalf("consent %+v", c)
		}
		at := c.At
		o.decideNetOwn(ctx) // once
		if c := consentOf(t, o); c.At != at {
			t.Fatal("raised twice")
		}
	})
	t.Run("a consent older than the SPAN behaviours does not count for them", func(t *testing.T) {
		if (&netOwn{Consent: &ownConsent{V: 0}}).hasConsent() || !(&netOwn{Consent: &ownConsent{V: 1}}).hasConsent() {
			t.Fatal("hasConsent")
		}
	})
	t.Run("a raise that cannot be written keeps the older consent for the SPAN card", func(t *testing.T) {
		o, _ := consentBox(t)
		if err := os.WriteFile(o.stateFile(netOwnName), []byte(`{"v":1,"consent":{"v":1,"at":"2026-11-01T00:00:00Z","via":"install"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(o.cfg.StateDir, 0o500); err != nil { //nolint:gosec // the test's own temp folder
			t.Fatal(err)
		}
		o.decideNetOwn(ctx)
		if err := os.Chmod(o.cfg.StateDir, 0o700); err != nil { //nolint:gosec // the test's own temp folder
			t.Fatal(err)
		}
		n, _ := o.readNetOwn()
		if !n.hasConsent() || n.Consent.V != 1 {
			t.Fatalf("consent %+v", n.Consent)
		}
	})
	t.Run("the first start is kept and the file is private", func(t *testing.T) {
		o, _ := consentBox(t)
		o.decideNetOwn(ctx)
		st, err := os.Stat(o.stateFile(netOwnName))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("stat %v %v", st, err)
		}
		n, _ := o.readNetOwn()
		if n.FirstStart == "" || n.Mgmt == nil {
			t.Fatalf("file %+v", n)
		}
	})
	t.Run("a file that is not v1 is left alone and gives no consent", func(t *testing.T) {
		o, _ := consentBox(t)
		if err := os.WriteFile(o.stateFile(netOwnName), []byte(`{"v":2}`), 0o600); err != nil {
			t.Fatal(err)
		}
		o.decideNetOwn(ctx)
		if b, _ := os.ReadFile(o.stateFile(netOwnName)); string(b) != `{"v":2}` {
			t.Fatalf("file rewritten: %s", b)
		}
		if o.consentView() != nil {
			t.Fatal("consent from a file this host does not read")
		}
	})
}

func TestNetOwnReadsOnlyAVersionOneTextOfValidEntries(t *testing.T) {
	t.Parallel()
	mac := "60:be:b4:23:70:c7"
	cases := []struct {
		name, text string
		want       intentState
	}{
		{"good, unknown fields ignored", `{"v":1,"x":1,"consent":null,"mgmt":[{"mac":"` + mac + `","at":"2026-12-18T10:00:00Z"}],"taken":[{"any":1}],"owner":null,"released":null}`, intentOK},
		{"a later version", `{"v":2}`, intentBad},
		{"not JSON", `v=1`, intentBad},
		{"bad address", `{"v":1,"mgmt":[{"mac":"60:BE:B4:23:70:C7"}]}`, intentBad},
		{"nine management cards", `{"v":1,"mgmt":[` + strings.Repeat(`{"mac":"`+mac+`"},`, 8) + `{"mac":"` + mac + `"}]}`, intentBad},
		{"bad owner address", `{"v":1,"owner":{"mac":"x"}}`, intentBad},
		{"over the size cap", `{"v":1,"pad":"` + strings.Repeat("a", netOwnMax) + `"}`, intentBad},
	}
	for _, c := range cases {
		o, _ := newNetOps(t)
		if err := os.WriteFile(o.stateFile(netOwnName), []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, st := o.readNetOwn(); st != c.want {
			t.Errorf("%s: state %v, want %v", c.name, st, c.want)
		}
	}
	o, _ := newNetOps(t)
	if _, st := o.readNetOwn(); st != intentAbsent {
		t.Errorf("missing file: %v", st)
	}
	if err := os.Symlink("/etc/passwd", o.stateFile(netOwnName)); err != nil {
		t.Fatal(err)
	}
	if _, st := o.readNetOwn(); st != intentBad {
		t.Errorf("a link: %v", st)
	}
}

func TestNetOwnKeepsWhatItDoesNotKnowAboutTakenItems(t *testing.T) {
	t.Parallel()
	o, _ := newNetOps(t)
	text := `{"v":1,"first_start":"2026-12-18T10:00:00Z","consent":null,"mgmt":[],"taken":[{"id":"a","state":"pending"}],"owner":null,"released":null}`
	if err := os.WriteFile(o.stateFile(netOwnName), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	n, _ := o.readNetOwn()
	if err := o.writeNetOwn(n); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(o.stateFile(netOwnName)); string(b) != text {
		t.Fatalf("rewritten as %s", b)
	}
}

func mgmtBox(t *testing.T, addrOn map[string][]string, routes string) *Ops {
	t.Helper()
	o, root := newNetOps(t)
	put(t, root, "proc/net/route", routes)
	names := []string{"eth0", "eth1", "eth2", "eth3", "eth4", "eth5", "eth6", "eth7", "eth8", "eth9"}
	o.d.Interfaces = func() ([]HostIface, error) {
		out := []HostIface{{Name: "lo", Loopback: true}}
		for i, n := range names {
			h := HostIface{Name: n, Index: i + 2, MAC: macOf(i)}
			for _, a := range addrOn[n] {
				h.Addrs = append(h.Addrs, netip.MustParsePrefix(a))
			}
			out = append(out, h)
		}
		return out, nil
	}
	o.d.LinkKinds = func() ([]linkclass.NetlinkLink, error) {
		var l []linkclass.NetlinkLink
		for i, n := range names {
			l = append(l, linkclass.NetlinkLink{Index: i + 2, Name: n, Type: 1, PermMAC: macOf(i)})
		}
		return l, nil
	}
	return o
}

func macOf(i int) string {
	return "02:00:00:00:00:" + string("0123456789abcdef"[i/16]) + string("0123456789abcdef"[i%16])
}

const routeEth0 = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"

func TestRefreshMgmtAddsCardsWithARouteOrAGlobalAddressAndOnlyAdds(t *testing.T) {
	t.Parallel()
	addrs := map[string][]string{"eth0": {"192.168.1.5/24"}, "eth1": {"fe80::1/64"}, "eth2": {"2001:db8::5/64"}}
	o := mgmtBox(t, addrs, routeEth0)
	var n netOwn
	if !o.refreshMgmt(&n) || !n.inMgmt(macOf(0)) || !n.inMgmt(macOf(2)) || n.inMgmt(macOf(1)) {
		t.Fatalf("mgmt %+v", n.Mgmt)
	}
	if o.refreshMgmt(&n) {
		t.Fatal("a second look with nothing new changed the list")
	}
	// the card loses its address and route: it stays in the list
	o2 := mgmtBox(t, nil, "Iface\tDestination\n")
	if o2.refreshMgmt(&n) || !n.inMgmt(macOf(0)) {
		t.Fatalf("mgmt after the connection went: %+v", n.Mgmt)
	}
}

func TestRefreshMgmtKeepsEightAndDropsTheOldestWhoseConnectionIsGone(t *testing.T) {
	t.Parallel()
	var n netOwn
	for i := range 8 {
		n.Mgmt = append(n.Mgmt, ownMgmt{MAC: macOf(i), At: "2026-12-18T10:0" + string(rune('0'+i)) + ":00Z"})
	}
	// eth0 is routed now; eth9 gets an address and must come in; the oldest card that is not carrying now goes: eth1
	o := mgmtBox(t, map[string][]string{"eth0": {"192.168.1.5/24"}, "eth9": {"10.0.0.9/24"}}, routeEth0)
	if !o.refreshMgmt(&n) {
		t.Fatal("no change")
	}
	if len(n.Mgmt) != netOwnMgmtCap || !n.inMgmt(macOf(0)) || !n.inMgmt(macOf(9)) || n.inMgmt(macOf(1)) {
		t.Fatalf("mgmt %+v", n.Mgmt)
	}
}

func TestOwnerIsActedOnOnlyAfterItIsSeenSteadily(t *testing.T) {
	t.Parallel()
	mac := macOf(1)
	old := 10 * time.Minute
	var n netOwn
	n.observe(mac, api.NetSpanOwnerNetworkd)
	if !n.mayAct(api.NetSpanOwnerNetworkd, 0) {
		t.Fatal("systemd-networkd is acted on at once while no owner was acted on yet (the file the host has always written)")
	}
	n.observe(mac, api.NetSpanOwnerNone)
	if n.mayAct(api.NetSpanOwnerNone, old) {
		t.Fatal("a rule written after one look")
	}
	n.observe(mac, api.NetSpanOwnerNone)
	if n.mayAct(api.NetSpanOwnerNone, old) {
		t.Fatal("a rule written after two looks")
	}
	n.observe(mac, api.NetSpanOwnerNone)
	if n.mayAct(api.NetSpanOwnerNone, time.Minute) {
		t.Fatal("a foreign owner acted on in the host's first two minutes")
	}
	if !n.mayAct(api.NetSpanOwnerNone, old) {
		t.Fatal("three looks and ten minutes are not enough")
	}
	// the host acts; a flicker to another owner for two looks changes nothing it may do
	n.confirm(mac, api.NetSpanOwnerNone)
	n.observe(mac, api.NetSpanOwnerNM)
	n.observe(mac, api.NetSpanOwnerNM)
	if n.mayAct(api.NetSpanOwnerNM, old) || !n.mayAct(api.NetSpanOwnerNone, old) {
		t.Fatalf("a transient moved the owner: %+v", n.Owner)
	}
	n.observe(mac, api.NetSpanOwnerNM)
	if !n.mayAct(api.NetSpanOwnerNM, old) {
		t.Fatal("a steady new owner is not acted on")
	}
	n.confirm(mac, api.NetSpanOwnerNM)
	if n.Owner.Prev != api.NetSpanOwnerNone || n.Owner.Kind != api.NetSpanOwnerNM || n.Owner.Verified != 0 {
		t.Fatalf("the switch left no cleanup: %+v", n.Owner)
	}
	// back to the first owner before the cleanup: nothing to remove
	n.confirm(mac, api.NetSpanOwnerNone)
	if n.Owner.Prev != api.NetSpanOwnerNM {
		t.Fatalf("%+v", n.Owner)
	}
}

func TestObserveStopsChangingOnceTheOwnerIsSteady(t *testing.T) {
	t.Parallel()
	var n netOwn
	changes := 0
	for range 10 {
		if n.observe(macOf(1), api.NetSpanOwnerNone) {
			changes++
		}
	}
	if changes != ownerStableTicks {
		t.Fatalf("%d rewrites of the file for a steady owner", changes)
	}
}

func TestBackupOfAnEditedSpanFileKeepsTwentyAndNamesThemByHash(t *testing.T) {
	t.Parallel()
	o, _ := newNetOps(t)
	for i := range 23 {
		if err := o.backupSpanFile([]byte("edit " + strings.Repeat("x", i))); err != nil {
			t.Fatal(err)
		}
	}
	ents, err := os.ReadDir(o.stateFile(spanBackupDir))
	if err != nil || len(ents) != spanBackupFiles {
		t.Fatalf("%d files, %v", len(ents), err)
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".span") || len(e.Name()) != 64+len(".span") {
			t.Errorf("name %s", e.Name())
		}
	}
}
