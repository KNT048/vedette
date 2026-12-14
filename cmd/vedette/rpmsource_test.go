package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

// The source rpm of each rpm package, end to end on the binary's wiring: the schedule osquery gets asks for it, a Rocky Linux 9 machine's
// list as osquery 5.24.1 returns it for that query (the name cut on the machine, a whole file name for a package with a version of
// its own, rpm's "(none)" for gpg-pubkey, a value with a control character) reaches the inventory's pkg_meta and the device's match
// input, every package keeps its line, and a bad value costs only the source package.
func TestRpmSourcePackage_AnOsqueryListReachesTheMatcher(t *testing.T) {
	t.Parallel()
	b := newReporterBox(t)
	ctx := t.Context()
	const addr = "192.0.2.41"
	m := b.machine("rocky-web", addr, map[string]string{"name": "Rocky Linux", "version": "9.9 (Blue Onyx)", "major": "9", "minor": "9", "patch": "0",
		"build": "", "platform": "rhel", "arch": "x86_64"}, "rpm_packages")
	cfg := m.post("/intake/osquery/config", map[string]any{"node_key": m.key})
	raw, _ := json.Marshal(cfg)
	if !strings.Contains(string(raw), `replace(source, '-' || version || '-' || release || '.src.rpm', '') AS source FROM rpm_packages;`) {
		t.Fatalf("the schedule does not ask for the source rpm: %s", raw)
	}

	const rocky = "Rocky Enterprise Software Foundation"
	pkg := func(name, version, release, epoch, source string) map[string]string {
		return map[string]string{"name": name, "version": version, "release": release, "arch": "x86_64", "epoch": epoch, "vendor": rocky, "source": source}
	}
	want := map[string]string{ // binary package -> its source package
		"rpm": "rpm", "rpm-libs": "rpm", "python3-rpm": "rpm", "python3": "python3.9", "python3-libs": "python3.9", "perl-Errno": "perl",
		"gpg-pubkey": "", "acme-agent": "",
	}
	snap := func(name string, rows ...map[string]string) map[string]any {
		return map[string]any{"name": name, "action": "snapshot", "snapshot": rows}
	}
	m.post("/intake/osquery/log", map[string]any{"node_key": m.key, "log_type": "result", "data": []any{
		snap("os_version", m.os),
		snap("interfaces", map[string]string{"mac": "52:54:00:aa:bb:41", "address": addr}),
		snap("rpm_packages",
			pkg("rpm", "4.16.1.3", "43.el9_9", "", "rpm"), pkg("rpm-libs", "4.16.1.3", "43.el9_9", "", "rpm"),
			pkg("python3-rpm", "4.16.1.3", "43.el9_9", "", "rpm"), pkg("python3", "3.9.25", "16.el9_9", "", "python3.9"),
			pkg("python3-libs", "3.9.25", "16.el9_9", "", "python3.9"), pkg("perl-Errno", "1.30", "481.el9", "0", "perl-5.32.1-481.el9.src.rpm"),
			pkg("gpg-pubkey", "5a6340b3", "6229229e", "", "(none)"), pkg("acme-agent", "2.0.1", "1.el9", "", "acme-agent\u0007")),
	}})

	addrs, err := b.s.d.Inventory.AddressMap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id, ok := addrs[addr]
	if !ok {
		t.Fatal("no device for the machine")
	}

	// What the inventory keeps of each reading.
	stored := map[string]string{}
	rows, err := b.s.d.DB.Reader().QueryContext(ctx, `SELECT r.pkg_source, coalesce(r.pkg_meta, '') FROM inv_software_reading r
		JOIN inv_software s ON s.id = r.software_id WHERE s.asset_id = ? AND r.source = 'osquery'`, id)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var pkgSource, meta string
		if err := rows.Scan(&pkgSource, &meta); err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Vendor        string `json:"vendor"`
			SourcePackage string `json:"source_package"`
		}
		if err := json.Unmarshal([]byte(meta), &doc); err != nil || doc.Vendor != rocky {
			t.Errorf("%s: pkg_meta %s", pkgSource, meta)
		}
		stored[pkgSource] = doc.SourcePackage
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		t.Fatal(err)
	}

	// What the matcher reads of the device.
	md, ok, err := b.s.d.Inventory.MatchInput(ctx, id)
	if err != nil || !ok {
		t.Fatalf("match input: %v %v", ok, err)
	}
	matched := map[string]string{}
	for _, s := range findingsAsset(md).Software {
		if s.Packaged && s.PkgSource != "" {
			matched[s.PkgSource] = s.Meta.SourcePackage
			if s.PkgOrigin != observe.OriginDistribution {
				t.Errorf("%s: origin %q", s.PkgSource, s.PkgOrigin)
			}
		}
	}
	for bin, src := range want {
		if got, ok := stored[bin]; !ok || got != src {
			t.Errorf("%s: stored source package %q (listed %v), want %q", bin, got, ok, src)
		}
		if got, ok := matched[bin]; !ok || got != src {
			t.Errorf("%s: the matcher reads source package %q (listed %v), want %q", bin, got, ok, src)
		}
	}
	if len(stored) != len(want) || len(matched) != len(want) {
		t.Errorf("%d readings and %d matched rows of %d packages: %v %v", len(stored), len(matched), len(want), stored, matched)
	}
}
