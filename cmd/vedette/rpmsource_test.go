package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
)

// The source rpm of each rpm package, end to end on the binary's wiring: the schedule osquery gets asks for it, a Rocky Linux 9 machine's
// list as osquery 5.24.1 returns it for that query (the name cut on the machine, a whole file name for a package with a version of
// its own, rpm's "(none)" for gpg-pubkey, a value with a control character) reaches the device's match input through the inventory
// (what pkg_meta stores: inventory's TestReadingKeepsWhoBuiltThePackage), every package keeps its line, and a bad value costs only
// the source package.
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
	if !strings.Contains(string(raw), `"options":{"logger_tls_max_lines":2,"logger_tls_max_linesize":2064384}`) {
		t.Fatalf("the config does not set the logger for a list of this size: %s", raw) // agent-intake INV-33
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

	// What the matcher reads of the device.
	md, ok, err := b.s.d.Inventory.MatchInput(ctx, id)
	if err != nil || !ok {
		t.Fatalf("match input: %v %v", ok, err)
	}
	matched := map[string]string{}
	for _, s := range findingsAsset(md).Software {
		if s.Packaged && s.PkgSource != "" {
			matched[s.PkgSource] = s.Meta.SourcePackage
			if s.PkgOrigin != observe.OriginDistribution || s.Meta.Vendor != rocky {
				t.Errorf("%s: origin %q, metadata %+v", s.PkgSource, s.PkgOrigin, s.Meta)
			}
		}
	}
	for bin, src := range want {
		if got, ok := matched[bin]; !ok || got != src {
			t.Errorf("%s: the matcher reads source package %q (listed %v), want %q", bin, got, ok, src)
		}
	}
	if len(matched) != len(want) {
		t.Errorf("%d matched rows of %d packages: %v", len(matched), len(want), matched)
	}
}

// One flaw of one source rpm is one finding on a Red Hat family machine, end to end: Red Hat's data lists a fix under rpm, rpm-libs and
// python3-rpm, and only an AlmaLinux build's fix under rpm-libs for another CVE (no word on a Rocky build: a question, no finding). An
// agent without the source column (an older config) gets one finding per binary, as before; once the column arrives they fold into one
// open finding on the rpm line that stands for them (none closes), and the question is asked there; back to the older list, every
// binary is its own software again and nothing fails.
func TestRpmSourcePackage_OneFindingPerSourceRPM(t *testing.T) {
	t.Parallel()
	b := newReporterBox(t)
	ctx := t.Context()
	const addr, cve, alma = "192.0.2.42", "CVE-2026-71101", "CVE-2026-71102"
	b.s.kevAdded(cve, "rpm", "rpm", time.Now().AddDate(0, -1, 0))
	b.s.kevAdded(alma, "rpm-libs", "rpm-libs", time.Now().AddDate(0, -1, 0))
	err := b.s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		// the Red Hat family's feeds are on and loaded (a feed still to make its first pull holds the family's packages back)
		res, err := tx.ExecContext(ctx, `UPDATE feeds_source SET enabled = 1, last_success = ?, status = 'ok' WHERE id IN ('redhat-osv', 'alma-osv', 'redhat-vex')`,
			store.FormatTS(time.Now()))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 3 {
			return fmt.Errorf("the Red Hat family's feeds: %d rows", n)
		}
		for _, c := range []string{cve, alma} {
			if err := seedNVD(ctx, tx, c, time.Now().AddDate(0, -2, 0), 7.8); err != nil {
				return err
			}
		}
		if err := seedRecentDone(ctx, tx, time.Now().UTC()); err != nil {
			return err
		}
		for _, r := range [][3]string{{"rpm", cve, "0:4.16.1.3-44.el9_9"}, {"rpm-libs", cve, "0:4.16.1.3-44.el9_9"}, {"python3-rpm", cve, "0:4.16.1.3-44.el9_9"},
			{"rpm-libs", alma, "0:4.16.1.3-44.el9_9.alma.1"}} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status, fixed_version) VALUES ('redhat-osv', 'rhel', '9', ?, ?, 'fixed', ?)`,
				r[0], r[1], r[2]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	m := b.machine("rocky-app", addr, map[string]string{"name": "Rocky Linux", "version": "9.9 (Blue Onyx)", "major": "9", "minor": "9", "patch": "0",
		"build": "", "platform": "rhel", "arch": "x86_64"}, "rpm_packages")
	m.post("/intake/osquery/config", map[string]any{"node_key": m.key})
	// send posts the machine's list, matches, and returns every finding of the machine ("CVE line" -> status, open or not) and the lines
	// asked about the AlmaLinux build's CVE.
	send := func(withSource bool) (map[string]string, []string) {
		t.Helper()
		b.skew.Add(int64(6 * time.Minute)) // past the source window
		pkg := func(name, src string) map[string]string {
			r := map[string]string{"name": name, "version": "4.16.1.3", "release": "43.el9_9", "arch": "x86_64", "epoch": "", "vendor": "Rocky Enterprise Software Foundation"}
			if withSource {
				r["source"] = src
			}
			return r
		}
		snap := func(name string, rows ...map[string]string) map[string]any {
			return map[string]any{"name": name, "action": "snapshot", "snapshot": rows}
		}
		m.post("/intake/osquery/log", map[string]any{"node_key": m.key, "log_type": "result", "data": []any{ //nolint:contextcheck // the test machine posts with its own request context
			snap("os_version", m.os),
			snap("interfaces", map[string]string{"mac": "52:54:00:aa:bb:42", "address": addr}),
			snap("rpm_packages", pkg("rpm", "rpm"), pkg("rpm-libs", "rpm"), pkg("python3-rpm", "rpm")),
		}})
		if err := findingsJobs(*b.s.d)[0].Run(ctx); err != nil {
			t.Fatal(err)
		}
		addrs, err := b.s.d.Inventory.AddressMap(ctx)
		if err != nil {
			t.Fatal(err)
		}
		id, ok := addrs[addr]
		if !ok {
			t.Fatal("no device for the machine")
		}
		recs, err := b.s.d.Findings.List(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		names, err := softwareNames(b.s, id) //nolint:contextcheck // the stack's own helper, as the other end-to-end tests use it
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, r := range recs {
			st := string(r.Status)
			if r.Row.Open() {
				st = "open " + st
			}
			out[r.CVE+" "+strings.ToLower(names[r.SoftwareID])] = st // "RPM" once the catalogue names the package, "rpm" before
		}
		qs, err := b.s.d.Findings.Questions(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		var asked []string
		for _, q := range qs {
			if q.CVE == alma {
				asked = append(asked, strings.ToLower(names[q.SoftwareID]))
			}
		}
		return out, asked
	}
	// an agent before the source column: one finding per binary, as before
	got, _ := send(false)
	if len(got) != 3 || !strings.HasPrefix(got[cve+" rpm"], "open") || !strings.HasPrefix(got[cve+" rpm-libs"], "open") || !strings.HasPrefix(got[cve+" python3-rpm"], "open") {
		t.Fatalf("without the source rpm: findings %v, want one open per binary", got)
	}
	// the source column arrives: the binaries' findings fold into one open finding on rpm (none closes), the question is rpm's
	got, asked := send(true)
	if len(got) != 1 || !strings.HasPrefix(got[cve+" rpm"], "open") {
		t.Errorf("with the source rpm: findings %v, want one, open on rpm", got)
	}
	if len(asked) == 0 || slices.ContainsFunc(asked, func(l string) bool { return l != "rpm" }) {
		t.Errorf("the AlmaLinux build's CVE is asked on %v, want only rpm", asked)
	}
	// back to an agent without the source column: every binary is its own software again, nothing fails
	got, _ = send(false)
	for _, line := range []string{"rpm", "rpm-libs", "python3-rpm"} {
		if !strings.HasPrefix(got[cve+" "+line], "open") {
			t.Errorf("without the source rpm again: findings %v, want %s open on %s", got, cve, line)
		}
	}
	if _, opened := got[alma+" rpm-libs"]; opened {
		t.Errorf("an AlmaLinux build's fix opened a finding on a Rocky build: %v", got)
	}
}
