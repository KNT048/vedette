package findings

import (
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
)

// rocky99 is a Rocky Linux 9 machine's OS as its agent states it.
const rocky99 = "Rocky Linux Rocky Linux release 9.9 (Blue Onyx)"

// rpmBin is an agent's rpm row of a binary the catalogue does not name, built by the Red Hat family from source rpm src (the
// inventory's PkgMeta.SourcePackage), as the inventory gives it: its match key is its own name.
func rpmBin(name, src, evr string) Software {
	ver := evr
	if _, rest, ok := strings.Cut(evr, ":"); ok {
		ver = rest
	}
	ver, _, _ = strings.Cut(ver, "-")
	return Software{ID: "l-" + name, Display: name, Vendor: name, Product: name, Version: ver, Source: "agent", Packaged: true, PkgVersion: evr,
		PkgSource: name, PkgOrigin: PkgOriginDistribution, KevKeys: []string{name + "|" + name},
		Meta: observe.PkgMeta{Origin: observe.OriginDistribution, Vendor: "Rocky Enterprise Software Foundation", SourcePackage: src}}
}

// rocky is a Rocky Linux 9 server with rows.
func rocky(rows ...Software) Asset {
	return Asset{ID: "a-rocky", Name: "rocky", OS: rocky99, AgentOS: rocky99, Software: rows}
}

// rhelFix is Red Hat's fixed row of binary pkg on release 9.
func rhelFix(pkg, fixed string) DistroFix {
	return DistroFix{Distro: DistroRHEL, Release: "9", Package: pkg, Status: "fixed", Fixed: fixed}
}

// rhelHole is a CVE Red Hat's data lists under the given rows (its feed on).
func rhelHole(cve string, rows ...DistroFix) Vuln {
	return Vuln{CVE: cve, NVDAnswered: true, Distro: rows, DistroOn: map[string]bool{DistroRHEL: true}}
}

const (
	rpm43 = "0:4.16.1.3-43.el9_9"
	rpm44 = "0:4.16.1.3-44.el9_9"
	py16  = "0:3.9.25-16.el9_9"
	py17  = "0:3.9.25-17.el9_9"
)

// rpmGroup is the binaries of the rpm and python3.9 source rpms at the given releases.
func rpmGroup(rpmRel, pyRel string) []Software {
	return []Software{rpmBin("rpm", "rpm", rpmRel), rpmBin("rpm-libs", "rpm", rpmRel), rpmBin("python3-rpm", "rpm", rpmRel),
		rpmBin("python3", "python3.9", pyRel), rpmBin("python3-libs", "python3.9", pyRel)}
}

// One flaw of one source rpm is one finding on a Red Hat family machine: the binary named as the source rpm stands for the others at
// its release, and it is read under every binary's name, since the family's data lists each binary on its own (a fix listed under
// rpm-libs and python3-rpm only, a fix listed under python3-libs only).
func TestSourceParts_RedHatBinariesOfOneSourceRPMAreOneFinding(t *testing.T) {
	t.Parallel()
	a := rocky(rpmGroup(rpm43, py16)...)
	want := map[string]string{"l-rpm-libs": "l-rpm", "l-python3-rpm": "l-rpm", "l-python3-libs": "l-python3"}
	if got := sourceParts(a); len(got) != len(want) || got["l-rpm-libs"] != "l-rpm" || got["l-python3-rpm"] != "l-rpm" || got["l-python3-libs"] != "l-python3" {
		t.Fatalf("parts %v, want %v", got, want)
	}
	if got := sourceNames(a, a.Software[0]); !slices.Equal(got, []string{"rpm", "python3-rpm", "rpm-libs"}) {
		t.Errorf("names of rpm %v", got)
	}
	rpmHole := rhelHole("CVE-2026-71001", rhelFix("rpm-libs", rpm44), rhelFix("python3-rpm", rpm44))
	if got := matchedLines(MatchAsset(a, []Vuln{rpmHole}, nil, t0)); !slices.Equal(got, []string{"l-rpm"}) {
		t.Errorf("a fix of rpm-libs and python3-rpm: findings on %v, want one on rpm", got)
	}
	pyHole := rhelHole("CVE-2026-71002", rhelFix("python3-libs", py17))
	if got := matchedLines(MatchAsset(a, []Vuln{pyHole}, nil, t0)); !slices.Equal(got, []string{"l-python3"}) {
		t.Errorf("a fix of python3-libs only: findings on %v, want one on python3", got)
	}
	// the whole group at the fixed release: no finding
	if got := matchedLines(MatchAsset(rocky(rpmGroup(rpm44, py17)...), []Vuln{rpmHole, pyHole}, nil, t0)); len(got) != 0 {
		t.Errorf("every binary fixed: findings on %v", got)
	}
}

// A catalogue product's row built from the source rpm (OpenSSL, of openssl and openssl-libs) stands for its unnamed siblings, and a fix
// only a sibling is listed for still speaks for it.
func TestSourceParts_RedHatCatalogueRowStandsForItsSiblings(t *testing.T) {
	t.Parallel()
	const ossl = "1:3.5.1-7.el9_7"
	cat := rpmBin("openssl", "openssl", ossl)
	cat.ID, cat.Display, cat.Vendor, cat.Product, cat.KevKeys = "l-openssl", "OpenSSL", "OpenSSL", "OpenSSL", []string{"openssl|openssl"}
	a := rocky(rpmBin("openssl-devel", "openssl", ossl), cat, rpmBin("openssl-fips-provider", "openssl", ossl))
	if got := sourceParts(a); len(got) != 2 || got["l-openssl-devel"] != "l-openssl" || got["l-openssl-fips-provider"] != "l-openssl" {
		t.Fatalf("parts %v, want both binaries on the OpenSSL row", got)
	}
	v := rhelHole("CVE-2026-71003", rhelFix("openssl-fips-provider", "1:3.5.1-8.el9_7"))
	if got := matchedLines(MatchAsset(a, []Vuln{v}, nil, t0)); !slices.Equal(got, []string{"l-openssl"}) {
		t.Errorf("a fix of openssl-fips-provider only: findings on %v, want one on the OpenSSL row", got)
	}
}

// A row without its source rpm (an agent before the source column, Wazuh) is never grouped: each binary is matched on its own, as before.
func TestSourceParts_RedHatRowsWithoutTheSourceRPMAreNotGrouped(t *testing.T) {
	t.Parallel()
	rows := rpmGroup(rpm43, py16)
	for i := range rows {
		rows[i].Meta.SourcePackage = ""
	}
	a := rocky(rows...)
	if got := sourceParts(a); len(got) != 0 {
		t.Fatalf("parts %v, want none", got)
	}
	v := rhelHole("CVE-2026-71001", rhelFix("rpm", rpm44), rhelFix("rpm-libs", rpm44), rhelFix("python3-rpm", rpm44))
	if got := matchedLines(MatchAsset(a, []Vuln{v}, nil, t0)); !slices.Equal(got, []string{"l-python3-rpm", "l-rpm", "l-rpm-libs"}) {
		t.Errorf("findings on %v, want one per binary as before", got)
	}
}

// A binary at another release than its siblings is its own software (an update that reached it alone, or one it missed).
func TestSourceParts_RedHatAnotherReleaseIsItsOwnSoftware(t *testing.T) {
	t.Parallel()
	a := rocky(rpmBin("rpm", "rpm", rpm44), rpmBin("rpm-libs", "rpm", rpm43), rpmBin("python3-rpm", "rpm", rpm43))
	if got := sourceParts(a); len(got) != 1 || got["l-python3-rpm"] != "l-rpm-libs" {
		t.Fatalf("parts %v, want python3-rpm on rpm-libs (rpm at another release)", got)
	}
	v := rhelHole("CVE-2026-71001", rhelFix("rpm", rpm44), rhelFix("rpm-libs", rpm44), rhelFix("python3-rpm", rpm44))
	if got := matchedLines(MatchAsset(a, []Vuln{v}, nil, t0)); !slices.Equal(got, []string{"l-rpm-libs"}) {
		t.Errorf("findings on %v, want one on the binaries left at the older release", got)
	}
}

// Never grouped: a kernel's packages (the Kernel row stands for those), a package another party built (no el mark, or a vendor's
// origin), a row whose product was chosen for it, and a catalogue row of another product than the one that stands.
func TestSourceParts_RedHatKernelVendorAndTwoProductsStayApart(t *testing.T) {
	t.Parallel()
	kernel := rpmBin("kernel-core", "kernel", "0:5.14.0-611.5.1.el9_7")
	kernel.Vendor, kernel.Product, kernel.Display, kernel.KevKeys = "Linux", "Kernel", "Kernel", []string{"linux|kernel"}
	tools := rpmBin("kernel-tools", "kernel", "0:5.14.0-611.5.1.el9_7")
	vendor := rpmBin("acme-agent", "acme", "0:2.0-1")
	vendorLib := rpmBin("acme-agent-libs", "acme", "0:2.0-1")
	chosen := rpmBin("bind-dyndb-ldap", "bind", "32:9.16.23-31.el9_7")
	chosen.AIProduct = &AIProduct{Vendor: "ISC", Product: "BIND"}
	bind := rpmBin("bind-utils", "bind", "32:9.16.23-31.el9_7")
	a := rocky(kernel, tools, vendor, vendorLib, chosen, bind)
	if got := sourceParts(a); len(got) != 0 {
		t.Errorf("parts %v, want none", got)
	}
	// two catalogue products of one source rpm: each keeps its row, the unnamed sibling joins the one that stands
	const sssd = "0:2.9.7-4.el9_7"
	one, two := rpmBin("sssd-a", "sssd", sssd), rpmBin("sssd-b", "sssd", sssd)
	one.Vendor, one.Product, one.KevKeys = "OpenSSL", "OpenSSL", []string{"openssl|openssl"}
	two.Vendor, two.Product, two.KevKeys = "GNU", "glibc", []string{"gnu|glibc"}
	got := sourceParts(rocky(one, two, rpmBin("sssd-common", "sssd", sssd)))
	if len(got) != 1 || got["l-sssd-common"] == "" || got["l-sssd-a"] != "" || got["l-sssd-b"] != "" {
		t.Errorf("two products: parts %v, want only the unnamed binary grouped", got)
	}
}

// The group's word: "affected, no fix yet" of one binary outranks another binary's fix; a binary the data is still triaging leaves
// the group without a word (a question, never a closed pair) whatever another binary's fix says; the highest fix of the binaries is the
// update that fixes the group.
func TestSourceParts_RedHatAffectedWithoutFixOutranksAFixedName(t *testing.T) {
	t.Parallel()
	a := rocky(rpmGroup(rpm44, py16)...)
	open := DistroFix{Distro: DistroRHEL, Release: "9", Package: "rpm-libs", Status: "open"}
	v := rhelHole("CVE-2026-71004", rhelFix("rpm", rpm44), open)
	in := swInfoOn(a.Software[0], a)
	if d, ok := distroVerdict(in, v); !ok || !d.noFix() || d.pkg != "rpm-libs" {
		t.Errorf("fixed rpm beside affected rpm-libs: %+v %v, want affected with no fix, from rpm-libs", d, ok)
	}
	triage := DistroFix{Distro: DistroRHEL, Release: "9", Package: "python3-rpm", Status: distroTriage}
	if d, ok := distroVerdict(in, rhelHole("CVE-2026-71005", rhelFix("rpm", rpm44), triage)); ok {
		t.Errorf("fixed rpm beside a triaged python3-rpm: %+v, want no word", d)
	}
	if c := distroSilence(in, rhelHole("CVE-2026-71005", rhelFix("rpm", rpm44), triage)); c != DistroTriaging {
		t.Errorf("silence %q, want %q", c, DistroTriaging)
	}
	higher := rhelHole("CVE-2026-71006", rhelFix("rpm", "0:4.16.1.3-45.el9_9"), rhelFix("rpm-libs", "0:4.16.1.3-47.el9_9"))
	if d, ok := distroVerdict(in, higher); !ok || d.fixed != "0:4.16.1.3-47.el9_9" || d.pkg != "rpm-libs" {
		t.Errorf("two fixes: %+v %v, want the higher, of rpm-libs", d, ok)
	}
}

// A pair the data speaks for only under a part's name is still related to the line that stands: when that word is about another build,
// the row that stands is asked, with the cause the part's row gives (review H1).
func TestSourceParts_RedHatAPairOnlyAPartIsListedForIsStillAsked(t *testing.T) {
	t.Parallel()
	a := rocky(rpmGroup(rpm43, py16)...)
	alma := rhelFix("rpm-libs", "0:4.16.1.3-44.el9_9.alma.1") // AlmaLinux's own build: no word on a Rocky Linux build
	v := rhelHole("CVE-2026-71007", alma)
	in := swInfoOn(a.Software[0], a)
	if !distroSpeaks(in, v) {
		t.Error("the data speaks of rpm-libs: the row that stands for it is related")
	}
	if c := distroSilence(in, v); c != DistroOtherBuild {
		t.Errorf("silence %q, want %q (rpm-libs's own row is about another build)", c, DistroOtherBuild)
	}
	res := MatchAsset(a, []Vuln{v}, nil, t0)
	for _, list := range [][]Unchecked{res.Unchecked, res.Silenced} {
		for _, u := range list {
			if u.SoftwareID != "l-rpm" {
				t.Errorf("a question or silence on %s, want only the row that stands", u.SoftwareID)
			}
		}
	}
}

// The device's package list for the feeds still names every binary: the feeds keep the rows of each (DevicePackages reads the raw rows).
func TestDevicePackages_RedHatNamesEveryBinary(t *testing.T) {
	t.Parallel()
	d, rel, pkgs := DevicePackages(rocky(rpmGroup(rpm43, py16)...))
	for _, n := range []string{"rpm", "rpm-libs", "python3-rpm", "python3", "python3-libs"} {
		if !slices.Contains(pkgs, n) {
			t.Errorf("%s %s: %v lacks %s", d, rel, pkgs, n)
		}
	}
}

// foldRocky seeds findings fs on a-rocky, then folds the source parts of a Rocky server with rows (foldSourceParts) and returns every
// finding of the device: id -> "state line resolution".
func foldRocky(t *testing.T, e *env, fs []Finding, rows ...Software) map[string]string {
	t.Helper()
	ctx := t.Context()
	err := e.db.Write(ctx, func(tx *sql.Tx) error {
		for _, f := range fs {
			f.AssetID = "a-rocky"
			if err := writeTestFinding(ctx, tx, f); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return foldNow(t, e, rows...)
}

// foldNow folds the source parts of a Rocky server with rows and returns every finding of the device: id -> "state line resolution".
func foldNow(t *testing.T, e *env, rows ...Software) map[string]string {
	t.Helper()
	ctx := t.Context()
	if err := e.db.Write(ctx, func(tx *sql.Tx) error { return e.svc.foldSourceParts(ctx, tx, rocky(rows...)) }); err != nil {
		t.Fatal(err)
	}
	q, err := e.db.Reader().QueryContext(ctx, `SELECT id, state, ifnull(software_id, ''), ifnull(resolution, '') FROM fnd_finding WHERE asset_id = 'a-rocky'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Close() }()
	out := map[string]string{}
	for q.Next() {
		var id, state, line, res string
		if err := q.Scan(&id, &state, &line, &res); err != nil {
			t.Fatal(err)
		}
		out[id] = state + " " + line + " " + res
	}
	return out
}

// Findings of one CVE on the binaries of one source rpm fold into one on the row that stands (M5): a person's decision on a finding
// the data still detects is kept, whichever binary it was on; on a tie the finding already on the row that stands keeps its id, else
// the oldest (never the newest by default); of two decisions of a person, the newer.
func TestSourceParts_FoldKeepsThePersonsDecision(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-71001"
	at := func(h int) time.Time { return t0.Add(time.Duration(h) * time.Hour) }
	group := rpmGroup(rpm43, py16)
	t.Run("a person's decision on a part", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		fp := Finding{ID: "f-libs", CVE: cve, SoftwareID: "l-rpm-libs", FirstSeen: at(1), State: StateHandled, Resolution: ResolutionFalsePositive,
			Detected: true, ResolvedBy: "anna@example.com", ResolvedAt: at(3)}
		got := foldRocky(t, e, []Finding{{ID: "f-rpm", CVE: cve, SoftwareID: "l-rpm", FirstSeen: at(0)}, fp,
			{ID: "f-py", CVE: cve, SoftwareID: "l-python3-rpm", FirstSeen: at(2)}}, group...)
		if len(got) != 1 || got["f-libs"] != "handled l-rpm false_positive" {
			t.Errorf("findings %v, want the person's decision kept on l-rpm", got)
		}
	})
	t.Run("a tie keeps the finding on the row that stands", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		got := foldRocky(t, e, []Finding{{ID: "f-libs", CVE: cve, SoftwareID: "l-rpm-libs", FirstSeen: at(0)},
			{ID: "f-rpm", CVE: cve, SoftwareID: "l-rpm", FirstSeen: at(2)}, {ID: "f-py", CVE: cve, SoftwareID: "l-python3-rpm", FirstSeen: at(3)}}, group...)
		if len(got) != 1 || got["f-rpm"] != "open l-rpm " {
			t.Errorf("findings %v, want f-rpm kept", got)
		}
	})
	t.Run("a tie without one on the row that stands keeps the oldest", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		got := foldRocky(t, e, []Finding{{ID: "f-py", CVE: cve, SoftwareID: "l-python3-rpm", FirstSeen: at(3)},
			{ID: "f-libs", CVE: cve, SoftwareID: "l-rpm-libs", FirstSeen: at(1)}}, group...)
		if len(got) != 1 || got["f-libs"] != "open l-rpm " {
			t.Errorf("findings %v, want the oldest, f-libs, on l-rpm", got)
		}
	})
	t.Run("of two decisions the newer", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		older := Finding{ID: "f-libs", CVE: cve, SoftwareID: "l-rpm-libs", FirstSeen: at(0), State: StateHandled, Resolution: ResolutionFalsePositive,
			Detected: true, ResolvedBy: "anna@example.com", ResolvedAt: at(2)}
		newer := Finding{ID: "f-py", CVE: cve, SoftwareID: "l-python3-rpm", FirstSeen: at(1), State: StateHandled, Resolution: ResolutionAccepted,
			Detected: true, ResolvedBy: "ben@example.com", ResolvedAt: at(5), AcceptedUntil: at(24 * 30)}
		got := foldRocky(t, e, []Finding{older, newer}, group...)
		if len(got) != 1 || got["f-py"] != "handled l-rpm accepted" {
			t.Errorf("findings %v, want the newer decision, f-py, on l-rpm", got)
		}
	})
}

// A person's answer on a part goes to the row that stands (M6): it becomes the answer of that row's question of the CVE and kind when
// the row has none or an older one; the row's newer answer stays; the part keeps no answered question.
func TestSourceParts_AnAnswerOnAPartMovesToTheLineThatStands(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-71007"
	question := func(id, line, answer, at string) string {
		vals := "'" + id + "', 'a-rocky', '" + line + "', '" + cve + "', 'version', '{}', 1, '2026-01-01T00:00:00.000Z', "
		if answer == "" {
			return vals + "NULL, NULL, NULL"
		}
		return vals + "'" + answer + "', 'anna@example.com', '" + at + "'"
	}
	for name, c := range map[string]struct {
		rows []string
		want string // the answer on l-rpm
	}{
		"the row that stands has no question": {rows: []string{question("q-part", "l-rpm-libs", "4.16.1.3", "2026-02-01T00:00:00.000Z")}, want: "4.16.1.3"},
		"its question is not answered": {rows: []string{question("q-part", "l-rpm-libs", "4.16.1.3", "2026-02-01T00:00:00.000Z"),
			question("q-own", "l-rpm", "", "")}, want: "4.16.1.3"},
		"its answer is older": {rows: []string{question("q-part", "l-rpm-libs", "4.16.1.3", "2026-02-01T00:00:00.000Z"),
			question("q-own", "l-rpm", "4.16.0", "2026-01-15T00:00:00.000Z")}, want: "4.16.1.3"},
		"its answer is newer": {rows: []string{question("q-part", "l-rpm-libs", "4.16.1.3", "2026-02-01T00:00:00.000Z"),
			question("q-own", "l-rpm", "4.16.2", "2026-03-01T00:00:00.000Z")}, want: "4.16.2"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
				// the line that stands exists (the test database makes a parent row for what a finding or a question is written on)
				if err := writeTestFinding(t.Context(), tx, Finding{ID: "f-other", AssetID: "a-rocky", CVE: "CVE-2026-79999", SoftwareID: "l-rpm", FirstSeen: t0}); err != nil {
					return err
				}
				for _, r := range c.rows {
					if _, err := tx.ExecContext(t.Context(), `INSERT INTO fnd_question (id, asset_id, software_id, cve, kind, detail, cves, asked_at, answer, answered_by, answered_at) VALUES (`+r+`)`); err != nil { //nolint:gosec // rows written by this test, no outside input
						return err
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			foldNow(t, e, rpmGroup(rpm43, py16)...)
			var lines []string
			rows, err := e.db.Reader().QueryContext(t.Context(), `SELECT software_id || ' ' || ifnull(answer, '') FROM fnd_question WHERE asset_id = 'a-rocky' ORDER BY 1`)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var l string
				if err := rows.Scan(&l); err != nil {
					t.Fatal(err)
				}
				lines = append(lines, l)
			}
			_ = rows.Close()
			if !slices.Equal(lines, []string{"l-rpm " + c.want}) {
				t.Errorf("questions %v, want one on l-rpm answered %q", lines, c.want)
			}
		})
	}
}

// rockyEnv is a findings service with the Rocky server a-rocky and vulns as the entries; match runs its pass with rows.
func rockyEnv(t *testing.T, vulns ...Vuln) (*env, func(rows ...Software) UpsertResult) {
	t.Helper()
	e := newEnv(t)
	e.feeds.vulns = vulns
	e.inv.assets["a-rocky"] = AssetView{ID: "a-rocky", Hostname: ptr("rocky"), IP: "192.0.2.9", Kind: "server"}
	return e, func(rows ...Software) UpsertResult {
		t.Helper()
		e.inv.mu.Lock()
		e.inv.match["a-rocky"] = rocky(rows...)
		e.inv.mu.Unlock()
		res, err := e.svc.OnMatchChanged(t.Context(), "a-rocky")
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
}

// The closing gate reads the group too (review M1): a finding a fix opened that only a part is listed under closes once every binary
// carries the fix, as a single row's does, never held open for want of a proof on the row that stands.
func TestSourceParts_RedHatTheGateClosesWithAFixOnlyAPartIsListedFor(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-71008"
	e, match := rockyEnv(t, rhelHole(cve, rhelFix("rpm-libs", rpm44)))
	res := match(rpmGroup(rpm43, py16)...)
	if len(res.Created) != 1 {
		t.Fatalf("the test needs the group's one finding: %+v", res)
	}
	e.advance(time.Hour)
	match(rpmGroup(rpm44, py16)...)
	got := foldNow(t, e, rpmGroup(rpm44, py16)...)
	if len(got) != 1 || !strings.HasPrefix(got[res.Created[0]], "handled l-rpm ") {
		t.Errorf("findings %v, want %s closed on l-rpm (as a single row's closes)", got, res.Created[0])
	}
}

// A part's triage stands beside the row's own fix: the finding stays open (the family is still deciding for one binary of the source).
func TestSourceParts_RedHatASiblingsTriageBlocksTheFixedProof(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-71009"
	triage := DistroFix{Distro: DistroRHEL, Release: "9", Package: "python3-rpm", Status: distroTriage}
	e, match := rockyEnv(t, rhelHole(cve, rhelFix("rpm", rpm44), rhelFix("rpm-libs", rpm44), triage))
	res := match(rpmGroup(rpm43, py16)...)
	if len(res.Created) != 1 {
		t.Fatalf("the test needs the group's one finding: %+v", res)
	}
	e.advance(time.Hour)
	match(rpmGroup(rpm44, py16)...)
	if got := foldNow(t, e, rpmGroup(rpm44, py16)...); got[res.Created[0]] != "open l-rpm " {
		t.Errorf("findings %v, want %s still open on l-rpm", got, res.Created[0])
	}
}

// A switch to rows that name no source rpm (an agent without the column: an older one, Wazuh, the package reporter) undoes the group,
// and the row that stood for it no longer reads its siblings' names: the group's finding goes to the binary that now finds the flaw (of
// the same release, sourceLines), so the device keeps exactly one open finding of the CVE, and none once the update reaches it (review M1).
func TestSourceParts_RedHatRowsThatLoseTheSourceRPMKeepOneFinding(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-71010"
	e, match := rockyEnv(t, rhelHole(cve, rhelFix("rpm-libs", rpm44)))
	res := match(rpmGroup(rpm43, py16)...)
	if len(res.Created) != 1 {
		t.Fatalf("the test needs the group's one finding: %+v", res)
	}
	f1 := res.Created[0]
	plain := func(rpmRel string) []Software {
		rows := rpmGroup(rpmRel, py16)
		for i := range rows {
			rows[i].Meta.SourcePackage = ""
		}
		return rows
	}
	e.advance(time.Hour)
	if res := match(plain(rpm43)...); len(res.Created) != 0 {
		t.Errorf("rows without the source rpm: %d findings created, want the group's to move", len(res.Created))
	}
	if got := foldNow(t, e, plain(rpm43)...); len(got) != 1 || got[f1] != "open l-rpm-libs " {
		t.Errorf("findings %v, want %s alone, open on l-rpm-libs", got, f1)
	}
	e.advance(time.Hour)
	match(plain(rpm44)...)
	for id, v := range foldNow(t, e, plain(rpm44)...) {
		if strings.HasPrefix(v, "open") {
			t.Errorf("after the update: %s is %q, want none open", id, v)
		}
	}
}

// Red Hat's document rule (rhelUnlisted) on a row that stands for a group reads the fixes other releases list under every binary: a
// fix listed in release 8 under openssl-libs only, above the installed build, keeps the pair asked, as it does for openssl itself; a
// fix below the installed build leaves the rule to rule the pair out.
func TestSourceParts_RedHatDocumentRuleReadsEveryBinary(t *testing.T) {
	t.Parallel()
	group := func(evr string) Asset {
		ssl := rhelSSL(evr)
		ssl.Meta = observe.PkgMeta{Origin: observe.OriginDistribution, Vendor: "Rocky Enterprise Software Foundation", SourcePackage: "openssl"}
		return Asset{ID: "d-1", Name: "host-01", OS: silRocky, AgentOS: silRocky, Software: []Software{ssl, rpmBin("openssl-libs", "openssl", evr)}}
	}
	fixedIn8 := func(fixed string) Vuln {
		v := rhelHeartbleed(true, "6", "7")
		v.Distro = []DistroFix{silRow(DistroRHEL, "8", "openssl-libs", "fixed", fixed)}
		return v
	}
	for _, c := range []struct {
		name, evr, fixed, want string
	}{
		{"installed below the fix another release lists under a part", "1:1.0.2k-1.el9", "1:1.1.1k-9.el8", "asked distro_other_releases"},
		{"installed above it", "1:3.0.7-27.el9", "1:1.1.1k-9.el8", "ruled out distro_unlisted"},
	} {
		v := fixedIn8(c.fixed)
		if got := silOutcome(t, group(c.evr), []Vuln{v})[v.CVE]; got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
