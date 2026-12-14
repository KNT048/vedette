package feeds

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/rpmver"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
)

// testdata/redhat and testdata/alma hold records of OSV.dev's Red Hat and AlmaLinux all.zip as served on 2026-12-03, unmodified but
// for the file names (':' written as '_'; the archive's own names are used inside the test archives): Red Hat Security Data, CC BY 4.0,
// and AlmaLinux errata, MIT, converted by OSV.dev (THIRD_PARTY_NOTICES.md).
//   - RHSA-2021:0218: sudo on RHEL 8 BaseOS for CVE-2021-3156, with its -debuginfo and -debugsource packages.
//   - RHSA-2021:0227: the same CVE for RHEL 6 extended life support only (a stream not read).
//   - RHSA-2026:15978: two kpatch packages of RHEL 9 for CVE-2026-31431.
//   - ALSA-2026:A001: AlmaLinux's own kernel fix of CVE-2026-31431 for AlmaLinux 8 (4.18.0-553.121.1), before Red Hat's.
//   - ALSA-2026:13577: the later kernel advisory (4.18.0-553.123.1) that names CVE-2026-31431 again with six other CVEs.
//   - ALSA-2026:A003: CVE-2026-31431 for AlmaLinux 10 only (a release not read).

// rpmRecords is the zip of real records of dir, each under its archive name (the fixture's '_' back to ':'), with a folder and a
// file that is no record.
func rpmRecords(t testing.TB, dir string, ids ...string) []byte {
	t.Helper()
	files := [][2]string{{"advisories/", ""}, {"README.txt", "not read"}}
	for _, id := range ids {
		files = append(files, [2]string{id + ".json", testFile(t, dir+"/"+strings.ReplaceAll(id, ":", "_")+".json")})
	}
	return alpineZip(t, files...)
}

func redhatRecords(t testing.TB) []byte {
	return rpmRecords(t, "redhat", "RHSA-2021:0218", "RHSA-2021:0227", "RHSA-2026:15978")
}

func almaRecords(t testing.TB) []byte {
	return rpmRecords(t, "alma", "ALSA-2026:A001", "ALSA-2026:13577", "ALSA-2026:A003")
}

var rhelKEV = DistroWant{KEV: map[string]bool{"CVE-2021-3156": true, "CVE-2026-31431": true}}

// rowsByKey is the rows as "release package CVE" → fixed version; a row of another distribution or status fails the test.
func rowsByKey(t *testing.T, rows []DistroFix) map[string]string {
	t.Helper()
	got := map[string]string{}
	for _, r := range rows {
		if r.Distro != DistroRHEL || r.Status != DistroFixed || r.Pro || r.Reason != "" {
			t.Errorf("row %+v", r)
		}
		k := r.Release + " " + r.Package + " " + r.CVE
		if got[k] != "" {
			got[k] += ","
		}
		got[k] += r.Fixed // sorted (the parser's order)
	}
	return got
}

// Red Hat's records give the binary package's fixed epoch:version-release per major release of the mainline streams: debug packages
// and other streams (RHEL 6 extended life support) keep no row and are not rejected.
func TestParseRedHatOSV(t *testing.T) {
	t.Parallel()
	res, err := ParseRedHatOSV(bytes.NewReader(redhatRecords(t)), rhelKEV)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"8 sudo CVE-2021-3156":                          "0:1.8.29-6.el8_3.1",
		"9 kpatch-patch-5_14_0-611_36_1 CVE-2026-31431": "0:1-1.el9_7",
		"9 kpatch-patch-5_14_0-611_9_1 CVE-2026-31431":  "0:1-4.el9_7",
	}
	if got := rowsByKey(t, res.Rows); !maps.Equal(got, want) || res.Accepted != 3 || res.Rejected != 0 {
		t.Errorf("rows %v, accepted %d, rejected %d %+v; want %v", got, res.Accepted, res.Rejected, res.Reasons, want)
	}
}

// AlmaLinux's records: AlmaLinux 8's kernel fix of CVE-2026-31431 comes in two advisories, its own early one (553.121.1) and Red Hat's
// rebuild (553.123.1): both are kept, a row per fix. AlmaLinux 10 is not read. A tier CVE keeps
// the rows of the devices' packages in the devices' releases only.
func TestParseAlmaOSV(t *testing.T) {
	t.Parallel()
	want := rhelKEV
	want.Tier = map[string]bool{"CVE-2024-41073": true}
	want.Packages = map[string]bool{"kernel": true, "kpatch": true}
	want.Releases = map[string]bool{"8": true}
	res, err := ParseAlmaOSV(bytes.NewReader(almaRecords(t)), want)
	if err != nil {
		t.Fatal(err)
	}
	got := rowsByKey(t, res.Rows)
	kev := 0
	for k, v := range got {
		if strings.HasSuffix(k, " CVE-2026-31431") {
			kev++
			if !strings.HasPrefix(k, "8 ") || !strings.HasPrefix(v, "4.18.0-553.121.1.el8_10") {
				t.Errorf("%s: %s, want the earlier fix 4.18.0-553.121.1.el8_10 first", k, v)
			}
		}
	}
	if kev != 30 || got["8 kernel CVE-2024-41073"] != "4.18.0-553.123.1.el8_10" || len(got) != 31 || res.Accepted != 3 || res.Rejected != 0 {
		t.Errorf("%d rows of the KEV CVE, %d rows, tier %q, accepted %d, rejected %d", kev, len(got), got["8 kernel CVE-2024-41073"], res.Accepted, res.Rejected)
	}
	want.Releases = map[string]bool{"9": true} // no device runs AlmaLinux 8: the tier CVE keeps nothing
	if res, err := ParseAlmaOSV(bytes.NewReader(almaRecords(t)), want); err != nil || len(rowsByKey(t, res.Rows)) != 30 {
		t.Errorf("devices on 9: %d rows, %v", len(res.Rows), err)
	}
}

// rhelRec is a Red Hat record of advisory id about cves (upstream), each affected entry "ecosystem|package|fixed".
func rhelRec(id string, cves []string, affected ...string) string {
	var a []string
	for _, x := range affected {
		p := strings.Split(x, "|")
		a = append(a, fmt.Sprintf(`{"package":{"name":%q,"ecosystem":%q,"purl":"pkg:rpm/redhat/%s"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}]}`,
			p[1], p[0], p[1], p[2]))
	}
	up, _ := json.Marshal(cves)
	return `{"schema_version":"1.9.2","id":"` + id + `","upstream":` + string(up) + `,"affected":[` + strings.Join(a, ",") + `]}`
}

const (
	rh9  = "Red Hat:enterprise_linux:9::appstream"
	rh9b = "Red Hat:enterprise_linux:9::baseos"
	rh8  = "Red Hat:enterprise_linux:8::appstream"
)

// Several advisories that fix one CVE in one package of one release leave a row each: one CVE is fixed on several build lines of a
// package (module streams, a rebase inside the release), and findings reads the installed build's own line. Ids that are not CVEs are left out; related CVEs count. A name or
// version rpm would not write drops its row only (counted), never the record or the pull; a withdrawn record keeps nothing; an
// extended support stream and RHEL 10 are not read.
func TestParseRedHatOSV_EveryFixOfAReleasePackageAndCVE(t *testing.T) {
	t.Parallel()
	cve := []string{"CVE-2026-0001"}
	res, err := ParseRedHatOSV(bytes.NewReader(alpineZip(t,
		[2]string{"RHSA-2026:0001.json", rhelRec("RHSA-2026:0001", cve,
			rh9+"|NetworkManager|1:1.46.0-26.el9_4", rh9+"|nodejs|1:20.11.1-1.module+el9.4.0+21000+0123abcd",
			rh9+"|NetworkManager-debuginfo|1:1.46.0-26.el9_4", "Red Hat:rhel_eus:9.2::baseos|openssl|1:3.0.7-20.el9_2",
			"Red Hat:enterprise_linux:10.1|openssl|1:3.2.2-6.el10_1", rh9b+"|bad name|1:1.0-1.el9", rh9b+"|curl|7.76.1")}, // no release
		[2]string{"RHSA-2026:0002.json", rhelRec("RHSA-2026:0002", cve, rh9+"|NetworkManager|1:1.46.0-20.el9_4", rh9+"|nodejs|1:20.12.2-1.el9")},
		[2]string{"RHSA-2026:0003.json", rhelRec("RHSA-2026:0003", cve, rh9+"|NetworkManager|1:1.46.0-30.el9", rh9+"|nodejs|1:20.10.0-1.module+el9.3.0+20000+0123abcd",
			rh8+"|nodejs|1:20.10.0-1.module+el8.9.0+20000+0123abcd", rh8+"|nodejs|1:20.9.0-1.module+el8.9.0+19000+0123abcd")},
		[2]string{"RHSA-2026:0004.json", `{"id":"RHSA-2026:0004","withdrawn":"2026-11-10T00:00:00Z","upstream":["CVE-2026-0001"],"affected":[{"package":{"name":"curl","ecosystem":"` + rh9b + `"},"ranges":[{"events":[{"fixed":"0:7.76.1-30.el9"}]}]}]}`},
		[2]string{"RHBA-2026:0005.json", strings.Replace(rhelRec("RHBA-2026:0005", []string{"GO-2026-4001"}, rh9b+"|git|0:2.47.3-1.el9_6"), `"affected"`, `"related":["CVE-2026-0002","not a CVE"],"affected"`, 1)},
		[2]string{"RHSA-2026:0006.json", rhelRec("RHSA-2026:0007", cve, rh9b+"|curl|0:7.76.1-30.el9")}, // the record of another advisory
	)), DistroWant{KEV: map[string]bool{"CVE-2026-0001": true, "CVE-2026-0002": true}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"9 NetworkManager CVE-2026-0001": "1:1.46.0-20.el9_4,1:1.46.0-26.el9_4,1:1.46.0-30.el9",
		"9 nodejs CVE-2026-0001":         "1:20.10.0-1.module+el9.3.0+20000+0123abcd,1:20.11.1-1.module+el9.4.0+21000+0123abcd,1:20.12.2-1.el9",
		"8 nodejs CVE-2026-0001":         "1:20.10.0-1.module+el8.9.0+20000+0123abcd,1:20.9.0-1.module+el8.9.0+19000+0123abcd",
		"9 git CVE-2026-0002":            "0:2.47.3-1.el9_6",
	}
	if got := rowsByKey(t, res.Rows); !maps.Equal(got, want) || res.Accepted != 5 || res.Rejected != 3 {
		t.Errorf("rows %v, accepted %d, rejected %d %+v; want %v", got, res.Accepted, res.Rejected, res.Reasons, want)
	}
	reasons := fmt.Sprint(res.Reasons)
	for _, s := range []string{`"bad name"`, `"7.76.1"`, `"RHSA-2026:0006": not an OSV record of this advisory`} {
		if !strings.Contains(reasons, s) {
			t.Errorf("reasons %s: no %s", reasons, s)
		}
	}
}

// A tier CVE keeps the rows of the binary packages the devices run, by their name as rpm writes it (case kept), in the devices' releases.
func TestParseRedHatOSV_TierRowsOfTheDevicesPackages(t *testing.T) {
	t.Parallel()
	want := DistroWant{KEV: map[string]bool{}, Tier: map[string]bool{"CVE-2026-0003": true}, Packages: map[string]bool{"NetworkManager": true, "libX11": true},
		Releases: map[string]bool{"9": true}}
	res, err := ParseRedHatOSV(bytes.NewReader(alpineZip(t, [2]string{"RHSA-2026:0010.json", rhelRec("RHSA-2026:0010", []string{"CVE-2026-0003"},
		rh9+"|NetworkManager|1:1.46.0-26.el9_4", rh8+"|NetworkManager|1:1.40.16-15.el8_9", rh9+"|networkmanager|1:1.46.0-26.el9_4", rh9+"|curl|0:7.76.1-30.el9",
		rh9+"|libX11|0:1.7.0-9.el9")})), want)
	if err != nil {
		t.Fatal(err)
	}
	if got := rowsByKey(t, res.Rows); !maps.Equal(got, map[string]string{"9 NetworkManager CVE-2026-0003": "1:1.46.0-26.el9_4", "9 libX11 CVE-2026-0003": "0:1.7.0-9.el9"}) {
		t.Errorf("rows %v", got)
	}
	// the stored keep list keeps an rpm name's case for RHEL only (an agent's name is untrusted: the rpm name rule still applies)
	dev := DistroDevices{Packages: map[string]bool{"NetworkManager": true, "libX11": true, "openssl": true, "bad name": true, "-x": true}, Releases: map[string]bool{"9": true}}
	if got := distroKeep(dev, DistroRHEL); !slices.Equal(got, []string{"@9", "NetworkManager", "libX11", "openssl"}) {
		t.Errorf("RHEL keep list %v", got)
	}
	if got := distroKeep(dev, DistroDebian); !slices.Equal(got, []string{"@9", "openssl"}) {
		t.Errorf("Debian keep list %v", got)
	}
}

// The zip is read fail-closed: a cut or foreign archive, one where no file name is an advisory's record, one whose end record lists
// too many files, or one with no fixed version of a RHEL 8 or 9 package for any CVE (a renamed ecosystem, a renamed field: a format
// change never stores nothing) fails the pull. A file over the cap is rejected alone.
func TestParseRPMOSVFailsClosed(t *testing.T) {
	t.Parallel()
	whole := redhatRecords(t)
	ok := rhelRec("RHSA-2026:0001", []string{"CVE-2026-0001"}, rh9b+"|curl|0:7.76.1-30.el9")
	for name, body := range map[string][]byte{
		"cut short": whole[:len(whole)-40], "not a zip": []byte("<html>"), "xz": xzTar(t, [2]string{"a", "b"}),
		"no advisory record":  alpineZip(t, [2]string{"osv/RHSA-2026:0001.json", ok}, [2]string{"RHSA-2026-0001.json", ok}, [2]string{"ALSA-2026:0001.json", ok}),
		"renamed ecosystem":   alpineZip(t, [2]string{"RHSA-2026:0001.json", strings.ReplaceAll(ok, "enterprise_linux:9::baseos", "enterprise_linux:9:baseos")}),
		"renamed CVE field":   alpineZip(t, [2]string{"RHSA-2026:0001.json", strings.ReplaceAll(ok, `"upstream"`, `"cves"`)}),
		"renamed fixed event": alpineZip(t, [2]string{"RHSA-2026:0001.json", strings.ReplaceAll(ok, `"fixed"`, `"fixed_in"`)}),
		"only other streams":  rpmRecords(t, "redhat", "RHSA-2021:0227"),
	} {
		if _, err := ParseRedHatOSV(bytes.NewReader(body), rhelKEV); !errors.Is(err, ErrBadSample) {
			t.Errorf("%s: %v, want ErrBadSample", name, err)
		}
	}
	// AlmaLinux: the same rules with its own names and caps
	if _, err := ParseAlmaOSV(bytes.NewReader(redhatRecords(t)), rhelKEV); !errors.Is(err, ErrBadSample) || !strings.Contains(err.Error(), "ALSA-") {
		t.Errorf("Red Hat's archive read as AlmaLinux's: %v", err)
	}
	if _, err := ParseAlmaOSV(bytes.NewReader(rpmRecords(t, "alma", "ALSA-2026:A003")), rhelKEV); !errors.Is(err, ErrBadSample) {
		t.Errorf("AlmaLinux 10 only: %v", err)
	}
	alma := `{"id":"ALSA-2026:0002","upstream":["CVE-2026-0001"],"affected":[{"package":{"name":"curl","ecosystem":"AlmaLinux:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"7.76.1-30.el9"}]}]}]}`
	big := alpineZip(t, [2]string{"ALSA-2026:0001.json", strings.Repeat(" ", int(almaZipLimits.maxEntry)+1) + "{}"}, [2]string{"ALSA-2026:0002.json", alma})
	if res, err := ParseAlmaOSV(bytes.NewReader(big), rhelKEV); err != nil || res.Rejected != 1 || res.Accepted != 1 || len(res.Rows) != 0 ||
		!strings.Contains(res.Reasons[0].Example, "larger than 1 MiB") {
		t.Errorf("a file over 1 MiB: %+v %v", res, err)
	}
	var many [][2]string
	for i := range almaZipLimits.maxFiles + 1 {
		many = append(many, [2]string{fmt.Sprintf("f%d", i), ""})
	}
	if _, err := ParseAlmaOSV(bytes.NewReader(alpineZip(t, many...)), rhelKEV); !errors.Is(err, ErrBadSample) || !strings.Contains(err.Error(), "files") {
		t.Errorf("%d files: %v", almaZipLimits.maxFiles+1, err)
	}
}

// redhat-osv and alma-osv are fetched only while a device states Red Hat Enterprise Linux, Rocky Linux or AlmaLinux, even before their
// first fill, so a box without one never contacts OSV.dev for them; then they keep the CISA list's CVEs, send their validators back (304
// keeps the rows) and findings reads their rows with the others.
func TestRHELPullOnlyWhileADeviceStatesRHEL(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only(redhatOSVFeedID, almaOSVFeedID)
	e.mirror(redhatOSVFeedID, o.url("/Red%20Hat/all.zip"))
	e.mirror(almaOSVFeedID, o.url("/AlmaLinux/all.zip"))
	o.body("/Red Hat/all.zip", `"r1"`, string(redhatRecords(t)))
	o.body("/AlmaLinux/all.zip", `"a1"`, string(almaRecords(t)))
	e.loadKEV()
	applyV(t, e.db, e.clock(), "cisa-kev", []Vuln{vuln("CVE-2021-3156", "Sudo project", "sudo", "2026-11-06")}, false)
	inv := &distroInv{got: map[string]map[string]bool{DistroAlpine: {"openssl": true}}}
	e.svc.Inventory = inv
	const note = "Not updated: no Red Hat Enterprise Linux, Rocky Linux or AlmaLinux device now. Vedette fetches it on the next check after a device's agent or SNMP answer, or a person, says it runs one of them."
	requests := func() int { return o.count("/Red Hat/all.zip") + o.count("/AlmaLinux/all.zip") }
	for range 2 { // never filled, no RHEL device: nothing is fetched or recorded, and the next tick asks again
		if err := e.runPull(t.Context()); err != nil {
			t.Fatal(err)
		}
		e.setNow(e.clock().Add(10 * time.Minute))
	}
	for _, id := range []string{redhatOSVFeedID, almaOSVFeedID} {
		if f := e.svc.live(t.Context(), e.feed(id)); requests() != 0 || f.Status != "never" || f.Error == nil || *f.Error != note {
			t.Fatalf("%s, no RHEL device: %d requests, feed %+v", id, requests(), f)
		}
	}
	// an inventory that cannot be read, or none, never opens the gate
	inv.err = errors.New("database is locked")
	if err := e.svc.Fetch(t.Context(), redhatOSVFeedID); err != nil || requests() != 0 {
		t.Fatalf("inventory read error: %v, %d requests", err, requests())
	}
	inv.err = nil
	e.svc.Inventory = e.inv // no DistroLister
	if err := e.svc.Fetch(t.Context(), almaOSVFeedID); err != nil || requests() != 0 {
		t.Fatalf("no lister: %v, %d requests", err, requests())
	}
	e.svc.Inventory = inv
	state := func() (loading, on bool) {
		t.Helper()
		l, err := e.svc.st.DistroLoading(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		o, err := e.svc.st.DistroOn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return l[DistroRHEL], o[DistroRHEL]
	}
	if l, on := state(); !l || !on {
		t.Fatalf("on and never filled: loading %v, on %v", l, on)
	}
	inv.got = map[string]map[string]bool{DistroRHEL: {"sudo": true}} // a Rocky Linux device's agent
	inv.rel = map[string]map[string]bool{DistroRHEL: {"8": true}}
	for _, id := range []string{redhatOSVFeedID, almaOSVFeedID} {
		if err := e.svc.Fetch(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	if l, on := state(); l || !on {
		t.Fatalf("filled: loading %v, on %v", l, on)
	}
	f := e.svc.live(t.Context(), e.feed(redhatOSVFeedID))
	if requests() != 2 || f.Status != "ok" || f.Error == nil || *f.Error != "Counts one record per package, release and CVE: 1 exploited CVE." || f.Records == nil || *f.Records != 1 {
		t.Fatalf("a RHEL device: %d requests, feed %+v %q", requests(), f, deref(f.Error))
	}
	if a := e.feed(almaOSVFeedID); a.Status != "ok" || a.Records == nil || *a.Records != 0 { // AlmaLinux's records hold no CVE of this box's list
		t.Fatalf("alma-osv: %+v", a)
	}
	fixes, err := e.svc.st.DistroFixes(t.Context())
	if err != nil || len(fixes) != 1 || len(fixes["CVE-2021-3156"]) != 1 ||
		fixes["CVE-2021-3156"][0] != (DistroFix{Distro: DistroRHEL, Release: "8", Package: "sudo", CVE: "CVE-2021-3156", Status: DistroFixed, Fixed: "0:1.8.29-6.el8_3.1"}) {
		t.Fatalf("findings reads %v %v", fixes, err)
	}
	e.setNow(e.clock().Add(25 * time.Hour)) // due again, unchanged: 304, rows kept
	if err := e.runPull(t.Context()); err != nil {
		t.Fatal(err)
	}
	if requests() != 4 || rowsOf(t, e.db, "feeds_distro_fix") != 1 || e.feed(redhatOSVFeedID).Status != "ok" {
		t.Fatalf("after 304: %d requests, %d rows", requests(), rowsOf(t, e.db, "feeds_distro_fix"))
	}
	// one feed off: the other still decides; both off: not loading and not on (findings asks)
	if c, b := e.put(redhatOSVFeedID, `{"enabled":false}`); c != 200 {
		t.Fatalf("turned off: %d %v", c, b)
	}
	if l, on := state(); l || !on {
		t.Fatalf("redhat-osv off, alma-osv loaded: loading %v, on %v", l, on)
	}
	if c, b := e.put(almaOSVFeedID, `{"enabled":false}`); c != 200 {
		t.Fatalf("turned off: %d %v", c, b)
	}
	if l, on := state(); l || on {
		t.Fatalf("both off: loading %v, on %v", l, on)
	}
}

// Migration 0015 widens feeds_distro_fix's distro CHECK to 'rhel': the rows already stored stay as they were, with their indexes,
// and the other CHECKs still hold.
func TestMigrationWidensTheDistroCheck(t *testing.T) {
	t.Parallel()
	body, err := fs.ReadFile(Migrations, "0015_feeds_distro_rhel.sql")
	if err != nil {
		t.Fatal(err)
	}
	up := strings.TrimPrefix(string(body), "-- +goose Up\n")
	_, db := newStore(t)
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status, fixed_version, pro, reason) VALUES
('debian-tracker', 'debian', '12', 'openssh', 'CVE-2026-0001', 'open', NULL, 0, 'postponed'),
('redhat-osv', 'rhel', '9', 'NetworkManager', 'CVE-2026-0001', 'fixed', '1:1.46.0-26.el9_4', 0, '')`)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(t.Context(), up) // run again over stored rows: the rebuild keeps them
		return err
	})
	if n := count(t, db, `SELECT count(*) FROM feeds_distro_fix WHERE (distro = 'debian' AND reason = 'postponed' AND fixed_version IS NULL) OR (distro = 'rhel' AND fixed_version = '1:1.46.0-26.el9_4')`); n != 2 {
		t.Fatalf("%d rows kept", n)
	}
	if n := count(t, db, `SELECT count(*) FROM sqlite_master WHERE type = 'index' AND tbl_name = 'feeds_distro_fix' AND name IN ('feeds_distro_fix_cve_idx', 'feeds_distro_fix_package_idx')`); n != 2 {
		t.Fatalf("%d indexes", n)
	}
	for _, bad := range [][]any{{"suse", "15", "1-1"}, {"rhel", "9", nil}} { // another distribution; a fix with no version
		if err := db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status, fixed_version, pro, reason)
VALUES ('redhat-osv', ?, ?, 'curl', 'CVE-2026-0002', 'fixed', ?, 0, '')`, bad...)
			return err
		}); err == nil {
			t.Errorf("%v was stored", bad)
		}
	}
}

// FuzzParseRedHatEntry fuzzes one record of the archive (the zip layer is the library's): a bad record never fails the archive when
// another record is good, and every row is one feeds_distro_fix accepts with a version rpm reads.
func FuzzParseRedHatEntry(f *testing.F) {
	f.Add([]byte(testFile(f, "redhat/RHSA-2021_0218.json")))
	f.Add([]byte(rhelRec("RHSA-2026:0001", []string{"CVE-2026-0001"}, rh9+"|nodejs|1:20.10.0-1.module+el9.3.0+20000+0123abcd")))
	good := rhelRec("RHSA-2026:0002", []string{"CVE-2026-0002"}, rh9b+"|curl|0:7.76.1-30.el9")
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := ParseRedHatOSV(bytes.NewReader(alpineZip(t, [2]string{"RHSA-2026:0001.json", string(data)}, [2]string{"RHSA-2026:0002.json", good})),
			DistroWant{KEV: map[string]bool{"CVE-2026-0001": true, "CVE-2026-0002": true, "CVE-2021-3156": true}})
		if err != nil {
			t.Fatalf("a bad record failed the whole archive: %v", err)
		}
		for _, r := range res.Rows {
			e, ok := rpmver.Parse(r.Fixed)
			if r.Distro != DistroRHEL || !cveIDRE.MatchString(r.CVE) || len(r.CVE) > 32 || !rpmPackageRE.MatchString(r.Package) || (r.Release != "8" && r.Release != "9") ||
				r.Status != DistroFixed || !ok || e.Release == "" || len(r.Fixed) > 100 {
				t.Fatalf("row %+v", r)
			}
		}
	})
}

// The parse of OSV.dev's whole Red Hat archive, measured for its time and peak heap, with a box's realistic want: every CVE of the
// archive's mainline records on the CISA list (an upper bound: the list holds about 1,500), and the tier CVEs of 300 packages of
// RHEL 9. Run with VEDETTE_REDHAT_ZIP=<path to all.zip>; skipped otherwise.
func TestParseRedHatOSV_WholeArchive(t *testing.T) {
	path := os.Getenv("VEDETTE_REDHAT_ZIP")
	if path == "" {
		t.Skip("VEDETTE_REDHAT_ZIP is not set")
	}
	b, err := os.ReadFile(path) //nolint:gosec // a path the person running the test gives
	if err != nil {
		t.Fatal(err)
	}
	dec, almaDec := ParseRedHatOSV, os.Getenv("VEDETTE_ALMA") != ""
	if almaDec {
		dec = ParseAlmaOSV
	}
	// the want: CISA's list is about 1,500 CVEs (kev.json in testdata/samples holds a few); a real box's is read when given
	kev := map[string]bool{}
	if p := os.Getenv("VEDETTE_KEV_JSON"); p != "" {
		raw, err := os.ReadFile(p) //nolint:gosec // a path the person running the test gives
		if err != nil {
			t.Fatal(err)
		}
		cat, err := ParseKEV(raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range cat.Vulns {
			kev[v.CVE] = true
		}
	}
	tier := map[string]bool{}
	pkgs := map[string]bool{}
	for i, p := range strings.Fields(rhelBoxPackages) {
		if i < 300 {
			pkgs[p] = true
		}
	}
	for y := 2025; y <= 2026; y++ { // every CVE id of the last two years the archive could name: an upper bound of the tier
		for n := 1; n <= 70_000; n++ {
			tier[fmt.Sprintf("CVE-%d-%d", y, n)] = true
		}
	}
	want := DistroWant{KEV: kev, Tier: tier, Packages: pkgs, Releases: map[string]bool{"9": true}}
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	stop := make(chan struct{})
	peak := make(chan uint64)
	go func() {
		var m runtime.MemStats
		var top uint64
		for {
			select {
			case <-stop:
				peak <- top
				return
			case <-time.After(20 * time.Millisecond):
				runtime.ReadMemStats(&m)
				top = max(top, m.HeapInuse)
			}
		}
	}()
	start := time.Now()
	res, err := dec(bytes.NewReader(b), want)
	took := time.Since(start)
	close(stop)
	top := <-peak
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("alma %v: %d MB archive, %d KEV CVEs, %d packages: %d rows, accepted %d, rejected %d %v; %v, peak heap in use %d MB (before %d MB)",
		almaDec, len(b)>>20, len(kev), len(pkgs), len(res.Rows), res.Accepted, res.Rejected, res.Reasons, took.Round(time.Millisecond), top>>20, before.HeapInuse>>20)
}

// rhelBoxPackages are binary packages of a RHEL 9 server, for the measure above.
const rhelBoxPackages = `NetworkManager NetworkManager-libnm NetworkManager-team NetworkManager-tui acl alternatives audit audit-libs authselect
authselect-libs basesystem bash bind-libs bind-license bind-utils binutils bzip2-libs c-ares ca-certificates chrony coreutils
coreutils-common cpio cracklib cracklib-dicts cronie cronie-anacron crontabs crypto-policies crypto-policies-scripts cryptsetup-libs
curl cyrus-sasl-lib dbus dbus-broker dbus-common dbus-libs device-mapper device-mapper-libs dhcp-client dhcp-common diffutils
dnf dnf-data dnf-plugins-core dracut dracut-config-rescue dracut-network dracut-squash e2fsprogs e2fsprogs-libs elfutils-debuginfod-client
elfutils-default-yama-scope elfutils-libelf elfutils-libs ethtool expat file file-libs filesystem findutils firewalld firewalld-filesystem
fuse-libs gawk gdbm-libs gettext gettext-libs glib2 glibc glibc-common glibc-gconv-extra glibc-langpack-en glibc-minimal-langpack gmp
gnupg2 gnutls gobject-introspection gpgme grep groff-base grub2-common grub2-pc grub2-pc-modules grub2-tools grub2-tools-minimal
grubby gzip hostname hwdata inih initscripts-service ipcalc iproute iproute-tc iptables-libs iptables-nft iputils irqbalance jansson
jq json-c json-glib kbd kbd-misc kernel kernel-core kernel-modules kernel-modules-core kernel-tools kernel-tools-libs kexec-tools
keyutils keyutils-libs kmod kmod-libs kpartx krb5-libs less libacl libarchive libassuan libattr libbasicobjects libblkid libbpf
libbrotli libcap libcap-ng libcbor libcollection libcom_err libcomps libcurl libdaemon libdb libdhash libdnf libeconf libedit libestr
libevent libfastjson libfdisk libffi libfido2 libgcc libgcrypt libgomp libgpg-error libidn2 libini_config libkcapi libkcapi-hmaccalc
libksba libldb libmaxminddb libmnl libmodulemd libmount libndp libnetfilter_conntrack libnfnetlink libnftnl libnghttp2 libnl3
libnl3-cli libpath_utils libpipeline libpsl libpwquality libref_array librepo libreport-filesystem libseccomp libselinux
libselinux-utils libsemanage libsepol libsigsegv libsmartcols libsolv libss libssh libssh-config libsss_certmap libsss_idmap
libsss_nss_idmap libsss_sudo libstdc++ libsysfs libtalloc libtasn1 libtdb libtevent libunistring liburing libuser libutempter
libuuid libverto libxcrypt libxml2 libyaml libzstd linux-firmware linux-firmware-whence lmdb-libs logrotate lshw lsscsi lua-libs
lz4-libs lzo man-db microcode_ctl mpfr ncurses ncurses-base ncurses-libs nettle newt nftables npth numactl-libs oniguruma openldap
openssh openssh-clients openssh-server openssl openssl-libs os-prober p11-kit p11-kit-trust pam parted passwd pciutils-libs pcre
pcre2 pcre2-syntax pigz policycoreutils popt prefixdevname procps-ng psmisc publicsuffix-list-dafsa python3 python3-dateutil
python3-dbus python3-dnf python3-dnf-plugins-core python3-firewall python3-gobject-base python3-gobject-base-noarch python3-gpg
python3-hawkey python3-libcomps python3-libdnf python3-libs python3-libselinux python3-libsemanage python3-nftables python3-pip-wheel
python3-policycoreutils python3-setools python3-setuptools-wheel python3-six python3-systemd readline rootfiles rpm rpm-build-libs
rpm-libs rpm-plugin-audit rpm-plugin-selinux rpm-sign-libs rsyslog rsyslog-logrotate sed selinux-policy selinux-policy-targeted
setup sg3_utils sg3_utils-libs shadow-utils slang snappy sqlite-libs squashfs-tools sssd-client sssd-common sssd-kcm sssd-nfs-idmap
sudo systemd systemd-libs systemd-pam systemd-rpm-macros systemd-udev tar teamd tpm2-tss tuned tzdata userspace-rcu util-linux
util-linux-core vim-minimal virt-what which xfsprogs xz xz-libs yum zlib`

// One advisory names many CVEs and many packages: the rows it keeps are bounded as one CVE's are, whatever the product of the two
// (200 CVEs of the exploited list in 101 packages would keep 20,200 rows): the record is rejected, the rest of the archive is read.
func TestParseRedHatOSV_AnAdvisorysRowsAreBounded(t *testing.T) {
	t.Parallel()
	var cves, pkgs []string
	kev := map[string]bool{"CVE-2026-0001": true}
	for i := range 200 {
		c := fmt.Sprintf("CVE-2026-%d", 10000+i)
		cves, kev[c] = append(cves, c), true
	}
	for i := range 101 {
		pkgs = append(pkgs, fmt.Sprintf("%s|pkg%d|0:1.0-1.el9", rh9, i))
	}
	res, err := ParseRedHatOSV(bytes.NewReader(alpineZip(t,
		[2]string{"RHSA-2026:0001.json", rhelRec("RHSA-2026:0001", cves, pkgs...)},
		[2]string{"RHSA-2026:0002.json", rhelRec("RHSA-2026:0002", []string{"CVE-2026-0001"}, rh9+"|curl|0:7.76.1-30.el9")},
	)), DistroWant{KEV: kev})
	if err != nil {
		t.Fatal(err)
	}
	if got := rowsByKey(t, res.Rows); len(got) != 1 || got["9 curl CVE-2026-0001"] == "" || res.Rejected != 1 || !strings.Contains(fmt.Sprint(res.Reasons), "more than 20,000 rows") {
		t.Errorf("rows %v, rejected %d %v", got, res.Rejected, res.Reasons)
	}
}

// A pull stores every fix of one package and CVE (the parser keeps them all) and findings reads them all: AlmaLinux 8's kernel fix of
// CVE-2026-31431 comes from AlmaLinux's own advisory (553.121.1, marked AlmaOwn: a build of AlmaLinux's alone) and from its rebuild of
// Red Hat's (553.123.1). The same rows pulled again change nothing.
func TestRHELPullKeepsEveryFixOfAPackageAndCVE(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only(almaOSVFeedID)
	e.mirror(almaOSVFeedID, o.url("/AlmaLinux/all.zip"))
	o.body("/AlmaLinux/all.zip", `"a1"`, string(almaRecords(t)))
	e.loadKEV()
	applyV(t, e.db, e.clock(), "cisa-kev", []Vuln{vuln("CVE-2026-31431", "Linux", "Kernel", "2026-11-06")}, false)
	e.svc.Inventory = &distroInv{got: map[string]map[string]bool{DistroRHEL: {"kernel": true}}, rel: map[string]map[string]bool{DistroRHEL: {"8": true}}}
	if err := e.svc.Fetch(t.Context(), almaOSVFeedID); err != nil {
		t.Fatal(err)
	}
	fixes, err := e.svc.st.DistroFixes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var kernel []DistroFix
	for _, f := range fixes["CVE-2026-31431"] {
		if f.Package == "kernel" {
			kernel = append(kernel, f)
		}
	}
	want := []DistroFix{
		{Distro: DistroRHEL, Release: "8", Package: "kernel", CVE: "CVE-2026-31431", Status: DistroFixed, Fixed: "4.18.0-553.121.1.el8_10", AlmaOwn: true},
		{Distro: DistroRHEL, Release: "8", Package: "kernel", CVE: "CVE-2026-31431", Status: DistroFixed, Fixed: "4.18.0-553.123.1.el8_10"},
	}
	if !slices.Equal(kernel, want) {
		t.Fatalf("findings reads %+v, want %+v", kernel, want)
	}
	rows := rowsOf(t, e.db, "feeds_distro_fix")
	res, err := ParseAlmaOSV(bytes.NewReader(almaRecords(t)), DistroWant{KEV: map[string]bool{"CVE-2026-31431": true}})
	if err != nil {
		t.Fatal(err)
	}
	var changed []string
	write(t, e.db, func(tx *sql.Tx) error {
		changed, _, err = applyDistro(t.Context(), tx, almaOSVFeedID, res.Rows)
		return err
	})
	if len(changed) != 0 || rowsOf(t, e.db, "feeds_distro_fix") != rows || rows != len(res.Rows) {
		t.Fatalf("the same rows again: changed %v, %d rows of %d", changed, rowsOf(t, e.db, "feeds_distro_fix"), len(res.Rows))
	}
}

// Migration 0019 rebuilds feeds_distro_triage so Red Hat's family may keep triage rows: the rows already there survive, 'rhel' is
// accepted (it was not before), another distribution still is not, the key and the index are the same, and a deleted source still
// takes its rows with it.
func TestMigration0019_TriageRowsMayBeRedHats(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations})
	if err := store.MigrateTo(ctx, db, "feeds", Migrations, 17); err != nil {
		t.Fatal(err)
	}
	if err := NewStore(db).SeedBuiltins(ctx, epoch0); err != nil {
		t.Fatal(err)
	}
	insert := func(src, distro, cve string) error {
		return db.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO feeds_distro_triage (source_id, distro, release, package, cve) VALUES (?, ?, '9', 'openssl', ?)`, src, distro, cve)
			return err
		})
	}
	if err := insert(ubuntuVEXFeedID, DistroUbuntu, "CVE-2026-10001"); err != nil {
		t.Fatal(err)
	}
	if err := insert(redhatVEXFeedID, DistroRHEL, "CVE-2026-10002"); err == nil {
		t.Fatal("the old table accepted a Red Hat row")
	}
	// migrates on purpose: the test stops the feeds migration at version 17 and runs the rest onto the row it put there
	if err := store.Migrate(ctx, db, "feeds", Migrations); err != nil {
		t.Fatal(err)
	}
	if n := rowsOf(t, db, "feeds_distro_triage"); n != 1 {
		t.Fatalf("%d rows survive, want 1", n)
	}
	if err := insert(redhatVEXFeedID, DistroRHEL, "CVE-2026-10002"); err != nil {
		t.Fatalf("the new table refuses a Red Hat row: %v", err)
	}
	if err := insert(redhatVEXFeedID, DistroRHEL, "CVE-2026-10002"); err == nil {
		t.Error("the key allows the same row twice")
	}
	if err := insert(redhatVEXFeedID, "suse", "CVE-2026-10003"); err == nil {
		t.Error("another distribution is accepted")
	}
	if n := count(t, db, `SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = 'feeds_distro_triage_cve_idx' AND tbl_name = 'feeds_distro_triage'`); n != 1 {
		t.Errorf("%d indexes by CVE", n)
	}
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM feeds_source WHERE id = ?`, redhatVEXFeedID)
		return err
	})
	if n := rowsOf(t, db, "feeds_distro_triage"); n != 1 {
		t.Errorf("%d rows after the Red Hat source went, want the Ubuntu one", n)
	}
}
