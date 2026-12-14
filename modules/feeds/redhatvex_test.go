package feeds

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// testdata/redhatvex holds Red Hat's CSAF VEX documents of six CVEs as served on 2026-12-11, trimmed (README): Red Hat security data,
// © Red Hat, Inc., CC BY 4.0.

// vexRowStrings is rows as "release package status fixed reason", sorted.
func vexRowStrings(t *testing.T, rows []DistroFix, cve string) []string {
	t.Helper()
	var out []string
	for _, r := range rows {
		if r.Distro != DistroRHEL || r.CVE != cve || r.Pro || r.AlmaOwn {
			t.Errorf("row %+v", r)
		}
		out = append(out, strings.Join(strings.Fields(strings.Join([]string{r.Release, r.Package, r.Status, r.Fixed, r.Reason}, " ")), " "))
	}
	slices.Sort(out)
	return out
}

func vexFixture(t *testing.T, cve string) string {
	t.Helper()
	return testFile(t, "redhatvex/"+strings.ToLower(cve)+".json")
}

// Real documents: only the mainline streams of RHEL 8 and 9 are read, through the relationships; extended support streams, RHEL 7 and
// 10, source and debug packages, a module stream's unfixed statement and the packages whose statements disagree keep nothing.
func TestParseRedHatVEX_RealDocuments(t *testing.T) {
	t.Parallel()
	for cve, want := range map[string][]string{
		// fixed in the 9.4 mainline stream (MAIN.EUS: its CPE is the mainline's); the 9.2 EUS and 9.0 E4S fixes and RHEL 7 and 10's
		// "not affected" are not read, nor the source and debug packages
		"CVE-2024-6387": {"8 openssh not_affected", "8 openssh-clients not_affected", "8 openssh-server not_affected",
			"9 openssh fixed 0:8.7p1-38.el9_4.1", "9 openssh-clients fixed 0:8.7p1-38.el9_4.1", "9 openssh-server fixed 0:8.7p1-38.el9_4.1"},
		// "Affected" keeps no reason
		"CVE-2026-28386": {"8 edk2-ovmf open", "8 openssl not_affected", "8 openssl-libs not_affected", "8 shim-x64 open",
			"9 compat-openssl11 not_affected", "9 edk2-ovmf open", "9 openssl not_affected", "9 openssl-libs not_affected", "9 shim-x64 open"},
		// the module streams' fixes keep their stream's build; the 9.8 EUS fix, RHEL 10's fix and RHEL 8's module "not affected" are not read
		"CVE-2026-119374": {"8 nodejs fixed 1:22.23.5-1.module+el8.10.0+25406+5ddf58bc", "8 nodejs fixed 1:24.22.1-2.module+el8.10.0+25293+7b33a103",
			"8 nodejs fixed 1:26.13.1-1.module+el8.10.0+25381+9da41383", "8 nodejs-libs fixed 1:22.23.5-1.module+el8.10.0+25406+5ddf58bc",
			"8 nodejs-libs fixed 1:24.22.1-2.module+el8.10.0+25293+7b33a103", "8 nodejs-libs fixed 1:26.13.1-1.module+el8.10.0+25381+9da41383",
			"8 sqlite not_affected", "8 sqlite-libs not_affected", "9 cargo not_affected",
			"9 nodejs fixed 1:22.23.5-1.module+el9.9.0+25405+f3e7a8c4", "9 nodejs fixed 1:26.13.1-1.module+el9.9.0+25382+81d1d60a",
			"9 nodejs-libs fixed 1:22.23.5-1.module+el9.9.0+25405+f3e7a8c4", "9 nodejs-libs fixed 1:26.13.1-1.module+el9.9.0+25382+81d1d60a",
			"9 rust not_affected", "9 sqlite not_affected", "9 sqlite-libs not_affected"},
		// "Will not fix"; mingw-zlib.src is the source package; the MySQL module's "not affected" is the stream's
		"CVE-2026-22184": {"8 mingw32-zlib open ignored", "8 mingw64-zlib open ignored", "8 zlib not_affected",
			"9 mingw32-zlib open ignored", "9 mingw64-zlib open ignored", "9 zlib not_affected"},
		// "Out of support scope" of the release's package; the module streams' "Fix deferred" is the streams'
		"CVE-2026-42946": {"9 nginx open end_of_life", "9 nginx-core open end_of_life", "9 nginx-filesystem open end_of_life"},
		// dotnet-host on 8 and 9, and dotnet on 8, are both fixed and affected ("Fix deferred") on one release: none of them is kept
		"CVE-2026-62899": {"8 aspnetcore-runtime-10.0 fixed 0:10.0.11-1.el8_10", "8 aspnetcore-runtime-11.0 open postponed",
			"9 aspnetcore-runtime-10.0 fixed 0:10.0.11-1.el9_8", "9 aspnetcore-runtime-11.0 open postponed"},
	} {
		res, err := ParseRedHatVEX(strings.NewReader(vexFixture(t, cve)), cve)
		if err != nil {
			t.Fatalf("%s: %v", cve, err)
		}
		if got := vexRowStrings(t, res.Rows, cve); !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", cve, got, want)
		}
		if res.Rejected != 0 || res.Accepted != 1 {
			t.Errorf("%s: %+v", cve, res.Stats)
		}
	}
}

// vexStmt is one statement of a synthetic document: the status list, the platform (id and CPE), the component's purl, and its
// remediations ("category|details", several separated by ";", "" for none); rel is the relationship's category ("" for default_component_of).
type vexStmt struct{ list, plat, cpe, purl, rem, rel string }

const (
	rhel9     = "cpe:/o:redhat:enterprise_linux:9"
	rhel9App  = "cpe:/a:redhat:enterprise_linux:9::appstream"
	rhel8     = "cpe:/o:redhat:enterprise_linux:8"
	rhel10    = "cpe:/o:redhat:enterprise_linux:10"
	rhel10Min = "cpe:/o:redhat:enterprise_linux:10.1"
	rhel92EUS = "cpe:/a:redhat:rhel_eus:9.2::appstream"
	rhel7     = "cpe:/o:redhat:enterprise_linux:7::server"
)

// vexDocOf writes a CSAF VEX document of cve with the statements given, shaped as Red Hat's: platforms and components in the product
// tree, a relationship each, the statuses and remediations naming the relationships' ids.
func vexDocOf(cve string, stmts ...vexStmt) string {
	type product struct {
		Name   string         `json:"name"`
		ID     string         `json:"product_id"`
		Helper map[string]any `json:"product_identification_helper,omitempty"`
	}
	type branch struct {
		Category string   `json:"category"`
		Name     string   `json:"name"`
		Product  *product `json:"product,omitempty"`
		Branches []branch `json:"branches,omitempty"`
	}
	var plats, comps []branch
	seen := map[string]bool{}
	var rels []map[string]any
	status := map[string][]string{}
	var rems []map[string]any
	for i, s := range stmts {
		if !seen[s.plat] {
			seen[s.plat] = true
			plats = append(plats, branch{Category: "product_name", Name: s.plat, Product: &product{Name: s.plat, ID: s.plat, Helper: map[string]any{"cpe": s.cpe}}})
		}
		comp := fmt.Sprintf("c%d", i)
		comps = append(comps, branch{Category: "product_version", Name: comp, Product: &product{Name: comp, ID: comp, Helper: map[string]any{"purl": s.purl}}})
		full := s.plat + ":" + comp
		rel := s.rel
		if rel == "" {
			rel = "default_component_of"
		}
		rels = append(rels, map[string]any{"category": rel, "full_product_name": map[string]any{"name": full, "product_id": full},
			"product_reference": comp, "relates_to_product_reference": s.plat})
		status[s.list] = append(status[s.list], full)
		for _, rem := range strings.Split(s.rem, ";") { // several remediations of one statement: "cat|details;cat|details"
			if rem == "" {
				continue
			}
			cat, details, _ := strings.Cut(rem, "|")
			rems = append(rems, map[string]any{"category": cat, "details": details, "product_ids": []string{full}})
		}
	}
	doc := map[string]any{
		"document": map[string]any{"category": "csaf_vex", "csaf_version": "2.0", "tracking": map[string]any{"id": cve, "status": "final"}},
		"product_tree": map[string]any{"branches": []branch{{Category: "vendor", Name: "Red Hat", Branches: []branch{
			{Category: "product_family", Name: "Red Hat Enterprise Linux", Branches: plats}, {Category: "architecture", Name: "x86_64", Branches: comps}}}},
			"relationships": rels},
		"vulnerabilities": []map[string]any{{"cve": cve, "product_status": status, "remediations": rems}},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestParseRedHatVEX_Cases(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-90100"
	fixed := func(plat, cpe, purl string) vexStmt { return vexStmt{list: "fixed", plat: plat, cpe: cpe, purl: purl} }
	na := func(plat, cpe, purl string) vexStmt {
		return vexStmt{list: "known_not_affected", plat: plat, cpe: cpe, purl: purl}
	}
	aff := func(plat, cpe, purl, rem string) vexStmt {
		return vexStmt{list: "known_affected", plat: plat, cpe: cpe, purl: purl, rem: rem}
	}
	const widget, widgetFix = "pkg:rpm/redhat/widget", "pkg:rpm/redhat/widget@2.4.1-3.el9_4?arch=x86_64"
	for _, c := range []struct {
		name     string
		stmts    []vexStmt
		want     []string
		rejected int
	}{
		{"a fix only in an extended support stream", []vexStmt{fixed("AppStream-9.2.0.Z.EUS", rhel92EUS, "pkg:rpm/redhat/widget@2.4.1-1.el9_2.1?arch=x86_64")}, nil, 0},
		{"Red Hat Enterprise Linux 10 only", []vexStmt{fixed("AppStream-10.1.Z", rhel10Min, "pkg:rpm/redhat/widget@2.4.1-5.el10_1?arch=x86_64"),
			na("red_hat_enterprise_linux_10", rhel10, widget)}, nil, 0},
		{"Red Hat Enterprise Linux 7", []vexStmt{na("7Server", rhel7, widget)}, nil, 0},
		{"the mainline fix beside an extended support stream's", []vexStmt{fixed("AppStream-9.4.0.Z.MAIN", rhel9App, widgetFix),
			fixed("AppStream-9.2.0.Z.EUS", rhel92EUS, "pkg:rpm/redhat/widget@2.4.1-1.el9_2.1?arch=x86_64")}, []string{"9 widget fixed 0:2.4.1-3.el9_4"}, 0},
		{"an epoch", []vexStmt{fixed("AppStream-9.4.0.Z.MAIN", rhel9App, "pkg:rpm/redhat/widget@2.4.1-3.el9_4?arch=x86_64&epoch=2")},
			[]string{"9 widget fixed 2:2.4.1-3.el9_4"}, 0},
		{"source and debug packages", []vexStmt{fixed("AppStream-9.4.0.Z.MAIN", rhel9App, "pkg:rpm/redhat/widget-libs@2.4.1-3.el9_4?arch=src"),
			fixed("AppStream-9.4.0.Z.MAIN", rhel9App, "pkg:rpm/redhat/widget-debuginfo@2.4.1-3.el9_4?arch=x86_64"),
			fixed("AppStream-9.4.0.Z.MAIN", rhel9App, "pkg:rpm/redhat/widget-debugsource@2.4.1-3.el9_4?arch=x86_64"),
			fixed("AppStream-9.4.0.Z.MAIN", rhel9App, "pkg:rpm/redhat/widget-debuginfo-common-x86_64@2.4.1-3.el9_4?arch=x86_64"),
			na("red_hat_enterprise_linux_9", rhel9, "pkg:rpm/redhat/gadget?arch=src")}, nil, 0},
		{"a module stream's fix", []vexStmt{fixed("AppStream-9.4.0.Z.MAIN", rhel9App,
			"pkg:rpm/redhat/nodejs@20.1.0-1.module%2Bel9.4.0%2B1%2Babc?arch=x86_64&epoch=1&rpmmod=nodejs:20:1:rhel9")},
			[]string{"9 nodejs fixed 1:20.1.0-1.module+el9.4.0+1+abc"}, 0},
		{"a module stream's fix without the module mark", []vexStmt{fixed("AppStream-9.4.0.Z.MAIN", rhel9App,
			"pkg:rpm/redhat/nodejs@20.1.0-1.el9?arch=x86_64&rpmmod=nodejs:20")}, nil, 1},
		{"a module stream's unfixed statements", []vexStmt{aff("red_hat_enterprise_linux_9", rhel9, "pkg:rpm/redhat/nginx?rpmmod=nginx:1.24", "none_available|Fix deferred"),
			na("red_hat_enterprise_linux_9", rhel9, "pkg:rpm/redhat/cargo?rpmmod=rust-toolset:rhel8")}, nil, 0},
		{"one build's statement", []vexStmt{na("AppStream-9.9.0.Z.MAIN", rhel9App, "pkg:rpm/redhat/httpd@2.4.62-13.el9_9.10?arch=x86_64")}, nil, 0},
		{"under investigation", []vexStmt{{list: "under_investigation", plat: "red_hat_enterprise_linux_9", cpe: rhel9, purl: widget}}, nil, 0},
		{"under investigation beside not affected", []vexStmt{{list: "under_investigation", plat: "red_hat_enterprise_linux_9", cpe: rhel9, purl: widget},
			na("red_hat_enterprise_linux_8", rhel8, widget), na("AppStream-9.9.0.Z.MAIN", rhel9App, widget)}, []string{"8 widget not_affected"}, 0},
		{"fixed beside affected: the release disagrees; a module fix stands", []vexStmt{fixed("AppStream-9.4.0.Z.MAIN", rhel9App, widgetFix),
			aff("red_hat_enterprise_linux_9", rhel9, widget, "none_available|Fix deferred"),
			fixed("AppStream-9.4.0.Z.MAIN", rhel9App, "pkg:rpm/redhat/widget@3.0.1-1.module%2Bel9.4.0%2B7%2Bdef?arch=x86_64&rpmmod=widget:3")},
			[]string{"9 widget fixed 0:3.0.1-1.module+el9.4.0+7+def"}, 0},
		{"fixed beside not affected", []vexStmt{fixed("AppStream-9.4.0.Z.MAIN", rhel9App, widgetFix), na("red_hat_enterprise_linux_9", rhel9, widget)}, nil, 0},
		{"two fixed builds of one release agree", []vexStmt{fixed("AppStream-9.4.0.Z.MAIN", rhel9App, widgetFix),
			fixed("AppStream-9.6.0.Z.MAIN", rhel9App, "pkg:rpm/redhat/widget@2.6.0-1.el9_6?arch=x86_64")},
			[]string{"9 widget fixed 0:2.4.1-3.el9_4", "9 widget fixed 0:2.6.0-1.el9_6"}, 0},
		{"two remediations of one statement", []vexStmt{aff("red_hat_enterprise_linux_9", rhel9, widget, "no_fix_planned|Will not fix;none_available|Fix deferred")}, nil, 0},
		{"two statements, two reasons", []vexStmt{{list: "known_affected", plat: "red_hat_enterprise_linux_9", cpe: rhel9, purl: widget, rem: "no_fix_planned|Will not fix"},
			{list: "known_affected", plat: "red_hat_enterprise_linux_9", cpe: rhel9, purl: widget, rem: "none_available|Fix deferred"}}, nil, 0},
		{"Red Hat's reasons", []vexStmt{aff("red_hat_enterprise_linux_9", rhel9, "pkg:rpm/redhat/a", "none_available|Fix deferred"),
			aff("red_hat_enterprise_linux_9", rhel9, "pkg:rpm/redhat/b", "no_fix_planned|Will not fix"),
			aff("red_hat_enterprise_linux_9", rhel9, "pkg:rpm/redhat/c", "no_fix_planned|Out of support scope"),
			aff("red_hat_enterprise_linux_9", rhel9, "pkg:rpm/redhat/d", "none_available|Affected"),
			aff("red_hat_enterprise_linux_9", rhel9, "pkg:rpm/redhat/e", ""),
			aff("red_hat_enterprise_linux_9", rhel9, "pkg:rpm/redhat/f", "no_fix_planned|Something new")},
			[]string{"9 a open postponed", "9 b open ignored", "9 c open end_of_life", "9 d open", "9 e open", "9 f open"}, 0},
		{"an rpm address Vedette cannot read, another kind of package", []vexStmt{na("red_hat_enterprise_linux_9", rhel9, "pkg:rpm/redhat/wid%ZZget"),
			na("red_hat_enterprise_linux_9", rhel9, "pkg:rpm/redhat/bad name"), na("red_hat_enterprise_linux_9", rhel9, "pkg:oci/ubi9?tag=latest"),
			fixed("AppStream-9.4.0.Z.MAIN", rhel9App, "pkg:rpm/redhat/widget@not a version?arch=x86_64")}, nil, 3},
		{"a relationship of another kind", []vexStmt{{list: "known_not_affected", plat: "red_hat_enterprise_linux_9", cpe: rhel9, purl: widget, rel: "installed_on"}}, nil, 0},
		{"a list the reader does not read", []vexStmt{{list: "recommended", plat: "AppStream-9.4.0.Z.MAIN", cpe: rhel9App, purl: widgetFix}}, nil, 0},
	} {
		res, err := ParseRedHatVEX(strings.NewReader(vexDocOf(cve, c.stmts...)), cve)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := vexRowStrings(t, res.Rows, cve); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
		if res.Rejected != c.rejected {
			t.Errorf("%s: %d rejected, want %d (%+v)", c.name, res.Rejected, c.rejected, res.Reasons)
		}
	}
}

// A document that is not CVE's own CSAF VEX document, or breaks a bound, is rejected whole: nothing of it is kept.
func TestParseRedHatVEX_FailsClosed(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-90100"
	good := vexDocOf(cve, vexStmt{list: "known_not_affected", plat: "red_hat_enterprise_linux_9", cpe: rhel9, purl: "pkg:rpm/redhat/widget"})
	if res, err := ParseRedHatVEX(strings.NewReader(good), cve); err != nil || len(res.Rows) != 1 {
		t.Fatalf("the good document: %v %+v", err, res)
	}
	deep := strings.Repeat(`{"branches":[`, 40) + strings.Repeat(`]}`, 40)
	vulns := `[` + strings.TrimSuffix(strings.Repeat(`{"cve":"`+cve+`"},`, vexMaxVulns+1), ",") + `]`
	for name, doc := range map[string]string{
		"not JSON":                   "<html>Not found</html>",
		"not an object":              `["csaf_vex"]`,
		"cut short":                  good[:len(good)/2],
		"data after the end":         good + `{}`,
		"not CSAF VEX":               strings.Replace(good, `"csaf_vex"`, `"csaf_security_advisory"`, 1),
		"another CVE's document":     strings.ReplaceAll(good, cve, "CVE-2026-90101"),
		"tracked as another CVE":     strings.Replace(good, `"id":"`+cve+`"`, `"id":"CVE-2026-90101"`, 1),
		"two vulnerabilities":        strings.Replace(good, `"vulnerabilities":[`, `"vulnerabilities":[{"cve":"`+cve+`"},`, 1),
		"more vulnerabilities":       `{"document":{"category":"csaf_vex","tracking":{"id":"` + cve + `"}},"vulnerabilities":` + vulns + `}`,
		"a product tree nested deep": `{"document":{"category":"csaf_vex","tracking":{"id":"` + cve + `"}},"product_tree":{"branches":[` + deep + `]}}`,
		"no vulnerability":           `{"document":{"category":"csaf_vex","tracking":{"id":"` + cve + `"}}}`,
	} {
		if res, err := ParseRedHatVEX(strings.NewReader(doc), cve); !errors.Is(err, ErrBadSample) || len(res.Rows) != 0 {
			t.Errorf("%s: %v, %d rows", name, err, len(res.Rows))
		}
	}
}

func TestParseVEXChanges(t *testing.T) {
	t.Parallel()
	list := `"2026/cve-2026-33818.json","2026-12-11T06:58:06+00:00"
"2024/cve-2024-6387.json","2026-11-26T12:59:10+00:00"
"2024/cve-2024-6387.json","2026-10-01T00:00:00+00:00"
"2025/cve-2026-1234.json","2026-11-01T00:00:00+00:00"
"2026/../etc/passwd","2026-11-01T00:00:00+00:00"
"2026/cve-2026-44444.json","yesterday"
"2023/cve-2023-5255.json","2025-11-21T09:51:22+02:00"
`
	docs, st, err := parseVEXChanges(strings.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"CVE-2026-33818": "2026-12-11T06:58:06Z", "CVE-2024-6387": "2026-11-26T12:59:10Z", "CVE-2023-5255": "2025-11-21T07:51:22Z"}
	if fmt.Sprint(docs) != fmt.Sprint(want) || st.Rejected != 3 || st.Accepted != 4 {
		t.Errorf("docs %v, stats %+v", docs, st)
	}
	for name, l := range map[string]string{
		"empty":          "",
		"no document":    `"README.md","2026-12-11T06:58:06+00:00"` + "\n",
		"not CSV":        `"2026/cve-2026-33818.json,"2026-12-11T06:58:06+00:00"` + "\n" + `"x` + "\n",
		"another layout": `"2026/cve-2026-33818.json","2026-12-11T06:58:06+00:00","sha256"` + "\n",
	} {
		if _, _, err := parseVEXChanges(strings.NewReader(l)); !errors.Is(err, ErrBadSample) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// FuzzParseRedHatVEX: whatever the document, the reader never panics and every row it keeps is one feeds_distro_fix stores.
func FuzzParseRedHatVEX(f *testing.F) {
	for _, c := range []string{"CVE-2024-6387", "CVE-2026-28386", "CVE-2026-119374", "CVE-2026-22184", "CVE-2026-42946", "CVE-2026-62899"} {
		f.Add(testFile(f, "redhatvex/"+strings.ToLower(c)+".json"), c)
	}
	f.Add(`{"document":{"category":"csaf_vex","tracking":{"id":"CVE-2026-1"}},"vulnerabilities":[{"cve":"CVE-2026-1"}]}`, "CVE-2026-1")
	f.Fuzz(func(t *testing.T, doc, cve string) {
		res, err := ParseRedHatVEX(strings.NewReader(doc), cve)
		if err != nil {
			if !errors.Is(err, ErrBadSample) || len(res.Rows) != 0 {
				t.Fatalf("an error keeps rows or is not a rejection: %v, %d rows", err, len(res.Rows))
			}
			return
		}
		for _, r := range res.Rows {
			okStatus := r.Status == DistroFixed && rpmFixed(r.Fixed) || (r.Status == DistroNotAffected || r.Status == DistroOpen) && r.Fixed == ""
			if r.Distro != DistroRHEL || r.Release != "8" && r.Release != "9" || !rpmPackageRE.MatchString(r.Package) || r.CVE != cve || !okStatus ||
				r.Reason != "" && (r.Status != DistroOpen || !slices.Contains(DistroReasons, r.Reason)) {
				t.Fatalf("row %+v", r)
			}
		}
	})
}

// vexCatalogue stores a catalogue CVE published on day with one NVD range of part:vendor:product.
func vexCatalogue(t *testing.T, e *env, cve, day, part, vendor, product string) {
	t.Helper()
	write(t, e.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at, stored_at) VALUES (?, ?, 'Analyzed', ?, ?)`,
			cve, day+"T00:00:00.000Z", "2026-11-01T00:00:00.000Z", "2026-11-01T00:00:00.000Z"); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl)
VALUES (?, 'nvd', ?, ?, ?, ?, '', '', '', '9.9')`, cve, part, vendor, product, "cpe:2.3:"+part+":"+vendor+":"+product+":*:*:*:*:*:*:*:*")
		return err
	})
}

// vexEnv is a pull env of redhat-vex alone, its list at /vex/changes.csv on the origin: the CISA list with CVE-2024-6387 (OpenSSH) on
// it, and catalogue CVEs of the last 12 months whose ranges name OpenSSL and nginx (a distribution's package), Chrome (a vendor's own
// package), the Linux kernel, and an OpenSSL CVE of 2019 no public list names.
func vexEnv(t *testing.T) (*env, *origin, *distroInv) {
	t.Helper()
	e, o := pullEnv(t)
	e.only(redhatVEXFeedID)
	e.mirror(redhatVEXFeedID, o.url("/vex/changes.csv"))
	e.loadKEV()
	applyV(t, e.db, e.clock(), "cisa-kev", []Vuln{vuln("CVE-2024-6387", "OpenBSD", "OpenSSH", "2026-11-01")}, false)
	vexCatalogue(t, e, "CVE-2026-28386", "2026-10-01", "a", "openssl", "openssl")
	vexCatalogue(t, e, "CVE-2026-42946", "2026-05-13", "a", "f5", "nginx")
	vexCatalogue(t, e, "CVE-2026-90001", "2026-10-01", "a", "google", "chrome")
	vexCatalogue(t, e, "CVE-2026-90002", "2026-10-01", "o", "linux", "linux_kernel")
	vexCatalogue(t, e, "CVE-2019-90003", "2019-10-01", "a", "openssl", "openssl")
	inv := &distroInv{got: map[string]map[string]bool{DistroUbuntu: {"openssl": true}}}
	e.svc.Inventory = inv
	return e, o, inv
}

// vexList serves changes.csv with etag and one row per CVE and change time.
func vexList(o *origin, etag string, docs map[string]string) {
	var b bytes.Buffer
	for _, c := range slices.Sorted(maps.Keys(docs)) {
		fmt.Fprintf(&b, "%q,%q\n", c[4:8]+"/"+strings.ToLower(c)+".json", docs[c])
	}
	o.body("/vex/changes.csv", etag, b.String())
}

func vexPath(cve string) string { return "/vex/" + cve[4:8] + "/" + strings.ToLower(cve) + ".json" }

// docsAsked is how many document requests the origin saw (every path but the list).
func docsAsked(o *origin) int {
	n := 0
	for _, h := range o.all() {
		if h.path != "/vex/changes.csv" {
			n++
		}
	}
	return n
}

// redhat-vex is fetched only while a device states Red Hat Enterprise Linux, Rocky Linux or AlmaLinux. It reads the list, then the
// documents of the CVEs every box keeps (the exploited lists', and the catalogue's of the last 12 months whose ranges name a
// distribution's package, the kernel and vendors' own packages aside) that the list names and that are new or changed since the copy
// read; what it read of each one is kept with the rows, so neither a 304, a restart nor an unchanged document asks for it again; a
// document that is gone is not asked for again until it changes; a CVE the feed no longer keeps loses its rows.
func TestRedHatVEXPull(t *testing.T) {
	t.Parallel()
	e, o, inv := vexEnv(t)
	listed := map[string]string{"CVE-2024-6387": "2026-11-26T12:59:10+00:00", "CVE-2026-28386": "2026-11-20T00:00:00+00:00",
		"CVE-2026-42946": "2026-11-24T10:51:46+00:00", "CVE-2026-90001": "2026-11-01T00:00:00+00:00", "CVE-2026-90002": "2026-11-01T00:00:00+00:00",
		"CVE-2019-90003": "2026-11-01T00:00:00+00:00", "CVE-2026-99999": "2026-11-01T00:00:00+00:00"}
	vexList(o, `"l1"`, listed)
	o.body(vexPath("CVE-2024-6387"), `"d1"`, vexFixture(t, "CVE-2024-6387"))
	o.body(vexPath("CVE-2026-28386"), `"d2"`, vexFixture(t, "CVE-2026-28386"))
	o.serve(vexPath("CVE-2026-42946"), func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
	docs := func() int {
		return o.count(vexPath("CVE-2024-6387")) + o.count(vexPath("CVE-2026-28386")) + o.count(vexPath("CVE-2026-42946"))
	}
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || o.count("/vex/changes.csv") != 0 {
		t.Fatalf("no Red Hat family device: %v, %d requests", err, o.count("/vex/changes.csv"))
	}
	inv.err = errors.New("database is locked") // an inventory that cannot be read, or none, never opens the gate
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || o.count("/vex/changes.csv") != 0 {
		t.Fatalf("inventory read error: %v, %d requests", err, o.count("/vex/changes.csv"))
	}
	inv.err = nil
	e.svc.Inventory = e.inv
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || o.count("/vex/changes.csv") != 0 {
		t.Fatalf("no lister: %v, %d requests", err, o.count("/vex/changes.csv"))
	}
	e.svc.Inventory = inv
	inv.got = map[string]map[string]bool{DistroRHEL: {"openssh-server": true}}
	inv.rel = map[string]map[string]bool{DistroRHEL: {"9": true}}
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, h := range o.all() {
		order = append(order, h.path)
	}
	if want := []string{"/vex/changes.csv", vexPath("CVE-2024-6387"), vexPath("CVE-2026-42946"), vexPath("CVE-2026-28386")}; !slices.Equal(order, want) {
		t.Fatalf("requests %q, want the list, the exploited list's CVE, then the newest IDs: %q", order, want)
	}
	if w := e.waited(); len(w) != 2 || w[0] != vexPause || w[1] != vexPause {
		t.Errorf("waits %v, want %v between the documents", w, vexPause)
	}
	f := e.svc.live(t.Context(), e.feed(redhatVEXFeedID))
	if f.Status != "ok" || f.Records == nil || *f.Records != 15 || f.Error == nil ||
		!strings.Contains(*f.Error, "Counts one record per package, release and CVE: 1 exploited CVE and 1 other CVE.") ||
		!strings.Contains(*f.Error, "is not there") {
		t.Fatalf("feed %+v %q", f, deref(f.Error))
	}
	rows, err := e.svc.st.DistroFixesFor(t.Context(), []string{"CVE-2026-28386"})
	if err != nil || !slices.Contains(rows["CVE-2026-28386"], DistroFix{Distro: DistroRHEL, Release: "9", Package: "edk2-ovmf", CVE: "CVE-2026-28386", Status: DistroOpen}) ||
		!slices.Contains(rows["CVE-2026-28386"], DistroFix{Distro: DistroRHEL, Release: "9", Package: "openssl-libs", CVE: "CVE-2026-28386", Status: DistroNotAffected}) {
		t.Fatalf("findings reads %v %v", rows, err)
	}
	if on, err := e.svc.st.DistroOn(t.Context()); err != nil || !on[DistroRHEL] {
		t.Fatalf("on %v %v", on, err)
	}
	mem, err := vexMemoryOf(t.Context(), e.db.Reader())
	if err != nil || len(mem.Read) != 2 || len(mem.Skip) != 1 || mem.Owed != 0 || mem.Skip["CVE-2026-42946"] != "2026-11-24T10:51:46Z" {
		t.Fatalf("memory %+v %v", mem, err)
	}
	// a day later the list did not change (304): nothing is asked again, the gone document neither
	e.setNow(e.clock().Add(25 * time.Hour))
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || o.count("/vex/changes.csv") != 2 || docs() != 3 {
		t.Fatalf("unchanged: %v, %d lists, %d documents", err, o.count("/vex/changes.csv"), docs())
	}
	// after a restart the list comes whole (no copy in memory), and what was read is still known
	s2, err := NewService(e.svc.Deps)
	if err != nil {
		t.Fatal(err)
	}
	s2.wait = e.svc.wait
	if err := s2.Fetch(t.Context(), redhatVEXFeedID); err != nil || docs() != 3 || rowsOf(t, e.db, "feeds_distro_fix") != 15 {
		t.Fatalf("after a restart: %v, %d documents, %d rows", err, docs(), rowsOf(t, e.db, "feeds_distro_fix"))
	}
	if h := o.all(); h[len(h)-1].header.Get("If-None-Match") != "" {
		t.Errorf("a restart sent the validators of a list it does not hold")
	}
	// two documents change: both are read again; the one that was gone is there now
	listed["CVE-2026-28386"], listed["CVE-2026-42946"] = "2026-12-01T00:00:00+00:00", "2026-12-02T00:00:00+00:00"
	vexList(o, `"l2"`, listed)
	o.body(vexPath("CVE-2026-42946"), `"d3"`, vexFixture(t, "CVE-2026-42946"))
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || o.count(vexPath("CVE-2024-6387")) != 1 || docs() != 5 {
		t.Fatalf("changed: %v, %d documents", err, docs())
	}
	if n := rowsOf(t, e.db, "feeds_distro_fix"); n != 18 {
		t.Fatalf("%d rows, want 18 (nginx's three added)", n)
	}
	// a document Vedette cannot read keeps its CVE's rows and is not asked for again until it changes
	listed["CVE-2026-28386"] = "2026-12-03T00:00:00+00:00"
	vexList(o, `"l3"`, listed)
	o.body(vexPath("CVE-2026-28386"), `"d4"`, `{"document":{"category":"csaf_vex"`)
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || rowsOf(t, e.db, "feeds_distro_fix") != 18 {
		t.Fatalf("a bad document: %v, %d rows", err, rowsOf(t, e.db, "feeds_distro_fix"))
	}
	if f := e.svc.live(t.Context(), e.feed(redhatVEXFeedID)); f.Status != "ok" || !strings.Contains(deref(f.Error), "could not be read") {
		t.Fatalf("a bad document: %+v %q", f, deref(f.Error))
	}
	before := docs()
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || docs() != before {
		t.Fatalf("the bad document asked again: %v", err)
	}
	// a CVE the feed no longer keeps (its range gone) loses its rows and its memory
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `DELETE FROM feeds_cve_range WHERE cve = 'CVE-2026-28386'`)
		return err
	})
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || rowsOf(t, e.db, "feeds_distro_fix") != 9 {
		t.Fatalf("a CVE no longer kept: %v, %d rows", err, rowsOf(t, e.db, "feeds_distro_fix"))
	}
	if mem, _ := vexMemoryOf(t.Context(), e.db.Reader()); mem.Read["CVE-2026-28386"] != "" || mem.Skip["CVE-2026-28386"] != "" {
		t.Fatalf("memory %+v", mem)
	}
}

// At most vexDocsPerPull documents a pull: the rest go on at the next check (distroBehind), and the Feeds page and the readiness panel
// say the feed is still loading. A failed connection ends the reading: what was read is kept and the pull is good; with nothing read
// it fails and the rows stay. A document larger than Vedette reads is skipped until it changes. (Not parallel: it sets the bounds.)
func TestRedHatVEXPullInParts(t *testing.T) {
	per, max := vexDocsPerPull, vexDocMaxBytes
	t.Cleanup(func() { vexDocsPerPull, vexDocMaxBytes = per, max })
	vexDocsPerPull = 1
	e, o, inv := vexEnv(t)
	inv.got, inv.rel = map[string]map[string]bool{DistroRHEL: {"openssh-server": true}}, map[string]map[string]bool{DistroRHEL: {"9": true}}
	listed := map[string]string{"CVE-2024-6387": "2026-11-26T12:59:10+00:00", "CVE-2026-28386": "2026-11-20T00:00:00+00:00",
		"CVE-2026-42946": "2026-11-24T10:51:46+00:00"}
	vexList(o, `"l1"`, listed)
	o.body(vexPath("CVE-2024-6387"), `"d1"`, vexFixture(t, "CVE-2024-6387"))
	o.body(vexPath("CVE-2026-42946"), `"d3"`, vexFixture(t, "CVE-2026-42946"))
	o.body(vexPath("CVE-2026-28386"), `"d2"`, vexFixture(t, "CVE-2026-28386"))
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	src := e.feed(redhatVEXFeedID)
	if n := e.svc.st.vexOwed(t.Context(), src); n != 2 || !e.svc.distroBehind(t.Context(), src) || !e.svc.loading(t.Context(), src) ||
		docsAsked(o) != 1 {
		t.Fatalf("owed %d, behind %v, %d documents asked", n, e.svc.distroBehind(t.Context(), src), docsAsked(o))
	}
	o.serve(vexPath("CVE-2026-42946"), func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	if f := e.svc.live(t.Context(), src); !strings.Contains(deref(f.Error), "Partly loaded: 2 of Red Hat's VEX documents are still to read.") {
		t.Fatalf("note %q", deref(f.Error))
	}
	// the next document's source fails: nothing read, the pull fails and the rows stay
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if f := e.feed(redhatVEXFeedID); f.Status != "error" || rowsOf(t, e.db, "feeds_distro_fix") != 6 {
		t.Fatalf("a failing source: %+v, %d rows", f, rowsOf(t, e.db, "feeds_distro_fix"))
	}
	// two a pull: the failing one stops the reading after the first, which is kept
	vexDocsPerPull = 2
	listed["CVE-2024-6387"] = "2026-12-01T00:00:00+00:00"
	vexList(o, `"l2"`, listed)
	e.setNow(e.clock().Add(2 * time.Hour)) // past the back-off
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if f := e.svc.live(t.Context(), e.feed(redhatVEXFeedID)); f.Status != "ok" || !strings.Contains(deref(f.Error), "Stopped reading") ||
		e.svc.st.vexOwed(t.Context(), f) != 2 {
		t.Fatalf("stopped: %+v %q", f, deref(f.Error))
	}
	// a document larger than Vedette reads: skipped, its CVE keeps no row, and it is not asked for again
	vexDocMaxBytes = 1_000
	o.body(vexPath("CVE-2026-42946"), `"d3"`, vexFixture(t, "CVE-2026-42946"))
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if f := e.svc.live(t.Context(), e.feed(redhatVEXFeedID)); f.Status != "ok" || !strings.Contains(deref(f.Error), "larger than Vedette reads") {
		t.Fatalf("too large: %+v %q", f, deref(f.Error))
	}
	asked := o.count(vexPath("CVE-2026-42946"))
	vexDocMaxBytes = max
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || o.count(vexPath("CVE-2026-42946")) != asked {
		t.Fatalf("the large document asked again: %v", err)
	}
}
