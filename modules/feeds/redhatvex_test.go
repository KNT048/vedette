package feeds

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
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
		{"under investigation", []vexStmt{{list: "under_investigation", plat: "red_hat_enterprise_linux_9", cpe: rhel9, purl: widget}},
			[]string{"9 widget under_investigation"}, 0},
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
			okStatus := r.Status == DistroFixed && rpmFixed(r.Fixed) || (r.Status == DistroNotAffected || r.Status == DistroOpen || r.Status == DistroTriage) && r.Fixed == ""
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
		if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES (?, ?, 'Analyzed', ?)`,
			cve, day+"T00:00:00.000Z", "2026-11-01T00:00:00.000Z"); err != nil {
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

// vexServe serves cve's real document as Red Hat does, its tracking's current_release_date the list's change time of it (listed, read at
// each request).
func vexServe(t *testing.T, o *origin, cve string, listed map[string]string) {
	t.Helper()
	doc := vexFixture(t, cve)
	o.serve(vexPath(cve), func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, vexDated(doc, listed[cve]))
	})
}

// vexDated is a real document with its tracking's current_release_date set to at.
func vexDated(doc, at string) string {
	return vexReleasedRE.ReplaceAllString(doc, `"current_release_date": "`+at+`"`)
}

var vexReleasedRE = regexp.MustCompile(`"current_release_date": "[^"]*"`)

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
	vexServe(t, o, "CVE-2024-6387", listed)
	vexServe(t, o, "CVE-2026-28386", listed)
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
	if on, err := e.svc.st.DistroOn(t.Context(), e.clock()); err != nil || !on[DistroRHEL] {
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
	vexServe(t, o, "CVE-2026-42946", listed)
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || o.count(vexPath("CVE-2024-6387")) != 1 || docs() != 5 {
		t.Fatalf("changed: %v, %d documents", err, docs())
	}
	if n := rowsOf(t, e.db, "feeds_distro_fix"); n != 18 {
		t.Fatalf("%d rows, want 18 (nginx's three added)", n)
	}
	// a document Vedette cannot read is not asked for again until it changes, and the statements of the older copy the box read stop
	// counting (OpenSSL's nine rows are all statements: none is left)
	listed["CVE-2026-28386"] = "2026-12-03T00:00:00+00:00"
	vexList(o, `"l3"`, listed)
	o.body(vexPath("CVE-2026-28386"), `"d4"`, `{"document":{"category":"csaf_vex"`)
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || rowsOf(t, e.db, "feeds_distro_fix") != 9 {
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
// say the feed is still loading. Every part of the first load rematches as a baseline (no alert), a pull after it does not. A
// connection that does not answer ends the reading: with nothing read the pull fails and the rows stay. A document larger than
// Vedette reads is skipped until it changes. (Not parallel: it sets the bounds.)
func TestRedHatVEXPullInParts(t *testing.T) {
	per, maxBytes := vexDocsPerPull, vexDocMaxBytes
	t.Cleanup(func() { vexDocsPerPull, vexDocMaxBytes = per, maxBytes })
	vexDocsPerPull = 1
	e, o, inv := vexEnv(t)
	var got []RangesUpdatedEvent // the rematches of the exploited lists' CVEs
	e.svc.Events = publishFunc(func(ev events.Event) {
		if r, ok := ev.Data.(RangesUpdatedEvent); ok && len(r.CVEs) > 0 {
			got = append(got, r)
		}
	})
	inv.got, inv.rel = map[string]map[string]bool{DistroRHEL: {"openssh-server": true}}, map[string]map[string]bool{DistroRHEL: {"9": true}}
	listed := map[string]string{"CVE-2024-6387": "2026-11-26T12:59:10+00:00", "CVE-2026-28386": "2026-11-20T00:00:00+00:00",
		"CVE-2026-42946": "2026-11-24T10:51:46+00:00"}
	vexList(o, `"l1"`, listed)
	vexServe(t, o, "CVE-2024-6387", listed)
	vexServe(t, o, "CVE-2026-28386", listed)
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	src := e.feed(redhatVEXFeedID)
	if n := e.svc.st.vexOwed(t.Context(), src); n != 2 || !e.svc.distroBehind(t.Context(), src) || !e.svc.loading(t.Context(), src) ||
		docsAsked(o) != 1 {
		t.Fatalf("owed %d, behind %v, %d documents asked", n, e.svc.distroBehind(t.Context(), src), docsAsked(o))
	}
	if f := e.svc.live(t.Context(), src); !strings.Contains(deref(f.Error), "Partly loaded: 2 of Red Hat's VEX documents are still to read.") {
		t.Fatalf("note %q", deref(f.Error))
	}
	if len(got) != 1 || !got[0].First {
		t.Fatalf("the first part: %+v, want one baseline", got)
	}
	// the next document's connection is closed with no answer: nothing read, the pull fails and the rows stay; the document goes after
	// the others next time
	o.serve(vexPath("CVE-2026-42946"), func(w http.ResponseWriter, _ *http.Request) {
		c, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_ = c.Close()
		}
	})
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if f := e.feed(redhatVEXFeedID); f.Status != "error" || rowsOf(t, e.db, "feeds_distro_fix") != 6 {
		t.Fatalf("no answer: %+v, %d rows", f, rowsOf(t, e.db, "feeds_distro_fix"))
	}
	if mem, _ := vexMemoryOf(t.Context(), e.db.Reader()); len(mem.Retry) != 1 || mem.Retry["CVE-2026-42946"].N != 1 {
		t.Fatalf("no answer: %+v", mem.Retry)
	}
	// two a pull: the exploited CVE's document changed and is read first, the first load goes on, still a baseline
	vexDocsPerPull = 2
	listed["CVE-2024-6387"] = "2026-12-01T00:00:00+00:00"
	vexList(o, `"l2"`, listed)
	o.body(vexPath("CVE-2024-6387"), `"d1b"`, vexDocOf("CVE-2024-6387", vexStmt{list: "fixed", plat: "BaseOS-9.6.0.Z.MAIN", cpe: rhel9,
		purl: "pkg:rpm/redhat/openssh-server@8.7p1-45.el9_6?arch=x86_64"}))
	vexServe(t, o, "CVE-2026-42946", listed)
	e.setNow(e.clock().Add(2 * time.Hour)) // past the back-off
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if f := e.feed(redhatVEXFeedID); f.Status != "ok" || e.svc.st.vexOwed(t.Context(), f) != 1 || len(got) != 2 || !got[1].First {
		t.Fatalf("the second part: %+v, events %+v", f, got)
	}
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if mem, _ := vexMemoryOf(t.Context(), e.db.Reader()); mem.Owed != 0 || !mem.Loaded {
		t.Fatalf("loaded: %+v", mem)
	}
	// the load is done: the exploited CVE's next change rematches it alone, and may alert
	listed["CVE-2024-6387"] = "2026-12-02T00:00:00+00:00"
	vexList(o, `"l3"`, listed)
	vexServe(t, o, "CVE-2024-6387", listed)
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[2].First || !slices.Equal(got[2].CVEs, []string{"CVE-2024-6387"}) {
		t.Fatalf("after the first load: %+v", got)
	}
	// a document larger than Vedette reads: skipped, its CVE keeps no row, and it is not asked for again
	vexDocMaxBytes = 1_000
	listed["CVE-2026-42946"] = "2026-12-02T00:00:00+00:00"
	vexList(o, `"l4"`, listed)
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if f := e.svc.live(t.Context(), e.feed(redhatVEXFeedID)); f.Status != "ok" || !strings.Contains(deref(f.Error), "larger than Vedette reads") {
		t.Fatalf("too large: %+v %q", f, deref(f.Error))
	}
	asked := o.count(vexPath("CVE-2026-42946"))
	vexDocMaxBytes = maxBytes
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || o.count(vexPath("CVE-2026-42946")) != asked {
		t.Fatalf("the large document asked again: %v", err)
	}
}

// docsOrder is the documents the origin was asked for since the from'th request, in order, by CVE.
func docsOrder(o *origin, from int) []string {
	var out []string
	for _, h := range o.all()[from:] {
		if h.path != "/vex/changes.csv" {
			out = append(out, strings.ToUpper(strings.TrimSuffix(h.path[strings.LastIndex(h.path, "/")+1:], ".json")))
		}
	}
	return out
}

// A document whose request fails without a word about the document (an error status other than 404 and 410, its own time running out)
// holds nothing back: it keeps its CVE's rows, is not skipped, the documents behind it are read, and it is asked again at the next pull
// after every other. The reading's budget running out is not the document's failure: it goes on next time. Failures in a row stop the
// reading; a pull that read nothing fails, and the failed documents still go to the back. (Not parallel: it sets the bounds.)
func TestRedHatVEXPull_AFailingDocumentHoldsNothingBack(t *testing.T) {
	inRow, docT, budget := vexFailsInRow, vexDocTimeout, vexReadBudget
	t.Cleanup(func() { vexFailsInRow, vexDocTimeout, vexReadBudget = inRow, docT, budget })
	e, o, inv := vexEnv(t)
	inv.got, inv.rel = map[string]map[string]bool{DistroRHEL: {"openssh-server": true}}, map[string]map[string]bool{DistroRHEL: {"9": true}}
	listed := map[string]string{"CVE-2024-6387": "2026-11-26T12:59:10+00:00", "CVE-2026-28386": "2026-11-20T00:00:00+00:00",
		"CVE-2026-42946": "2026-11-24T10:51:46+00:00"}
	vexList(o, `"l1"`, listed)
	unavailable := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }
	slow := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() } // answers when the client gives up
	o.serve(vexPath("CVE-2024-6387"), unavailable)                                // the exploited list's CVE, first in the queue
	vexServe(t, o, "CVE-2026-42946", listed)
	vexServe(t, o, "CVE-2026-28386", listed)
	pull := func(why string, wantOrder ...string) vexMemory {
		t.Helper()
		from := len(o.all())
		if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
			t.Fatal(err)
		}
		if got := docsOrder(o, from); !slices.Equal(got, wantOrder) {
			t.Fatalf("%s: documents %q, want %q", why, got, wantOrder)
		}
		mem, err := vexMemoryOf(t.Context(), e.db.Reader())
		if err != nil {
			t.Fatal(err)
		}
		return mem
	}
	mem := pull("a document that keeps answering 503 at the head", "CVE-2024-6387", "CVE-2026-42946", "CVE-2026-28386")
	f := e.svc.live(t.Context(), e.feed(redhatVEXFeedID))
	if f.Status != "ok" || rowsOf(t, e.db, "feeds_distro_fix") != 12 || mem.Retry["CVE-2024-6387"] != (vexRetry{At: "2026-11-26T12:59:10Z", N: 1}) ||
		mem.Skip["CVE-2024-6387"] != "" || mem.Owed != 0 || len(mem.Read) != 2 ||
		!strings.Contains(deref(f.Error), "the document could not be fetched and is asked again at the next pull") ||
		!strings.Contains(deref(f.Error), "The source answered HTTP 503.") {
		t.Fatalf("the documents behind it: %+v %q, %d rows, memory %+v", f, deref(f.Error), rowsOf(t, e.db, "feeds_distro_fix"), mem)
	}
	// a day later a document changed: it is read first, the failing one after it, and its count goes on
	e.setNow(e.clock().Add(25 * time.Hour))
	listed["CVE-2026-42946"] = "2026-12-01T00:00:00+00:00"
	vexList(o, `"l2"`, listed)
	if mem = pull("the next pull", "CVE-2026-42946", "CVE-2024-6387"); mem.Retry["CVE-2024-6387"].N != 2 {
		t.Fatalf("count %+v", mem.Retry)
	}
	// the source answers again: the document is read, its count gone
	vexServe(t, o, "CVE-2024-6387", listed)
	if mem = pull("the source back", "CVE-2024-6387"); len(mem.Retry) != 0 || rowsOf(t, e.db, "feeds_distro_fix") != 18 {
		t.Fatalf("read again: %+v, %d rows", mem, rowsOf(t, e.db, "feeds_distro_fix"))
	}
	// a document that takes longer than its own time: the next one is still read
	vexDocTimeout = 200 * time.Millisecond
	listed["CVE-2026-42946"], listed["CVE-2026-28386"] = "2026-12-03T00:00:00+00:00", "2026-12-03T00:00:00+00:00"
	vexList(o, `"l3"`, listed)
	o.serve(vexPath("CVE-2026-42946"), slow)
	mem = pull("a slow document", "CVE-2026-42946", "CVE-2026-28386")
	if f := e.svc.live(t.Context(), e.feed(redhatVEXFeedID)); mem.Retry["CVE-2026-42946"].N != 1 || mem.Read["CVE-2026-28386"] != "2026-12-03T00:00:00Z" ||
		!strings.Contains(deref(f.Error), "No whole answer within 200ms.") {
		t.Fatalf("a slow document: %q, memory %+v", deref(f.Error), mem)
	}
	// the reading's budget runs out during it: not the document's failure, it is still to read
	vexDocTimeout, vexReadBudget = time.Minute, 200*time.Millisecond
	if mem = pull("the budget", "CVE-2026-42946"); mem.Retry["CVE-2026-42946"].N != 1 || mem.Owed != 1 {
		t.Fatalf("the budget: %+v", mem)
	}
	vexReadBudget = budget
	// every document fails: the reading stops after vexFailsInRow, the pull fails, and the two failed go after the third next time
	vexFailsInRow = 2
	for c := range listed {
		listed[c] = "2026-12-04T00:00:00+00:00"
		o.serve(vexPath(c), unavailable)
	}
	vexList(o, `"l4"`, listed)
	mem = pull("failures in a row", "CVE-2024-6387", "CVE-2026-42946")
	if f := e.feed(redhatVEXFeedID); f.Status != "error" || len(mem.Retry) != 2 || mem.Retry["CVE-2024-6387"].N != 1 || rowsOf(t, e.db, "feeds_distro_fix") != 18 {
		t.Fatalf("failures in a row: %+v, memory %+v", f, mem)
	}
	// the third is read first; with one failure the reading stops, keeps what it read, and the pull is good
	vexFailsInRow = 1
	vexServe(t, o, "CVE-2026-28386", listed)
	e.setNow(e.clock().Add(2 * time.Hour)) // past the back-off
	mem = pull("after the failed pull", "CVE-2026-28386", "CVE-2024-6387")
	if f := e.feed(redhatVEXFeedID); f.Status != "ok" || mem.Read["CVE-2026-28386"] != "2026-12-04T00:00:00Z" || mem.Owed != 1 ||
		mem.Retry["CVE-2024-6387"].N != 2 || mem.Retry["CVE-2026-42946"].N != 1 {
		t.Fatalf("after the failed pull: %+v, memory %+v", f, mem)
	}
	// a read document ends a run of failures, and a body cut short is the document's failure, not the connection's: failed, read,
	// cut, read, with two failures in a row allowed, reads all four
	vexFailsInRow = 2
	vexCatalogue(t, e, "CVE-2026-50001", "2026-10-01", "a", "openssl", "openssl")
	listed["CVE-2026-50001"] = ""
	for c := range listed {
		listed[c] = "2026-12-05T00:00:00+00:00"
	}
	vexList(o, `"l5"`, listed)
	o.body(vexPath("CVE-2026-50001"), `"d5"`, vexDocOf("CVE-2026-50001", vexStmt{list: "known_not_affected", plat: "red_hat_enterprise_linux_9",
		cpe: rhel9, purl: "pkg:rpm/redhat/openssl"}))
	o.serve(vexPath("CVE-2026-42946"), func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100000") // the body stops short of its length: the connection closes under it
		_, _ = w.Write([]byte(`{"document":{"category":"csaf_vex"`))
	})
	mem = pull("a run of failures broken by a read", "CVE-2024-6387", "CVE-2026-50001", "CVE-2026-42946", "CVE-2026-28386")
	if f := e.feed(redhatVEXFeedID); f.Status != "ok" || mem.Read["CVE-2026-50001"] == "" || mem.Read["CVE-2026-28386"] != "2026-12-05T00:00:00Z" ||
		mem.Retry["CVE-2024-6387"].N != 1 || mem.Retry["CVE-2026-42946"].N != 1 || mem.Owed != 0 {
		t.Fatalf("a run of failures broken by a read: %+v, memory %+v", f, mem)
	}
	// the head document gets no answer at all (a redirect to another host, refused before any request): the reading stops and the pull,
	// which read nothing, fails, but the document goes after the others, which the next pull reads; the first load completes
	vexFailsInRow = inRow
	for c := range listed {
		listed[c] = "2026-12-06T00:00:00+00:00"
	}
	vexList(o, `"l6"`, listed)
	o.serve(vexPath("CVE-2024-6387"), func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://elsewhere.example/vex/2024/cve-2024-6387.json", http.StatusMovedPermanently)
	})
	vexServe(t, o, "CVE-2026-42946", listed)
	mem = pull("no answer at the head", "CVE-2024-6387")
	if f := e.feed(redhatVEXFeedID); f.Status != "error" || mem.Retry["CVE-2024-6387"] != (vexRetry{At: "2026-12-06T00:00:00Z", N: 1}) {
		t.Fatalf("no answer at the head: %+v, memory %+v", f, mem)
	}
	e.setNow(e.clock().Add(2 * time.Hour)) // past the back-off
	mem = pull("after no answer", "CVE-2026-50001", "CVE-2026-42946", "CVE-2026-28386", "CVE-2024-6387")
	if f := e.feed(redhatVEXFeedID); f.Status != "ok" || mem.Read["CVE-2026-42946"] != "2026-12-06T00:00:00Z" || mem.Retry["CVE-2024-6387"].N != 2 ||
		mem.Owed != 0 || !mem.Loaded {
		t.Fatalf("after no answer: %+v, memory %+v", f, mem)
	}
}

// A compressed body that does not decode is most often a fault on the way: the document keeps its CVE's rows and is asked again, until
// its body did not decode at vexCorruptPulls pulls in a row (other failures before them do not count), then it is skipped until it
// changes.
func TestRedHatVEXPull_ACorruptBodyIsAskedAgainABoundedNumberOfTimes(t *testing.T) {
	t.Parallel()
	e, o, inv := vexEnv(t)
	inv.got, inv.rel = map[string]map[string]bool{DistroRHEL: {"openssh-server": true}}, map[string]map[string]bool{DistroRHEL: {"9": true}}
	listed := map[string]string{"CVE-2024-6387": "2026-11-26T12:59:10+00:00", "CVE-2026-42946": "2026-11-24T10:51:46+00:00"}
	vexList(o, `"l1"`, listed)
	vexServe(t, o, "CVE-2024-6387", listed)
	pull := func() (vexMemory, string) {
		t.Helper()
		e.setNow(e.clock().Add(25 * time.Hour))
		if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
			t.Fatal(err)
		}
		mem, err := vexMemoryOf(t.Context(), e.db.Reader())
		if err != nil {
			t.Fatal(err)
		}
		return mem, deref(e.svc.live(t.Context(), e.feed(redhatVEXFeedID)).Error)
	}
	unavailable := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }
	corrupt := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write([]byte("not a gzip stream"))
	}
	// failures of another kind do not count, and one between two corrupt bodies starts the count again
	for i, step := range []struct {
		h       http.HandlerFunc
		corrupt int // the corrupt bodies in a row after the pull
		skipped bool
	}{{unavailable, 0, false}, {unavailable, 0, false}, {corrupt, 1, false}, {corrupt, 2, false}, {unavailable, 0, false},
		{corrupt, 1, false}, {corrupt, 2, false}, {corrupt, 0, true}} {
		o.serve(vexPath("CVE-2026-42946"), step.h)
		mem, note := pull()
		switch {
		case !step.skipped && (mem.Retry["CVE-2026-42946"].Corrupt != step.corrupt || mem.Retry["CVE-2026-42946"].N != i+1 ||
			mem.Skip["CVE-2026-42946"] != "" || !strings.Contains(note, "asked again at the next pull")):
			t.Fatalf("pull %d: %q, memory %+v", i+1, note, mem)
		case step.skipped && (len(mem.Retry) != 0 || mem.Skip["CVE-2026-42946"] != "2026-11-24T10:51:46Z" ||
			!strings.Contains(note, "the document could not be read")):
			t.Fatalf("pull %d: %q, memory %+v", i+1, note, mem)
		}
	}
	asked := o.count(vexPath("CVE-2026-42946"))
	if pull(); asked != 8 || o.count(vexPath("CVE-2026-42946")) != asked {
		t.Fatalf("skipped until it changes: asked %d then %d", asked, o.count(vexPath("CVE-2026-42946")))
	}
}

// Red Hat's word on a CVE stops counting when the box cannot read the copy Red Hat serves now: its "not affected" may have become
// "affected", and a closing proof must not rest on the older copy. The stored statements ("not affected", "affected") of a CVE go, its
// fixed builds stay, when the newer copy failed vexStaleRuns pulls in a row, when it is gone or cannot be read, and when the list no
// longer names the document; reading a copy again brings them back. Each change rematches the exploited CVE (findings' closing gate
// loses the proof it rested on).
func TestRedHatVEXPull_StatementsOfACopyNoLongerServedStopCounting(t *testing.T) {
	t.Parallel()
	e, o, inv := vexEnv(t)
	inv.got, inv.rel = map[string]map[string]bool{DistroRHEL: {"openssh-server": true}}, map[string]map[string]bool{DistroRHEL: {"8": true}}
	var got []RangesUpdatedEvent
	e.svc.Events = publishFunc(func(ev events.Event) {
		if r, ok := ev.Data.(RangesUpdatedEvent); ok && len(r.CVEs) > 0 {
			got = append(got, r)
		}
	})
	listed := map[string]string{"CVE-2024-6387": "2026-11-26T12:59:10+00:00"}
	vexList(o, `"l1"`, listed)
	vexServe(t, o, "CVE-2024-6387", listed)
	// RHEL 8's three "not affected" (the proof that closes a finding of OpenSSH on Rocky Linux 8) and RHEL 9's three fixed builds
	statements := func(why string, want int) {
		t.Helper()
		e.setNow(e.clock().Add(25 * time.Hour))
		if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
			t.Fatal(err)
		}
		rows, err := e.svc.st.KevDistroFixesOf(t.Context(), []string{"CVE-2024-6387"})
		if err != nil {
			t.Fatal(err)
		}
		na, fixed := 0, 0
		for _, r := range rows["CVE-2024-6387"] {
			switch r.Status {
			case DistroNotAffected:
				na++
			case DistroFixed:
				fixed++
			}
		}
		if na != want || fixed != 3 {
			t.Fatalf("%s: %d not affected, %d fixed, want %d and 3", why, na, fixed, want)
		}
	}
	rematched := func(why string, n int) {
		t.Helper()
		if len(got) != n || got[n-1].First || !slices.Equal(got[n-1].CVEs, []string{"CVE-2024-6387"}) {
			t.Fatalf("%s: rematches %+v, want %d", why, got, n)
		}
	}
	statements("read", 3)
	// a newer copy whose request keeps failing: the older statements count for vexStaleRuns-1 pulls, then go
	listed["CVE-2024-6387"] = "2026-12-01T00:00:00+00:00"
	vexList(o, `"l2"`, listed)
	o.serve(vexPath("CVE-2024-6387"), func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	for i := 1; i < vexStaleRuns; i++ {
		statements(fmt.Sprintf("failed %d", i), 3)
	}
	statements("failed in vexStaleRuns pulls in a row", 0)
	rematched("failed", 2)
	vexServe(t, o, "CVE-2024-6387", listed)
	statements("read again", 3)
	rematched("read again", 3)
	// a newer copy that is gone: at once
	listed["CVE-2024-6387"] = "2026-12-02T00:00:00+00:00"
	vexList(o, `"l3"`, listed)
	o.serve(vexPath("CVE-2024-6387"), func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
	statements("gone", 0)
	rematched("gone", 4)
	listed["CVE-2024-6387"] = "2026-12-03T00:00:00+00:00"
	vexList(o, `"l4"`, listed)
	vexServe(t, o, "CVE-2024-6387", listed)
	statements("there again", 3)
	// a newer copy that cannot be read: at once
	listed["CVE-2024-6387"] = "2026-12-04T00:00:00+00:00"
	vexList(o, `"l5"`, listed)
	o.serve(vexPath("CVE-2024-6387"), func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"document":{"category":"csaf_vex"`)
	})
	statements("unreadable", 0)
	vexServe(t, o, "CVE-2024-6387", listed)
	listed["CVE-2024-6387"] = "2026-12-05T00:00:00+00:00"
	vexList(o, `"l6"`, listed)
	statements("readable again", 3)
	// the list no longer names the document (withdrawn): at once, and nothing is asked
	delete(listed, "CVE-2024-6387")
	listed["CVE-2026-28386"] = "2026-12-05T00:00:00+00:00"
	vexList(o, `"l7"`, listed)
	vexServe(t, o, "CVE-2026-28386", listed)
	before := o.count(vexPath("CVE-2024-6387"))
	statements("withdrawn", 0)
	if o.count(vexPath("CVE-2024-6387")) != before {
		t.Fatalf("a withdrawn document asked for")
	}
}

// An error page served with status 200 and a cache's copy older than the change the list names are not the document: each is asked
// again at the next pull (never skipped until it changes) and counts as a failure toward vexFailsInRow. (Not parallel: it sets the
// bounds.)
func TestRedHatVEXPull_AnErrorPageOrACachedCopyIsAskedAgain(t *testing.T) {
	inRow := vexFailsInRow
	t.Cleanup(func() { vexFailsInRow = inRow })
	e, o, inv := vexEnv(t)
	inv.got, inv.rel = map[string]map[string]bool{DistroRHEL: {"openssh-server": true}}, map[string]map[string]bool{DistroRHEL: {"9": true}}
	listed := map[string]string{"CVE-2024-6387": "2026-11-26T12:59:10+00:00", "CVE-2026-42946": "2026-11-24T10:51:46+00:00"}
	vexList(o, `"l1"`, listed)
	page := func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "\n<html><body>Service temporarily unavailable</body></html>")
	}
	o.serve(vexPath("CVE-2024-6387"), page)
	vexServe(t, o, "CVE-2026-42946", listed)
	memory := func() vexMemory {
		t.Helper()
		mem, err := vexMemoryOf(t.Context(), e.db.Reader())
		if err != nil {
			t.Fatal(err)
		}
		return mem
	}
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	f := e.svc.live(t.Context(), e.feed(redhatVEXFeedID))
	if mem := memory(); mem.Retry["CVE-2024-6387"].N != 1 || mem.Skip["CVE-2024-6387"] != "" || mem.Read["CVE-2026-42946"] == "" ||
		!strings.Contains(deref(f.Error), "Not a JSON document") {
		t.Fatalf("an error page: %q, memory %+v", deref(f.Error), mem)
	}
	// it counts toward vexFailsInRow: with one allowed, the reading stops at it
	vexFailsInRow = 1
	listed["CVE-2024-6387"], listed["CVE-2026-42946"] = "2026-12-01T00:00:00+00:00", "2026-12-01T00:00:00+00:00"
	vexList(o, `"l2"`, listed)
	e.setNow(e.clock().Add(25 * time.Hour))
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if f := e.feed(redhatVEXFeedID); f.Status != "error" || o.count(vexPath("CVE-2026-42946")) != 1 {
		t.Fatalf("the error page stops the reading: %+v, %d", f, o.count(vexPath("CVE-2026-42946")))
	}
	vexFailsInRow = inRow
	// a copy older than the list's change (the CDN's): asked again, the older copy's statements still count meanwhile
	vexServe(t, o, "CVE-2024-6387", listed)
	o.serve(vexPath("CVE-2026-42946"), func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, vexDated(vexFixture(t, "CVE-2026-42946"), "2026-11-24T10:51:46+00:00"))
	})
	e.setNow(e.clock().Add(2 * time.Hour)) // past the back-off
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	f = e.svc.live(t.Context(), e.feed(redhatVEXFeedID))
	if mem := memory(); mem.Read["CVE-2024-6387"] != "2026-12-01T00:00:00Z" || mem.Read["CVE-2026-42946"] != "2026-11-24T10:51:46Z" ||
		mem.Retry["CVE-2026-42946"].N != 1 || !strings.Contains(deref(f.Error), "The copy is older than the list says.") ||
		rowsOf(t, e.db, "feeds_distro_fix") != 9 {
		t.Fatalf("a cached copy: %q, memory %+v, %d rows", deref(f.Error), mem, rowsOf(t, e.db, "feeds_distro_fix"))
	}
	// the cache serves the new copy: read
	vexServe(t, o, "CVE-2026-42946", listed)
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if mem := memory(); mem.Read["CVE-2026-42946"] != "2026-12-01T00:00:00Z" || len(mem.Retry) != 0 {
		t.Fatalf("the new copy: %+v", mem)
	}
}

// The reading ends vexAfterRead before the pull's own deadline at the latest: a slow document then goes on at the next check, and what
// was read before it is kept, never lost with the pull. (Not parallel: it sets the bounds.)
func TestRedHatVEXPull_TheReadingEndsBeforeThePullsDeadline(t *testing.T) {
	after := vexAfterRead
	t.Cleanup(func() { vexAfterRead = after })
	vexAfterRead = 2 * time.Second
	e, o, inv := vexEnv(t)
	inv.got, inv.rel = map[string]map[string]bool{DistroRHEL: {"openssh-server": true}}, map[string]map[string]bool{DistroRHEL: {"9": true}}
	listed := map[string]string{"CVE-2024-6387": "2026-11-26T12:59:10+00:00", "CVE-2026-42946": "2026-11-24T10:51:46+00:00"}
	vexList(o, `"l1"`, listed)
	vexServe(t, o, "CVE-2024-6387", listed)
	o.serve(vexPath("CVE-2026-42946"), func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }) // answers when the client gives up
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if err := e.svc.Fetch(ctx, redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	mem, err := vexMemoryOf(t.Context(), e.db.Reader())
	if f := e.feed(redhatVEXFeedID); err != nil || f.Status != "ok" || mem.Read["CVE-2024-6387"] == "" || mem.Owed != 1 || len(mem.Retry) != 0 {
		t.Fatalf("the pull's deadline: %+v, memory %+v %v", f, mem, err)
	}
}

// vexPlatformDoc is a document whose status statement names a platform product itself (no relationship), by its CPE.
func vexPlatformDoc(cve, cpe string) string {
	return `{"document":{"category":"csaf_vex","tracking":{"id":"` + cve + `"}},"product_tree":{"branches":[{"category":"product_name","name":"p",` +
		`"product":{"name":"p","product_id":"P","product_identification_helper":{"cpe":"` + cpe + `"}}}]},` +
		`"vulnerabilities":[{"cve":"` + cve + `","product_status":{"known_not_affected":["P"]}}]}`
}

// The releases of Red Hat Enterprise Linux a document names, in any product family, package, status and release (not only the 8 and 9
// the rows are kept for): the real documents', and synthetic ones for the families and the layered products. A document of a layered
// product names none (an empty list, not nil: "read, names none").
func TestParseRedHatVEX_NamedReleases(t *testing.T) {
	t.Parallel()
	for cve, want := range map[string][]string{"CVE-2024-6387": {"7", "8", "9", "10"}, "CVE-2026-119374": {"8", "9", "10"},
		"CVE-2026-28386": {"8", "9", "10"}, "CVE-2026-62899": {"8", "9"}} {
		_, named, err := parseRedHatVEX(strings.NewReader(vexFixture(t, cve)), cve, "", newTally())
		if err != nil || !slices.Equal(named, want) {
			t.Errorf("%s: %v %v, want %v", cve, named, err, want)
		}
	}
	const cve = "CVE-2026-90100"
	widget := "pkg:rpm/redhat/widget"
	stmt := func(list, plat, cpe, rel string) vexStmt {
		return vexStmt{list: list, plat: plat, cpe: cpe, purl: widget, rel: rel}
	}
	for _, c := range []struct {
		name  string
		doc   string
		named []string
	}{
		{"releases 5 to 7 only", vexDocOf(cve, stmt("known_not_affected", "5", "cpe:/o:redhat:enterprise_linux:5", ""),
			stmt("known_affected", "6", "cpe:/o:redhat:enterprise_linux:6::server", ""), stmt("fixed", "7", "cpe:/o:redhat:enterprise_linux:7::server", "")),
			[]string{"5", "6", "7"}},
		{"extended support and extras families", vexDocOf(cve, stmt("known_not_affected", "a", "cpe:/a:redhat:rhel_eus:9.2::appstream", ""),
			stmt("known_not_affected", "b", "cpe:/o:redhat:rhel_els:7", ""), stmt("known_not_affected", "c", "cpe:/a:redhat:rhel_e4s:9.0::baseos", ""),
			stmt("known_not_affected", "d", "cpe:/a:redhat:rhel_aus:8.4::appstream", ""), stmt("known_not_affected", "e", "cpe:/a:redhat:rhel_tus:8.8::baseos", ""),
			stmt("known_not_affected", "f", "cpe:/a:redhat:rhel_extras_rt:7", ""), stmt("known_not_affected", "g", "cpe:/a:redhat:enterprise_linux_eus:8.6", "")),
			[]string{"7", "8", "9"}},
		{"layered products and containers only", vexDocOf(cve, stmt("known_affected", "a", "cpe:/a:redhat:ansible_automation_platform:2.5::el9", ""),
			stmt("known_affected", "b", "cpe:/a:redhat:openshift_ai:2.16::el9", ""), stmt("known_affected", "c", "cpe:/a:redhat:rhel_software_collections:3", ""),
			stmt("known_affected", "d", "", ""), stmt("known_affected", "e", "cpe:/a:redhat:enterprise_linux_ai:3", ""),
			stmt("known_affected", "f", "cpe:/a:redhat:rhel_satellite_client:6::el9", ""), stmt("known_affected", "g", "cpe:/a:redhat:rhel_dotnet:3.1::el7", ""),
			stmt("known_affected", "h", "cpe:/a:redhat:enterprise_linux_nvidia:10::el10", "")), []string{}},
		{"long-life update support, mission critical and the plain extras channel", vexDocOf(cve,
			stmt("known_not_affected", "a", "cpe:/o:redhat:rhel_eus_long_life:8.4::baseos", ""), stmt("known_not_affected", "b", "cpe:/o:redhat:rhel_mission_critical:5.6", ""),
			stmt("known_not_affected", "c", "cpe:/a:redhat:rhel_extras:6", "")), []string{"5", "6", "8"}},
		{"a relationship of any category counts by its platform", vexDocOf(cve, stmt("known_not_affected", "a", "cpe:/o:redhat:enterprise_linux:6", "installed_on")),
			[]string{"6"}},
		{"a platform itself counts by its own product", vexPlatformDoc(cve, "cpe:/o:redhat:enterprise_linux:7"), []string{"7"}},
		{"any status counts", vexDocOf(cve, stmt("under_investigation", "a", "cpe:/o:redhat:enterprise_linux:8", ""),
			stmt("recommended", "b", "cpe:/o:redhat:enterprise_linux:10.1", "")), []string{"8", "10"}},
		{"a document with no statement", `{"document":{"category":"csaf_vex","tracking":{"id":"` + cve + `"}},"vulnerabilities":[{"cve":"` + cve + `"}]}`, []string{}},
	} {
		_, named, err := parseRedHatVEX(strings.NewReader(c.doc), cve, "", newTally())
		if err != nil || named == nil || !slices.Equal(named, c.named) {
			t.Errorf("%s: %#v %v, want %#v", c.name, named, err, c.named)
		}
	}
}

// A document held at its current copy with no record of the releases it names is due once more (kept for the pull's usual limit and
// order); one with the record, and one whose copy was skipped, is not.
func TestVexDue_ReadsAHeldDocumentThatHasNoNamedReleases(t *testing.T) {
	t.Parallel()
	listed := map[string]string{"CVE-2026-10001": "t1", "CVE-2026-10002": "t1", "CVE-2026-10003": "t1", "CVE-2026-10004": "t2", "CVE-2024-10005": "t1"}
	mem := newVEXMemory("u")
	mem.Read = map[string]string{"CVE-2026-10001": "t1", "CVE-2026-10002": "t1", "CVE-2026-10003": "t1", "CVE-2026-10004": "t1", "CVE-2024-10005": "t1"}
	mem.Named = map[string][]string{"CVE-2026-10001": {}, "CVE-2026-10002": {"9"}}
	mem.Skip = map[string]string{"CVE-2026-10003": "t1"}
	got := vexDue([]string{"CVE-2026-10001", "CVE-2026-10002", "CVE-2026-10003", "CVE-2026-10004", "CVE-2024-10005"}, listed, mem,
		map[string]bool{"CVE-2024-10005": true})
	if wantGot := []string{"CVE-2024-10005", "CVE-2026-10004"}; !slices.Equal(got, wantGot) {
		t.Fatalf("due %v, want %v (KEV first, then the newest IDs)", got, wantGot)
	}
	delete(mem.Named, "CVE-2026-10001")
	got = vexDue([]string{"CVE-2026-10001", "CVE-2026-10002"}, listed, mem, nil)
	if !slices.Equal(got, []string{"CVE-2026-10001"}) {
		t.Fatalf("due %v, want the held document with no record", got)
	}
}

// vexNamedEnv is a pull env of redhat-vex with one Red Hat family device, and the documents of four CVEs the feed keeps: OpenSSL's
// real one (names RHEL 8, 9 and 10), nginx's synthetic one naming RHEL 7 only, one naming a layered product only, and the exploited
// list's real one (7, 8, 9, 10). It has pulled them all.
func vexNamedEnv(t *testing.T) (*env, *origin, map[string]string) {
	t.Helper()
	e, o, inv := vexEnv(t)
	vexCatalogue(t, e, "CVE-2026-90010", "2026-10-01", "a", "openssl", "openssl")
	inv.got = map[string]map[string]bool{DistroRHEL: {"openssl": true}}
	inv.rel = map[string]map[string]bool{DistroRHEL: {"9": true}}
	listed := map[string]string{"CVE-2024-6387": "2026-11-26T12:59:10+00:00", "CVE-2026-28386": "2026-11-20T00:00:00+00:00",
		"CVE-2026-42946": "2026-11-24T10:51:46+00:00", "CVE-2026-90010": "2026-11-22T00:00:00+00:00", "CVE-2026-99999": "2026-12-05T00:00:00+00:00"}
	vexList(o, `"l1"`, listed)
	vexServe(t, o, "CVE-2024-6387", listed)
	vexServe(t, o, "CVE-2026-28386", listed)
	serve := func(cve, doc string) {
		o.serve(vexPath(cve), func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, doc) })
	}
	serve("CVE-2026-42946", vexDocOf("CVE-2026-42946", vexStmt{list: "known_not_affected", plat: "7", cpe: rhel7, purl: "pkg:rpm/redhat/nginx"}))
	serve("CVE-2026-90010", vexDocOf("CVE-2026-90010", vexStmt{list: "known_affected", plat: "a", cpe: "cpe:/a:redhat:openshift_ai:2.16::el9", purl: "pkg:rpm/redhat/openssl"}))
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	return e, o, listed
}

// DistroFresh answers for the Red Hat family from what the feed remembers of its documents: the CVEs held at their current copy
// (Docs), those whose document names some release of Red Hat Enterprise Linux (NamesAny), and per release those that name it (Listed);
// the content time is the latest change among the documents held (the list's newest row is later still). A document whose newer copy
// the box could not read is not held. The feed not fresh (old pull, off) or the memory of another address gives no entry.
func TestDistroFresh_RedHatFamily(t *testing.T) {
	t.Parallel()
	e, o, listed := vexNamedEnv(t)
	ctx := t.Context()
	st := e.svc.st
	got, err := st.DistroFresh(ctx, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	fd, ok := got[DistroRHEL]
	if !ok {
		t.Fatalf("no entry: %+v", got)
	}
	has := func(set interface{ Has(string) bool }, want map[string]bool) {
		t.Helper()
		for c, w := range want {
			if set.Has(c) != w {
				t.Errorf("%s: held %v, want %v", c, set.Has(c), w)
			}
		}
	}
	if !slices.Equal(fd.Releases, RHELFreshReleases) || !slices.Equal(fd.Releases, []string{"8", "9"}) {
		t.Errorf("releases %v", fd.Releases)
	}
	has(fd.Docs, map[string]bool{"CVE-2024-6387": true, "CVE-2026-28386": true, "CVE-2026-42946": true, "CVE-2026-90010": true, "CVE-2026-99999": false})
	has(fd.NamesAny, map[string]bool{"CVE-2024-6387": true, "CVE-2026-28386": true, "CVE-2026-42946": true, "CVE-2026-90010": false})
	has(fd.Listed["9"], map[string]bool{"CVE-2024-6387": true, "CVE-2026-28386": true, "CVE-2026-42946": false, "CVE-2026-90010": false})
	has(fd.Listed["8"], map[string]bool{"CVE-2024-6387": true, "CVE-2026-28386": true, "CVE-2026-42946": false, "CVE-2026-90010": false})
	if want, _ := time.Parse(time.RFC3339, "2026-11-26T12:59:10Z"); !fd.ContentAt.Equal(want) {
		t.Errorf("content time %v, want the latest change among the documents held, %v", fd.ContentAt, want)
	}
	stamp, err := st.DistroFreshStamp(ctx)
	if err != nil || !strings.Contains(stamp, redhatVEXFeedID+"=") {
		t.Errorf("stamp %q %v: the feed's pull must change it", stamp, err)
	}
	// a pull changes the stamp
	e.setNow(e.clock().Add(time.Hour))
	if err := e.svc.Fetch(ctx, redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if s2, _ := st.DistroFreshStamp(ctx); s2 == stamp {
		t.Errorf("the stamp did not change with a pull: %q", s2)
	}
	// a newer copy of a document the box cannot read: not held at its current copy (and not named), the others still are
	listed["CVE-2026-28386"] = "2026-12-01T00:00:00+00:00"
	vexList(o, `"l2"`, listed)
	o.serve(vexPath("CVE-2026-28386"), func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "busy", http.StatusServiceUnavailable) })
	if err := e.svc.Fetch(ctx, redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if got, err = st.DistroFresh(ctx, e.clock()); err != nil {
		t.Fatal(err)
	}
	has(got[DistroRHEL].Docs, map[string]bool{"CVE-2026-28386": false, "CVE-2024-6387": true, "CVE-2026-42946": true})
	// stale: the last good pull is older than DistroFreshAge
	if got, err = st.DistroFresh(ctx, e.clock().Add(DistroFreshAge)); err != nil || got[DistroRHEL].Releases != nil {
		t.Errorf("a stale pull: %+v %v", got[DistroRHEL], err)
	}
	// pulled once a week: fresh until a day past its turn
	if stamp, err = st.DistroFreshStamp(ctx); err != nil {
		t.Fatal(err)
	}
	e.every(redhatVEXFeedID, 168)
	if s2, _ := st.DistroFreshStamp(ctx); s2 == stamp {
		t.Error("the stamp does not follow the schedule")
	}
	if got, err = st.DistroFresh(ctx, e.clock().Add(DistroFreshAge)); err != nil || len(got[DistroRHEL].Releases) == 0 {
		t.Errorf("a weekly source before its turn: %+v %v", got[DistroRHEL], err)
	}
	if got, err = st.DistroFresh(ctx, e.clock().Add(8*24*time.Hour)); err != nil || got[DistroRHEL].Releases != nil {
		t.Errorf("a weekly source past its turn: %+v %v", got[DistroRHEL], err)
	}
	// off (failures do not count: age alone says whether it is fresh)
	for _, q := range []string{`UPDATE feeds_source SET enabled = 0 WHERE id = 'redhat-vex'`} {
		write(t, e.db, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q); return err })
		if got, err = st.DistroFresh(ctx, e.clock()); err != nil || got[DistroRHEL].Releases != nil {
			t.Errorf("%s: %+v %v", q, got[DistroRHEL], err)
		}
	}
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_source SET failures = 0 WHERE id = 'redhat-vex'`)
		return err
	})
	write(t, e.db, func(tx *sql.Tx) error { // a memory of another address is not used
		m, err := vexMemoryOf(ctx, tx)
		if err != nil {
			return err
		}
		m.URL = "https://example.invalid/changes.csv"
		return saveVEXMemory(ctx, tx, m, e.clock())
	})
	if got, err = st.DistroFresh(ctx, e.clock()); err != nil || got[DistroRHEL].Releases != nil {
		t.Errorf("another address: %+v %v", got[DistroRHEL], err)
	}
}

// A box that held documents before the releases were recorded reads each of them once more, at the pull's usual limit: the memory
// without the record gives no entry, and the next pull asks for the held documents (and for nothing else) and brings it back.
func TestRedHatVEXPull_ReadsHeldDocumentsAgainForTheirReleases(t *testing.T) {
	t.Parallel()
	e, o, _ := vexNamedEnv(t)
	ctx := t.Context()
	asked := docsAsked(o)
	write(t, e.db, func(tx *sql.Tx) error {
		m, err := vexMemoryOf(ctx, tx)
		if err != nil {
			return err
		}
		m.Named, m.ListAt = nil, ""
		return saveVEXMemory(ctx, tx, m, e.clock())
	})
	if got, err := e.svc.st.DistroFresh(ctx, e.clock()); err != nil || len(got[DistroRHEL].Releases) != 0 {
		t.Fatalf("a memory with no record: %+v %v", got[DistroRHEL], err)
	}
	if err := e.svc.Fetch(ctx, redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if n := docsAsked(o) - asked; n != 4 {
		t.Errorf("%d documents asked again, want the 4 held", n)
	}
	mem, err := vexMemoryOf(ctx, e.db.Reader())
	if err != nil || len(mem.Named) != 4 || mem.Named["CVE-2026-90010"] == nil || len(mem.Named["CVE-2026-90010"]) != 0 || !slices.Equal(mem.Named["CVE-2026-42946"], []string{"7"}) {
		t.Errorf("memory %+v %v", mem.Named, err)
	}
	asked = docsAsked(o)
	if err := e.svc.Fetch(ctx, redhatVEXFeedID); err != nil || docsAsked(o) != asked {
		t.Errorf("held documents with their releases asked again: %v", err)
	}
	// a read document that is gone loses its entry and its read: its statements stop counting
	e.setNow(e.clock().Add(time.Hour))
	write(t, e.db, func(tx *sql.Tx) error {
		m, err := vexMemoryOf(ctx, tx)
		if err != nil {
			return err
		}
		delete(m.Named, "CVE-2026-42946")
		return saveVEXMemory(ctx, tx, m, e.clock())
	})
	o.serve(vexPath("CVE-2026-42946"), func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
	if err := e.svc.Fetch(ctx, redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if mem, _ = vexMemoryOf(ctx, e.db.Reader()); mem.Read["CVE-2026-42946"] != "" || mem.Skip["CVE-2026-42946"] == "" {
		t.Errorf("a gone document: read %q, skip %q", mem.Read["CVE-2026-42946"], mem.Skip["CVE-2026-42946"])
	}
	if _, in := mem.Named["CVE-2026-42946"]; in {
		t.Errorf("a gone document keeps its releases")
	}
}

// A release's word that is only "under investigation" is kept as a triage row of the Red Hat family (feeds_distro_triage), which
// findings reads as waiting for Red Hat's word.
func TestRedHatVEXPull_UnderInvestigationIsATriageRow(t *testing.T) {
	t.Parallel()
	e, o, inv := vexEnv(t)
	inv.got = map[string]map[string]bool{DistroRHEL: {"openssl": true}}
	inv.rel = map[string]map[string]bool{DistroRHEL: {"9": true}}
	listed := map[string]string{"CVE-2024-6387": "2026-11-26T12:59:10+00:00", "CVE-2026-28386": "2026-11-20T00:00:00+00:00"}
	vexList(o, `"l1"`, listed)
	vexServe(t, o, "CVE-2024-6387", listed)
	o.serve(vexPath("CVE-2026-28386"), func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, vexDocOf("CVE-2026-28386", vexStmt{list: "under_investigation", plat: "9", cpe: rhel9, purl: "pkg:rpm/redhat/openssl"}))
	})
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil {
		t.Fatal(err)
	}
	if n := rowsOf(t, e.db, "feeds_distro_triage"); n != 1 {
		t.Fatalf("%d triage rows, want 1", n)
	}
	rows, err := e.svc.st.DistroFixesFor(t.Context(), []string{"CVE-2026-28386"})
	if want := (DistroFix{Distro: DistroRHEL, Release: "9", Package: "openssl", CVE: "CVE-2026-28386", Status: DistroTriage}); err != nil || !slices.Equal(rows["CVE-2026-28386"], []DistroFix{want}) {
		t.Fatalf("findings reads %v %v", rows, err)
	}
	// a pull that reads no document again (the list served anew, its rows unchanged) keeps the triage row as it keeps the others
	vexList(o, `"l1b"`, listed)
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || rowsOf(t, e.db, "feeds_distro_triage") != 1 {
		t.Fatalf("after an unchanged pull: %v, %d triage rows, want 1", err, rowsOf(t, e.db, "feeds_distro_triage"))
	}
	// the document says something else later: the triage row goes
	listed["CVE-2026-28386"] = "2026-12-01T00:00:00+00:00"
	vexList(o, `"l2"`, listed)
	o.serve(vexPath("CVE-2026-28386"), func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, vexDocOf("CVE-2026-28386", vexStmt{list: "known_not_affected", plat: "9", cpe: rhel9, purl: "pkg:rpm/redhat/openssl"}))
	})
	if err := e.svc.Fetch(t.Context(), redhatVEXFeedID); err != nil || rowsOf(t, e.db, "feeds_distro_triage") != 0 {
		t.Fatalf("after the next copy: %v, %d triage rows", err, rowsOf(t, e.db, "feeds_distro_triage"))
	}
}
