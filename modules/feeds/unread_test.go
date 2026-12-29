package feeds

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/cvereadings"
)

// The affected entries of real records, cut to what matters.
const (
	// CVE-2021-47908: a product written as "Unknown".
	unreadNoProduct = `{"vendor":"thewebfosters","product":"Unknown","defaultStatus":"unaffected","versions":[{"version":"4.4","status":"affected"}]}`
	// CVE-2026-24099: the version is a reference.
	unreadNoVersion = `{"vendor":"n/a","product":"Intel(R) PROSet/Wireless WiFi Software for Windows","defaultStatus":"unaffected","versions":[{"version":"See references","status":"affected"}]}`
	// CVE-2026-95401: a name where the version stands.
	unreadWords = `{"vendor":"Google","product":"Android","defaultStatus":"unaffected","versions":[{"version":"Android kernel","status":"affected"}]}`
	// CVE-2026-40370: versions that read, of a product findings compares with rules of its own.
	unreadLeftOut = `{"vendor":"Microsoft","product":"Microsoft SQL Server 2017 (GDR)","platforms":["x64-based Systems"],"versions":[{"version":"14.0.0","lessThan":"14.0.2110.2","status":"affected","versionType":"custom"}]}`
	usableRange   = `{"vendor":"Acme","product":"Box","versions":[{"version":"1.0","lessThan":"1.2","status":"affected"}]}`
)

func TestUnread_SaysWhyARecordGivesNoVersion(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		affected string
		nvd      bool
		want     string
	}{
		"no product":            {affected: unreadNoProduct, want: cvereadings.ReasonNoProduct},
		"nothing affected":      {affected: ``, want: cvereadings.ReasonNoProduct},
		"no version":            {affected: unreadNoVersion, want: cvereadings.ReasonNoVersion},
		"words":                 {affected: unreadWords, want: cvereadings.ReasonWords},
		"left out":              {affected: unreadLeftOut, want: cvereadings.ReasonLeftOut},
		"a range":               {affected: usableRange},
		"every version":         {affected: `{"vendor":"Acme","product":"Box","defaultStatus":"affected"}`},
		"NVD states a version":  {affected: unreadWords, nvd: true},
		"one product is enough": {affected: unreadWords + "," + usableRange},
	} {
		r, err := ParseCVERecord(record(tc.affected), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		if got := Unread(r, tc.nvd); got != tc.want {
			t.Errorf("%s: reason %q, want %q", name, got, tc.want)
		}
	}
}

// The list holds the records of the last 12 months and of CISA's list that give no usable version, with NVD's versions where it has
// them, the same whether a pack is built beside it or not.
func TestUnread_List(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	fix := newMirror(t, now, 40)
	fix.items = append(fix.items, mirrorRec("CVE-2026-7001", now.AddDate(0, 0, -30), fix.modified.AddDate(0, 0, -10), "1.2"),
		mirrorRec("CVE-2020-7001", time.Date(2020, 10, 1, 0, 0, 0, 0, time.UTC), fix.modified.AddDate(0, 0, -10), "1.2")) // a pack needs both parts
	fix.build()
	day := now.AddDate(0, 0, -20).Format(time.DateOnly)
	zip := dailyArchive(t, map[string][]byte{
		"cves/2026/7xxx/CVE-2026-7000.json": recordJSON("CVE-2026-7000", day, unreadWords),
		"cves/2026/7xxx/CVE-2026-7001.json": recordJSON("CVE-2026-7001", day, unreadNoVersion),
		"cves/2026/7xxx/CVE-2026-7002.json": recordJSON("CVE-2026-7002", day, usableRange),
		"cves/2020/7xxx/CVE-2020-7000.json": recordJSON("CVE-2020-7000", "2020-10-01", unreadWords), // too old
		"cves/2021/7xxx/CVE-2021-7000.json": recordJSON("CVE-2021-7000", "2021-10-01", unreadWords), // on CISA's list
	})
	for name, b := range map[string][]byte{"n.xz": fix.xzBody, "n.meta": []byte(fix.meta), "r.zip": zip} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	src := PackSources{NVDXZ: filepath.Join(dir, "n.xz"), NVDMeta: filepath.Join(dir, "n.meta"), RecordsZip: filepath.Join(dir, "r.zip"),
		RecordsAsOf: now.Truncate(24 * time.Hour), KEV: map[string]bool{"CVE-2021-7000": true}}

	var disk bytes.Buffer
	if err := BuildUnread(t.Context(), src, &disk, now); err != nil {
		t.Fatal(err)
	}
	got := map[string]cvereadings.Record{}
	for line := range strings.Lines(disk.String()) {
		r, err := cvereadings.ParseRecord([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		got[r.CVE] = r
	}
	if len(got) != 3 || got["CVE-2026-7000"].Reason != cvereadings.ReasonWords || got["CVE-2026-7001"].Reason != cvereadings.ReasonNoVersion ||
		!got["CVE-2021-7000"].Exploited {
		t.Fatalf("listed: %+v", got)
	}
	if n := got["CVE-2026-7001"].NVD; len(n) == 0 || n[0].Vendor == "" || n[0].Version+n[0].EndExcl+n[0].EndIncl == "" {
		t.Errorf("NVD's versions: %+v", n)
	}
	if len(got["CVE-2026-7000"].NVD) != 0 {
		t.Errorf("NVD's versions where it has none: %+v", got["CVE-2026-7000"].NVD)
	}
	want := []cvereadings.Stated{{Vendor: "Google", Product: "Android", Default: "unaffected",
		Versions: []cvereadings.StatedVersion{{Version: "Android kernel", Status: "affected"}}}}
	if a := got["CVE-2026-7000"].Affected; !reflect.DeepEqual(a, want) {
		t.Errorf("the record's entries: %+v", a)
	}

	var packed bytes.Buffer
	plain, err := BuildPack(t.Context(), src, t.TempDir(), "2026.12.22.1", "2026.12.22.1", now)
	if err != nil {
		t.Fatal(err)
	}
	src.Unread = &packed
	with, err := BuildPack(t.Context(), src, t.TempDir(), "2026.12.22.1", "2026.12.22.1", now)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plain, with) {
		t.Errorf("the pack changed:\n%+v\n%+v", plain, with)
	}
	if packed.String() != disk.String() {
		t.Errorf("the list beside a pack differs:\n%s\n%s", packed.String(), disk.String())
	}
}

// The list carries the addresses a page could be read at: the CNA's https ones, its advisories first, bounded.
func TestUnreadReferences(t *testing.T) {
	t.Parallel()
	refs := []RecordRef{{URL: "https://acme.example.com/blog", Source: OriginCNA},
		{URL: "http://acme.example.com/old", Source: OriginCNA},
		{URL: "https://other.example.net/x", Source: OriginADP},
		{URL: "https://acme.example.com/sa#top", Tags: []string{"vendor-advisory"}, Source: OriginCNA},
		{URL: "https://acme.example.com/" + strings.Repeat("a", cvereadings.MaxPage), Source: OriginCNA}}
	want := []cvereadings.Reference{{URL: "https://acme.example.com/sa", Advisory: true}, {URL: "https://acme.example.com/blog"}}
	if got := unreadReferences(refs); !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
	for i := range 3 * cvereadings.MaxReferences {
		refs = append(refs, RecordRef{URL: fmt.Sprintf("https://acme.example.com/%d", i), Source: OriginCNA})
	}
	if got := unreadReferences(refs); len(got) != cvereadings.MaxReferences {
		t.Errorf("%d references", len(got))
	}
}
