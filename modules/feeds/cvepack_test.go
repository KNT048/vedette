package feeds

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// buildTestPack builds a pack from a small copy of NVD's data and a small archive of CVE records, and returns its folder.
func buildTestPack(t *testing.T, now time.Time) (string, PackManifest) {
	t.Helper()
	dir := t.TempDir()
	fix := newMirror(t, now, 40)
	fix.items = append(fix.items, mirrorRec("CVE-2020-7000", time.Date(2020, 10, 1, 0, 0, 0, 0, time.UTC), fix.modified.AddDate(0, 0, -10), "1.2"))
	fix.build()
	zip := dailyArchive(t, map[string][]byte{
		"cves/2026/7xxx/CVE-2026-7000.json":     recordJSON("CVE-2026-7000", now.AddDate(0, 0, -20).Format(time.DateOnly), `{"vendor":"Acme","product":"Box","versions":[{"version":"1.0","lessThan":"1.2","status":"affected"}]}`),
		"cves/2020/7xxx/CVE-2020-7000.json":     recordJSON("CVE-2020-7000", "2020-10-01", `{"vendor":"Acme","product":"Old","versions":[{"version":"1.0","lessThan":"1.2","status":"affected"}]}`),
		"cves/2021/7xxx/CVE-2021-7000.json":     recordJSON("CVE-2021-7000", "2021-10-01", `{"vendor":"Acme","product":"Listed","versions":[{"version":"1.0","lessThan":"1.2","status":"affected"}]}`),
		"cves/2009/7xxx/CVE-2009-7000.json":     recordJSON("CVE-2009-7000", "2009-10-01", `{"vendor":"Acme","product":"Ancient","versions":[{"version":"1.0","lessThan":"1.2","status":"affected"}]}`),
		"cves/2026/114xxx/CVE-2026-114938.json": fixture(t, "cverecord/CVE-2026-114938.json"),
	})
	for name, b := range map[string][]byte{"n.xz": fix.xzBody, "n.meta": []byte(fix.meta), "r.zip": zip} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := BuildPack(t.Context(), PackSources{NVDXZ: filepath.Join(dir, "n.xz"), NVDMeta: filepath.Join(dir, "n.meta"), RecordsZip: filepath.Join(dir, "r.zip"),
		RecordsAsOf: now.Truncate(24 * time.Hour), KEV: map[string]bool{"CVE-2021-7000": true}}, dir, "2026.12.22.1", "2026.12.22.1", now)
	if err != nil {
		t.Fatal(err)
	}
	return dir, m
}

func readPart(t *testing.T, dir string, f PackFile, from int) ([]packLine, error) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, f.Name)) //nolint:gosec // G304: a file the test itself wrote
	if err != nil {
		t.Fatal(err)
	}
	var out []packLine
	err = readPackPart(bytes.NewReader(b), f, from, nil, func(l packLine, _ int) error { out = append(out, l); return nil })
	return out, err
}

func TestPack_PartsHoldWhatABoxReads(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	dir, m := buildTestPack(t, now)
	b, err := os.ReadFile(filepath.Join(dir, PackManifestFile)) //nolint:gosec // G304: a file the test itself wrote
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParsePackManifest(b); err != nil || !reflect.DeepEqual(got, m) {
		t.Fatalf("the manifest read back: %+v, %v; want %+v", got, err, m)
	}
	records := map[string]string{} // CVE of a CVE Program record: its part
	for _, f := range m.Files {
		lines, err := readPart(t, dir, f, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lines {
			if l.Record == nil {
				continue
			}
			records[l.Record.CVE] = f.Part
			if l.Record.CVE == "CVE-2026-114938" { // a real record comes back as the box's own reader gives it
				want, err := ParseCVERecord(fixture(t, "cverecord/CVE-2026-114938.json"), l.Record.CVE)
				if err != nil {
					t.Fatal(err)
				}
				want.raw = nil
				if !reflect.DeepEqual(*l.Record, want) {
					t.Errorf("the record changed in the pack:\n%+v\n%+v", *l.Record, want)
				}
			}
		}
	}
	want := map[string]string{"CVE-2026-7000": PackRecent, "CVE-2026-114938": PackRecent, "CVE-2021-7000": PackRecent, "CVE-2020-7000": PackOlder}
	if !reflect.DeepEqual(records, want) {
		t.Errorf("records by part %v, want %v", records, want)
	}
}

func TestPack_ReadGoesOnWhereItStopped(t *testing.T) {
	t.Parallel()
	dir, m := buildTestPack(t, time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC))
	f := m.Files[0]
	all, err := readPart(t, dir, f, 0)
	if err != nil || len(all) < 4 {
		t.Fatalf("%d lines, %v", len(all), err)
	}
	rest, err := readPart(t, dir, f, 3)
	if err != nil || !reflect.DeepEqual(rest, all[3:]) {
		t.Fatalf("from line 3: %d lines, want %d: %v", len(rest), len(all)-3, err)
	}
}

func TestPack_RefusesWhatTheManifestDoesNotSay(t *testing.T) {
	t.Parallel()
	dir, m := buildTestPack(t, time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC))
	for name, change := range map[string]func(*PackFile){
		"one record more":  func(f *PackFile) { f.NVD--; f.Records = max(1, f.Records) },
		"one record fewer": func(f *PackFile) { f.Records++ },
		"smaller JSON":     func(f *PackFile) { f.JSONSize -= 10 },
	} {
		f := m.Files[0]
		change(&f)
		if _, err := readPart(t, dir, f, 0); !errors.Is(err, ErrPack) {
			t.Errorf("%s: %v, want ErrPack", name, err)
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, m.Files[0].Name)) //nolint:gosec // G304: a file the test itself wrote
	if err != nil {
		t.Fatal(err)
	}
	if err := readPackPart(bytes.NewReader(b[:len(b)/2]), m.Files[0], 0, nil, func(packLine, int) error { return nil }); !errors.Is(err, ErrPack) {
		t.Errorf("half a file: %v, want ErrPack", err)
	}
	mb, err := os.ReadFile(filepath.Join(dir, PackManifestFile)) //nolint:gosec // G304: a file the test itself wrote
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"another format":    strings.Replace(string(mb), PackSchema, "vedette.cvepack.v2", 1),
		"a path in a name":  strings.Replace(string(mb), "cve-pack-recent-", "../cve-pack-recent-", 1),
		"a tag that is one": strings.Replace(string(mb), `"tag": "2026.12.22.1"`, `"tag": "../latest"`, 1),
		"something after":   string(mb) + "{}",
	} {
		if _, err := ParsePackManifest([]byte(bad)); !errors.Is(err, ErrPack) {
			t.Errorf("%s: %v, want ErrPack", name, err)
		}
	}
}
