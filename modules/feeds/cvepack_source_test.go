package feeds

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// nvdAnswers answers NVD's API from the items of a copy, each as change makes it ("" leaves it out).
func nvdAnswers(items []string, kev map[string]bool, change func(id, item string) string) func(context.Context, string) ([]byte, error) {
	return func(_ context.Context, u string) ([]byte, error) {
		var out []string
		for _, it := range items {
			id := strings.SplitN(it, `"`, 5)[3]
			if strings.Contains(u, "hasKev") && !kev[id] || strings.Contains(u, "cveId=") && !strings.HasSuffix(u, "cveId="+id) {
				continue
			}
			if it = change(id, it); it != "" {
				out = append(out, `{"cve":`+it+`}`)
			}
		}
		if strings.Contains(u, "hasKev") && !strings.HasSuffix(u, "startIndex=0") {
			out = nil
		}
		return fmt.Appendf(nil, `{"totalResults":%d,"vulnerabilities":[%s]}`, len(out), strings.Join(out, ",")), nil
	}
}

func TestCheckNVDCopy(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	kev := map[string]bool{"CVE-2026-1030": true, "CVE-2026-1031": true}
	same := func(_, it string) string { return it }
	only := func(ids string, f func(string) string) func(string, string) string {
		return func(id, it string) string {
			if ids == "older" && !kev[id] || id == ids {
				return f(it)
			}
			return it
		}
	}
	fixed := func(it string) string {
		return strings.Replace(it, `"versionEndExcluding":"2.0"`, `"versionEndExcluding":"3.0"`, 1)
	}
	modified := func(at time.Time) func(string) string {
		return func(it string) string {
			return mirrorModRE.ReplaceAllString(it, `"lastModified":"`+at.Format("2006-01-02T15:04:05.000")+`"`)
		}
	}
	for _, c := range []struct {
		name   string
		copy   func(*mirrorFixture)
		answer func(id, item string) string
		want   string // "" passes
	}{
		{name: "the copy NVD has", answer: same},
		{name: "NVD changed a record after the copy", answer: only("CVE-2026-1030", modified(now.Add(-time.Hour)))},
		{name: "older records differ", answer: only("older", fixed), want: "differs from NVD"},
		{name: "one exploited record differs", answer: only("CVE-2026-1030", fixed), want: "1 of 2 on CISA's list"},
		{name: "the copy missed an old change of an exploited record", answer: only("CVE-2026-1030", modified(now.AddDate(0, 0, -5))), want: "1 of 2 on CISA's list"},
		{name: "the copy leaves out an exploited record", copy: func(f *mirrorFixture) { f.items = append(f.items[:30:30], f.items[31:]...) }, answer: same, want: "1 of 2 on CISA's list"},
		{name: "NVD answers nothing", answer: func(string, string) string { return "" }, want: "too few"},
		{name: "another checksum", copy: func(f *mirrorFixture) { f.badSum = true }, answer: same, want: "checksum"},
		{name: "another count", copy: func(f *mirrorFixture) { f.count = 7 }, answer: same, want: "lists 40"},
		{name: "an old copy", copy: func(f *mirrorFixture) { f.modified = now.AddDate(0, 0, -8) }, answer: same, want: "too old"},
		{name: "a copy of tomorrow", copy: func(f *mirrorFixture) { f.modified = now.Add(time.Hour) }, answer: same, want: "in the future"},
		{name: "a meta file newer than the copy", copy: func(f *mirrorFixture) { f.newest = f.modified.Add(-2 * time.Hour) }, answer: same, want: "newer record"},
		{name: "no timestamp", copy: func(f *mirrorFixture) { f.stamp = "none" }, answer: same, want: "timestamp"},
		{name: "built before its newest record", copy: func(f *mirrorFixture) { f.stamp = now.AddDate(0, 0, -3).Format(time.RFC3339) }, answer: same, want: "before the newest record"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			fix := newMirror(t, now, 40)
			all := append([]string(nil), fix.items...)
			if c.copy != nil {
				c.copy(fix)
			}
			fix.build()
			dir := t.TempDir()
			src := PackSources{NVDXZ: filepath.Join(dir, "n.xz"), NVDMeta: filepath.Join(dir, "n.meta"), KEV: kev}
			for p, b := range map[string][]byte{src.NVDXZ: fix.xzBody, src.NVDMeta: []byte(fix.meta)} {
				if err := os.WriteFile(p, b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := CheckNVDCopy(t.Context(), src, now, nvdAnswers(all, kev, c.answer))
			if c.want == "" && (err != nil || got.Sampled < mirrorNeed || got.SampledDiff+got.ExploitedDiff > 0) {
				t.Fatalf("refused: %+v, %v", got, err)
			}
			if c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("got %+v, %v; want an error with %q", got, err, c.want)
			}
		})
	}
}
