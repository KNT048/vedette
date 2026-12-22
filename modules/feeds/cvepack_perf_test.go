//go:build perf

package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// noNetwork answers no request.
type noNetwork struct{}

func (noNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no network in a measurement")
}

// TestPerfPack loads a real CVE pack with the code a box runs, into a new database, and prints for each load how long it took, how many
// transactions it made, how long they held the database's writer in all and at most, and the peak of the Go heap.
//
//	go test -tags perf -c -o packperf ./modules/feeds
//	VEDETTE_PACK_DIR=/data/pack taskset -c 0,1 ./packperf -test.run '^TestPerfPack$' -test.v -test.timeout 60m
//
// VEDETTE_PACK_DIR holds cve-pack.json and the two parts; no signature is needed and nothing is downloaded or changed there. With
// VEDETTE_PACK_SOURCES set as well (a folder with CVE-all.json.xz, CVE-all.meta, all.zip and kev.txt, one CVE a line) the pack is built
// into VEDETTE_PACK_DIR first. VEDETTE_PACK_TMP is where the database goes (default: the system's temporary folder).
func TestPerfPack(t *testing.T) {
	dir := os.Getenv("VEDETTE_PACK_DIR")
	if dir == "" {
		t.Skip("VEDETTE_PACK_DIR is not set")
	}
	if tmp := os.Getenv("VEDETTE_PACK_TMP"); tmp != "" {
		t.Setenv("TMPDIR", tmp)
	}
	ctx := t.Context()
	if src := os.Getenv("VEDETTE_PACK_SOURCES"); src != "" {
		perfBuildPack(t, src, dir)
	}
	raw, err := os.ReadFile(filepath.Join(dir, PackManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParsePackManifest(raw)
	if err != nil {
		t.Fatalf("%v (a pack built before the manifest had nvd_reader has to be built again)", err)
	}

	e := newEnvFetcher(t, Fetcher{Client: &http.Client{Transport: noNetwork{}}}) // what a load would ask NVD stays owed
	e.setNow(m.AsOf().Add(8 * time.Hour))
	e.svc.DataDir = t.TempDir()
	e.svc.VerifyRelease = func(_, _ []byte) error { return nil }
	work := e.svc.packWorkDir()
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{PackManifestFile, m.Files[0].Name, m.Files[1].Name} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(work, PackManifestFile+".minisig"), []byte("not checked here"), 0o600); err != nil {
		t.Fatal(err)
	}

	measure := func(name string, load func(ctx context.Context) error) {
		t.Helper()
		var writes int
		var held, longest time.Duration
		e.svc.afterPackWrite = func(took time.Duration) { writes, held, longest = writes+1, held+took, max(longest, took) }
		runtime.GC()
		var heap, sys atomic.Uint64
		stop, stopped := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(stopped)
			tick := time.NewTicker(100 * time.Millisecond)
			defer tick.Stop()
			for {
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				heap.Store(max(heap.Load(), ms.HeapInuse))
				sys.Store(max(sys.Load(), ms.Sys))
				select {
				case <-stop:
					return
				case <-tick.C:
				}
			}
		}()
		began := time.Now()
		err := load(ctx)
		took := time.Since(began)
		close(stop)
		<-stopped
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		mean := time.Duration(0)
		if writes > 0 {
			mean = held / time.Duration(writes)
		}
		t.Logf("%s: %s; %d transactions, writer held %s, mean %s, longest %s; peak Go heap %d MB, from the system %d MB", name, took.Round(100*time.Millisecond), writes,
			held.Round(100*time.Millisecond), mean.Round(time.Millisecond), longest.Round(time.Millisecond), heap.Load()>>20, sys.Load()>>20)
	}
	t.Logf("pack %s, NVD as of %s: recent %d + %d records, older %d + %d; batches of %d", m.Version, m.NVDAsOf.Format(time.RFC3339),
		m.Files[0].NVD, m.Files[0].Records, m.Files[1].NVD, m.Files[1].Records, packBatch)
	if !e.svc.packHolds(ctx) {
		t.Fatal("the box does not want the pack")
	}
	measure("import of recent", func(ctx context.Context) error { return e.svc.packImport(ctx, m) })
	for _, p := range []struct {
		name string
		keep func(vendor, product string) bool
	}{
		{"fortinet:fortios", func(v, p string) bool { return v == "fortinet" && p == "fortios" }},
		{"windows 11, office and chrome", func(v, p string) bool {
			return v == "microsoft" && (strings.HasPrefix(p, "windows_11") || strings.HasPrefix(p, "office") || strings.HasPrefix(p, "365")) || v == "google" && p == "chrome"
		}},
	} {
		r := Reach{Products: []string{p.name}, Keep: func(v, name string, record bool) bool {
			v, name = MatchName(v, name, record)
			return p.keep(v, name)
		}}
		measure("older part for "+p.name, func(ctx context.Context) error {
			return e.svc.loadOlder(ctx, []olderAsk{{reach: r, names: r.Products, at: e.clock()}})
		})
	}
	t.Logf("the catalogue: %d CVEs, %d ranges, %d older CVEs", rowsOf(t, e.db, "feeds_cve"), rowsOf(t, e.db, "feeds_cve_range"), rowsOf(t, e.db, "feeds_cve_old"))
}

func perfBuildPack(t *testing.T, src, dir string) {
	t.Helper()
	list, err := os.ReadFile(filepath.Join(src, "kev.txt"))
	if err != nil {
		t.Fatal(err)
	}
	kev := map[string]bool{}
	for _, cve := range strings.Fields(string(list)) {
		kev[cve] = true
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	version := now.Format("2006.01.02") + ".1"
	began := time.Now()
	m, err := BuildPack(t.Context(), PackSources{NVDXZ: filepath.Join(src, mirrorXZ), NVDMeta: filepath.Join(src, mirrorMetaFor), RecordsZip: filepath.Join(src, "all.zip"),
		RecordsAsOf: now.Truncate(24 * time.Hour), KEV: kev}, dir, version, version, now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(m.Files)
	t.Logf("built in %s: %s", time.Since(began).Round(time.Second), b)
}

// The harness itself, over the small pack of the tests.
func TestPerfPack_Harness(t *testing.T) {
	b := newPackBox(t)
	dir := t.TempDir()
	for name, body := range b.srv.files {
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(name)), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, PackManifestFile), b.srv.manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VEDETTE_PACK_DIR", dir)
	TestPerfPack(t)
}
