package feeds

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
)

// packNow is the clock of the pack's tests: the pack of the same morning.
var packNow = time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)

// packServer is a feed repository's releases: the newest pack, and every pack's files by tag.
type packServer struct {
	mu       sync.Mutex
	manifest []byte
	sig      []byte
	files    map[string][]byte // "<tag>/<name>"
	cut      int               // the first answer for a file stops after this many bytes; 0: never
}

func packSig(msg []byte) []byte {
	sum := sha256.Sum256(msg)
	return []byte("signed " + hex.EncodeToString(sum[:]))
}

func packVerify(msg, sig []byte) error {
	if !bytes.Equal(sig, packSig(msg)) {
		return errors.New("bad signature")
	}
	return nil
}

// packBox is a new box, the pack's server, and fakes of the CISA list, NVD's API and the CVE Program's files.
type packBox struct {
	*env
	o          *origin
	srv        *packServer
	wakes      *wakes
	mu         sync.Mutex
	held       map[string]string        // the records of the packs, as NVD answers for their ID
	nvd        map[string]string        // the CVEs NVD's API holds, as its cve objects; those changed inside a window asked for are its answer
	more       []string                 // NVD records only the published pack holds
	recs       map[string][]byte        // CVE records it holds besides, by their path in the archive
	onID       http.HandlerFunc         // answers the questions by CVE ID instead of the held records
	forge      func(item string) string // changes the records a published pack holds
	everything bool                     // the fills and walks are answered from held too
	down       bool                     // NVD does not answer
	asked      []string                 // NVD's requests
	told       int                      // OlderLoaded
}

func packRecordOf(cve, day, product string) []byte {
	return recordJSON(cve, day, `{"vendor":"acme","product":"`+product+`","versions":[{"version":"1.0","lessThan":"1.4","status":"affected"}]}`)
}

// packOld is an NVD record of an older CVE of acme's product, changed long ago.
func packOld(cve, product, end string, mod time.Time) string {
	return strings.Replace(mirrorRec(cve, time.Date(2022, 3, 1, 0, 0, 0, 0, time.UTC), mod, end), "acme:box", "acme:"+product, 1)
}

var packLongAgo = time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)

// publish builds a pack of what the two sources held at now and makes it the newest. CVE-2015-0001 and CVE-2021-7000 are on CISA's list.
func (b *packBox) publish(now time.Time, change func(m *PackManifest)) PackManifest {
	b.t.Helper()
	version := now.Format("2006.01.02") + ".1"
	fix := newMirror(b.t, now, 300)
	fix.items = append(fix.items, packOld("CVE-2022-5001", "box", "1.4", packLongAgo), packOld("CVE-2022-5002", "gadget", "1.4", packLongAgo),
		packOld("CVE-2022-5003", "thirdname", "1.4", packLongAgo), packOld("CVE-2021-7000", "listed", "1.4", packLongAgo),
		strings.Replace(packOld("CVE-2015-0001", "listed", "1.4", packLongAgo), "2022-03-01", "2015-03-01", 1))
	for i := range 40 { // the rest of what the older part holds
		fix.items = append(fix.items, packOld(fmt.Sprintf("CVE-2022-60%02d", i), "filler", "1.4", packLongAgo))
	}
	fix.items[0] = mirrorModRE.ReplaceAllString(fix.items[0], `"lastModified":"`+fix.modified.Format("2006-01-02T15:04:05.000")+`"`)
	b.mu.Lock()
	for _, it := range fix.items {
		b.held[it[7:7+strings.Index(it[7:], `"`)]] = it
	}
	b.mu.Unlock()
	if b.forge != nil {
		for i := range fix.items {
			fix.items[i] = b.forge(fix.items[i])
		}
	}
	fix.items = append(fix.items, b.more...)
	fix.build()
	archive := map[string][]byte{
		"cves/2026/1xxx/CVE-2026-1003.json": packRecordOf("CVE-2026-1003", now.AddDate(0, 0, -30).Format(time.DateOnly), "box"),
		"cves/2022/5xxx/CVE-2022-5001.json": packRecordOf("CVE-2022-5001", "2022-03-01", "boxname"), // the record names the product otherwise
		"cves/2022/5xxx/CVE-2022-5002.json": packRecordOf("CVE-2022-5002", "2022-03-01", "gadget"),
		"cves/2022/5xxx/CVE-2022-5003.json": packRecordOf("CVE-2022-5003", "2022-03-01", "box"), // only the record names the box
		"cves/2015/0xxx/CVE-2015-0001.json": packRecordOf("CVE-2015-0001", "2015-03-01", "listed"),
	}
	maps.Copy(archive, b.recs)
	zip := dailyArchive(b.t, archive)
	dir := b.t.TempDir()
	for name, body := range map[string][]byte{"n.xz": fix.xzBody, "n.meta": []byte(fix.meta), "r.zip": zip} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			b.t.Fatal(err)
		}
	}
	m, err := BuildPack(b.t.Context(), PackSources{NVDXZ: filepath.Join(dir, "n.xz"), NVDMeta: filepath.Join(dir, "n.meta"), RecordsZip: filepath.Join(dir, "r.zip"),
		RecordsAsOf: now.Truncate(24 * time.Hour), KEV: map[string]bool{"CVE-2021-7000": true, "CVE-2015-0001": true}}, dir, version, version, now)
	if err != nil {
		b.t.Fatal(err)
	}
	b.srv.mu.Lock()
	defer b.srv.mu.Unlock()
	for _, f := range m.Files {
		body, err := os.ReadFile(filepath.Join(dir, f.Name)) //nolint:gosec // G304: a file the test itself wrote
		if err != nil {
			b.t.Fatal(err)
		}
		b.srv.files[m.Tag+"/"+f.Name] = body
	}
	if change != nil {
		change(&m)
	}
	if b.srv.manifest, err = json.Marshal(m); err != nil {
		b.t.Fatal(err)
	}
	b.srv.sig = packSig(PackStatement(b.srv.manifest))
	return m
}

func newPackBox(t *testing.T) *packBox {
	t.Helper()
	e, o := pullEnv(t)
	b := &packBox{env: e, o: o, srv: &packServer{files: map[string][]byte{}}, wakes: &wakes{}, nvd: map[string]string{}, held: map[string]string{packKnownCVE: mirrorRec(packKnownCVE, packLongAgo, packLongAgo, "2.15.0")}}
	e.setNow(packNow)
	e.only(kevFeedID, nvdFeedID, recentFeedID, cveOrgFeedID)
	e.mirror(kevFeedID, o.url("/kev"))
	e.mirror(nvdFeedID, o.url("/nvd"))
	e.mirror(recentFeedID, o.url("/nvd"))
	e.mirror(cveOrgFeedID, o.url("/repo"))
	sqlDo(t, e.db, `UPDATE feeds_source SET created_at = '2026-12-22T07:59:00.000Z'`)
	e.svc.DataDir = t.TempDir()
	e.svc.VerifyRelease = packVerify
	e.svc.packSeam = &packSeam{base: o.url("/pack/"), feed: map[string]string{nvdFeedID: o.url("/nvd"), recentFeedID: o.url("/nvd"), cveOrgFeedID: o.url("/repo")}}
	e.svc.pack = packGate{} // whether the box wants the pack is read from here on, not while the setup edited its feeds
	e.svc.Wake = b.wakes.wake
	e.svc.OlderLoaded = func(context.Context) { b.told++ }
	b.publish(packNow, nil)
	o.serve("/kev", func(w http.ResponseWriter, _ *http.Request) {
		entry := func(cve string) string {
			return `{"cveID":"` + cve + `","vendorProject":"Acme","product":"Listed","vulnerabilityName":"Acme Listed Vulnerability","dateAdded":"2022-11-03","shortDescription":"x","requiredAction":"Update.","dueDate":"2022-11-24","knownRansomwareCampaignUse":"Unknown","notes":"","cwes":[]}`
		}
		_, _ = fmt.Fprintf(w, `{"title":"CISA Catalog of Known Exploited Vulnerabilities","catalogVersion":"2026.12.21","dateReleased":"2026-12-21T14:20:11.1234Z","count":2,"vulnerabilities":[%s,%s]}`,
			entry("CVE-2021-7000"), entry("CVE-2015-0001"))
	})
	o.serve("/nvd", b.serveNVD)
	o.serve("/repo/cves/deltaLog.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`[]`)) })
	o.other = func(w http.ResponseWriter, r *http.Request) {
		if name, ok := strings.CutPrefix(r.URL.Path, "/pack/"); ok {
			b.srv.serve(w, r, name)
			return
		}
		http.NotFound(w, r) // a record or an archive the CVE Program does not have
	}
	return b
}

func (p *packServer) serve(w http.ResponseWriter, r *http.Request, name string) {
	p.mu.Lock()
	body, cut := p.files[strings.TrimPrefix(name, "download/")], p.cut
	switch name {
	case "latest/download/" + PackManifestFile:
		body, cut = p.manifest, 0
	case "latest/download/" + PackManifestFile + ".minisig":
		body, cut = p.sig, 0
	default:
		p.cut = 0
	}
	p.mu.Unlock()
	if body == nil {
		http.NotFound(w, r)
		return
	}
	if cut > 0 {
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		_, _ = w.Write(body[:cut])
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
}

func (b *packBox) serveNVD(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	b.mu.Lock()
	defer b.mu.Unlock()
	kind := "all"
	switch {
	case q.Get("cveId") != "":
		kind = "id"
	case q.Get("pubStartDate") != "":
		kind = "pub"
	case q.Has("hasKev") && q.Get("lastModStartDate") != "":
		kind = "kev-mod"
	case q.Has("hasKev"):
		kind = "kev"
	case q.Get("lastModStartDate") != "":
		kind = "mod"
	}
	b.asked = append(b.asked, kind+" "+q.Get("lastModStartDate")+q.Get("cveId"))
	if kind == "id" && b.onID != nil {
		b.onID(w, r)
		return
	}
	if b.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var out []string
	if kind == "mod" {
		from, _ := time.Parse("2006-01-02T15:04:05.000Z", q.Get("lastModStartDate"))
		to, _ := time.Parse("2006-01-02T15:04:05.000Z", q.Get("lastModEndDate"))
		for _, rec := range b.nvd {
			at := rec[strings.Index(rec, `"lastModified":"`)+16:]
			if mod, ok := nvdTime(at[:strings.Index(at, `"`)]); ok && !mod.Before(from) && !mod.After(to) {
				out = append(out, `{"cve":`+rec+`}`)
			}
		}
	}
	if b.everything && (kind == "pub" || kind == "kev" || kind == "all") {
		from, _ := time.Parse("2006-01-02T15:04:05.000Z", q.Get("pubStartDate"))
		to, _ := time.Parse("2006-01-02T15:04:05.000Z", q.Get("pubEndDate"))
		for id, rec := range b.held {
			at := rec[strings.Index(rec, `"published":"`)+13:]
			pub, _ := nvdTime(at[:strings.Index(at, `"`)])
			if kind == "all" || kind == "pub" && !pub.Before(from) && pub.Before(to) || kind == "kev" && (id == "CVE-2021-7000" || id == "CVE-2015-0001") {
				out = append(out, `{"cve":`+rec+`}`)
			}
		}
	}
	if kind == "id" {
		rec, ok := b.nvd[q.Get("cveId")]
		if !ok {
			rec, ok = b.held[q.Get("cveId")]
		}
		if ok {
			out = append(out, `{"cve":`+rec+`}`)
		}
	}
	_, _ = fmt.Fprintf(w, `{"totalResults":%d,"vulnerabilities":[%s]}`, len(out), strings.Join(out, ","))
}

// kinds counts NVD's requests of a kind.
func (b *packBox) kinds(kind string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, a := range b.asked {
		if strings.HasPrefix(a, kind+" ") {
			n++
		}
	}
	return n
}

func (b *packBox) job() {
	b.t.Helper()
	if err := b.svc.RunPack(b.t.Context()); err != nil {
		b.t.Fatal(err)
	}
}

func (b *packBox) lane(run func(context.Context) error) {
	b.t.Helper()
	if err := run(b.t.Context()); err != nil {
		b.t.Fatal(err)
	}
}

func (b *packBox) cursor(selector string) recentCursor {
	b.t.Helper()
	c, err := b.svc.st.nvdCursor(b.t.Context(), selector)
	if err != nil {
		b.t.Fatal(err)
	}
	if c == nil {
		return recentCursor{}
	}
	return *c
}

func (b *packBox) step() string {
	b.t.Helper()
	_, step, _, err := b.svc.st.packRow(b.t.Context())
	if err != nil {
		b.t.Fatal(err)
	}
	return step
}

func (b *packBox) partHits(m PackManifest, part int) int {
	return b.o.count("/pack/download/" + m.Tag + "/" + m.Files[part].Name)
}

func (b *packBox) nvdRows() int {
	return count(b.t, b.db, `SELECT count(*) FROM feeds_cve WHERE nvd_at IS NOT NULL`)
}

// A new box: the CISA list loads while the pulls of the pack's feeds wait; the pack's records are stored; the data does not count as
// loaded until the feeds' own pulls caught up from the pack's day, and those ask for changes only.
func TestPack_NewBoxLoadsItAndCatchesUp(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	b.nvd["CVE-2026-1005"] = mirrorRec("CVE-2026-1005", packNow.AddDate(0, 0, -30), packNow.Add(-time.Hour), "9.9") // changed after the pack
	b.lane(b.svc.RunPull)
	if b.feed(kevFeedID).Status != "ok" {
		t.Fatal("the CISA list waited for the pack")
	}
	b.lane(b.svc.RunPullHeavy)
	if err := b.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if len(b.asked) != 0 {
		t.Fatalf("NVD was asked while the pack was awaited: %v", b.asked)
	}
	if f := b.shown(recentFeedID); f.Error == nil || !strings.Contains(*f.Error, "CVE pack") {
		t.Fatalf("the feed does not say what it waits for: %v", f.Error)
	}
	stamp, err := b.svc.st.MatchStamp(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	b.job()
	if b.step() != packDone || b.nvdRows() != 302 { // the window's 300 and the two of CISA's list
		t.Fatalf("step %q, %d NVD records", b.step(), b.nvdRows())
	}
	if after, err := b.svc.st.MatchStamp(t.Context()); err != nil || after == stamp {
		t.Fatalf("the match cache keeps the catalogue it read before the import: %v", err)
	}
	asOf := packNow.Add(-5 * time.Hour)
	if c := b.cursor(selectorRecent); c.Mode != modeDone || !c.Until.Equal(asOf) {
		t.Fatalf("nvd-recent's cursor %+v", c)
	}
	if c := b.cursor(selectorRecord); c.Mode != modeDone || c.URL != recordCursorURL(b.o.url("/repo")) || !c.Until.Equal(packNow.Truncate(24*time.Hour)) {
		t.Fatalf("the CVE records' cursor %+v", c)
	}
	if d := loadState(t, b.svc.st, b.clock()); d.Ready() {
		t.Fatal("the data counts as loaded before any feed caught up")
	}
	if w := b.wakes.all(); !slices.Contains(w, JobPullHeavy) {
		t.Fatalf("the lanes were not woken: %v", w)
	}
	if f := b.shown(recentFeedID); f.Error == nil || !strings.Contains(*f.Error, "Data up to 22 Dec 2026, 00:00 UTC came with the project's daily CVE pack") {
		t.Fatalf("the feed does not say how old its data is: %v", *f.Error)
	}

	b.lane(b.svc.RunPullHeavy)
	if d := loadState(t, b.svc.st, b.clock()); !d.Ready() || len(d.GaveUp) != 0 {
		t.Fatalf("not loaded after the catch-up: %+v", d)
	}
	if b.kinds("pub")+b.kinds("kev")+b.kinds("all") != 0 || b.kinds("kev-mod") != 1 || b.kinds("mod") != 1 {
		t.Fatalf("more than the changes was asked of NVD: %v", b.asked)
	}
	if count(t, b.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2026-1005' AND end_excl = '9.9'`) != 1 {
		t.Fatal("NVD's change since the pack is not in the catalogue")
	}
	for _, h := range b.o.all() {
		if strings.Contains(h.path, "_all_CVEs_at_midnight") {
			t.Fatal("the CVE Program's whole list was read")
		}
	}
	if b.cursor(selectorPackRecords).URL != "" {
		t.Fatal("the changes since the pack's day are still owed after cve-org's pull")
	}
	if !hasCVE(t, b.db, "CVE-2015-0001") || hasCVE(t, b.db, "CVE-2022-5001") {
		t.Fatal("the catalogue holds the wrong older CVEs")
	}
}

// The prune before the CISA list ever loaded keeps the older records the pack brought for it, and drops them once the list is out of reach
// for long.
func TestPack_PruneWaitsForTheCISAList(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	b.job()
	pruneNow := func() {
		t.Helper()
		if err := b.svc.prune(t.Context(), b.clock(), nil); err != nil {
			t.Fatal(err)
		}
	}
	pruneNow()
	if !hasCVE(t, b.db, "CVE-2015-0001") || !hasCVE(t, b.db, "CVE-2021-7000") {
		t.Fatal("dropped before the list that keeps them loaded")
	}
	b.setNow(packNow.Add(packPruneWait + time.Hour))
	pruneNow()
	if hasCVE(t, b.db, "CVE-2015-0001") {
		t.Fatal("kept for good without the list")
	}
}

// Every pack the box must not use leaves today's load as it is: nothing of it counts, the lanes go on and NVD is read as without one.
func TestPack_RefusedLeavesTheLoadAsItWas(t *testing.T) {
	t.Parallel()
	cases := map[string]func(b *packBox){
		"no pack published": func(b *packBox) { b.srv.manifest = nil },
		"no signature":      func(b *packBox) { b.srv.sig = nil },
		"bad signature":     func(b *packBox) { b.srv.sig = []byte("another") },
		"changed manifest":  func(b *packBox) { b.srv.manifest = append(b.srv.manifest, ' ') },
		"too old":           func(b *packBox) { b.publish(packNow, nil); b.setNow(packNow.Add(packMaxAge + 24*time.Hour)) },
		"from the future":   func(b *packBox) { b.publish(packNow.AddDate(0, 0, 2), nil) },
		"before the floor":  func(b *packBox) { b.publish(packFloor.AddDate(0, 0, -1), nil) },
		"damaged part": func(b *packBox) {
			for k, f := range b.srv.files {
				f = bytes.Clone(f)
				f[len(f)/2] ^= 1
				b.srv.files[k] = f
			}
		},
		"part missing": func(b *packBox) { b.srv.files = map[string][]byte{} },
		"other counts": func(b *packBox) { b.publish(packNow, func(m *PackManifest) { m.Files[0].Records++ }) },
		"no key":       func(b *packBox) { b.svc.VerifyRelease = nil },
		"another address": func(b *packBox) {
			b.svc.packSeam.feed[nvdFeedID] = "https://services.example.org/nvd"
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPackBox(t)
			change(b)
			b.job()
			if b.svc.packHolds(t.Context()) || b.step() == packDone {
				t.Fatalf("the pulls still wait, step %q", b.step())
			}
			if b.nvdRows() != 0 {
				t.Fatalf("%d records of the pack count as NVD's", b.nvdRows())
			}
			b.lane(b.svc.RunPull)
			b.lane(b.svc.RunPullHeavy)
			if b.kinds("pub") == 0 || b.kinds("kev") == 0 {
				t.Fatalf("the feeds did not load from their sources: %v", b.asked)
			}
			before := len(b.o.all())
			b.job()
			for _, h := range b.o.all()[before:] {
				t.Errorf("the pack was asked for again although the feeds are loading: %s", h.path)
			}
		})
	}
}

// A stop in the middle of the import goes on from the line it reached; the pulls wait through it.
func TestPack_StopInTheMiddleOfTheImport(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	m := b.publish(packNow, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	b.svc.afterPackBatch = func(int) { cancel() }
	if err := b.svc.RunPack(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped: %v", err)
	}
	if at := b.cursor(selectorPack); b.step() != packImporting || at.NextIndex != packBatch {
		t.Fatalf("step %q at %d", b.step(), at.NextIndex)
	}
	b.svc.pack = packGate{} // the box starts again
	if !b.svc.packHolds(t.Context()) {
		t.Fatal("the pulls do not wait for the rest of the import")
	}
	var lines []int
	b.svc.afterPackBatch = func(next int) { lines = append(lines, next) }
	b.job()
	if b.step() != packDone || b.nvdRows() != 302 || lines[0] <= packBatch || b.partHits(m, 0) != 1 {
		t.Fatalf("step %q, %d records, batches %v, %d downloads", b.step(), b.nvdRows(), lines, b.partHits(m, 0))
	}
}

// An import that is stopped every time it begins is given up: the box loads without the pack, and what the pack left is read again.
func TestPack_GivenUpAfterRepeatedStops(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	for range packTries {
		b.svc.pack = packGate{}
		ctx, cancel := context.WithCancel(t.Context())
		b.svc.afterPackBatch = func(int) { cancel() }
		_ = b.svc.RunPack(ctx)
		cancel()
		write(t, b.db, func(tx *sql.Tx) error { // it never gets further than its first batch
			_, err := tx.ExecContext(t.Context(), `UPDATE feeds_nvd_cursor SET next_index = 1 WHERE selector = ?`, selectorPack)
			return err
		})
	}
	b.svc.pack = packGate{}
	b.job()
	if b.step() != packRefused || b.svc.packHolds(t.Context()) || b.nvdRows() != 0 {
		t.Fatalf("step %q, holds %v, %d records count as NVD's", b.step(), b.svc.packHolds(t.Context()), b.nvdRows())
	}
}

// A broken download goes on from the bytes it has.
func TestPack_BrokenDownloadGoesOn(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	b.srv.cut = 100
	b.job()
	if b.step() != packDone {
		t.Fatalf("step %q", b.step())
	}
	if !slices.ContainsFunc(b.o.all(), func(h hit) bool { return h.header.Get("Range") == "bytes=100-" }) {
		t.Fatal("the download started over")
	}
}

// A box offline at its first start lets the pulls go, and still takes the pack when it finds one before they loaded anything.
func TestPack_OfflineFirstThenFound(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	base := b.svc.packSeam.base
	b.svc.packSeam.base = "http://127.0.0.1:1/"
	b.job()
	if b.svc.packHolds(t.Context()) || b.step() != "" {
		t.Fatalf("the pulls still wait, step %q", b.step())
	}
	b.svc.packSeam.base = base
	b.job()
	if b.step() != packDone {
		t.Fatalf("step %q", b.step())
	}
}

// A pull that has begun is never joined by the pack.
func TestPack_NotOnABoxWhoseFeedsBegan(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	write(t, b.db, func(tx *sql.Tx) error {
		return saveNVDCursor(t.Context(), tx, selectorRecord, recentCursor{URL: recordCursorURL(b.o.url("/repo")), Mode: modeFill, From: packNow, To: packNow, Until: packNow})
	})
	b.job()
	if b.step() != "" || b.o.count("/pack/latest/download/"+PackManifestFile) != 0 {
		t.Fatal("the pack was read on a box that is loading")
	}
}

// After the import a source that does not catch up holds the devices for packCatchUp and no longer, and is named; the CISA list is
// waited for as ever.
func TestPack_TheWaitForTheCatchUpIsBounded(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	b.down = true
	b.job()
	b.setNow(packNow.Add(packCatchUp + time.Second))
	if d := loadState(t, b.svc.st, b.clock()); !slices.Equal(d.Waiting, []string{kevFeedID, "vulncheck-kev"}) && !slices.Equal(d.Waiting, []string{kevFeedID}) {
		t.Fatalf("without an exploited list: %+v", d)
	}
	b.setNow(packNow)
	b.lane(b.svc.RunPull)
	if d := loadState(t, b.svc.st, b.clock()); d.Ready() {
		t.Fatal("loaded before the bound with nothing caught up")
	}
	b.setNow(packNow.Add(packCatchUp + time.Second))
	d := loadState(t, b.svc.st, b.clock())
	if !d.Ready() || !slices.Contains(d.GaveUp, recentFeedID) || !slices.Contains(d.GaveUp, nvdFeedID) {
		t.Fatalf("after the bound: %+v", d)
	}
}

// Records read by another revision of the reader keep its stamp: cve-org reads the whole list again in the background.
func TestPack_AnotherReadersRecordsAreReadAgain(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	b.publish(packNow, func(m *PackManifest) { m.Reader, m.NVDReader = "ranges-1", "nvd-1" })
	b.job()
	url := b.o.url("/repo")
	if c := b.cursor(selectorRecord); c.URL != url+"#ranges-1" {
		t.Fatalf("the cursor %+v", c)
	}
	if owed, err := b.svc.recordsOwed(t.Context(), url); err != nil || !owed {
		t.Fatalf("no re-read is owed: %v", err)
	}
	if owed, err := b.svc.st.walkReaderOwed(t.Context(), b.o.url("/nvd")); err != nil || !owed {
		t.Fatalf("NVD's rows of another reader are not read again: %v", err)
	}
	b.o.serve(wholePath("2026-12-21"), func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "a.zip", time.Time{}, bytes.NewReader(dailyArchive(t, map[string][]byte{
			"cves/2026/1xxx/CVE-2026-1003.json": packRecordOf("CVE-2026-1003", "2026-11-22", "box")})))
	})
	if err := b.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
		t.Fatal(err)
	}
	if wholeReads(b.o) != 1 || b.cursor(selectorRecord).URL != recordCursorURL(url) {
		t.Fatalf("%d reads of the whole list, cursor %+v", wholeReads(b.o), b.cursor(selectorRecord))
	}
}

// Past the days of changes the CVE Program keeps, its whole list is read, after NVD's update.
func TestPack_AWeekOldReadsTheWholeListAfterNVD(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	b.setNow(packNow.AddDate(0, 0, 7))
	var order []string
	b.o.serve(wholePath("2026-12-28"), func(w http.ResponseWriter, r *http.Request) {
		order = append(order, fmt.Sprintf("whole after %d updates", b.kinds("mod")))
		http.ServeContent(w, r, "a.zip", time.Time{}, bytes.NewReader(dailyArchive(t, map[string][]byte{
			"cves/2026/1xxx/CVE-2026-1003.json": packRecordOf("CVE-2026-1003", "2026-11-22", "box")})))
	})
	b.lane(b.svc.RunPull)
	b.job()
	b.lane(b.svc.RunPullHeavy)
	if !slices.Equal(order, []string{"whole after 1 updates"}) {
		t.Fatalf("the whole list: %v", order)
	}
}

// The events of the first pulls after an import are the first load's, never news.
func TestPack_TheCatchUpIsNoNews(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	var got []RangesUpdatedEvent
	b.svc.Events = publishFunc(func(ev events.Event) {
		if r, ok := ev.Data.(RangesUpdatedEvent); ok {
			got = append(got, r)
		}
	})
	b.lane(b.svc.RunPull)
	b.job()
	b.nvd["CVE-2021-7000"] = packOld("CVE-2021-7000", "listed", "3.0", packNow.Add(-time.Hour))
	b.lane(b.svc.RunPullHeavy)
	if !slices.ContainsFunc(got, func(r RangesUpdatedEvent) bool { return slices.Contains(r.CVEs, "CVE-2021-7000") }) {
		t.Fatalf("the change was not told: %+v", got)
	}
	for _, r := range got {
		if len(r.CVEs) > 0 && !r.First {
			t.Fatalf("told as news: %+v", r)
		}
	}
}
