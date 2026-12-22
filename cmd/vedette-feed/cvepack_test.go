package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/knt048/vedette/internal/release/releasetest"
	"github.com/knt048/vedette/modules/feeds"
)

// packWorld is the public sources of a pack on one local server: whatever host a request names, the server answers it by path.
type packWorld struct {
	t        *testing.T
	now      time.Time
	srv      *httptest.Server
	items    []string // NVD's records
	fixed    string   // what NVD's API answers as the fixed version ("1.2" in the copy)
	days     []string // the releases of the CVE Program that hold its archive
	records  int      // records in the archive
	kev      int      // entries of CISA's list
	busy     int      // requests answered 503 first
	metaRead int
	moved    bool // the copy's release changes after the meta file is first read
	hosts    map[string]bool
	keys     []string // the API keys sent, by host
}

func newPackWorld(t *testing.T) *packWorld {
	t.Helper()
	w := &packWorld{t: t, now: time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC), fixed: "1.2", days: []string{"cve_2026-12-21_2300Z", "cve_2026-12-21_0000Z", "cve_2026-12-20_2300Z"}, records: 40, kev: 3, hosts: map[string]bool{}}
	for i := range 40 {
		pub := w.now.AddDate(0, 0, -30)
		if i%2 == 1 {
			pub = w.now.AddDate(-3, 0, 0)
		}
		mod := w.now.AddDate(0, 0, -10)
		if i == 0 {
			mod = w.now.Add(-5 * time.Hour)
		}
		w.items = append(w.items, fmt.Sprintf(`{"id":"CVE-2026-%d","published":%q,"lastModified":%q,"vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"A record"}],`+
			`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:box:*:*:*:*:*:*:*:*","versionEndExcluding":"1.2"}]}]}]}`,
			1000+i, pub.Format("2006-01-02T15:04:05.000"), mod.Format("2006-01-02T15:04:05.000")))
	}
	w.srv = httptest.NewServer(w)
	t.Cleanup(w.srv.Close)
	return w
}

// RoundTrip sends every request to the local server.
func (w *packWorld) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		return nil, errors.New("not https")
	}
	w.hosts[r.URL.Host] = true
	if k := r.Header.Get("apiKey"); k != "" {
		w.keys = append(w.keys, r.URL.Host)
	}
	u, _ := url.Parse(w.srv.URL)
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = u.Scheme, u.Host
	return http.DefaultTransport.RoundTrip(r)
}

func (w *packWorld) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if w.busy > 0 {
		w.busy--
		rw.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body := fmt.Sprintf(`{"timestamp":%q,"cve_count":%d,"feed_name":"CVE-all","source":"x","cve_items":[%s]}`,
		w.now.Add(-2*time.Hour).Format("2006-01-02T15:04:05"), len(w.items), strings.Join(w.items, ","))
	switch p := r.URL.Path; {
	case strings.HasSuffix(p, "known_exploited_vulnerabilities.json"):
		var vs []string
		for i := range w.kev {
			vs = append(vs, fmt.Sprintf(`{"cveID":"CVE-2026-%d","vendorProject":"Acme","product":"Box","vulnerabilityName":"Acme Box","dateAdded":"2026-12-01","shortDescription":"x",`+
				`"requiredAction":"Update","dueDate":"2026-12-20","knownRansomwareCampaignUse":"Unknown","notes":"","cwes":[]}`, 1000+i))
		}
		_, _ = fmt.Fprintf(rw, `{"title":"CISA","catalogVersion":"2026.12.21","dateReleased":"2026-12-21T00:00:00.0Z","count":%d,"vulnerabilities":[%s]}`, len(vs), strings.Join(vs, ","))
	case strings.HasSuffix(p, "CVE-all.meta"):
		w.metaRead++
		sum := sha256.Sum256([]byte(body))
		at := w.now.Add(-5 * time.Hour)
		if w.moved && w.metaRead == 1 {
			at = at.Add(-time.Hour)
		}
		_, _ = fmt.Fprintf(rw, "lastModifiedDate:%s\nsize:%d\nsha256:%s\n", at.Format(time.RFC3339), len(body), hex.EncodeToString(sum[:]))
	case strings.HasSuffix(p, "CVE-all.json.xz"):
		z, _ := xz.NewWriter(rw)
		_, _ = io.WriteString(z, body)
		_ = z.Close()
	case strings.HasPrefix(p, "/rest/json/cves/2.0"):
		var out []string
		for i, it := range w.items {
			if r.URL.Query().Has("hasKev") && i < w.kev || r.URL.Query().Get("cveId") == fmt.Sprintf("CVE-2026-%d", 1000+i) {
				out = append(out, `{"cve":`+strings.Replace(it, `"versionEndExcluding":"1.2"`, `"versionEndExcluding":"`+w.fixed+`"`, 1)+`}`)
			}
		}
		_, _ = fmt.Fprintf(rw, `{"totalResults":%d,"vulnerabilities":[%s]}`, len(out), strings.Join(out, ","))
	case slices.ContainsFunc(w.days, func(d string) bool { return strings.HasSuffix(p, "/"+d+"/"+d[4:14]+"_all_CVEs_at_midnight.zip.zip") }):
		var inner, outer bytes.Buffer
		zi := zip.NewWriter(&inner)
		for i := range w.records {
			day := []string{"2026-11-20", "2023-11-20"}[i%2]
			b := fmt.Appendf(nil, `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-%d","state":"PUBLISHED","assignerShortName":"acme","datePublished":"%sT10:00:00.000Z",`+
				`"dateUpdated":"%sT12:00:00.000Z"},"containers":{"cna":{"affected":[{"vendor":"Acme","product":"Box","versions":[{"version":"1.0","lessThan":"1.2","status":"affected"}]}]}}}`, 1000+i, day, day)
			f, _ := zi.CreateRaw(&zip.FileHeader{Name: fmt.Sprintf("cves/2026/1xxx/CVE-2026-%d.json", 1000+i), CRC32: crc32.ChecksumIEEE(b), // the sizes in front, as published
				CompressedSize64: uint64(len(b)), UncompressedSize64: uint64(len(b))})
			_, _ = f.Write(b)
		}
		_ = zi.Close()
		zo := zip.NewWriter(&outer)
		f, _ := zo.Create("cves.zip")
		_, _ = f.Write(inner.Bytes())
		_ = zo.Close()
		_, _ = rw.Write(outer.Bytes())
	default:
		rw.WriteHeader(http.StatusNotFound)
	}
}

// build runs pack-build against the world and returns what it wrote, printed and waited for.
func (w *packWorld) build(args ...string) (feeds.PackManifest, string, time.Duration, error) {
	w.t.Helper()
	dir := filepath.Join(w.t.TempDir(), "pack")
	var out bytes.Buffer
	var waited time.Duration
	b := &packBuilder{client: packClient(w), now: func() time.Time { return w.now }, minKEV: 2, out: &out,
		sleep: func(_ context.Context, d time.Duration) error { waited += d; return nil }}
	err := runPackBuild(w.t.Context(), append([]string{"--dir", dir}, args...), b, io.Discard)
	data, rerr := os.ReadFile(filepath.Join(dir, feeds.PackManifestFile)) //nolint:gosec // a file of this test's own directory
	if err != nil {
		if left, _ := os.ReadDir(dir); len(left) > 0 {
			w.t.Errorf("a failed build left %v", left)
		}
		return feeds.PackManifest{}, dir, waited, err
	}
	if rerr != nil {
		w.t.Fatal(rerr)
	}
	m, err := feeds.ParsePackManifest(data)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, f := range m.Files {
		if err := checkPackPart(dir, f); err != nil {
			w.t.Fatal(err)
		}
	}
	return m, dir, waited, nil
}

func TestPackBuild(t *testing.T) {
	t.Parallel()
	w := newPackWorld(t)
	w.busy, w.moved = 1, true
	m, _, waited, err := w.build()
	if err != nil {
		t.Fatal(err)
	}
	if f := m.Files; f[0].NVD != 21 || f[1].NVD != 19 || f[0].Records != 21 || f[1].Records != 19 { // CVE-2026-1001 is old, and on CISA's list
		t.Errorf("records by part: %+v", f)
	}
	if want := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC); !m.RecordsAsOf.Equal(want) || !m.NVDAsOf.Equal(w.now.Add(-5*time.Hour)) {
		t.Errorf("the data is of %s and %s", m.RecordsAsOf, m.NVDAsOf)
	}
	// one busy answer, then NVD's API at its pace: the first page of CISA's list and the 20 or more older records
	if waited < 30*time.Second+20*6*time.Second {
		t.Errorf("waited %s in all", waited)
	}
	w.days = append(w.days, "cve_2026-12-22_0000Z") // the day's own midnight, from the first release of the day
	if m, _, _, err := w.build(); err != nil || !m.RecordsAsOf.Equal(w.now.Truncate(24*time.Hour)) {
		t.Errorf("the newest archive was not taken: %s, %v", m.RecordsAsOf, err)
	}
	if w.metaRead != 6 { // the release changed under the first download: both files were fetched again (the second build read it twice)
		t.Errorf("the meta file was read %d times", w.metaRead)
	}
}

func TestPackBuild_Refuses(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		set  func(*packWorld)
		want string
	}{
		"NVD says otherwise":          {func(w *packWorld) { w.fixed = "9.9" }, "differs from NVD"},
		"CISA's list is short":        {func(w *packWorld) { w.kev = 1 }, "CISA's list"},
		"no archive of the last days": {func(w *packWorld) { w.days = []string{"cve_2026-12-15_2300Z"} }, "no archive"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newPackWorld(t)
			c.set(w)
			if _, _, _, err := w.build(); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestPackBuild_ComparesWithThePackBefore(t *testing.T) {
	t.Parallel()
	w := newPackWorld(t)
	_, dir, _, err := w.build()
	if err != nil {
		t.Fatal(err)
	}
	prev := filepath.Join(dir, feeds.PackManifestFile)
	if _, _, _, err := w.build("--previous", prev); err != nil {
		t.Errorf("the same data: %v", err)
	}
	w.records = 30
	if _, _, _, err := w.build("--previous", prev); err == nil || !strings.Contains(err.Error(), "all CVE Program records went from 40 to 30") {
		t.Errorf("a quarter of the records gone: %v", err)
	}
	if _, _, _, err := w.build("--previous", prev, "--accept-loss"); err != nil {
		t.Errorf("a loss accepted by a person: %v", err)
	}
}

func TestPackLoss(t *testing.T) {
	t.Parallel()
	day := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	pack := func(change func(*feeds.PackManifest)) feeds.PackManifest {
		m := feeds.PackManifest{NVDAsOf: day, RecordsAsOf: day, Files: []feeds.PackFile{ // the sizes measured in December 2026
			{Part: feeds.PackRecent, NVD: 126200, Records: 126320, JSONSize: 620 << 20},
			{Part: feeds.PackOlder, NVD: 226050, Records: 226073, JSONSize: 1205 << 20},
		}}
		change(&m)
		return m
	}
	prev := pack(func(*feeds.PackManifest) {})
	for name, c := range map[string]struct {
		change func(*feeds.PackManifest)
		losses int
	}{
		"the same": {func(*feeds.PackManifest) {}, 0},
		"4,000 CVEs of one day leave the 12 months": {func(m *feeds.PackManifest) { m.Files[0].NVD -= 4000; m.Files[1].NVD += 4000 }, 0},
		"300 pass the ten-year floor":               {func(m *feeds.PackManifest) { m.Files[1].NVD -= 300; m.Files[1].Records -= 300 }, 0},
		"5,000 NVD records gone":                    {func(m *feeds.PackManifest) { m.Files[1].NVD -= 5000 }, 1},
		"the versions gone":                         {func(m *feeds.PackManifest) { m.Files[0].JSONSize /= 2 }, 1},
		"older data":                                {func(m *feeds.PackManifest) { m.NVDAsOf = day.Add(-time.Hour) }, 1},
	} {
		if got := packLoss(prev, pack(c.change)); len(got) != c.losses {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestPackClient_KeepsToItsHosts(t *testing.T) {
	t.Parallel()
	c := packClient(nil)
	from := []*http.Request{{URL: &url.URL{Scheme: "https", Host: "github.com"}}}
	for to, ok := range map[string]bool{"https://github.com/x": true, "https://" + feeds.PackRedirectHost() + "/x": true, "https://example.com/x": false, "http://github.com/x": false} {
		u, _ := url.Parse(to)
		if err := c.CheckRedirect(&http.Request{URL: u}, from); (err == nil) != ok {
			t.Errorf("%s: %v", to, err)
		}
	}
	w := newPackWorld(t)
	b := &packBuilder{client: packClient(w), now: time.Now, sleep: func(context.Context, time.Duration) error { return nil }, nvdKey: "k", minKEV: 1, out: io.Discard}
	if _, err := b.exploited(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.askNVD(t.Context(), nvdCVEAPI+"?cveId=CVE-2026-1000"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(w.keys, []string{"services.nvd.nist.gov"}) {
		t.Errorf("the API key went to %v", w.keys)
	}
}

// carryRun runs review with no aggregator run, as the workflow does when nothing but the pack is new.
func (f *reviewFixture) carryRun(t *testing.T) (reviewPlan, string) {
	t.Helper()
	run := f.run
	f.run = ""
	defer func() { f.run = run }()
	return f.review(t, "", "")
}

// A new pack makes a release of its own, named by the release's version; without one, or with a damaged one, the manifest published
// before goes on with its signature; sign and verify take both, and refuse parts that are not the manifest's.
func TestPackRelease(t *testing.T) {
	t.Parallel()
	secret, pub := signTestKey(t)
	env := func(string) string { return secret }
	f := newReviewFixture(t)
	if plan, _ := f.carryRun(t); plan.Release {
		t.Fatalf("a release with nothing new: %+v", plan)
	}
	_, f.pack, _, _ = newPackWorld(t).build()
	plan, _ := f.carryRun(t)
	parts := []string{"cve-pack-recent-2026.12.19.1.jsonl.xz", "cve-pack-older-2026.12.19.1.jsonl.xz"}
	if !plan.Release || plan.Version != "2026.12.19.1" || !slices.Equal(plan.Files, []string{"research.json", "cve-pack.json"}) || !slices.Equal(plan.Parts, parts) {
		t.Fatalf("plan %+v", plan)
	}
	if got := f.released(t); len(got) != 1 {
		t.Errorf("the claims were not kept: %d", len(got))
	}
	_, m, ok, err := readPack(f.out)
	if err != nil || !ok || m.Version != plan.Version || m.Tag != plan.Version || m.Files[0].Name != parts[0] {
		t.Fatalf("manifest %+v, %v", m, err)
	}
	var out bytes.Buffer
	if err := runSign([]string{"--dir", f.out, "--pubkey", pub}, &out, &out, env); err != nil {
		t.Fatal(err)
	}
	verify := func(dir string) (string, error) {
		var out bytes.Buffer
		err := runVerify([]string{"--dir", dir, "--pubkey", pub}, &out, &out)
		return out.String(), err
	}
	if s, err := verify(f.out); err != nil || strings.Count(s, "2026.12.19.1 ") != 4 {
		t.Fatalf("verify: %v\n%s", err, s)
	}

	// the next run: a damaged pack, so the manifest is carried as it was, without the parts
	manifest, sig := readOrNil(filepath.Join(f.out, "cve-pack.json")), readOrNil(filepath.Join(f.out, "cve-pack.json.minisig"))
	released := t.TempDir()
	if err := os.CopyFS(released, os.DirFS(f.out)); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"cve-pack.json", "cve-pack.json.minisig"} {
		_ = os.WriteFile(filepath.Join(f.base, n), readOrNil(filepath.Join(f.out, n)), 0o600)
	}
	_, f.pack, _, _ = newPackWorld(t).build()
	name := feeds.PackFileName(feeds.PackOlder, "2026.12.22.0")
	_ = os.WriteFile(filepath.Join(f.pack, name), []byte("damaged"), 0o600)
	if plan, sum := f.carryRun(t); plan.Release || !strings.Contains(sum, "not usable") {
		t.Fatalf("a damaged pack: %+v\n%s", plan, sum)
	}
	f.setRun(t, addedOn(claimOn("CVE-2026-31431", goodURL, "Fixed in bash 4.3p30."), "GNU bash: fixed in bash 4.3p30."))
	plan, _ = f.review(t, "", "test-key")
	if !plan.Release || len(plan.Parts) != 0 || !slices.Contains(plan.Signed, "cve-pack.json") ||
		!bytes.Equal(readOrNil(filepath.Join(f.out, "cve-pack.json")), manifest) || !bytes.Equal(readOrNil(filepath.Join(f.out, "cve-pack.json.minisig")), sig) {
		t.Fatalf("the pack before was not carried: %+v", plan)
	}
	if err := runSign([]string{"--dir", f.out, "--pubkey", pub}, &out, &out, env); err != nil {
		t.Fatal(err)
	}
	if s, err := verify(f.out); err != nil || !strings.Contains(s, "cve-pack.json 2026.12.19.1 ") {
		t.Fatalf("verify without parts: %v\n%s", err, s)
	}

	// what a box would refuse, verify refuses
	_ = os.WriteFile(filepath.Join(released, parts[1]), []byte("x"), 0o600)
	if _, err := verify(released); err == nil {
		t.Error("verify took a part that is not the manifest's")
	}
	_ = os.Remove(filepath.Join(released, parts[1]))
	if _, err := verify(released); err == nil {
		t.Error("verify took one part alone")
	}
	_ = os.WriteFile(filepath.Join(released, "cve-pack.json.minisig"), releasetest.NewMinisign(t).Sign(feeds.PackStatement(manifest)), 0o600)
	if _, err := verify(released); err == nil {
		t.Error("verify took another key")
	}
	// sign signs no manifest whose parts are not beside it
	_ = os.Remove(filepath.Join(released, "cve-pack.json.minisig"))
	if err := runSign([]string{"--dir", released, "--pubkey", pub}, &out, &out, env); err == nil {
		t.Error("signed a pack without its parts")
	}
	var m2 map[string]any
	if json.Unmarshal(manifest, &m2) != nil || m2["schema"] != feeds.PackSchema {
		t.Errorf("the manifest: %s", manifest)
	}
}

// A published pack that does not verify is taken as no pack when the release before is read, and a new one is built and released; the
// same pack among the files to publish is an error.
func TestVerify_ABadPublishedPackIsNoPack(t *testing.T) {
	t.Parallel()
	secret, pub := signTestKey(t)
	env := func(string) string { return secret }
	f := newReviewFixture(t)
	if err := os.Remove(filepath.Join(f.base, "research.json.minisig")); err != nil {
		t.Fatal(err)
	}
	_, f.pack, _, _ = newPackWorld(t).build()
	f.carryRun(t)
	var out bytes.Buffer
	for _, dir := range []string{f.base, f.out} {
		if err := runSign([]string{"--dir", dir, "--pubkey", pub}, &out, &out, env); err != nil {
			t.Fatal(err)
		}
	}
	good, goodSig := readOrNil(filepath.Join(f.out, "cve-pack.json")), readOrNil(filepath.Join(f.out, "cve-pack.json.minisig"))
	key, err := parseSecretKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	later := bytes.Replace(good, []byte(feeds.PackSchema), []byte("vedette.cvepack.v2"), 1)
	for name, c := range map[string]struct{ manifest, sig []byte }{
		"not signed":        {good, nil},
		"damaged":           {good[:len(good)/2], goodSig},
		"changed":           {append(bytes.Clone(good), '\n'), goodSig},
		"a later format":    {later, key.sign(feeds.PackStatement(later), "file:cve-pack.json")},
		"a damaged signing": {good, []byte("x")},
	} {
		mp, sp := filepath.Join(f.base, "cve-pack.json"), filepath.Join(f.base, "cve-pack.json.minisig")
		_ = os.Remove(sp)
		_ = os.WriteFile(mp, c.manifest, 0o600)
		if c.sig != nil {
			_ = os.WriteFile(sp, c.sig, 0o600)
		}
		args := []string{"--dir", f.base, "--pubkey", pub}
		if err := runVerify(args, &out, &out); err == nil {
			t.Errorf("%s: a strict verify took it", name)
		}
		out.Reset()
		if err := runVerify(append(args, "--drop-bad-pack"), &out, &out); err != nil {
			t.Errorf("%s: it stopped the run: %v", name, err)
		}
		if !strings.Contains(out.String(), "::warning::the published CVE pack does not verify") || !strings.Contains(out.String(), "research.json 2026.12.18.1 ") {
			t.Errorf("%s: printed %q", name, out.String())
		}
		if fileExists(mp) || fileExists(sp) || !fileExists(filepath.Join(f.base, "research.json")) {
			t.Errorf("%s: left in the base: the wrong files", name)
		}
	}
	// the run goes on as if there had been none: a new pack is released
	_, f.pack, _, _ = newPackWorld(t).build()
	if plan, _ := f.carryRun(t); !plan.Release || len(plan.Parts) != 2 {
		t.Errorf("no new pack was released: %+v", plan)
	}
	// a wrong feed file still stops it, and a good pack stays
	_ = os.WriteFile(filepath.Join(f.base, "cve-pack.json"), good, 0o600)
	_ = os.WriteFile(filepath.Join(f.base, "cve-pack.json.minisig"), goodSig, 0o600)
	if err := runVerify([]string{"--dir", f.base, "--pubkey", pub, "--drop-bad-pack"}, &out, &out); err != nil || !fileExists(filepath.Join(f.base, "cve-pack.json")) {
		t.Errorf("a good pack was dropped: %v", err)
	}
	_ = os.WriteFile(filepath.Join(f.base, "research.json.minisig"), []byte("x"), 0o600)
	if err := runVerify([]string{"--dir", f.base, "--pubkey", pub, "--drop-bad-pack"}, &out, &out); err == nil {
		t.Error("a feed file with a damaged signature passed")
	}
}
