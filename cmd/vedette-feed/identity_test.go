package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// publicData is a fake of the three public sources: the KEV catalogue, cvelistV5 records and NVD's CVE API.
type publicData struct {
	mu      sync.Mutex
	kev     string            // the catalogue's body; "" answers 500
	records map[string]string // CVE -> record body; a CVE not here answers 404
	broken  map[string]bool   // CVE -> its record answers 500
	nvd     map[string]string // CVE -> NVD's answer; a CVE not here answers no results
	nvdDown bool
	asked   map[string]int // path (and query) -> requests
	apiKeys []string
}

func newPublicData() *publicData {
	return &publicData{records: map[string]string{}, broken: map[string]bool{}, nvd: map[string]string{}, asked: map[string]int{}}
}

func (p *publicData) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked[r.URL.RequestURI()]++
	switch {
	case r.URL.Path == "/kev.json":
		if p.kev == "" {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, p.kev)
	case strings.HasPrefix(r.URL.Path, "/cves/"):
		cve := strings.TrimSuffix(filepath.Base(r.URL.Path), ".json")
		switch body, ok := p.records[cve]; {
		case p.broken[cve]:
			http.Error(w, "down", http.StatusInternalServerError)
		case !ok:
			http.NotFound(w, r)
		default:
			_, _ = io.WriteString(w, body)
		}
	case r.URL.Path == "/nvd":
		p.apiKeys = append(p.apiKeys, r.Header.Get("apiKey"))
		if p.nvdDown {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		body, ok := p.nvd[r.URL.Query().Get("cveId")]
		if !ok {
			body = `{"resultsPerPage":0,"startIndex":0,"totalResults":0,"format":"NVD_CVE","version":"2.0","vulnerabilities":[]}`
		}
		_, _ = io.WriteString(w, body)
	default:
		http.NotFound(w, r)
	}
}

func (p *publicData) count(prefix string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for k, v := range p.asked {
		if strings.HasPrefix(k, prefix) {
			n += v
		}
	}
	return n
}

const kevBody = `{"title":"CISA Catalog of Known Exploited Vulnerabilities","catalogVersion":"2026.12.17","dateReleased":"2026-12-17T15:00:00.000Z","count":1,
"vulnerabilities":[{"cveID":"CVE-2024-3400","vendorProject":"Palo Alto Networks","product":"PAN-OS","vulnerabilityName":"Command injection",
"dateAdded":"2024-04-12","shortDescription":"A command injection.","requiredAction":"Apply the update.","dueDate":"2024-04-19",
"knownRansomwareCampaignUse":"Unknown","notes":""}]}`

// recordBody is a published CVE record with one CNA affected entry (cpe: its CPE, "" for none).
func recordBody(cve, vendor, product, cpe string) string {
	cpes := ""
	if cpe != "" {
		cpes = `"cpes":["` + cpe + `"],`
	}
	return `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"` + cve + `","assignerShortName":"example","state":"PUBLISHED",
"datePublished":"2024-03-01T00:00:00.000Z","dateUpdated":"2024-03-02T00:00:00.000Z"},
"containers":{"cna":{"providerMetadata":{"orgId":"00000000-0000-0000-0000-000000000000","shortName":"example"},
"descriptions":[{"lang":"en","value":"A flaw."}],
"affected":[{"vendor":"` + vendor + `","product":"` + product + `",` + cpes + `"defaultStatus":"unaffected",
"versions":[{"version":"1.0","lessThan":"1.2","status":"affected","versionType":"semver"}]}],
"references":[{"url":"https://example.com/advisory"}]}}}`
}

func nvdBody(cve, criteria string) string {
	return `{"resultsPerPage":1,"startIndex":0,"totalResults":1,"format":"NVD_CVE","version":"2.0","vulnerabilities":[{"cve":{"id":"` + cve + `",
"published":"2024-03-01T00:00:00.000","lastModified":"2024-03-02T00:00:00.000","vulnStatus":"Analyzed",
"descriptions":[{"lang":"en","value":"A flaw."}],
"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"` + criteria + `","versionEndExcluding":"3.0.20"}]}]}]}}]}`
}

func idItem(publisher, name, kind, vendor, product, cve string) communityfeed.Identity {
	return communityfeed.Identity{Kind: communityfeed.KindSoftware, KeyVersion: communityfeed.IdentityKeyVersion, Publisher: publisher, Name: name,
		MapsTo: communityfeed.IdentityKey{Kind: kind, Vendor: vendor, Product: product}, CVE: cve, Model: "test-model", Made: "2026-12-10"}
}

var (
	kevItem     = idItem("palo alto networks", "panos", communityfeed.KeyKEV, "palo alto networks", "pan-os", "CVE-2024-3400")
	recordItem  = idItem("watchguard", "watchguard system manager", communityfeed.KeyRecord, "watchguard", "systemmanager", "CVE-2024-1111")
	cpeNVDItem  = idItem("videolan", "vlc media player", communityfeed.KeyCPE, "videolan", "vlc_media_player", "CVE-2024-2222")
	cpeRecItem  = idItem("apache", "apache http server", communityfeed.KeyCPE, "apache", "http_server", "CVE-2024-3333")
	inventedKey = idItem("acme", "acme payroll", communityfeed.KeyCPE, "acme", "payroll", "CVE-2024-4444")
)

// seed is the public data every test starts from: each of the items above but the invented one is named by its CVE.
func seed(p *publicData) {
	p.kev = kevBody
	p.records["CVE-2024-1111"] = recordBody("CVE-2024-1111", "WatchGuard", "System Manager", "")
	p.records["CVE-2024-3333"] = recordBody("CVE-2024-3333", "Apache Software Foundation", "Apache HTTP Server", "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")
	p.nvd["CVE-2024-2222"] = nvdBody("CVE-2024-2222", "cpe:2.3:a:videolan:vlc_media_player:*:*:*:*:*:*:*:*")
}

// idWorld is one test's directories, fake public data and clock.
type idWorld struct {
	t    *testing.T
	root string
	pub  *publicData
	srv  *httptest.Server
	now  time.Time
	n    int
}

func newIDWorld(t *testing.T) *idWorld {
	t.Helper()
	pub := newPublicData()
	seed(pub)
	srv := httptest.NewServer(pub)
	t.Cleanup(srv.Close)
	return &idWorld{t: t, root: t.TempDir(), pub: pub, srv: srv, now: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)}
}

func (w *idWorld) dir(name string) string { return filepath.Join(w.root, name) }

// submit writes one identity submission of contributor stored on day ("2026/12/14").
func (w *idWorld) submit(day, contributor string, items ...communityfeed.Identity) {
	w.t.Helper()
	b, err := json.MarshalIndent(communityfeed.IdentitySubmission{Schema: communityfeed.IdentitySchema, Contributor: contributor,
		BoxVersion: "1.2.3", Items: items}, "", "  ")
	if err != nil {
		w.t.Fatal(err)
	}
	w.n++
	writeText(w.t, filepath.Join(w.dir("identity"), day, contributor+"-"+strings.Repeat(string(rune('0'+w.n%10)), 8)+".json"), string(b))
}

func (w *idWorld) aggregator() *aggregator {
	return &aggregator{now: func() time.Time { return w.now }, idSources: identitySources{kevURLs: []string{w.srv.URL + "/kev.json"},
		recordBase: w.srv.URL + "/cves", nvdBase: w.srv.URL + "/nvd", nvdKey: "secret-key-value", client: w.srv.Client()}}
}

func (w *idWorld) run() *idReport {
	w.t.Helper()
	rep, err := w.aggregator().identity(context.Background(), identityRun{subs: w.dir("identity"), maintainer: w.dir("maintainer-identity"),
		out: w.dir("identity.json"), known: w.dir(identityKnownFile), summary: w.dir("summary.md")}, time.Minute)
	if err != nil {
		w.t.Fatal(err)
	}
	return rep
}

func (w *idWorld) feed() communityfeed.IdentityFeed {
	w.t.Helper()
	data, err := os.ReadFile(w.dir("identity.json"))
	if errors.Is(err, os.ErrNotExist) {
		return communityfeed.IdentityFeed{}
	}
	if err != nil {
		w.t.Fatal(err)
	}
	f, dropped, err := communityfeed.ParseIdentityFeed(data)
	if err != nil || dropped > 0 {
		w.t.Fatalf("feed does not read: %v, %d dropped", err, dropped)
	}
	return f
}

func (w *idWorld) summary() string {
	w.t.Helper()
	b, err := os.ReadFile(w.dir("summary.md"))
	if err != nil {
		w.t.Fatal(err)
	}
	return string(b)
}

func has(f communityfeed.IdentityFeed, it communityfeed.Identity) bool {
	for _, x := range f.Items {
		if itemKey(x.Identity) == itemKey(it) {
			return true
		}
	}
	return false
}

// A key no CVE names in the public data is refused, and the verdict is kept so the key is not asked again.
func TestIdentityInventedKeyRefused(t *testing.T) {
	w := newIDWorld(t)
	w.submit("2026/12/10", contribA, inventedKey)
	rep := w.run()
	if len(rep.refusedKey) != 1 || len(rep.added) != 0 || has(w.feed(), inventedKey) {
		t.Fatalf("refused %d added %d", len(rep.refusedKey), len(rep.added))
	}
	if !strings.Contains(w.summary(), reasonNotPublic) {
		t.Error("the summary does not list the refusal")
	}
	asked := w.pub.count("/nvd") + w.pub.count("/cves/")
	w.run()
	if again := w.pub.count("/nvd") + w.pub.count("/cves/"); again != asked {
		t.Errorf("the refused key was asked again: %d requests, then %d", asked, again)
	}
}

// A kev, a record and a cpe key (found by NVD, and by the record's own CPE) are each held until 72 h after their first stored day
// ended, then published with that day and their contributors.
func TestIdentityKeysAcceptedAfterHold(t *testing.T) {
	for _, c := range []struct {
		name   string
		item   communityfeed.Identity
		source string
	}{{"kev", kevItem, "kev"}, {"record", recordItem, "record"}, {"cpe by NVD", cpeNVDItem, "nvd"}, {"cpe by the record", cpeRecItem, "record"}} {
		t.Run(c.name, func(t *testing.T) {
			w := newIDWorld(t)
			w.submit("2026/12/15", contribA, c.item) // ends 2026-12-16 00:00; publishable from 2026-12-19 00:00
			w.submit("2026/12/16", contribB, c.item)
			rep := w.run()
			if len(rep.pendingHold) != 1 || len(rep.added) != 0 || has(w.feed(), c.item) {
				t.Fatalf("not held: hold %d added %d", len(rep.pendingHold), len(rep.added))
			}
			if n := w.pub.count("/"); n != 0 {
				t.Errorf("an item in its hold was checked: %d requests", n)
			}
			w.now = time.Date(2026, 12, 18, 23, 59, 0, 0, time.UTC)
			if rep := w.run(); len(rep.added) != 0 {
				t.Fatal("published before the hold ended")
			}
			w.now = time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
			rep = w.run()
			if len(rep.added) != 1 || rep.added[0].source != c.source {
				t.Fatalf("added %d (%+v)", len(rep.added), rep.added)
			}
			f := w.feed()
			if len(f.Items) != 1 || f.Items[0].First != "2026-12-15" || f.Items[0].Contributors != 2 || f.Version != "2026.12.19.1" {
				t.Fatalf("feed %+v", f)
			}
			if !strings.Contains(w.summary(), "## New mappings") || !strings.Contains(w.summary(), md(c.item.Name, 200)) {
				t.Error("the summary does not list the new mapping")
			}
		})
	}
}

// A source that cannot be read leaves the item pending: not published, not refused, no verdict cached, asked again next run.
func TestIdentityFetchErrorStaysPending(t *testing.T) {
	w := newIDWorld(t)
	w.pub.broken["CVE-2024-1111"] = true
	w.pub.kev = ""
	w.pub.nvdDown = true
	w.submit("2026/12/10", contribA, recordItem, kevItem, cpeNVDItem)
	rep := w.run()
	if len(rep.pendingFetch) != 3 || len(rep.added)+len(rep.refusedKey) != 0 {
		t.Fatalf("pending %d added %d refused %d", len(rep.pendingFetch), len(rep.added), len(rep.refusedKey))
	}
	if _, err := os.Stat(w.dir(identityKnownFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("a verdict was cached from a failed fetch")
	}
	w.pub.broken["CVE-2024-1111"] = false
	w.pub.kev = kevBody
	w.pub.nvdDown = false
	if rep := w.run(); len(rep.added) != 3 {
		t.Fatalf("not published once the sources answer: %d", len(rep.added))
	}
}

// One name with two products: a published side is kept and the challenger listed; with none published, neither is.
func TestIdentityConflicts(t *testing.T) {
	other := idItem("palo alto networks", "panos", communityfeed.KeyCPE, "paloaltonetworks", "pan-os", "CVE-2024-5555")
	world := func(t *testing.T) *idWorld {
		w := newIDWorld(t)
		w.pub.nvd["CVE-2024-5555"] = nvdBody("CVE-2024-5555", "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*")
		return w
	}
	t.Run("published side kept", func(t *testing.T) {
		w := world(t)
		w.submit("2026/12/10", contribA, kevItem)
		w.run()
		before, _ := os.ReadFile(w.dir("identity.json"))
		w.submit("2026/12/11", contribB, other)
		rep := w.run()
		after, _ := os.ReadFile(w.dir("identity.json"))
		if len(rep.conflicts) != 1 || len(rep.conflicts[0].kept) != 1 || len(rep.added) != 0 || !bytes.Equal(before, after) || !has(w.feed(), kevItem) {
			t.Fatalf("conflicts %+v added %d", rep.conflicts, len(rep.added))
		}
		if !strings.Contains(w.summary(), "challenger, not published") {
			t.Error("the summary does not list the challenger")
		}
	})
	t.Run("neither published", func(t *testing.T) {
		w := world(t)
		w.submit("2026/12/10", contribA, kevItem)
		w.submit("2026/12/11", contribB, other)
		rep := w.run()
		if len(rep.conflicts) != 1 || len(rep.conflicts[0].sides) != 2 || len(rep.added) != 0 || len(w.feed().Items) != 0 {
			t.Fatalf("conflicts %+v added %d", rep.conflicts, len(rep.added))
		}
		if !strings.Contains(w.summary(), "held: no side published") {
			t.Error("the summary does not list the held sides")
		}
		// the maintainer withdraws the wrong side: the other is published
		writeText(t, filepath.Join(w.dir("maintainer-identity"), "w.json"), idWithdrawalJSON(other, "2026-12-18"))
		rep = w.run()
		if len(rep.added) != 1 || !has(w.feed(), kevItem) || has(w.feed(), other) {
			t.Fatalf("after the withdrawal: added %d", len(rep.added))
		}
	})
}

func idWithdrawalJSON(it communityfeed.Identity, at string) string {
	b, _ := json.Marshal(map[string]any{"schema": IdentityWithdrawalSchema, "withdrawals": []any{map[string]any{
		"item":   identityRef{KeyVersion: it.KeyVersion, Publisher: it.Publisher, Name: it.Name, MapsTo: it.MapsTo},
		"reason": "maps to the wrong product", "withdrawn_at": at}}})
	return string(b)
}

// A withdrawal removes a published item, and a box that sends it again does not bring it back.
func TestIdentityWithdrawalRemoves(t *testing.T) {
	w := newIDWorld(t)
	w.submit("2026/12/10", contribA, kevItem, recordItem)
	w.run()
	if f := w.feed(); len(f.Items) != 2 {
		t.Fatalf("feed %+v", f)
	}
	writeText(t, filepath.Join(w.dir("maintainer-identity"), "w.json"), idWithdrawalJSON(kevItem, "2026-12-18"))
	w.submit("2026/12/11", contribB, kevItem)
	rep := w.run()
	f := w.feed()
	if len(rep.removed) != 1 || has(f, kevItem) || !has(f, recordItem) || f.Version != "2026.12.18.2" {
		t.Fatalf("removed %d, feed %+v", len(rep.removed), f)
	}
	if len(rep.withdrawals) != 1 || rep.withdrawals[0].held != 2 || !rep.withdrawals[0].removed {
		t.Errorf("withdrawal result %q", rep.withdrawals[0].result())
	}
	if rep := w.run(); len(rep.added)+len(rep.removed) != 0 || has(w.feed(), kevItem) {
		t.Error("the withdrawn item came back")
	}
	// a withdrawal file among the submissions is refused, and anything but a withdrawal in the maintainer's directory
	writeText(t, filepath.Join(w.dir("identity"), "2026/12/12", contribA+"-0000000a.json"), idWithdrawalJSON(recordItem, "2026-12-18"))
	writeText(t, filepath.Join(w.dir("maintainer-identity"), "sub.json"), mustJSON(t, communityfeed.IdentitySubmission{
		Schema: communityfeed.IdentitySchema, Contributor: contribA, BoxVersion: "1.2.3", Items: []communityfeed.Identity{recordItem}}))
	rep = w.run()
	if !has(w.feed(), recordItem) || !rejectedFor(rep, errIdentityElsewhere) || !rejectedFor(rep, errIdentityMaintainerAny) {
		t.Errorf("rejections %+v", rep.subs.rejected)
	}
}

func rejectedFor(rep *idReport, reason string) bool {
	for _, r := range rep.subs.rejected {
		if r.reason == reason {
			return true
		}
	}
	return false
}

// A research submission in the identity directory is refused; an identity submission among the research submissions is refused
// there; and the two directories may not be nested.
func TestIdentityAndResearchNeverMix(t *testing.T) {
	w := newIDWorld(t)
	research := submissionJSON(contribA, `{"cve":"CVE-2024-3400"}`)
	writeText(t, filepath.Join(w.dir("identity"), "2026/12/10", contribA+"-11111111.json"), research)
	w.submit("2026/12/10", contribB, recordItem)
	rep := w.run()
	if rep.subs.badFiles != 1 || !rejectedFor(rep, errIdentityResearch) || len(rep.added) != 1 {
		t.Fatalf("bad %d, rejected %+v", rep.subs.badFiles, rep.subs.rejected)
	}

	subs, err := readSubmissions(w.dir("identity"), false)
	if err != nil {
		t.Fatal(err)
	}
	refused := false
	for _, r := range subs.rejected {
		refused = refused || strings.Contains(r.file, contribB) && r.index == -1 && r.reason == "schema"
	}
	if len(subs.claims) != 0 || !refused {
		t.Fatalf("the research reader took an identity file: %d claims, %+v", len(subs.claims), subs.rejected)
	}

	var out bytes.Buffer
	args := []string{"aggregate", "--submissions", w.dir("subs"), "--out", w.dir("research.json"), "--summary", w.dir("r.md"),
		"--identity-submissions", filepath.Join(w.dir("subs"), "identity"), "--identity-out", w.dir("identity.json"), "--identity-summary", w.dir("i.md")}
	if err := run(context.Background(), args, &out, &out, w.aggregator()); !errors.Is(err, errUsage) {
		t.Errorf("nested directories: %v", err)
	}
}

// Malformed items are refused one by one with their reason, the rest of the file read.
func TestIdentityStrictItems(t *testing.T) {
	w := newIDWorld(t)
	upper := recordItem
	upper.Name = "WatchGuard System Manager"
	body := `{"schema":"vedette.identity.v1","contributor":"` + contribA + `","box_version":"1.2.3","items":[` +
		mustJSON(t, recordItem) + `,` + mustJSON(t, upper) + `,{"kind":"software","Kind":"software"}]}`
	writeText(t, filepath.Join(w.dir("identity"), "2026/12/10", contribA+"-22222222.json"), body)
	writeText(t, filepath.Join(w.dir("identity"), "loose.json"), strings.Replace(body, contribA, contribB, 1))
	rep := w.run()
	if len(rep.subs.items) != 1 || rejectedClaims(rep.subs.rejected) != 2 || !rejectedFor(rep, errIdentityDay) {
		t.Fatalf("items %d rejected %+v", len(rep.subs.items), rep.subs.rejected)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The same inputs give the same files, byte for byte, whatever the order the files are listed or items sent in; the NVD key is
// sent to NVD and written nowhere.
func TestIdentityDeterministic(t *testing.T) {
	outputs := func(reverse bool) map[string][]byte {
		w := newIDWorld(t)
		items := []communityfeed.Identity{kevItem, recordItem, cpeNVDItem, cpeRecItem, inventedKey}
		if reverse {
			for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
				items[i], items[j] = items[j], items[i]
			}
		}
		w.submit("2026/12/10", contribA, items...)
		w.submit("2026/12/11", contribB, kevItem)
		w.run()
		out := map[string][]byte{}
		for _, f := range []string{"identity.json", identityKnownFile, "summary.md"} {
			b, err := os.ReadFile(w.dir(f))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(b, []byte("secret-key-value")) {
				t.Errorf("%s holds the NVD key", f)
			}
			out[f] = b
		}
		if len(w.pub.apiKeys) == 0 || w.pub.apiKeys[0] != "secret-key-value" {
			t.Errorf("the NVD key was not sent: %q", w.pub.apiKeys)
		}
		return out
	}
	a, b := outputs(false), outputs(true)
	for f := range a {
		if !bytes.Equal(a[f], b[f]) {
			t.Errorf("%s differs between runs:\n%s\n---\n%s", f, a[f], b[f])
		}
	}
	var f communityfeed.IdentityFeed
	if err := json.Unmarshal(a["identity.json"], &f); err != nil || len(f.Items) != 4 {
		t.Fatalf("feed %v %+v", err, f)
	}
}
