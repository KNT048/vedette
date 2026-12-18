package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/modules/feeds"
)

// Does a product key exist in the full public CVE data? Each item carries one CVE its sender's catalogue ties to the key; the key
// exists when that CVE names it, read the way a box reads the same source into its catalogue:
//   - kev: the CISA KEV catalogue (feeds.ParseKEV) lists the CVE under a vendorProject and product whose productid.Key is the key's
//     vendor and product (a box's feeds_kev rows, compared as productid.Key compares them);
//   - record: the CVE's cvelistV5 record, read by feeds.ParseCVERecord, has a range with no CPE whose vendor and product are the key
//     (a box's feeds_cve_range rows with cpe '': feeds.RecordProductKey of an affected entry, the same derivation);
//   - cpe: that record has a range with a CPE of the key's vendor and product (a CNA's or ADP's own CPEs), or NVD's CVE API 2.0
//     record of the CVE (feeds.ParseNVD) has a vulnerable configuration entry cpe:2.3:<part>:<vendor>:<product>:... (a box's NVD
//     rows, vendor and product read as the box reads them).
//
// A verdict is kept in the known-keys file beside the feed (identityKnownFile), so a key and CVE is asked once: a key found stays
// found; a key not found is asked again after knownRecheck (NVD analyses a CVE weeks after it is published). A source that cannot be
// read leaves the item pending for the next run: never accepted, never refused.

// identityKnownFile is the default name of the verdict cache, next to the identity feed.
const identityKnownFile = "identity-known.json"

const (
	knownSchema  = "vedette.identity.known.v1"
	knownRecheck = 14 * 24 * time.Hour
	// nvdKeyEnv names the environment variable of an optional NVD API key: sent as NVD asks, never logged or written.
	nvdKeyEnv = "NVD_API_KEY"
	// recordsBase is the CVE Program's public repository of CVE records, where a box's "CVE records" feed reads them.
	recordsBase = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
	// nvdCVEAPI is NVD's CVE API 2.0, the address of the box's NVD feeds.
	nvdCVEAPI = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	// maxNVDCalls and maxRecordCalls cap one run's requests; the rest are pending until a later run.
	maxNVDCalls    = 200
	maxRecordCalls = 2000
	maxNVDAnswer   = 8 << 20
)

type keyState int

const (
	keyAbsent keyState = iota
	keyKnown
	keyPending
)

// keyVerdict is what the public data says of one key and CVE.
type keyVerdict struct {
	state  keyState
	source string // where the key was found: "kev", "record" or "nvd"
	note   string // why a pending check could not finish
}

// knownEntry is one cached verdict of the known-keys file.
type knownEntry struct {
	Known   bool   `json:"known"`
	Source  string `json:"source,omitempty"`
	Checked string `json:"checked"`
}

type knownFile struct {
	Schema string                `json:"schema"`
	Keys   map[string]knownEntry `json:"keys"`
}

// knownKey is a key and CVE as the known-keys file names it ("|" is in no key part).
func knownKey(k communityfeed.IdentityKey, cve string) string {
	return strings.Join([]string{k.Kind, k.Vendor, k.Product, cve}, "|")
}

// readKnown reads the verdict cache; a missing file is an empty cache, one that does not read is an error (fix it, or delete it to
// ask again).
func readKnown(path string) (map[string]knownEntry, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the cache file the command was given
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]knownEntry{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the known keys: %w", err)
	}
	var f knownFile
	if err := decodeStrict(data, &f); err != nil || f.Schema != knownSchema {
		return nil, fmt.Errorf("the known keys file %s does not read: fix it, or delete it to check every key again", path)
	}
	if f.Keys == nil {
		f.Keys = map[string]knownEntry{}
	}
	return f.Keys, nil
}

// encodeKnown writes the verdict cache: keys sorted (encoding/json sorts a map), indented, a final newline.
func encodeKnown(keys map[string]knownEntry) ([]byte, error) {
	b, err := json.MarshalIndent(knownFile{Schema: knownSchema, Keys: keys}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// identitySources is where the public data is read from; tests point it at their own servers.
type identitySources struct {
	kevURLs    []string // the CISA KEV catalogue, then its mirror
	recordBase string
	nvdBase    string
	nvdKey     string // optional; never logged
	nvdGap     time.Duration
	client     *http.Client
}

// defaultIdentitySources reads the addresses a box reads, and the NVD API key from the environment (with a key NVD allows ten times
// the requests; without one it asks for 6 s between requests).
func defaultIdentitySources() identitySources {
	kev := []string{feeds.KEVMirrorURL}
	if s, ok := feeds.BuiltinByID("cisa-kev"); ok {
		kev = []string{s.URL, feeds.KEVMirrorURL}
	}
	key := strings.TrimSpace(os.Getenv(nvdKeyEnv))
	gap := 6 * time.Second
	if key != "" {
		gap = time.Second
	}
	return identitySources{kevURLs: kev, recordBase: recordsBase, nvdBase: nvdCVEAPI, nvdKey: key, nvdGap: gap,
		client: &http.Client{Timeout: time.Minute}}
}

// checkStats is what the checks fetched this run, for the summary.
type checkStats struct {
	cached     int    // verdicts read from the cache
	kevRead    string // "" not needed; "read" or why it failed
	records    int    // CVE records fetched
	nvd        int    // NVD requests
	newVerdict int    // verdicts added to or changed in the cache
}

// checker answers whether keys exist in the public data, one run's fetches and the verdict cache.
type checker struct {
	src       identitySources
	recordGap time.Duration
	today     string
	now       time.Time
	known     map[string]knownEntry
	changed   bool
	stats     checkStats

	kevDone bool
	kevErr  string
	kev     map[string]bool // productid.Key + "|" + CVE of every KEV entry

	records  map[string]recordAnswer
	nvd      map[string]nvdAnswer
	lastNVD  time.Time
	nvdStop  string // why NVD is not asked again this run
	lastRec  time.Time
	recCalls int
}

type recordAnswer struct {
	ranges []feeds.Range
	absent bool
	err    string
}

type nvdAnswer struct {
	cpes   map[string]bool // vendor + ":" + product of every vulnerable entry
	absent bool
	err    string
}

func (a *aggregator) newChecker(known map[string]knownEntry) *checker {
	now := a.now()
	return &checker{src: a.idSources, recordGap: a.recordGap, now: now, today: now.UTC().Format(time.DateOnly), known: known,
		records: map[string]recordAnswer{}, nvd: map[string]nvdAnswer{}}
}

// check is the verdict of one key and CVE: from the cache when it holds one that still applies, else from the public data.
func (c *checker) check(ctx context.Context, k communityfeed.IdentityKey, cve string) keyVerdict {
	ck := knownKey(k, cve)
	if e, ok := c.known[ck]; ok {
		checked, err := time.Parse(time.DateOnly, e.Checked)
		if e.Known || err == nil && c.now.Sub(checked) < knownRecheck {
			c.stats.cached++
			if e.Known {
				return keyVerdict{state: keyKnown, source: e.Source}
			}
			return keyVerdict{state: keyAbsent}
		}
	}
	var v keyVerdict
	switch k.Kind {
	case communityfeed.KeyKEV:
		v = c.checkKEV(ctx, k, cve)
	case communityfeed.KeyRecord:
		v = c.checkRecord(ctx, k, cve, false)
	case communityfeed.KeyCPE:
		v = c.checkCPE(ctx, k, cve)
	}
	if v.state != keyPending {
		c.known[ck] = knownEntry{Known: v.state == keyKnown, Source: v.source, Checked: c.today}
		c.changed = true
		c.stats.newVerdict++
	}
	return v
}

func (c *checker) checkKEV(ctx context.Context, k communityfeed.IdentityKey, cve string) keyVerdict {
	if !c.kevDone {
		c.kevDone = true
		c.loadKEV(ctx)
	}
	if c.kevErr != "" {
		return keyVerdict{state: keyPending, note: c.kevErr}
	}
	if c.kev[productid.Key(k.Vendor, k.Product)+"|"+cve] {
		return keyVerdict{state: keyKnown, source: "kev"}
	}
	return keyVerdict{state: keyAbsent}
}

// loadKEV reads the KEV catalogue once a run, from the first address that answers with a catalogue.
func (c *checker) loadKEV(ctx context.Context) {
	c.kevErr = "the KEV catalogue could not be read"
	for _, u := range c.src.kevURLs {
		data, status, err := c.get(ctx, u, nil, feeds.MaxBodyBytes)
		if err != nil || status != http.StatusOK {
			continue
		}
		cat, err := feeds.ParseKEV(data)
		if err != nil || len(cat.Vulns) == 0 {
			continue
		}
		c.kev = make(map[string]bool, len(cat.Vulns))
		for _, v := range cat.Vulns {
			c.kev[v.Key()+"|"+v.CVE] = true // productid.Key: lower-cased and trimmed, as the box keys its rows
		}
		c.kevErr = ""
		c.stats.kevRead = "read"
		return
	}
	c.stats.kevRead = c.kevErr
}

// checkRecord: the CVE's record has a range of the key (cpe: one with a CPE, else one without).
func (c *checker) checkRecord(ctx context.Context, k communityfeed.IdentityKey, cve string, cpe bool) keyVerdict {
	r := c.record(ctx, cve)
	switch {
	case r.err != "":
		return keyVerdict{state: keyPending, note: r.err}
	case r.absent:
		return keyVerdict{state: keyAbsent}
	}
	for _, x := range r.ranges {
		if (x.CPE != "") == cpe && x.Vendor == k.Vendor && x.Product == k.Product {
			return keyVerdict{state: keyKnown, source: "record"}
		}
	}
	return keyVerdict{state: keyAbsent}
}

// checkCPE: the CVE's record names the CPE product, else NVD's record of the CVE does. Pending while a source that might name it
// cannot be read.
func (c *checker) checkCPE(ctx context.Context, k communityfeed.IdentityKey, cve string) keyVerdict {
	rv := c.checkRecord(ctx, k, cve, true)
	if rv.state == keyKnown {
		return rv
	}
	n := c.nvdRecord(ctx, cve)
	switch {
	case n.err != "":
		return keyVerdict{state: keyPending, note: n.err}
	case !n.absent && n.cpes[k.Vendor+":"+k.Product]:
		return keyVerdict{state: keyKnown, source: "nvd"}
	case rv.state == keyPending:
		return rv
	}
	return keyVerdict{state: keyAbsent}
}

// record fetches and reads one CVE record once a run: a record that is not there (404), or does not read as one, names nothing.
func (c *checker) record(ctx context.Context, cve string) recordAnswer {
	if r, ok := c.records[cve]; ok {
		return r
	}
	var r recordAnswer
	u := recordAddress(c.src.recordBase, cve)
	switch {
	case u == "":
		r.absent = true
	case c.recCalls >= maxRecordCalls:
		return recordAnswer{err: "not fetched: the run's cap of CVE records was reached"}
	default:
		if c.recCalls > 0 {
			pause(ctx, c.recordGap-time.Since(c.lastRec))
		}
		c.recCalls++
		c.stats.records++
		data, status, err := c.get(ctx, u, nil, feeds.RecordMaxBytes)
		c.lastRec = time.Now()
		switch {
		case err != nil:
			r.err = "the CVE record could not be fetched"
		case status == http.StatusNotFound:
			r.absent = true
		case status != http.StatusOK:
			r.err = "the CVE record answered " + strconv.Itoa(status)
		default:
			rec, err := feeds.ParseCVERecord(data, cve)
			if err != nil {
				r.absent = true
			} else {
				r.ranges = rec.Ranges
			}
		}
	}
	c.records[cve] = r // asked once a run, whatever the answer
	return r
}

// recordAddress is a CVE's record file under base: <base>/<year>/<number/1000>xxx/<CVE>.json; "" for a CVE id that is not one.
func recordAddress(base, cve string) string {
	parts := strings.Split(cve, "-")
	if len(parts) != 3 {
		return ""
	}
	n, err := strconv.Atoi(parts[2])
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%s/%s/%dxxx/%s.json", base, parts[1], n/1000, cve)
}

// nvdRecord asks NVD's CVE API for one CVE once a run, at most maxNVDCalls a run, nvdGap apart. A refusal of the rate limit stops
// the run's NVD requests (the rest wait for the next run).
func (c *checker) nvdRecord(ctx context.Context, cve string) nvdAnswer {
	if n, ok := c.nvd[cve]; ok {
		return n
	}
	switch {
	case c.nvdStop != "":
		return nvdAnswer{err: c.nvdStop}
	case c.stats.nvd >= maxNVDCalls:
		return nvdAnswer{err: "not fetched: the run's cap of NVD requests was reached"}
	case ctx.Err() != nil:
		return nvdAnswer{err: timeLimitNote}
	}
	if c.stats.nvd > 0 {
		pause(ctx, c.src.nvdGap-time.Since(c.lastNVD))
	}
	c.stats.nvd++
	var hdr map[string]string
	if c.src.nvdKey != "" {
		hdr = map[string]string{"apiKey": c.src.nvdKey}
	}
	data, status, err := c.get(ctx, c.src.nvdBase+"?cveId="+url.QueryEscape(cve), hdr, maxNVDAnswer)
	c.lastNVD = time.Now()
	var n nvdAnswer
	switch {
	case err != nil:
		n.err = "NVD could not be reached"
	case status == http.StatusForbidden || status == http.StatusTooManyRequests:
		n.err = "NVD refused the request (rate limit)"
		c.nvdStop = n.err
	case status != http.StatusOK:
		n.err = "NVD answered " + strconv.Itoa(status)
	default:
		page, err := feeds.ParseNVD(data)
		if err != nil {
			n.err = "NVD's answer does not read"
			break
		}
		n.cpes = map[string]bool{}
		for _, rec := range page.Records {
			if rec.CVE != cve {
				continue
			}
			for _, a := range rec.Affected {
				if p, v, pr := cpeNames(a.CPE); p != "" {
					n.cpes[v+":"+pr] = true
				}
			}
		}
		n.absent = len(n.cpes) == 0
	}
	c.nvd[cve] = n // asked once a run, whatever the answer
	return n
}

// cpeNames is a CPE 2.3 name's part, vendor and product as the box's NVD reader keeps them (lower-cased; part one of a, o, h).
func cpeNames(cpe string) (part, vendor, product string) {
	rest, ok := strings.CutPrefix(cpe, "cpe:2.3:")
	if !ok {
		return "", "", ""
	}
	f := strings.SplitN(rest, ":", 4)
	if len(f) < 3 || len(f[0]) != 1 {
		return "", "", ""
	}
	part = strings.ToLower(f[0])
	if part != "a" && part != "o" && part != "h" {
		return "", "", ""
	}
	return part, strings.ToLower(f[1]), strings.ToLower(f[2])
}

// get reads one public file, at most maxBytes and a minute: its body when the answer is 200, the status otherwise. Headers are
// sent as given and never written anywhere.
func (c *checker) get(ctx context.Context, address string, headers map[string]string, maxBytes int64) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "Vedette")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := c.src.client
	if client == nil {
		client = &http.Client{Timeout: time.Minute}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, errors.New("could not be reached") // the URL and headers stay out of the error
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, 0, errors.New("could not be read whole")
	}
	return data, resp.StatusCode, nil
}
