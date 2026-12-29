package main

// The reverse test: a device that reports exactly the maker, the product and an affected version a CVE record names, does the box
// say so? The fixture (testdata/reverse) is a fixed sample by layers of the public CVE records published in the year to
// 2026-12-29, with the readings the project's feed release made of them. Each (record, product) gets one outcome: found, asked
// for, said "not checked" with a reason, or silent. The same program at the release the data calls fixed must open nothing.
//
// The numbers only go down. A change that adds a silent pair or a wrong answer fails here; one that removes some fails too, until
// the ceiling is lowered to the new number. REVERSE_UPDATE=1 writes testdata/reverse/silent.txt again.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/knt048/vedette/core/cvereadings"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
	agentintake "github.com/knt048/vedette/modules/agent-intake"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/inventory"
)

const (
	// reverseSilent is the most (record, product) pairs the box may say nothing about.
	reverseSilent = 245
	// reverseWrongReading is the most programs at a fixed release a reading of a record may open a finding on.
	reverseWrongReading = 0
	// reverseWrongOther is the most programs at a fixed release another route opens a finding on.
	reverseWrongOther = 0
)

// The reasons of a silent pair, each something somebody can act on.
const (
	silentPlatform    = "platform"
	silentNoVersion   = "no_version_no_reading"
	silentUnread      = "unread_no_reading"
	silentOtherName   = "reading_other_name"
	silentReadingForm = "reading_version_form"
	silentRecord      = "record_not_reached"
)

var reverseReasons = map[string]string{
	silentPlatform:    "The data names another operating system than the device's: check that the system is read from the record correctly.",
	silentNoVersion:   "The record states no version and no reading of it exists: read the maker's page, or ask the publisher for versions.",
	silentUnread:      "The record states versions in a form the box does not read and no reading exists: teach the reader the form, or have it read.",
	silentOtherName:   "The reading names the product otherwise than the record's affected list: publish it under the record's name too.",
	silentReadingForm: "The reading names the product as the record does, and the version or its form is not one the box compares.",
	silentRecord:      "The record's versions are read and the program's name or version does not reach them: check the names and the version scheme.",
}

type reversePair struct {
	cve, vendor, product   string
	version, fixed, system string
	reason                 string // why it would be silent
}

func unxz(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.ReadFile(path) //nolint:gosec // G304: a file of the repository
	if err != nil {
		t.Fatal(err)
	}
	r, err := xz.NewReader(bytes.NewReader(f))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var reverseDigits = regexp.MustCompile(`[0-9]+`)

var (
	reverseCommit = regexp.MustCompile(`^[0-9a-f]{12,40}$`)
	reverseSpan   = regexp.MustCompile(`[0-9]+(\.[0-9]+)+-[0-9]+(\.[0-9]+)+`) // a range written as one word ("26.7.0-26.7.2")
)

// versionWord says a word of a record is a release a device could report: one word with a digit, no commit and no phrase.
func versionWord(v string) bool {
	v = strings.TrimSpace(v)
	return v != "0" && reverseDigits.MatchString(v) && len(v) <= 40 && !strings.ContainsAny(v, " <>=,;*") && !reverseCommit.MatchString(v) && !reverseSpan.MatchString(v)
}

// noProgram says a record's product is none a computer lists as a program: Windows or the Linux kernel (the device's system) and a WordPress
// plugin (the site's list, matched by its slug).
func noProgram(assigner, product string) bool {
	switch strings.ToLower(assigner) {
	case "wpscan", "wordfence", "patchstack":
		return true
	}
	return reverseWindows.MatchString(product)
}

var reverseWindows = regexp.MustCompile(`^(Windows (1[01]|Server)\b.*|Linux)$`)

// stepped is v with its last number one up (by 1) or one down (by -1); "" when it cannot go down.
func stepped(v string, by int) string {
	all := reverseDigits.FindAllStringIndex(v, -1)
	for i := len(all) - 1; i >= 0; i-- {
		at := all[i]
		n, err := strconv.Atoi(v[at[0]:at[1]])
		if err != nil {
			return ""
		}
		if n+by >= 0 {
			return v[:at[0]] + strconv.Itoa(n+by) + v[at[1]:]
		}
	}
	return ""
}

func higher(a, b string) bool {
	x, y := reverseDigits.FindAllString(a, -1), reverseDigits.FindAllString(b, -1)
	for i := range min(len(x), len(y)) {
		m, n := strings.TrimLeft(x[i], "0"), strings.TrimLeft(y[i], "0")
		if len(m) != len(n) {
			return len(m) > len(n)
		}
		if m != n {
			return m > n
		}
	}
	return len(x) > len(y)
}

type reverseRange struct{ version, lessThan, lessThanOrEqual string }

// affectedVersion is a release the first range names as affected; fixedAfter the first release past every range, "" when the data
// names none (an open end).
func affectedVersion(rs []reverseRange) string {
	for _, r := range rs {
		switch {
		case versionWord(r.version) && r.version != r.lessThan:
			return r.version
		case versionWord(r.lessThanOrEqual):
			return r.lessThanOrEqual
		case versionWord(r.lessThan):
			if v := stepped(r.lessThan, -1); v != "" {
				return v
			}
		}
	}
	return ""
}

func fixedAfter(rs []reverseRange) (fixed string) {
	for _, r := range rs {
		top := ""
		switch {
		case r.lessThanOrEqual == "*" || r.lessThan == "*":
			return ""
		case versionWord(r.lessThan):
			top = r.lessThan
		case versionWord(r.lessThanOrEqual):
			top = stepped(r.lessThanOrEqual, 1)
		case versionWord(r.version):
			top = stepped(r.version, 1)
		default:
			return ""
		}
		if fixed == "" || higher(top, fixed) {
			fixed = top
		}
	}
	return fixed
}

var reverseSystems = map[string]string{"windows": "Windows 11", "linux": "Ubuntu 24.04", "macos": "macOS 15", "android": "Android 15", "ios": "iOS 18"}

type reverseRecord struct {
	Meta struct {
		ID       string `json:"cveId"`
		Assigner string `json:"assignerShortName"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Affected []struct {
				Vendor   string `json:"vendor"`
				Product  string `json:"product"`
				Package  string `json:"packageName"`
				Default  string `json:"defaultStatus"`
				Versions []struct {
					Version         string `json:"version"`
					Status          string `json:"status"`
					LessThan        string `json:"lessThan"`
					LessThanOrEqual string `json:"lessThanOrEqual"`
				} `json:"versions"`
			} `json:"affected"`
		} `json:"cna"`
	} `json:"containers"`
}

func named(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "n/a", "na", "unknown", "unspecified", "-":
		return false
	}
	return true
}

// reversePairs are the programs of one record: each product it names (the reading's where it names none), at an affected release.
func reversePairs(rec reverseRecord, read cvereadings.Reading, why string) (out []reversePair, noVersion, other int) {
	type name struct{ vendor, product string }
	var order []name
	ranges := map[name][]reverseRange{}
	open := map[name]bool{}
	add := func(n name) {
		if _, ok := ranges[n]; !ok {
			order, ranges[n] = append(order, n), nil
		}
	}
	for _, a := range rec.Containers.CNA.Affected {
		p := a.Product
		if !named(p) {
			p = a.Package
		}
		if !named(p) {
			continue
		}
		n := name{a.Vendor, p}
		if !named(n.vendor) {
			n.vendor = ""
		}
		add(n)
		open[n] = open[n] || a.Default == "affected"
		for _, v := range a.Versions {
			if v.Status == "affected" {
				ranges[n] = append(ranges[n], reverseRange{v.Version, v.LessThan, v.LessThanOrEqual})
			}
		}
	}
	if len(order) == 0 {
		for _, a := range read.Affected {
			add(name{a.Vendor, a.Product})
		}
	}
	for _, n := range order[:min(len(order), 3)] {
		var theirs []reverseRange
		system, sameName := "", false
		for _, a := range read.Affected {
			same := productid.NormProduct(a.Product, a.Vendor) == productid.NormProduct(n.product, n.vendor)
			if !same && len(read.Affected) > 1 {
				continue
			}
			sameName = sameName || same
			if len(a.Systems) > 0 && system == "" {
				system = reverseSystems[a.Systems[0]]
			}
			for _, v := range a.Versions {
				theirs = append(theirs, reverseRange{v.Version, v.LessThan, v.LessThanOrEqual})
			}
		}
		if noProgram(rec.Meta.Assigner, n.product) {
			other++
			continue
		}
		p := reversePair{cve: rec.Meta.ID, vendor: n.vendor, product: n.product, system: cmpNonEmptyString(system, "Windows 11")}
		if p.version = affectedVersion(ranges[n]); p.version == "" {
			p.version = affectedVersion(theirs)
		}
		if p.version == "" {
			noVersion++
			continue
		}
		if all := append(slices.Clone(ranges[n]), theirs...); !open[n] {
			p.fixed = fixedAfter(all)
		}
		switch {
		case len(read.Affected) > 0 && sameName:
			p.reason = silentReadingForm
		case len(read.Affected) > 0:
			p.reason = silentOtherName
		case why == cvereadings.ReasonNoVersion:
			p.reason = silentNoVersion
		case why != "":
			p.reason = silentUnread
		default:
			p.reason = silentRecord
		}
		out = append(out, p)
	}
	return out, noVersion, other
}

func cmpNonEmptyString(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func reverseHost(i int, p reversePair, version string) findings.Asset {
	vendor, product, release, kev := agentintake.ProgramNames(p.product, p.vendor, version)
	keys := inventory.AgentKeys(inventory.SoftwareItem{Display: p.product, Vendor: vendor, Product: product, Version: release, KevKeys: kev})
	id := "p" + strconv.Itoa(i)
	return findings.Asset{ID: id, Name: id, ManualOS: p.system, Software: []findings.Software{{ID: id, Display: p.product, Vendor: vendor, Product: product,
		Version: release, Source: "agent", KevKeys: keys}}}
}

func TestReverse(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	records := map[string][]byte{}
	var parsed []reverseRecord
	sc := bufio.NewScanner(bytes.NewReader(unxz(t, "testdata/reverse/records.jsonl.xz")))
	sc.Buffer(nil, 4<<20)
	for sc.Scan() {
		var r reverseRecord
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		records[r.Meta.ID] = bytes.Clone(sc.Bytes())
		parsed = append(parsed, r)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	readings := unxz(t, "testdata/reverse/readings.json.xz")
	file, _, err := cvereadings.Parse(readings)
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]cvereadings.Reading{}
	for _, r := range file.Readings {
		read[r.CVE] = r
	}

	s := newStack(t)
	ctx := t.Context()
	s.d.Clock = func() time.Time { return now }
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.Seed(store.Detach(ctx)); err != nil {
		t.Fatal(err)
	}
	if err := fs.Store().LoadSample(ctx, records, readings, now); err != nil {
		t.Fatal(err)
	}

	var pairs []reversePair
	noVersion, noPrograms := 0, 0
	for _, r := range parsed {
		full, err := feeds.ParseCVERecord(records[r.Meta.ID], r.Meta.ID)
		if err != nil {
			t.Fatal(err)
		}
		p, n, other := reversePairs(r, read[r.Meta.ID], feeds.Unread(full, false))
		pairs, noVersion, noPrograms = append(pairs, p...), noVersion+n, noPrograms+other
	}
	var hosts []findings.Asset // for each pair, the affected release, then the fixed one where the data names it
	at := make([][2]int, len(pairs))
	for i, p := range pairs {
		at[i] = [2]int{len(hosts), -1}
		hosts = append(hosts, reverseHost(len(hosts), p, p.version))
		if p.fixed != "" {
			at[i][1] = len(hosts)
			hosts = append(hosts, reverseHost(len(hosts), p, p.fixed))
		}
	}
	set, err := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}.MatchSet(ctx, findings.NewMatchScope(hosts, nil))
	if err != nil {
		t.Fatal(err)
	}

	outcomes := map[string]int{}
	var silent []string
	var wrongReading, wrongOther []string
	for i, p := range pairs {
		res := findings.MatchAsset(hosts[at[i][0]], set, nil, now)
		of := func(m findings.Match) bool { return m.CVE == p.cve }
		switch {
		case slices.ContainsFunc(res.New, of):
			outcomes["found"]++
		case slices.ContainsFunc(res.NeedVersion, func(n findings.VersionNeeded) bool { return slices.Contains(n.CVEs, p.cve) }):
			outcomes["asked"]++
		case slices.ContainsFunc(res.Unchecked, func(u findings.Unchecked) bool { return u.CVE == p.cve }):
			outcomes["not checked"]++
		default:
			reason := p.reason
			if slices.ContainsFunc(res.OtherPlatform, of) {
				reason = silentPlatform
			}
			silent = append(silent, fmt.Sprintf("%s\t%s\t%s", reason, p.cve, p.product))
		}
		if at[i][1] < 0 {
			continue
		}
		twin := findings.MatchAsset(hosts[at[i][1]], set, nil, now)
		if j := slices.IndexFunc(twin.New, of); j >= 0 {
			line := fmt.Sprintf("%s\t%s %s", p.cve, p.product, p.fixed)
			if sum := twin.New[j].Evidence.Summary; strings.Contains(sum, findings.ReadingLabel) || strings.Contains(sum, findings.ReadingPageLabel) {
				wrongReading = append(wrongReading, line)
			} else {
				wrongOther = append(wrongOther, line)
			}
		}
	}
	slices.Sort(silent)
	silent = slices.Compact(silent)

	const golden = "testdata/reverse/silent.txt"
	if os.Getenv("REVERSE_UPDATE") != "" {
		if err := os.WriteFile(golden, []byte(strings.Join(silent, "\n")+"\n"), 0o644); err != nil { //nolint:gosec // a file of the repository
			t.Fatal(err)
		}
	}
	before, err := os.ReadFile(golden)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, l := range strings.Split(string(before), "\n") {
		known[l] = true
	}
	byReason := map[string]int{}
	for _, l := range silent {
		reason, _, _ := strings.Cut(l, "\t")
		byReason[reason]++
	}
	t.Logf("%d records, %d readings, %d (record, product) pairs (%d more name no affected release, %d no program): %v, silent %d", len(records), len(read),
		len(pairs), noVersion, noPrograms, outcomes, len(silent))
	for _, r := range []string{silentPlatform, silentNoVersion, silentUnread, silentOtherName, silentReadingForm, silentRecord} {
		t.Logf("silent %4d %s: %s", byReason[r], r, reverseReasons[r])
	}
	t.Logf("opened on a fixed release: %d by a reading, %d by another route", len(wrongReading), len(wrongOther))
	for _, c := range []struct {
		what    string
		got     []string
		ceiling int
	}{
		{"silent pairs", silent, reverseSilent},
		{"findings a reading opens on a fixed release", wrongReading, reverseWrongReading},
		{"findings another route opens on a fixed release", wrongOther, reverseWrongOther},
	} {
		switch {
		case len(c.got) > c.ceiling:
			list := slices.DeleteFunc(slices.Clone(c.got), func(l string) bool { return known[l] })
			if len(list) == 0 {
				list = c.got
			}
			t.Errorf("%d %s, the most is %d:\n%s", len(c.got), c.what, c.ceiling, strings.Join(list[:min(len(list), 40)], "\n"))
		case len(c.got) < c.ceiling:
			t.Errorf("%d %s: lower the ceiling to %d", len(c.got), c.what, len(c.got))
		}
	}
}
