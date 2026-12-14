package feeds

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Microsoft's .NET release metadata (dotnet-releases): releases-index.json names every release channel ("8.0") with its end of
// support and its releases.json, which lists every release of the channel with its date, the runtime and ASP.NET Core runtime
// versions it ships and the CVE ids it fixes (cve-list). Read as a line source with listed fixed_release (one way): a release that
// lists a CVE states that the channel's runtime (and ASP.NET Core runtime) from that release on is fixed; a version below it is not
// stated affected, since a release's list also holds the CVEs of the SDK and of other components. A channel with a release on the day
// a CVE first appears that does not list it is not affected (Microsoft lists a CVE in every supported channel it fixes, the same day):
// written as a convention row (explicit false), only while that channel's support ends more than dotnetEOLMargin after that day, and
// only when every channel that could have a release that day was read.

const (
	dotnetFeedID = "dotnet-releases" // releases-index.json and each recent channel's releases.json
	// DecoderDotnet is the decoder of the .NET release metadata source (buildDotnetLines).
	DecoderDotnet Decoder = "dotnet-releases"

	dotnetNotice = "MIT, .NET release metadata (github.com/dotnet/core), Copyright (c) .NET Foundation and Contributors. Facts only: release " +
		"lines, releases, their dates and the CVE ids each release fixes."

	dotnetIndexMaxBytes = 1 << 20 // 7 kB today
	dotnetFileMaxBytes  = 8 << 20 // 1.6 MB today for the largest channel
	dotnetMaxChannels   = 8       // channels read in one pull; more fails the pull (the index is not the one Vedette reads)
	// dotnetKeepYears: a channel whose support ended longer ago than this is not read (no release since, so it names no new fix).
	dotnetKeepYears = 3
	// dotnetEOLMargin: a channel whose support ends within this of a day is not stated unaffected by the convention for a CVE of that
	// day: its last release may ship without the fixes of the day (9.0.23 on 9.0's last day did not list a CVE that affected 9.0).
	dotnetEOLMargin = 30 * 24 * time.Hour
)

// dotnetFields is, per catalogue product id the source speaks for, the component of a release whose version is the product's.
var dotnetFields = map[string]string{"dotnet": "runtime", "aspnet-core": "aspnetcore-runtime"}

var (
	dotnetChannelRE = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}$`)
	dotnetGARE      = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,4}$`) // a release, never a preview or a candidate
)

// dotnetIndexFile is releases-index.json, the fields read.
type dotnetIndexFile struct {
	Index []struct {
		Channel string `json:"channel-version"`
		Latest  string `json:"latest-release-date"`
		EOL     string `json:"eol-date"`
		URL     string `json:"releases.json"`
	} `json:"releases-index"`
}

// dotnetChannel is one channel of the index to read: its releases.json and its end of support ("" for none given).
type dotnetChannel struct {
	Channel, URL, EOL string
}

// dotnetIndex is the index read: the channels to read, and the latest release day of every channel not read (none of them has a
// release after it).
type dotnetIndex struct {
	read      []dotnetChannel
	notRead   []string // latest release days, YYYY-MM-DD
	channelOf map[string]string
}

// parseDotnetIndex reads releases-index.json from base: every channel must be a release channel whose releases.json is on the index's
// own scheme, host and path (an entry that is not fails the pull: a channel Vedette cannot read could hold the CVE's listing), and the
// channels whose support did not end more than dotnetKeepYears before now are read.
func parseDotnetIndex(body []byte, base *url.URL, now time.Time) (dotnetIndex, error) {
	var f dotnetIndexFile
	if err := json.Unmarshal(body, &f); err != nil || len(f.Index) == 0 {
		return dotnetIndex{}, fail(ErrBadSample, "The .NET release index is not the channel list Vedette reads.")
	}
	cut := now.AddDate(-dotnetKeepYears, 0, 0).Format(time.DateOnly)
	idx := dotnetIndex{channelOf: map[string]string{}}
	for _, c := range f.Index {
		u, err := url.Parse(c.URL)
		if !dotnetChannelRE.MatchString(c.Channel) || err != nil || u.Scheme != base.Scheme || !strings.EqualFold(u.Host, base.Host) ||
			u.Path != "/dotnet/release-metadata/"+c.Channel+"/releases.json" || u.RawQuery != "" || u.User != nil || !isDay(c.Latest) ||
			c.EOL != "" && !isDay(c.EOL) || idx.channelOf[c.Channel] != "" {
			return dotnetIndex{}, fail(ErrBadSample, "The .NET release index names a channel Vedette does not read (%s).", quoteVal(c.Channel))
		}
		idx.channelOf[c.Channel] = c.URL
		if max(c.EOL, c.Latest) < cut {
			idx.notRead = append(idx.notRead, c.Latest)
			continue
		}
		idx.read = append(idx.read, dotnetChannel{Channel: c.Channel, URL: u.String(), EOL: c.EOL})
	}
	if len(idx.read) == 0 || len(idx.read) > dotnetMaxChannels {
		return dotnetIndex{}, fail(ErrBadSample, "The .NET release index names %s channels to read, not 1 to %s.", grouped(len(idx.read)), grouped(dotnetMaxChannels))
	}
	return idx, nil
}

// dotnetReleasesFile is a channel's releases.json, the fields read.
type dotnetReleasesFile struct {
	Channel  string          `json:"channel-version"`
	Releases []dotnetRelease `json:"releases"`
}

type dotnetRelease struct {
	Date     string `json:"release-date"`
	Version  string `json:"release-version"`
	NotesURL string `json:"release-notes"`
	CVEs     []struct {
		ID string `json:"cve-id"`
	} `json:"cve-list"`
	Runtime    *struct{ Version string } `json:"runtime"`
	ASPNetCore *struct{ Version string } `json:"aspnetcore-runtime"`
}

// dotnetRead is one channel's releases as read: each release (a plain release only) with its day, the version of each component,
// its release notes and the CVEs it fixes.
type dotnetRead struct {
	channel  dotnetChannel
	releases []dotnetGA
}

type dotnetGA struct {
	day, notes string
	versions   map[string]string // component ("runtime", "aspnetcore-runtime") -> version
	cves       []string
}

// parseDotnetChannel reads one channel's releases.json: it must be the channel the index names, and every release of it a plain
// release of the channel or a preview (skipped). A plain release with a day, a component version or a CVE id that does not read fails
// the pull: half a channel would read a CVE's later listing as its first.
func parseDotnetChannel(body []byte, ch dotnetChannel) (dotnetRead, error) {
	var f dotnetReleasesFile
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&f); err != nil || f.Channel != ch.Channel || len(f.Releases) == 0 {
		return dotnetRead{}, fail(ErrBadSample, "The .NET releases of channel %s are not the release list Vedette reads.", quoteVal(ch.Channel))
	}
	out := dotnetRead{channel: ch}
	for _, r := range f.Releases {
		if !dotnetGARE.MatchString(r.Version) {
			continue // a preview or a release candidate: no device's plain release is one
		}
		ga := dotnetGA{day: r.Date, versions: map[string]string{}}
		if !strings.HasPrefix(r.Version, ch.Channel+".") || !isDay(r.Date) {
			return dotnetRead{}, fail(ErrBadSample, "Release %s of .NET channel %s does not read.", quoteVal(r.Version), quoteVal(ch.Channel))
		}
		for comp, v := range map[string]*struct{ Version string }{"runtime": r.Runtime, "aspnetcore-runtime": r.ASPNetCore} {
			if v == nil || v.Version == "" {
				continue
			}
			if !dotnetGARE.MatchString(v.Version) || !strings.HasPrefix(v.Version, ch.Channel+".") {
				return dotnetRead{}, fail(ErrBadSample, "Release %s of .NET channel %s names a %s version that does not read.", quoteVal(r.Version), quoteVal(ch.Channel), comp)
			}
			ga.versions[comp] = v.Version
		}
		for _, c := range r.CVEs {
			id := strings.ToUpper(strings.TrimSpace(c.ID))
			if !nodeCVERE.MatchString(id) {
				return dotnetRead{}, fail(ErrBadSample, "Release %s of .NET channel %s lists a CVE id that does not read.", quoteVal(r.Version), quoteVal(ch.Channel))
			}
			if !slices.Contains(ga.cves, id) {
				ga.cves = append(ga.cves, id)
			}
		}
		if n := strings.TrimSpace(r.NotesURL); strings.HasPrefix(n, "https://") && len(n) <= 500 {
			ga.notes = n
		}
		out.releases = append(out.releases, ga)
	}
	return out, nil
}

// dotnetStatements states, per catalogue product (key -> its component, dotnetFields) and CVE the channels read list it in:
//   - each channel that lists the CVE in a release: fixed from the highest version of the product's component among the channel's
//     releases that list it (a later release that lists it again fixed it again), status fixed;
//   - each channel read that never lists the CVE but has a release on the day the CVE was first listed (D): not affected by the
//     convention (status unaffected, explicit false), while its support ends more than dotnetEOLMargin after D and no channel not read
//     has a release on or after D (it could list the CVE that day or earlier).
//
// The statement is dated D, and its reference is the release notes of the first release that lists the CVE.
func dotnetStatements(reads []dotnetRead, idx dotnetIndex, products map[string]string) []lineStatement {
	type listing struct {
		first, notes string
		fixed        map[string]map[string]string // channel -> component -> highest version
	}
	byCVE := map[string]*listing{}
	days := map[string]map[string]bool{} // channel -> its release days
	eol := map[string]string{}
	for _, rd := range reads {
		ch := rd.channel.Channel
		days[ch], eol[ch] = map[string]bool{}, rd.channel.EOL
		for _, r := range rd.releases {
			days[ch][r.day] = true
			for _, cve := range r.cves {
				l := byCVE[cve]
				if l == nil {
					l = &listing{fixed: map[string]map[string]string{}}
					byCVE[cve] = l
				}
				if l.first == "" || r.day < l.first {
					l.first, l.notes = r.day, r.notes
				}
				if l.fixed[ch] == nil {
					l.fixed[ch] = map[string]string{}
				}
				for comp, v := range r.versions {
					if old := l.fixed[ch][comp]; old == "" {
						l.fixed[ch][comp] = v
					} else if c, ok := cmpVersions(v, old); ok && c > 0 {
						l.fixed[ch][comp] = v
					}
				}
			}
		}
	}
	notReadAfter := func(day string) bool {
		return slices.ContainsFunc(idx.notRead, func(latest string) bool { return latest >= day })
	}
	var out []lineStatement
	for _, cve := range slices.Sorted(maps.Keys(byCVE)) {
		l := byCVE[cve]
		var conv []string // channels the convention states not affected
		if d, err := time.Parse(time.DateOnly, l.first); err == nil && !notReadAfter(l.first) {
			for _, ch := range slices.Sorted(maps.Keys(days)) {
				end, err := time.Parse(time.DateOnly, eol[ch])
				if _, listed := l.fixed[ch]; listed || !days[ch][l.first] || err != nil || !end.After(d.Add(dotnetEOLMargin)) {
					continue
				}
				conv = append(conv, ch)
			}
		}
		for _, key := range slices.Sorted(maps.Keys(products)) {
			st := lineStatement{CVE: cve, Product: key, Ref: l.notes, StatedAt: l.first}
			for _, ch := range slices.Sorted(maps.Keys(l.fixed)) {
				if v := l.fixed[ch][products[key]]; v != "" {
					st.Rows = append(st.Rows, lineRow{Line: ch, Status: "fixed", Fixed: v, Explicit: true})
				}
			}
			for _, ch := range conv {
				st.Rows = append(st.Rows, lineRow{Line: ch, Status: "unaffected"})
			}
			if len(st.Rows) > 0 {
				slices.SortFunc(st.Rows, func(a, b lineRow) int { return strings.Compare(a.Line, b.Line) })
				out = append(out, st)
			}
		}
	}
	return out
}

// buildDotnetLines pulls the .NET release metadata: the index, then each channel it names to read, one after another. Every file must
// read, or the pull fails and the stored statements stay: a CVE's first listing read from part of the channels would date it wrong.
func (s *Service) buildDotnetLines(ctx context.Context, src sourceRow, p pullPlan) (pullPlan, error) {
	cat, err := lineCat()
	if err != nil {
		return p, err
	}
	def := cat.sources[src.ID]
	products := map[string]string{} // catalogue key -> the component whose version is the product's
	for i, id := range def.Products {
		comp, ok := dotnetFields[id]
		if !ok || i >= len(cat.keys[src.ID]) {
			return p, fail(ErrBadConfig, "line-sources.json names %s for the .NET release data, which states no version of it.", quoteVal(id))
		}
		products[cat.keys[src.ID][i]] = comp
	}
	base, err := url.Parse(src.URL)
	if err != nil || base.Host == "" {
		return p, fail(ErrBadConfig, "The feed's address is not valid.")
	}
	ctx, cancel := context.WithTimeout(ctx, vendorTimeout)
	defer cancel()
	resp, err := s.get(ctx, Request{URL: src.URL, MaxBytes: dotnetIndexMaxBytes})
	if err != nil {
		return p, err
	}
	idx, err := parseDotnetIndex(resp.Body, base, s.now())
	if err != nil {
		return p, err
	}
	size := len(resp.Body)
	t := newTally()
	reads := make([]dotnetRead, 0, len(idx.read))
	for i, ch := range idx.read {
		if i > 0 {
			if err := s.sleep(ctx, vendorPause); err != nil {
				return p, err
			}
		}
		r, err := s.get(ctx, Request{URL: ch.URL, MaxBytes: dotnetFileMaxBytes})
		if err != nil {
			return p, err
		}
		rd, err := parseDotnetChannel(r.Body, ch)
		if err != nil {
			return p, err
		}
		size += len(r.Body)
		t.Accepted += len(rd.releases)
		reads = append(reads, rd)
	}
	st := t.stats()
	if err := accepted(st); err != nil {
		return p, err
	}
	p.lines, p.hasLines = dotnetStatements(reads, idx, products), true
	p.out = outcome{OK: true, Bytes: size}
	p.out.fill(st, len(p.lines))
	return p, nil
}
