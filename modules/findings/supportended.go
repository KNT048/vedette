package findings

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/cveset"
	"github.com/knt048/vedette/core/productid"
)

// A program on a release line its maker no longer supports. Nobody says any more whether a new CVE affects it, so its undecided CVEs
// are not judged one by one: the program is one item, "move to a supported release" (PossibleCounts.SupportEnded), over every device
// that runs it. Two statements say a line is out of support: the release dates of the maker (ReleaseLine.EOL of the installed
// product), or, with no open finding naming an action, a CVE record tagged unsupported when assigned (unsupportedAnchors).
// markDeferred marks the items: those that are undecided, on no exploited list, named by no exploitation signal and with no answer a
// person gave or has to give. The others of the line stay rows of their own. Derived when read, nothing stored.

// SupportEndedLine is the release line of a possible CVE whose vendor no longer supports it (PossibleItem.SupportEnded).
type SupportEndedLine struct {
	Line  string // the release line as the source that dates it writes it ("6.0"); "" when the CVE record says so (CVE)
	Ended string // the day its last support ended (YYYY-MM-DD); "" when only the CVE record says it is unsupported
	CVE   string // the CVE whose record states the line unsupported; "" when the release dates say it
}

// SupportEndedJS is contract.ts SupportEnded: one program on a release line out of support, over every device that runs it.
type SupportEndedJS struct {
	Software string                 `json:"software"`
	Line     string                 `json:"line"`
	Ended    *string                `json:"ended"`
	CVE      *string                `json:"cve"`
	CVEs     []string               `json:"cves"` // the undecided ones, each once, the newest first
	Devices  []SupportEndedDeviceJS `json:"devices"`
	Skipped  bool                   `json:"skipped"`
}

// SupportEndedDeviceJS is one installation of a SupportEndedJS.
type SupportEndedDeviceJS struct {
	Device   deviceRefJS   `json:"device"`
	Software softwareRefJS `json:"software"`
	Count    int           `json:"count"`
	Skipped  bool          `json:"skipped"`
}

// installedRelease is a program as the release dates of its maker name it: the catalogue's product, the installed version, and the
// CPE names of the product that are the installed maker's.
type installedRelease struct {
	product productid.Product
	ver     string
	names   []ProductRef
}

// makersBuild is software s of device a when it is a maker's build of a program that release dates speak for: its maker's own, by the
// maker's dates, or a rebuild the catalogue knows ("Eclipse Temurin JDK 20", "SapMachine 17 JDK"), by the dates of every maker of the
// product, since its line has no support left once none of them gives it any (supportLineOf: the latest end counts, and one that still
// supports the line wins). A distribution's package is backported by the distribution, an operating system is dated as a system, and any
// other maker's build of a product has dates of its own, or none: none of those is one.
func makersBuild(a Asset, s Software) (installedRelease, bool) {
	in := swInfoOn(s, a).unchosen()
	if s.ID == "" || in.pkgBuilt() || distroBuilt(in) || pkgReleaseText(in.ver) || !versionKnown(in.ver) || notPlainRelease(in.ver) {
		return installedRelease{}, false
	}
	if _, windows := winDevice(in); windows {
		return installedRelease{}, false
	}
	p, ok := productid.ResolveStored(s.Vendor, s.Product, s.Display, s.CPE)
	if !ok {
		return installedRelease{}, false
	}
	maker := productid.NormVendor(s.Vendor)
	if maker == "" && in.hasCPE {
		v, _ := in.cpe.Vendor.Literal()
		maker = productid.NormVendor(v)
	}
	out := installedRelease{product: p, ver: p.Canonical(in.ver)}
	build := productid.NormVendor(p.Distribution)
	for _, n := range p.CPEs {
		if n.Part != "o" && maker != "" && (productid.NormVendor(n.Vendor) == maker || build != "" && build != maker) {
			out.names = append(out.names, ProductRef{Vendor: n.Vendor, Product: n.Product})
		}
	}
	return out, len(out.names) > 0
}

// supportLineOf is the release line of version ver among the lines of names: the longest line name, with the latest end of support of the
// names that have it; its EOL is zero when any of them says the line is still supported (or gives no end).
func supportLineOf(rs []ProductReleases, p productid.Product, names []ProductRef, ver string) (ReleaseLine, bool) {
	var out ReleaseLine
	found, supported := false, false
	for _, n := range names {
		l, ok := releaseLineOf(rs, n, ver)
		if !ok {
			if major := p.Line(ver); major != "" { // a notation whose line is not a prefix of the version ("1.8.0_491" is line 8)
				l, ok = releaseLineOf(rs, n, major)
			}
		}
		if !ok {
			continue
		}
		supported = supported || l.EOL.IsZero()
		if !found || len(l.Line) > len(out.Line) {
			out.Line, out.Released = l.Line, l.Released
		}
		if l.EOL.After(out.EOL) {
			out.EOL = l.EOL
		}
		found = true
	}
	if supported {
		out.EOL = time.Time{}
	}
	return out, found
}

// endedAt says the line's end of support is known and has come.
func endedAt(l ReleaseLine, now time.Time) bool { return !l.EOL.IsZero() && !l.EOL.After(now) }

// fixLeaves says the anchor's fix is a release on another line than the ended one, which its maker still supports: that update is the
// action for the line, and it moves off it.
func fixLeaves(a anchor, r installedRelease, rs []ProductReleases, ended ReleaseLine, now time.Time) bool {
	if !versioned(a.fix) {
		return false
	}
	ver := r.product.Canonical(a.fix.Version)
	if l, ok := supportLineOf(rs, r.product, r.names, ver); ok {
		return l.Line != ended.Line && !endedAt(l, now)
	}
	return ver != ended.Line && !strings.HasPrefix(ver, ended.Line+".") && r.product.Line(ver) != ended.Line
}

// releaseNamer names the release line of a version of software s: the line the release dates know, else the one its product's numbering
// names; "" for a product that has no release lines.
func releaseNamer(s Software, rs []ProductReleases) func(string) string {
	p, ok := productid.ResolveStored(s.Vendor, s.Product, s.Display, s.CPE)
	return func(ver string) string {
		if !ok {
			return ""
		}
		ver = p.Canonical(ver)
		for _, n := range p.CPEs {
			if l, found := releaseLineOf(rs, ProductRef{Vendor: n.Vendor, Product: n.Product}, ver); found {
				return l.Line
			}
		}
		return p.Line(ver)
	}
}

// supportEnded groups the items of programs out of support by program name and release line: the most CVEs first, the entries every
// installation of which a person skipped (skippedLines) last. A CVE is counted once in an entry, and once on each installation.
func (s *Service) supportEnded(ctx context.Context, items []PossibleItem) ([]SupportEndedJS, error) {
	var assets, sws []string
	for _, it := range items {
		if it.SupportEnded != nil {
			assets, sws = append(assets, it.Question.AssetID), append(sws, it.Question.SoftwareID)
		}
	}
	out := []SupportEndedJS{}
	if len(assets) == 0 {
		return out, nil
	}
	ref, err := s.refs(ctx, uniqueIDs(assets), uniqueIDs(sws), nil)
	if err != nil {
		return nil, err
	}
	skipped, err := s.skippedLines(ctx, items)
	if err != nil {
		return nil, err
	}
	type entry struct {
		name     string
		end      SupportEndedLine
		cves     map[string]bool
		installs map[versionLine]map[string]bool
	}
	entries := map[[2]string]*entry{}
	for _, it := range items {
		if it.SupportEnded == nil {
			continue
		}
		q, end := it.Question, *it.SupportEnded
		name := cmp.Or(q.Detail.Software, ref.lines[q.SoftwareID].Display, q.SoftwareID)
		k := [2]string{name, end.Line}
		e := entries[k]
		if e == nil {
			e = &entry{name: name, end: end, cves: map[string]bool{}, installs: map[versionLine]map[string]bool{}}
			entries[k] = e
		}
		e.end.Ended = max(e.end.Ended, end.Ended)
		if end.CVE != "" && end.CVE < e.end.CVE {
			e.end.CVE = end.CVE
		}
		line := versionLine{q.AssetID, q.SoftwareID}
		if e.installs[line] == nil {
			e.installs[line] = map[string]bool{}
		}
		e.cves[it.CVE], e.installs[line][it.CVE] = true, true
	}
	for _, k := range slices.SortedFunc(maps.Keys(entries), func(a, b [2]string) int { return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1])) }) {
		e := entries[k]
		j := SupportEndedJS{Software: e.name, Line: e.end.Line, CVEs: newestCVEs(e.cves), Devices: []SupportEndedDeviceJS{}, Skipped: true}
		if e.end.Ended != "" {
			j.Ended = &e.end.Ended
		}
		if e.end.CVE != "" {
			j.CVE = &e.end.CVE
		}
		for line, cves := range e.installs {
			d := SupportEndedDeviceJS{Device: deviceRef(ref.device(line.device)), Software: softwareRefJS{ID: line.software, Name: e.name},
				Count: len(cves), Skipped: skipped[line]}
			if v := ref.lines[line.software].Version; v != "" {
				d.Software.Version = &v
			}
			j.Skipped = j.Skipped && d.Skipped
			j.Devices = append(j.Devices, d)
		}
		slices.SortFunc(j.Devices, func(a, b SupportEndedDeviceJS) int {
			return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Device.Name, b.Device.Name), strings.Compare(a.Device.ID, b.Device.ID),
				strings.Compare(a.Software.ID, b.Software.ID))
		})
		out = append(out, j)
	}
	slices.SortStableFunc(out, func(a, b SupportEndedJS) int {
		return cmp.Or(cmpBool(a.Skipped, b.Skipped), cmp.Compare(len(b.CVEs), len(a.CVEs)))
	})
	return out, nil
}

// newestCVEs is the set's CVEs, the newest number first.
func newestCVEs(set map[string]bool) []string {
	return slices.SortedFunc(maps.Keys(set), func(a, b string) int {
		ka, _ := cveset.Key(a)
		kb, _ := cveset.Key(b)
		return cmp.Or(cmp.Compare(kb, ka), strings.Compare(a, b))
	})
}

// endedByDevice is how many programs out of support each device has to act on: one per entry, whatever its installations and CVEs;
// one a person skipped on the device counts nothing.
func endedByDevice(entries []SupportEndedJS) map[string]int {
	out := map[string]int{}
	for _, e := range entries {
		counted := map[string]bool{}
		for _, d := range e.Devices {
			if !d.Skipped && !counted[d.Device.ID] {
				counted[d.Device.ID] = true
				out[d.Device.ID]++
			}
		}
	}
	return out
}
