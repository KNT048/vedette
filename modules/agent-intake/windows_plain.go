package agentintake

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/winrel"
)

// The Windows line of a machine that windowsRow gives none: one of a release before 10 (6.x: Server 2012 and 2012 R2, 8.1, 7,
// Server 2008 R2), with its update revision when the agent gives it, and one of Windows 10, 11 or Server 2016 and later whose agent
// gives no revision (an osquery older than 5.12). Without the line nothing about the machine's Windows would be said at all. A
// version without a revision is one findings asks about once per device, never compares; "6.3.9600.22000" is compared with the fixed
// revisions of Microsoft's CVE records.

// plainWinRE is a Windows version as os_version gives it, without the revision: 6.0 to 6.3, or 10.0 and a five-digit build.
var plainWinRE = regexp.MustCompile(`^(?:6\.[0-3]\.[1-9][0-9]{3}|10\.0\.[1-9][0-9]{4})$`)

// plainWinOS is the release a request says the machine runs when parseWinOS takes none: its os_revision row for a 6.x release with
// a revision, else its os_revision or os_version row without one. false for a request with neither.
func plainWinOS(snaps map[string][]row) (winOS, bool) {
	for _, q := range []string{"os_revision", "os_version"} {
		rows := snaps[q]
		if len(rows) == 0 {
			continue
		}
		r := rows[0]
		v := r["version"]
		if q == "os_version" && r["platform"] != "windows" || !plainWinRE.MatchString(v) || !fits(r["name"]) {
			continue
		}
		if rev, err := strconv.Atoi(r["revision"]); err == nil && strings.HasPrefix(v, "6.") && rev > 0 && rev <= 999999 && strconv.Itoa(rev) == r["revision"] {
			v += "." + r["revision"]
		}
		return winOS{name: r["name"], version: v, target: winTarget(r["arch"])}, true
	}
	return winOS{}, false
}

// plainWindowsRow is the operating system's row of w, a version windowsRow does not take: a release before 10 under NVD's product
// name of it, or a Windows 10 or later release without its update revision (winrel.BuildVersion, which findings reads as "patch
// level unknown").
func plainWindowsRow(w winOS) (observe.Software, bool) {
	server := strings.Contains(strings.ToLower(w.name), "server")
	target := cmp.Or(w.target, "*")
	if build, _, ok := winrel.ParseLegacyVersion(w.version); ok {
		rel, ok := winrel.LegacyByBuild(build, server)
		if !ok {
			return observe.Software{}, false
		}
		return observe.Software{Display: rel.Display, Vendor: "microsoft", Product: rel.Display, Version: w.version,
			CPE:     "cpe:2.3:o:microsoft:" + rel.Product + ":" + w.version + ":*:*:*:*:*:" + target + ":*",
			KevKeys: []string{"microsoft|windows"}, Confidence: softwareConfidence}, true
	}
	build, ok := winrel.ParseBuildVersion(w.version)
	if !ok {
		return observe.Software{}, false
	}
	s := observe.Software{Display: cmp.Or(strings.TrimSpace(strings.TrimPrefix(w.name, "Microsoft ")), "Windows"), Vendor: "microsoft",
		Product: "Windows (build " + strconv.Itoa(build) + ")", Version: w.version, KevKeys: []string{"microsoft|windows"}, Confidence: softwareConfidence}
	if rel, ok := winrel.ByBuild(build, server); ok {
		s.Display, s.Product = rel.Display, rel.Display
		s.CPE = "cpe:2.3:o:microsoft:" + rel.Product + ":" + w.version + ":*:*:*:*:*:" + target + ":*"
	}
	return s, true
}

// usable says w can make a row now. One with no update revision is taken only once the node had its first hour to give one (young
// false): until then the revision is still asked for every minute, and a row without it would be replaced within minutes.
func (w winOS) usable(young bool) bool {
	if w.version == "" {
		return false
	}
	if _, rev, legacy := winrel.ParseLegacyVersion(w.version); legacy {
		return rev > 0 || !young
	}
	return !young || winFullRE.MatchString(w.version)
}

// isWindowsRow says s is the operating system's row of a Windows machine.
func isWindowsRow(s observe.Software) bool { return slices.Contains(s.KevKeys, "microsoft|windows") }

// withPlainWindows adds the operating system's row to a Windows software list that has none (mapPackages gives one only for a
// version with its revision), first so a list cut at limit keeps it: from the request's own report of the release, else from the one
// stored for the node (stored). snaps without a program list are no Windows list, and add nothing. young is a node still within its
// first hour.
func withPlainWindows(items []observe.Software, snaps map[string][]row, stored winOS, young bool) []observe.Software {
	if len(snaps["programs"]) == 0 || slices.ContainsFunc(items, isWindowsRow) {
		return items
	}
	w, ok := plainWinOS(snaps)
	if !ok || stored.version != "" && strings.HasPrefix(stored.version, w.version+".") {
		w = stored // the node's own report with its revision, of the same build, or the only one known
	}
	if !w.usable(young) {
		return items
	}
	if s, ok := plainWindowsRow(w); ok {
		return append([]observe.Software{s}, items...)
	}
	return items
}
