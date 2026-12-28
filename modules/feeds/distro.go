package feeds

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/knt048/vedette/core/apkver"
	"github.com/knt048/vedette/core/cveset"
	"github.com/knt048/vedette/core/debver"
	"github.com/knt048/vedette/core/rpmver"
)

// Distribution backport data. Ubuntu and Debian fix their packages without changing the upstream version, so a
// patched OpenSSH stays inside NVD's affected range. Four built-in feeds say, for the CVEs of the CISA list and, in the source
// packages and releases the devices run (DistroWant), for every CVE they list, which source
// package of which release is fixed in which distribution version, not affected, affected with no fix yet, or still being triaged;
// findings judges a package the distribution built by these rows:
//   - ubuntu-osv: Canonical's osv-all.tar.xz, every Ubuntu release in one file; a "fixed" event is the first fixed version, of a
//     release and of Ubuntu Pro's streams of other builds (FIPS, Realtime, BlueField: under their own package keys, UbuntuStreams).
//   - ubuntu-vex: Canonical's vex-all.tar.xz (OpenVEX); its not_affected, affected and under_investigation statements are kept, of
//     a plain release, of the Ubuntu Pro pockets of a release and of its streams' pockets (vexStatuses). Its "fixed" statements are not: they
//     name the archive's current version, not the first fixed one, so they would keep a patched device suspected (the OSV file
//     has the first fixed version).
//   - debian-tracker: the Debian Security Tracker JSON, every Debian release in one file: resolved with a fixed version,
//     resolved with fixed version "0" (not affected), open (with Debian's reason when it publishes no security update), or
//     undetermined (still being triaged).
//   - alpine-osv: OSV.dev's Alpine ecosystem (all.zip, one OSV record per CVE converted from Alpine's secdb), every Alpine
//     branch OSV lists in one file: a "fixed" event is the first fixed apk release of the source package on that branch, "0" not
//     affected. Pulled only while a device states Alpine (the inventory gate without a first pull).
//   - redhat-osv and alma-osv: OSV.dev's Red Hat and AlmaLinux ecosystems (all.zip, one OSV record per advisory: RHSA/RHBA/RHEA,
//     ALSA/ALBA/ALEA), the mainline RHEL 8 and 9 streams and AlmaLinux 8 and 9: a "fixed" event is the binary package's fixed
//     epoch:version-release in that major release (ParseRedHatOSV). Both answer for the one distribution id DistroRHEL (Red Hat
//     Enterprise Linux and its rebuilds Rocky Linux and AlmaLinux), and are pulled only while a device states one of them.
//   - redhat-vex: Red Hat's per-CVE CSAF VEX documents (redhatvex.go), for the same distribution id and on the same gate: fixed,
//     not affected, and affected with Red Hat's reason, of the binary packages of RHEL 8 and 9's mainline streams. Unlike the files
//     above it is read document by document, for CVEs chosen without the devices (vexWanted), and keeps every package's row.
//
// Each file covers every release, so a pull names none of the releases the customer runs. A row is only ever a status token the
// source states for that release and source package; silence (no statement) is never read as "not affected".
const (
	DistroUbuntu = "ubuntu"
	DistroDebian = "debian"
	DistroAlpine = "alpine"
	// DistroRHEL is Red Hat Enterprise Linux and the rebuilds that ship its packages under the same names and versions (Rocky Linux,
	// AlmaLinux): rows of release "8" or "9" (the major release), keyed by the binary rpm package name, case kept ("NetworkManager").
	DistroRHEL = "rhel"

	DistroFixed       = "fixed"
	DistroNotAffected = "not_affected"
	// DistroOpen is the distribution's word "affected, no fix yet" (Debian's open entries, an Ubuntu release with no fixed event):
	// the matcher judges a package the distribution built by its word alone.
	DistroOpen = "open"
	// DistroTriage is the distribution's word "we are triaging this CVE for this package" (Ubuntu VEX under_investigation, Debian
	// undetermined): it decides nothing, and a package with it stays undecided with that reason. It outranks an Ubuntu OSV record
	// without a fixed event, which mixes "needed", "deferred" and "needs triage" in one shape.
	DistroTriage = "under_investigation"

	ubuntuOSVFeedID     = "ubuntu-osv"
	ubuntuVEXFeedID     = "ubuntu-vex"
	debianTrackerFeedID = "debian-tracker"
	alpineOSVFeedID     = "alpine-osv"
	redhatOSVFeedID     = "redhat-osv"
	almaOSVFeedID       = "alma-osv"

	// distroMaxBytes bounds what a source sends, counted after the transport's gzip decoding: on 2026-11-14 the OSV
	// archive was 63 MB, the VEX archive 79 MB and the Debian JSON 90 MB (15 MB gzip).
	distroMaxBytes = 400_000_000
	// distroMaxUnpacked bounds what an xz archive unpacks to: 12.6 GB (OSV) and 29.9 GB (VEX) on 2026-11-14.
	distroMaxUnpacked = 128 << 30
	// distroMaxEntry bounds one CVE file of an archive (the largest VEX file was 17.4 MB on 2026-11-14).
	distroMaxEntry = 64 << 20
	// distroMaxDict bounds the LZMA2 dictionary an archive asks for (review L2 of #732): the decoder allocates it, and core runs
	// with a 2 GB memory limit. Canonical's archives are one block with a 64 MiB dictionary (xz --list, 2026-11-14).
	distroMaxDict = 64 << 20
	// distroMaxRowsPerCVE fails a hostile CVE entry closed (the Linux kernel CVEs have a few hundred source packages).
	distroMaxRowsPerCVE = 20_000

	// The bounds of OSV.dev's Alpine all.zip, a few times what it held on 2026-11-17. The archive is
	// read whole into memory (a zip's directory is at its end): 9,244,018 bytes, 10,859 files, a central directory of 0.9 MB. With a
	// device's package known every record is unpacked, one at a time: 49,670,430 bytes in 12,240 files on 2026-12-24, the largest
	// 51,140 bytes.
	alpineMaxBytes    = 32 << 20
	alpineMaxFiles    = 50_000
	alpineMaxDir      = 8 << 20 // the central directory, read from the end record before the zip reader parses it
	alpineMaxEntry    = 1 << 20
	alpineMaxUnpacked = 192 << 20
	// alpineMaxRelease is the longest fixed release kept (feeds_distro_fix.fixed_version CHECK).
	alpineMaxRelease = 100
)

// zipLimits bounds one zip archive of OSV.dev (eachZipEntry): the archive is read whole into memory (a zip's directory is at its
// end), so every bound is a few times what the archive held when it was measured.
type zipLimits struct {
	maxBytes    int64  // the archive
	maxFiles    int    // files its end record may list
	maxDir      int    // bytes of central directory, read from the end record before the zip reader parses it
	maxEntry    int64  // one file unpacked
	maxUnpacked int64  // the files read, unpacked together
	record      string // what a file of the archive is, for the error of an archive with none: "an OSV record of a CVE (ALPINE-CVE-….json)"
	key         string // what a file name names (submatch 1): "" for a CVE, "advisory"
	// strict fails the whole archive on a key it would leave unread (two files of it, one past maxEntry) instead of rejecting the key:
	// for an archive whose file names name no CVE, the CVEs such a file speaks of cannot be marked unread.
	strict bool
}

var (
	alpineZipLimits = zipLimits{maxBytes: alpineMaxBytes, maxFiles: alpineMaxFiles, maxDir: alpineMaxDir, maxEntry: alpineMaxEntry, maxUnpacked: alpineMaxUnpacked,
		record: "an OSV record of a CVE (ALPINE-CVE-….json)"}
	// redhatZipLimits: OSV.dev's Red Hat all.zip on 2026-12-03 was 29 MB, 26,236 files (one per advisory), 297 MB unpacked, the largest file
	// 1.25 MB. Every file is read (an advisory's file name names no CVE).
	redhatZipLimits = zipLimits{maxBytes: 64 << 20, maxFiles: 60_000, maxDir: 16 << 20, maxEntry: 4 << 20, maxUnpacked: 640 << 20,
		record: "an OSV record of a Red Hat advisory (RHSA-….json)", key: "advisory"}
	// almaZipLimits: OSV.dev's AlmaLinux all.zip on 2026-12-03 was 7.3 MB, 6,915 files, 40 MB unpacked, the largest file 184 KB.
	almaZipLimits = zipLimits{maxBytes: 32 << 20, maxFiles: 20_000, maxDir: 8 << 20, maxEntry: 1 << 20, maxUnpacked: 128 << 20,
		record: "an OSV record of an AlmaLinux advisory (ALSA-….json)", key: "advisory"}
)

// DistroFix is what one distribution says about one CVE in one source package of one release.
type DistroFix struct {
	Distro  string // DistroUbuntu, DistroDebian, DistroAlpine or DistroRHEL
	Release string // "24.04", "12", "3.23" (an Alpine branch), "9" (a RHEL major release)
	// Package is the source package (DistroRHEL: the binary rpm package); a row of one of Ubuntu Pro's streams of other builds is
	// keyed by the stream's package key ("openssl:fips-updates", UbuntuStreamPackage), never by the release's package name.
	Package string
	CVE     string
	Status  string // DistroFixed, DistroNotAffected, DistroOpen or DistroTriage
	Fixed   string // the first fixed version (DistroFixed), "" otherwise
	// Pro: the word is about the package as Ubuntu Pro (ESM) ships it: a fix only Ubuntu Pro has (DistroFixed), or a package Ubuntu
	// tracks for the release only in an Ubuntu Pro pocket (esm-apps, esm-infra), whose fix would come through Ubuntu Pro (DistroOpen)
	Pro    bool
	Reason string // DistroOpen: why no security update comes (DistroReason*: Debian's reasons, Ubuntu's negligible), "" when one is expected
	// AlmaOwn: the fix comes from AlmaLinux's own advisory ("ALSA-2026:A001", also ALBA and ALEA: an "A" before the number), a build
	// AlmaLinux made before or beside Red Hat's (often with the same release form and no .alma mark): it is about AlmaLinux's packages
	// alone, never a Red Hat Enterprise Linux or Rocky Linux build. AlmaLinux's rebuilds of Red Hat's advisories carry Red Hat's builds
	// and are not marked.
	AlmaOwn bool
}

// Why Debian publishes no security update for an entry it lists as affected (DistroFix.Reason, feeds_distro_fix.reason).
const (
	DistroReasonPostponed   = "postponed"   // fixed in a later point release instead
	DistroReasonIgnored     = "ignored"     // Debian decided not to fix it in this release
	DistroReasonMinor       = "minor"       // a minor issue: no security advisory, a later point release fixes it
	DistroReasonUnimportant = "unimportant" // Debian rates it unimportant for its packages
	DistroReasonEndOfLife   = "end_of_life" // the release no longer gets security support for the package
	// DistroReasonNegligible is Ubuntu's: it rates the CVE negligible, its lowest priority (as Debian's unimportant)
	DistroReasonNegligible = "negligible"
)

// DistroReasons lists every reason.
var DistroReasons = []string{DistroReasonPostponed, DistroReasonIgnored, DistroReasonMinor, DistroReasonUnimportant, DistroReasonEndOfLife,
	DistroReasonNegligible}

// DistroWant says which rows a pull keeps: every row of a CVE of the CISA list; of any other CVE only the rows of a source package
// some device runs, in a release some device runs, since the parse of every package of every catalogue CVE held 434,162 rows (418k
// of them kernel flavours no device runs) and 366 MB of peak RSS for Ubuntu's file on 2026-11-15 (KEV only: 2,131 rows, 159 MB),
// and the not-affected statements of every release of Ubuntu's VEX file for the devices' packages 561,161 rows. Which CVEs the
// catalogue holds does not count: a CVE that enters it later already has its rows.
type DistroWant struct {
	KEV      map[string]bool // CVEs whose every row is kept
	Packages map[string]bool // source packages as the security data names them (findings.DevicePackages); none: KEV's rows alone
	// Releases are the releases the devices run as the security data names them ("26.04", "12"); nil keeps the packages' rows of
	// every release (Alpine: a package may come from another branch's repository, so every branch's row is read).
	Releases map[string]bool
	// EveryRelease keeps the rows of the devices' packages in every release, not only the devices' (ubuntu-osv,
	// debian-tracker): findings reads every release the data lists for a CVE and package to tell a device's release published after
	// the distribution fixed the CVE in each of them (findings' releasedAfterFix). Only the devices' packages are kept (no kernel
	// flavour no device runs).
	EveryRelease bool
	// Since also keeps the rows of the devices' packages in every release at or after it (ubuntu-vex: Since is the oldest
	// release a device runs), so a release newer than the device's that only Ubuntu's VEX file states "not affected" is still seen as
	// listed; the older releases' "not affected" statements are the bulk of that file and are not kept. Their "affected" and "under
	// investigation" words are kept in every release (Unfixed): the VEX file is the only one that names a triage apart from "needed"
	// and an Ubuntu Pro pocket's unfixed package, and findings never decides a later release while one of them stands. "" keeps none.
	Since string
	// Ended says why the pull that reads the file is over (its context), nil while it goes on; no function: it never is. An archive goes on
	// unpacking for up to a minute after its last byte came, and then nothing it reads from fails.
	Ended func() error
}

// Unfixed says whether a row stating the CVE affected with no fix yet, or being triaged, is kept: every row Row keeps, and with Since
// set a row of a device's package in any release, older than Since too (DistroWant.Since).
func (w DistroWant) Unfixed(cve, release, pkg string) bool {
	return w.Row(cve, release, pkg) || w.Since != "" && w.Packages[pkg]
}

// CVE says whether some row of the CVE may be kept: its entry is read. An id that is not a CVE's (Debian's TEMP-…) has no row.
func (w DistroWant) CVE(c string) bool {
	return w.KEV[c] || len(w.Packages) > 0 && cveIDRE.MatchString(c)
}

// Row says whether the row of the CVE for the source package of the release is kept: every row of a CVE of the CISA list, and of
// any other CVE the rows of a package some device runs in a release some device runs (every release with EveryRelease, and those
// at or after Since). Every status is kept (fixed, not affected, open): the matcher reads them all.
func (w DistroWant) Row(cve, release, pkg string) bool {
	return w.KEV[cve] || w.Packages[pkg] &&
		(w.Releases == nil || w.Releases[release] || w.EveryRelease || w.Since != "" && releaseOrder(release, w.Since) >= 0)
}

// releaseOrder orders two releases as the distribution feeds name them ("26.04" after "24.04", "13" after "12"): by their numbers,
// major first. A release that is not such a name orders before every other (it is never "at or after" one).
func releaseOrder(a, b string) int {
	na, okA := releaseNumbers(a)
	nb, okB := releaseNumbers(b)
	switch {
	case !okA && !okB:
		return 0
	case !okA:
		return -1
	case !okB:
		return 1
	}
	if c := cmp.Compare(na[0], nb[0]); c != 0 {
		return c
	}
	return cmp.Compare(na[1], nb[1])
}

// releaseNumbers is a release's major and minor number ("26.04": 26, 4; "13": 13, 0).
func releaseNumbers(r string) ([2]int, bool) {
	if !distroReleaseRE.MatchString(r) {
		return [2]int{}, false
	}
	major, minor, _ := strings.Cut(r, ".")
	x, err1 := strconv.Atoi(major)
	y, err2 := strconv.Atoi(cmp.Or(minor, "0"))
	return [2]int{x, y}, err1 == nil && err2 == nil
}

// DistroResult is one parsed pull.
type DistroResult struct {
	Rows []DistroFix
	Stats
	// Listed is what the file lists for each release whatever the package and status, read from every entry (distroListed); nil for a
	// file that states no rows of a release (alpine-osv, the rpm files).
	Listed *distroListed
}

// distroListed is what one distribution file lists for each release, whatever the package and the status: the CVEs (as cveset keys) each
// release names, read from every entry of the file, not only the CVEs the devices' packages need (DistroWant). unread holds the CVEs of
// entries this reader could not read: they count as listed in every release, so an entry that does not read never makes a CVE look
// unlisted (findings INV-14 reads a CVE no release lists as a fact).
type distroListed struct {
	releases map[string][]uint64
	unread   []uint64
	// drift counts the decoded entries naming a release their scan missed (check): the scan reads less than the decoder, so what the
	// file lists is not stored (buildDistro). dated: the file's entries carry the date they were last changed, newest the latest of them
	// among the decoded entries (dateOf).
	drift  int
	dated  bool
	newest time.Time
	// tooMany: the file names more releases than distroListedMaxReleases; add stops there and sets fails the pull
	tooMany bool
}

// listedLast says the entry scanned last listed cve for release (a scanner appends an entry's ids last, each release once).
func (l *distroListed) listedLast(release, cve string) bool {
	k, ok := cveset.Key(cve)
	ids := l.releases[release]
	return ok && len(ids) > 0 && ids[len(ids)-1] == k
}

// unreadLast says the entry scanned last was listed in every release.
func (l *distroListed) unreadLast(cve string) bool {
	k, ok := cveset.Key(cve)
	return ok && len(l.unread) > 0 && l.unread[len(l.unread)-1] == k
}

// check compares the releases the decoder read of an entry (decoded) with what its scan listed: a release the scan missed lists the
// entry in every release and counts as drift. Every pull decodes the entries the devices need, so the scan is checked on real data. An
// id no listing holds (core/cveset) is never drift: findings never rules it out (INV-14).
func (l *distroListed) check(cve string, decoded map[string]bool) {
	if _, ok := cveset.Key(cve); !ok || l.unreadLast(cve) || l.tooMany {
		return
	}
	for r := range decoded {
		if !l.listedLast(r, cve) {
			l.addUnread(cve)
			l.drift++
			return
		}
	}
}

// dateOf keeps the latest entry date seen (RFC 3339); a date that does not read is left out.
func (l *distroListed) dateOf(s string) {
	if t, err := time.Parse(time.RFC3339, strings.TrimSpace(s)); err == nil && t.After(l.newest) {
		l.newest = t.UTC()
	}
}

func newDistroListed() *distroListed { return &distroListed{releases: map[string][]uint64{}} }

// add lists cve for release; an id that is not a CVE's (Debian's TEMP-…) is left out. A release past distroListedMaxReleases is not
// kept: the file fails the pull (sets), so a hostile file cannot grow the listing without bound.
func (l *distroListed) add(release, cve string) {
	k, ok := cveset.Key(cve)
	if !ok {
		return
	}
	ids, known := l.releases[release]
	if !known && len(l.releases) >= distroListedMaxReleases {
		l.tooMany = true
		return
	}
	l.releases[release] = append(ids, k)
}

// addUnread lists cve in every release: its entry did not read.
func (l *distroListed) addUnread(cve string) {
	if k, ok := cveset.Key(cve); ok {
		l.unread = append(l.unread, k)
	}
}

// The bounds of what a file lists: no distribution has more releases, and no release a tenth as many CVEs. A file past them fails the
// pull (fail closed: a cut list would make CVEs look unlisted).
const (
	distroListedMaxReleases = 64
	distroListedMaxCVEs     = 1_000_000
)

// sets is l by release, the unread CVEs under DistroListedEvery; an error when it is past the bounds.
func (l *distroListed) sets() (map[string]cveset.Set, error) {
	if l.tooMany {
		return nil, fail(ErrTooLarge, "The file lists more than %d releases; Vedette reads at most that many.", distroListedMaxReleases)
	}
	out := make(map[string]cveset.Set, len(l.releases)+1)
	for r, keys := range l.releases {
		out[r] = cveset.Of(keys)
	}
	if len(l.unread) > 0 {
		out[DistroListedEvery] = cveset.Of(l.unread)
	}
	for r, set := range out {
		if set.Len() > distroListedMaxCVEs {
			return nil, fail(ErrTooLarge, "The file lists %d CVEs for %s; Vedette reads at most %d.", set.Len(), r, distroListedMaxCVEs)
		}
	}
	return out, nil
}

// DistroListedEvery is the release of feeds_distro_listed whose CVEs are listed in every release (distroListed.unread).
const DistroListedEvery = "*"

// ubuntuAnyEcosystemRE is an OSV ecosystem of any Ubuntu stream that names a release ("Ubuntu:24.04:LTS", "Ubuntu:Pro:FIPS:22.04:LTS"):
// what the file lists for the release, whichever build.
var ubuntuAnyEcosystemRE = regexp.MustCompile(`^Ubuntu:(?:[^:]+:)*?([0-9]{2}\.[0-9]{2})(?::|$)`)

// listScan scans the bytes of one entry of a file for what it lists (osvScan, vexScan): it is called with the bytes not scanned yet,
// eof when they end the entry, and returns how many leading bytes it is done with; the rest (a value the window cut) comes again with
// what follows. A file's entries are scanned as they stream, never decoded or held whole (decoding every entry costs minutes of a pull,
// and an entry can be tens of MiB).
type listScan func(window []byte, eof bool) int

// tarLister is what eachTarEntry reads every entry of a file for: scan makes the scanner of one entry, unread lists the CVE of an entry
// it cannot read (larger than an entry may be, a value longer than listCarry) in every release.
type tarLister struct {
	scan   func(cve string) listScan
	unread func(cve string)
}

// The window an entry is scanned in, and the most a scanner may leave for the next window (a value cut by it).
const (
	listWindow = 256 << 10
	listCarry  = 4 << 10
)

var ubuntuAnchor = []byte("Ubuntu:")

// osvScan lists, from one entry of Canonical's OSV file, every Ubuntu release an ecosystem string of it names ("Ubuntu:24.04:LTS",
// "Ubuntu:Pro:FIPS:22.04:LTS"): any package, any stream, with or without a fix. Strings are found by their "Ubuntu:" (far rarer in the
// file than a quote) right after a quote; such a value anywhere else in the entry only lists more. An entry cut inside such a string, or
// an Ubuntu ecosystem that names no release, lists the CVE in every release.
func osvScan(l *distroListed, cve string) listScan {
	var seen []string // the releases listed so far for the entry
	return func(w []byte, eof bool) int {
		pos := 0
		for {
			i := bytes.Index(w[pos:], ubuntuAnchor)
			if i < 0 {
				if eof {
					return len(w)
				}
				return max(pos, len(w)-len(ubuntuAnchor)) // a cut anchor and the quote before it come again
			}
			at := pos + i
			if at == 0 || w[at-1] != '"' {
				pos = at + 1
				continue
			}
			j := stringEnd(w[at:])
			if j < 0 {
				if eof {
					l.addUnread(cve)
					return len(w)
				}
				return at - 1 // the string comes again whole, with its quote
			}
			pos = at + j + 1
			text, ok := jsonText(w[at : at+j])
			m := ubuntuAnyEcosystemRE.FindStringSubmatch(text)
			switch {
			case !ok || m == nil:
				l.addUnread(cve)
			case l.tooMany: // the pull fails: no more to keep
			case !slices.Contains(seen, m[1]):
				seen = append(seen, m[1])
				l.add(m[1], cve)
			}
		}
	}
}

// stringEnd is the index in b of the quote that ends the JSON string b starts inside (an escaped quote does not end it), -1 when b
// holds none.
func stringEnd(b []byte) int {
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

// jsonText is the text of b, the inside of a JSON string, its escapes ("\/", "&") read; ok false when an escape does not read.
func jsonText(b []byte) (string, bool) {
	if bytes.IndexByte(b, '\\') < 0 {
		return string(b), true
	}
	var t string
	err := json.Unmarshal(append(append([]byte{'"'}, b...), '"'), &t)
	return t, err == nil
}

// purlRelease is the Ubuntu release a decoded product's distro qualifier names, whatever its pocket ("distro=esm-apps/noble"): what
// vexScan must have read in the file's bytes (distroListed.check). unread: the product is Ubuntu's but names no release this Vedette
// knows (no distro qualifier, an unknown codename, a value that does not read), so its entry is listed everywhere; the scan cannot see
// a product with no distro qualifier, so only a decoded entry tells it. It costs no allocation but a percent-encoded value's: a
// document can name tens of thousands of products.
func purlRelease(id string) (rel string, ok, unread bool) {
	if !strings.HasPrefix(id, "pkg:deb/ubuntu/") {
		return "", false, false
	}
	_, q, _ := strings.Cut(id, "?")
	for q != "" {
		var kv string
		kv, q, _ = strings.Cut(q, "&")
		v, found := strings.CutPrefix(kv, "distro=")
		if !found {
			continue
		}
		v, _, _ = strings.Cut(v, "#")
		if strings.Contains(v, "%") {
			var good bool
			if v, good = unescapedQuery(v); !good {
				return "", false, true
			}
		}
		if rel, ok = ubuntuReleaseOf(v); !ok {
			return "", false, true
		}
		return rel, true, false
	}
	return "", false, true
}

// ubuntuReleaseOf is ubuntuReleaseOfBytes for a decoded value.
func ubuntuReleaseOf(v string) (string, bool) {
	if rel, ok := ubuntuCodenames[v[strings.LastIndexByte(v, '/')+1:]]; ok {
		return rel, true
	}
	if first, _, cut := strings.Cut(v, "/"); cut {
		rel, ok := ubuntuCodenames[first]
		return rel, ok
	}
	return "", false
}

// unescapedQuery is a purl qualifier's value with its percent-encoding read; ok false when it does not read.
func unescapedQuery(q string) (string, bool) {
	u, err := url.QueryUnescape(q)
	return u, err == nil
}

// vexScan lists, from one entry of Canonical's VEX file, every Ubuntu release a product of it names in its distro qualifier
// ("…?arch=source&distro=noble", a pocket's "distro=esm-apps/noble" too): any package, source or binary, and any status. Qualifiers are
// found by their "=" (a purl's qualifiers hold the file's only ones, two per product); a codename this Vedette does not know names no
// release it reads.
func vexScan(l *distroListed, cve string) listScan {
	var seen []string // the releases listed so far: a few, each named by thousands of products
	return func(w []byte, eof bool) int {
		pos := 0
		for {
			i := bytes.IndexByte(w[pos:], '=')
			if i < 0 {
				if eof {
					return len(w)
				}
				return max(pos, len(w)-len("distro")) // a cut "distro" comes again
			}
			at := pos + i
			pos = at + 1
			if at < len("distro") || string(w[at-len("distro"):at]) != "distro" {
				continue
			}
			end := bytes.IndexAny(w[pos:], "&\"#") // the value, its JSON escapes ("esm-apps\/noble") still in
			if end < 0 {
				if !eof {
					return at - len("distro") // the qualifier comes again whole
				}
				end = len(w) - pos
			}
			q := w[pos : pos+end]
			pos += end
			if bytes.IndexByte(q, '\\') >= 0 || bytes.IndexByte(q, '%') >= 0 { // escaped: read it as text first (rare)
				t, ok := jsonText(q)
				if k := strings.IndexAny(t, "&#"); k >= 0 {
					t = t[:k] // an escaped "&" ends the value
				}
				if ok && strings.Contains(t, "%") {
					t, ok = unescapedQuery(t)
				}
				if !ok {
					l.addUnread(cve)
					continue
				}
				q = []byte(t)
			}
			rel, known := ubuntuReleaseOfBytes(q)
			switch {
			case !known: // a codename this Vedette does not know ("noble-esm", a release newer than its table): listed everywhere
				l.addUnread(cve)
			case l.tooMany:
			case !slices.Contains(seen, rel):
				seen = append(seen, rel)
				l.add(rel, cve)
			}
		}
	}
}

// ubuntuReleaseOfBytes is the release a distro qualifier's value names: its codename alone ("noble"), after a pocket
// ("esm-apps/noble") or before one ("trusty/esm", 447,673 products of Canonical's VEX file on 2026-12-14); ok false when it names
// none this Vedette knows. It allocates nothing (the file names hundreds of millions of products).
func ubuntuReleaseOfBytes(v []byte) (string, bool) {
	if rel, ok := ubuntuCodenames[string(v[bytes.LastIndexByte(v, '/')+1:])]; ok {
		return rel, true
	}
	if k := bytes.IndexByte(v, '/'); k >= 0 {
		rel, ok := ubuntuCodenames[string(v[:k])]
		return rel, ok
	}
	return "", false
}

// Ubuntu Pro's streams of other builds than a release's own packages: the FIPS 140 certified modules (fips), FIPS with security
// updates (fips-updates), the next certification's candidates (fips-preview), Real-time Ubuntu's kernels (realtime) and the kernels
// of Ubuntu for NVIDIA BlueField (bluefield). A stream's build of a source package is another build than the release's package of
// the same name: Ubuntu fixed CVE-2018-20685 in 16.04's openssh at 1:7.2p2-4ubuntu2.7 and in its FIPS stream at
// 1:7.2p2-4ubuntu2.fips.2.8.1, and the FIPS revision sorts above the plain fix. So a stream's rows are kept under a package key of
// their own (UbuntuStreamPackage: "openssh:fips"), which no source package name can be: a reader of the release's package by its
// name never sees them, and findings reads them only for a build that carries the stream's mark. The same key in both files: OSV
// names the stream in its ecosystem (ubuntuOSVStreams), the VEX file in its distro qualifier's pocket ("distro=fips-updates/jammy").
// The release a stream's row is about is its release's number ("22.04"), as for every row: what the file lists for a release
// already counts every stream (osvScan, vexScan).
var (
	// UbuntuStreams are the streams whose rows are kept, as the VEX file names their pockets (2026-11-28) and the package key ends.
	UbuntuStreams = []string{"fips", "fips-updates", "fips-preview", "realtime", "bluefield"}
	// ubuntuOSVStreams maps an OSV ecosystem's stream word, lower case, to the stream. BlueField's is read written either way
	// ("Bluefield", "Nvidia-BlueField").
	ubuntuOSVStreams = map[string]string{"fips": "fips", "fips-updates": "fips-updates", "fips-preview": "fips-preview",
		"realtime": "realtime", "bluefield": "bluefield", "nvidia-bluefield": "bluefield"}
	// ubuntuVEXStreams are the VEX file's pockets of the streams.
	ubuntuVEXStreams = map[string]bool{"fips": true, "fips-updates": true, "fips-preview": true, "realtime": true, "bluefield": true}
)

// UbuntuStreamPackage is the package key of source package pkg's rows in Ubuntu Pro stream stream ("openssl:fips-updates"): a ":"
// is in no Debian source package name, so the key never meets a release's own package. ok is false when the key would be longer than
// a row's package may be (feeds_distro_fix: 100 characters): such a row is not kept.
func UbuntuStreamPackage(pkg, stream string) (key string, ok bool) {
	key = pkg + ":" + stream
	return key, len(key) <= 100
}

// ubuntuOSVStream is the release and stream an OSV ecosystem of a stream names, ok false for any other ecosystem.
func ubuntuOSVStream(ecosystem string) (release, stream string, ok bool) {
	m := ubuntuStreamEcosystemRE.FindStringSubmatch(ecosystem)
	if m == nil {
		return "", "", false
	}
	stream, ok = ubuntuOSVStreams[strings.ToLower(m[1])]
	return m[2], stream, ok
}

// Ubuntu names its releases by codename in VEX; OSV names them by number. A codename this table does not know is
// counted as a rejected row, so Settings → Feeds says so. ponytail: a table, a few lines a year; upgrade path: read the
// codenames from Canonical's releases list.
var ubuntuCodenames = map[string]string{
	"trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04", "noble": "24.04",
	"oracular": "24.10", "plucky": "25.04", "questing": "25.10", "resolute": "26.04", "stonking": "26.10",
}

// debianReleases maps the tracker's codenames to release numbers; sid (unstable) has no number and is skipped.
var debianReleases = map[string]string{"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14", "duke": "15"}

var (
	// debPackageRE is a Debian source package name (Policy §5.6.1).
	debPackageRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,99}$`)
	// ubuntuEcosystemRE is an OSV ecosystem of a plain Ubuntu release: "Ubuntu:24.04:LTS", "Ubuntu:26.10",
	// "Ubuntu:Pro:20.04:LTS". The streams of other builds are ubuntuStreamEcosystemRE's.
	ubuntuEcosystemRE = regexp.MustCompile(`^Ubuntu:(Pro:)?([0-9]{2}\.[0-9]{2})(:LTS)?$`)
	// ubuntuStreamEcosystemRE is an OSV ecosystem of one of Ubuntu Pro's streams of a release: "Ubuntu:Pro:FIPS:22.04:LTS",
	// "Ubuntu:Pro:FIPS-updates:20.04:LTS", "Ubuntu:Pro:Realtime:24.04:LTS"; the stream's word is read through ubuntuOSVStreams, and
	// a word it does not list is left out as before (never guessed).
	ubuntuStreamEcosystemRE = regexp.MustCompile(`^Ubuntu:(?:Pro:)?([A-Za-z][A-Za-z-]{0,31}):([0-9]{2}\.[0-9]{2})(?::LTS)?$`)
	osvEntryRE              = regexp.MustCompile(`^osv/cve/[0-9]{4}/UBUNTU-(CVE-[0-9]{4}-[0-9]{4,})\.json$`)
	// alpineEntryRE is a file of OSV.dev's Alpine all.zip: one record per CVE, "ALPINE-CVE-2026-123158.json".
	alpineEntryRE = regexp.MustCompile(`^ALPINE-(CVE-[0-9]{4}-[0-9]{4,})\.json$`)
	// alpineEcosystemRE is the OSV ecosystem of an Alpine branch: "Alpine:v3.23". OSV.dev lists no edge (2026-11-17).
	alpineEcosystemRE = regexp.MustCompile(`^Alpine:v([0-9]{1,2}\.[0-9]{1,3})$`)
	// apkPackageRE is an Alpine (source) package name.
	apkPackageRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]{0,99}$`)
	// rpmPackageRE is an rpm package name as Red Hat and AlmaLinux write it, case kept ("NetworkManager", "libX11"); the inventory's
	// rule for an rpm package (inventory's pkgSourceRE).
	rpmPackageRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,99}$`)
	// redhatEntryRE is a file of OSV.dev's Red Hat all.zip: one record per advisory, "RHSA-2023:6290.json" (also RHBA, RHEA; the
	// oldest have three digits: "RHSA-2003:315.json").
	redhatEntryRE = regexp.MustCompile(`^(RH[SBE]A-[0-9]{4}:[0-9]{3,7})\.json$`)
	// redhatEcosystemRE is the OSV ecosystem of a mainline stream of RHEL 8 or 9: "Red Hat:enterprise_linux:9::appstream" (baseos, crb,
	// realtime, …). Extended support streams (EUS, AUS, E4S, TUS: "Red Hat:rhel_eus:9.4::baseos"), RHEL 10 (named by minor release),
	// older releases and other products are not read.
	redhatEcosystemRE = regexp.MustCompile(`^Red Hat:enterprise_linux:(8|9)::[a-z_]+$`)
	// almaEntryRE is a file of OSV.dev's AlmaLinux all.zip: "ALSA-2024:0001.json" (also ALBA, ALEA), and AlmaLinux's own advisories
	// published before Red Hat's, "ALSA-2026:A001.json".
	almaEntryRE = regexp.MustCompile(`^(AL[SBE]A-[0-9]{4}:A?[0-9]{3,7})\.json$`)
	// almaOwnRE is the id of an advisory of AlmaLinux's own (DistroFix.AlmaOwn): "ALSA-2026:A001".
	almaOwnRE = regexp.MustCompile(`^AL[SBE]A-[0-9]{4}:A[0-9]`)
	// almaEcosystemRE is the OSV ecosystem of an AlmaLinux major release: "AlmaLinux:9".
	almaEcosystemRE = regexp.MustCompile(`^AlmaLinux:(8|9)$`)
	// cveIDRE is a CVE id as feeds_distro_fix stores it.
	cveIDRE    = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,20}$`)
	vexEntryRE = regexp.MustCompile(`^vex/cve/[0-9]{4}/(CVE-[0-9]{4}-[0-9]{4,})\.json$`)
)

// errNotDistroFile is the error of a body that is not the expected archive or JSON.
func errNotDistroFile(what string) error {
	return fail(ErrBadSample, "The answer is not %s.", what)
}

// errUnpackedTooLarge is an archive that unpacks past distroMaxUnpacked: its own sentinel, so the fetcher does not report it as
// a body over the wire cap (review L3 of #732).
var errUnpackedTooLarge = errors.New("feeds: the archive unpacks past the cap")

// bodyErr remembers the first error the body itself gave (a cut connection, a deadline, the wire cap), so a parser that fails
// because of it returns that error, not "the answer is not …" (review L3 of #732).
type bodyErr struct {
	r   io.Reader
	err error
}

func (b *bodyErr) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && b.err == nil {
		b.err = err
	}
	return n, err
}

// or is the body's own error when it gave one, else err.
func (b *bodyErr) or(err error) error {
	if b.err != nil {
		return b.err
	}
	return err
}

// unpackCap fails with errUnpackedTooLarge once more than left bytes were unpacked, and with what ended says once the pull is over.
type unpackCap struct {
	r     io.Reader
	left  int64
	ended func() error
}

func (u *unpackCap) Read(p []byte) (int, error) {
	if u.ended != nil {
		if err := u.ended(); err != nil {
			return 0, err
		}
	}
	if u.left <= 0 {
		return 0, errUnpackedTooLarge
	}
	if int64(len(p)) > u.left {
		p = p[:u.left]
	}
	n, err := u.r.Read(p)
	u.left -= int64(n)
	return n, err
}

// xzFirstDict reads the LZMA2 dictionary size the first block of an xz stream asks for (the xz file format 1.1.0, sections
// 2.1.1 and 3.1, and the LZMA2 property byte). ok is false when the header cannot be read; a stream with no block asks for 0.
// ponytail: the first block only; Canonical's archives are one block, and a later block's header is read by the library.
func xzFirstDict(b []byte) (dict int64, ok bool) {
	if len(b) < 13 || string(b[:6]) != "\xfd7zXZ\x00" {
		return 0, false
	}
	if b[12] == 0 { // the index: no block at all
		return 0, true
	}
	size := (int(b[12]) + 1) * 4
	if len(b) < 12+size {
		return 0, false
	}
	h := b[12 : 12+size]
	flags := h[1]
	i := 2
	varint := func() (int, bool) { // header fields are small: more than four bytes (2^28) is not a header Vedette reads
		v := 0
		for shift := 0; i < len(h) && shift < 28; shift += 7 {
			c := h[i]
			i++
			v |= int(c&0x7f) << shift
			if c&0x80 == 0 {
				return v, true
			}
		}
		return 0, false
	}
	for _, bit := range []byte{0x40, 0x80} { // compressed and uncompressed sizes, when present
		if flags&bit != 0 {
			if _, ok := varint(); !ok {
				return 0, false
			}
		}
	}
	for range int(flags&0x03) + 1 {
		id, ok1 := varint()
		n, ok2 := varint()
		if !ok1 || !ok2 || i+n > len(h) {
			return 0, false
		}
		if id == 0x21 { // LZMA2: one property byte
			p := h[i]
			switch {
			case n != 1 || p > 40:
				return 0, false
			case p == 40:
				return 0xFFFFFFFF, true
			}
			return int64(2|p&1) << (p/2 + 11), true
		}
		i += n
	}
	return 0, false // no LZMA2 filter
}

// eachTarEntry unpacks an xz tar archive and calls fn for the regular files whose name matches re with a CVE want accepts
// (submatch 1), with the CVE and the file (at most distroMaxEntry bytes; a bigger one is rejected with its CVE).
func eachTarEntry(r io.Reader, re *regexp.Regexp, want DistroWant, tl *tally, fn func(cve string, body io.Reader) error, lister *tarLister) error {
	body := &bodyErr{r: r}
	br := bufio.NewReaderSize(body, 1<<20)
	head, _ := br.Peek(12 + 1024) // the stream header and the first block header (at most 1 024 bytes)
	dict, ok := xzFirstDict(head)
	switch {
	case !ok:
		return body.or(errNotDistroFile("an xz archive"))
	case dict > distroMaxDict:
		return fail(ErrBadSample, "The archive asks for a %d MiB dictionary; Vedette unpacks at most %d MiB.", dict>>20, distroMaxDict>>20)
	}
	zr, err := xz.ReaderConfig{SingleStream: true}.NewReader(br)
	if err != nil {
		return body.or(errNotDistroFile("an xz archive"))
	}
	unpacked := &unpackCap{r: zr, left: distroMaxUnpacked, ended: want.Ended}
	failed := func(err error, what string) error {
		if want.Ended != nil && want.Ended() != nil { // the pull is over; the file is whole
			return want.Ended()
		}
		if errors.Is(err, errUnpackedTooLarge) {
			return fail(errUnpackedTooLarge, "The archive unpacks to more than %d GiB; Vedette would skip it.", distroMaxUnpacked>>30)
		}
		return body.or(errNotDistroFile(what))
	}
	tr := tar.NewReader(unpacked)
	var buf bytes.Buffer // a wanted entry, read whole for what it lists and for fn: reused, neither keeps any part of it
	var win []byte       // the window another entry is scanned in for what it lists (lister)
	for row := 1; ; row++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			// tar stops at its end marker, or at any header boundary; reading the xz stream to its end checks its index
			// and footer, so an archive cut short is an error, never a smaller list
			if _, err := io.Copy(io.Discard, unpacked); err != nil {
				return failed(err, "a complete xz archive")
			}
			return body.or(nil)
		}
		if err != nil {
			return failed(err, "a complete tar archive")
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		m := re.FindStringSubmatch(h.Name)
		if m == nil || lister == nil && !want.CVE(m[1]) {
			continue
		}
		if h.Size > distroMaxEntry {
			if want.CVE(m[1]) {
				tl.reject(row, "%s: larger than 64 MiB", m[1])
			}
			if lister != nil {
				lister.unread(m[1])
			}
			continue
		}
		entry := io.Reader(io.LimitReader(tr, distroMaxEntry))
		switch {
		case lister != nil && !want.CVE(m[1]): // only what it lists: scanned as it streams
			if h.Size == 0 { // an empty entry states nothing of its CVE, not that no release has it
				lister.unread(m[1])
				continue
			}
			if win == nil {
				win = make([]byte, listWindow+listCarry)
			}
			if err := scanEntry(entry, win, lister.scan(m[1]), func() { lister.unread(m[1]) }); err != nil {
				return failed(err, "a complete tar archive")
			}
			if body.err != nil {
				return body.err
			}
			continue
		case lister != nil: // read whole for what it lists and for fn
			buf.Reset()
			if _, err := buf.ReadFrom(entry); err != nil {
				return failed(err, "a complete tar archive")
			}
			lister.scan(m[1])(buf.Bytes(), true)
			entry = bytes.NewReader(buf.Bytes())
		}
		if err := fn(m[1], entry); err != nil {
			return err
		}
		if body.err != nil { // the file above was cut by the connection, not bad data: the whole pull fails
			return body.err
		}
	}
}

// scanEntry runs scan over entry in windows of win's size, each window starting with what scan left of the one before; a scanner that
// leaves more than listCarry (a value longer than any it reads) stops the scan and the entry is unread, its rest drained.
func scanEntry(entry io.Reader, win []byte, scan listScan, unread func()) error {
	carry := 0
	for {
		n, err := io.ReadFull(entry, win[carry:])
		eof := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !eof {
			return err
		}
		w := win[:carry+n]
		done := scan(w, eof)
		if eof {
			return nil
		}
		if len(w)-done > listCarry {
			unread()
			_, err := io.Copy(io.Discard, entry)
			return err
		}
		carry = copy(win, w[done:])
	}
}

// eachZipEntry reads a zip archive whole (at most lim.maxBytes; its directory is at its end) and calls fn once for each key that has
// exactly one file whose name matches re and that want accepts (submatch 1: the CVE of an Alpine record, the advisory of a Red Hat or
// AlmaLinux one), with the key and the file (at most lim.maxEntry bytes; a bigger one is rejected with its key). Two files of one key
// reject that key. The end record is read first, so a directory of more than lim.maxFiles files or lim.maxDir bytes is refused
// before the zip reader parses it (L2). An archive where no file name matches re fails (L10: a format change never stores nothing),
// as do a cut or damaged archive, a file whose checksum fails, or files that unpack past lim.maxUnpacked together: the whole pull
// fails, never a smaller list. One file is held unpacked at a time.
func eachZipEntry(r io.Reader, re *regexp.Regexp, lim zipLimits, want func(string) bool, tl *tally, fn func(key string, body io.Reader) error) error {
	body := &bodyErr{r: r}
	data, err := io.ReadAll(io.LimitReader(body, lim.maxBytes+1))
	switch {
	case err != nil:
		return body.or(err)
	case int64(len(data)) > lim.maxBytes:
		return fail(ErrTooLarge, "The archive is larger than %d MiB; Vedette would skip it.", lim.maxBytes>>20)
	}
	files, dir, ok := zipEnd(data)
	switch {
	case !ok:
		return body.or(errNotDistroFile("a zip archive"))
	case files > lim.maxFiles || dir > lim.maxDir:
		return fail(ErrBadSample, "The archive lists %d files in %d bytes; Vedette reads at most %d files in %d MiB.", files, dir, lim.maxFiles, lim.maxDir>>20)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return body.or(errNotDistroFile("a zip archive"))
	}
	named, count := 0, map[string]int{}
	for _, f := range zr.File {
		if m := re.FindStringSubmatch(f.Name); m != nil && !f.FileInfo().IsDir() {
			named++
			count[m[1]]++
		}
	}
	if named == 0 {
		return fail(ErrBadSample, "No file of the archive is %s; OSV.dev may have changed its format.", lim.record)
	}
	var unpacked int64
	for row, f := range zr.File {
		m := re.FindStringSubmatch(f.Name)
		if f.FileInfo().IsDir() || m == nil || !want(m[1]) {
			continue
		}
		switch n := count[m[1]]; {
		case n == 0: // the key's second file, already rejected with the first
			continue
		case n > 1 && lim.strict:
			return fail(ErrBadSample, "The archive holds more than one file of %s; Vedette kept the data it had.", m[1])
		case n > 1:
			tl.reject(row+1, "%s: more than one file of the same "+cmp.Or(lim.key, "CVE"), m[1])
			count[m[1]] = 0
			continue
		}
		if f.UncompressedSize64 > uint64(lim.maxEntry) && lim.strict { //nolint:gosec // maxEntry is a positive constant of zipLimits
			return fail(ErrBadSample, "The archive's file of %s is larger than %s MiB; Vedette kept the data it had.", m[1], strconv.FormatInt(lim.maxEntry>>20, 10))
		}
		if f.UncompressedSize64 > uint64(lim.maxEntry) { //nolint:gosec // maxEntry is a positive constant of zipLimits
			tl.reject(row+1, "%s: larger than "+strconv.FormatInt(lim.maxEntry>>20, 10)+" MiB", m[1])
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return errNotDistroFile("a complete zip archive")
		}
		b, err := io.ReadAll(io.LimitReader(rc, lim.maxEntry+1))
		_ = rc.Close()
		if err != nil || int64(len(b)) > lim.maxEntry { // the zip reader checks the size and checksum at the end of the file
			return errNotDistroFile("a complete zip archive")
		}
		if unpacked += int64(len(b)); unpacked > lim.maxUnpacked {
			return fail(errUnpackedTooLarge, "The archive's records unpack to more than %d MiB; Vedette would skip it.", lim.maxUnpacked>>20)
		}
		if err := fn(m[1], bytes.NewReader(b)); err != nil {
			return err
		}
	}
	return nil
}

// zipEnd reads a zip archive's end of central directory record (APPNOTE 4.3.16): the number of files and the size of the central
// directory. ok is false when there is none, or the archive is zip64 (OSV.dev's is not; a zip64 count would need the zip64 record).
func zipEnd(data []byte) (files, dir int, ok bool) {
	const endLen, maxComment = 22, 0xFFFF
	for i := len(data) - endLen; i >= 0 && i >= len(data)-endLen-maxComment; i-- {
		if data[i] != 'P' || string(data[i:i+4]) != "PK\x05\x06" {
			continue
		}
		e := data[i:]
		files = int(e[10]) | int(e[11])<<8
		dir = int(e[12]) | int(e[13])<<8 | int(e[14])<<16 | int(e[15])<<24
		if files == 0xFFFF || dir == 0xFFFFFFFF {
			return 0, 0, false
		}
		return files, dir, true
	}
	return 0, 0, false
}

type osvRecord struct {
	ID        string `json:"id"`
	Modified  string `json:"modified"`  // when Canonical last changed the record (RFC 3339): the content time of a file is no later (buildDistro)
	Withdrawn string `json:"withdrawn"` // a withdrawn record decides nothing
	// Severity: Ubuntu's own priority of the CVE is the entry of type "Ubuntu" ("negligible", "low", "medium", "high", "critical")
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// noFixReason is the reason an Ubuntu record gives its packages with no fixed release: DistroReasonNegligible when Ubuntu rates the
// CVE negligible (its lowest priority, for which it plans no security update), "" otherwise.
func (rec osvRecord) noFixReason() string {
	for _, s := range rec.Severity {
		if s.Type == "Ubuntu" && strings.EqualFold(strings.TrimSpace(s.Score), "negligible") {
			return DistroReasonNegligible
		}
	}
	return ""
}

// ParseUbuntuOSV reads Canonical's osv-all.tar.xz and keeps, for the CVEs in want (DistroWant.Row), the first fixed version
// of each source package of each Ubuntu release. A fix of a release only Ubuntu Pro has is kept with Pro set unless the
// release also has a public fix; of several fixed versions the highest is kept. A fix of one of Ubuntu Pro's streams of other
// builds (FIPS, FIPS-updates, FIPS-preview, Realtime, BlueField) is kept under the stream's package key (UbuntuStreamPackage), for
// the devices' packages of its name. A CVE file with a bad package name,
// version or too many rows is rejected whole (fail closed: findings never decide on half an entry).
func ParseUbuntuOSV(r io.Reader, want DistroWant) (DistroResult, error) {
	tl := newTally()
	var out []DistroFix
	listed := newDistroListed()
	listed.dated = true
	row := 0
	err := eachTarEntry(r, osvEntryRE, want, tl, func(cve string, body io.Reader) error {
		row++
		var rec osvRecord
		if err := json.NewDecoder(body).Decode(&rec); err != nil {
			tl.reject(row, "%s: not an OSV record", cve)
			listed.addUnread(cve) // an entry not read lists its CVE everywhere
			return nil
		}
		listed.dateOf(rec.Modified)
		decoded := map[string]bool{} // the releases the record names, before the devices' packages narrow them: what its scan must have listed
		type key struct{ release, pkg string }
		got := map[key]DistroFix{}
		var open []key // a public release's package with no fixed event: Ubuntu has no fix yet
		for _, a := range rec.Affected {
			var rel, stream string
			pro := false
			if m := ubuntuEcosystemRE.FindStringSubmatch(a.Package.Ecosystem); m != nil {
				rel, pro = m[2], m[1] != ""
			} else if r, s, ok := ubuntuOSVStream(a.Package.Ecosystem); ok {
				rel, stream = r, s // a stream's build: its rows go under the stream's package key
			} else {
				continue
			}
			decoded[rel] = true
			fixed := false
			for _, rg := range a.Ranges {
				for _, e := range rg.Events {
					fixed = fixed || e.Fixed != ""
				}
			}
			// Known limit: an unfixed package is kept as open only from a public release's or a stream's entry. Whether Canonical's
			// OSV lists an unfixed package of a release in ESM (only "Ubuntu:Pro:<release>" entries) is not confirmed, so such a release
			// gives no open row (the VEX file's "affected" of a pocket does). A stream's unfixed entry is kept under the stream's key: it
			// never reaches the plain package and only makes a build of the stream family that another stream calls fixed a question.
			if !fixed && !pro && debPackageRE.MatchString(a.Package.Name) && want.Row(cve, rel, a.Package.Name) {
				pkg := a.Package.Name
				if stream != "" {
					sk, ok := UbuntuStreamPackage(pkg, stream)
					if !ok {
						continue
					}
					pkg = sk
				}
				open = append(open, key{rel, pkg})
			}
			for _, rg := range a.Ranges {
				for _, e := range rg.Events {
					if e.Fixed == "" {
						continue
					}
					if !debPackageRE.MatchString(a.Package.Name) {
						tl.reject(row, "%s: package %s is not a Debian package name", cve, quoteVal(a.Package.Name))
						listed.addUnread(cve)
						return nil
					}
					if !debver.Valid(e.Fixed) {
						tl.reject(row, "%s: version %s is not a Debian version", cve, quoteVal(e.Fixed))
						listed.addUnread(cve)
						return nil
					}
					if !want.Row(cve, rel, a.Package.Name) { // a stream's rows are kept for the devices' packages of its name
						continue
					}
					pkg := a.Package.Name
					if stream != "" {
						sk, ok := UbuntuStreamPackage(pkg, stream)
						if !ok {
							continue
						}
						pkg = sk
					}
					k := key{rel, pkg}
					f := DistroFix{Distro: DistroUbuntu, Release: rel, Package: pkg, CVE: cve, Status: DistroFixed, Fixed: e.Fixed, Pro: pro}
					if old, ok := got[k]; ok && !preferFix(f, old) {
						continue
					}
					got[k] = f
				}
			}
		}
		listed.check(cve, decoded)
		reason := rec.noFixReason()
		for _, k := range open { // a fix for the same release and package elsewhere in the record wins
			if _, ok := got[k]; !ok {
				got[k] = DistroFix{Distro: DistroUbuntu, Release: k.release, Package: k.pkg, CVE: cve, Status: DistroOpen, Reason: reason}
			}
		}
		if len(got) > distroMaxRowsPerCVE {
			tl.reject(row, "%s: more than 20,000 packages", cve)
			listed.addUnread(cve)
			return nil
		}
		for _, f := range got {
			out = append(out, f)
		}
		tl.Accepted++
		return nil
	}, &tarLister{scan: func(cve string) listScan { return osvScan(listed, cve) }, unread: listed.addUnread})
	if err != nil {
		return DistroResult{}, err
	}
	return DistroResult{Rows: out, Stats: tl.stats(), Listed: listed}, nil
}

// ParseAlpineOSV reads OSV.dev's Alpine all.zip and keeps, for the CVEs of want (DistroWant.Row: every row of a CVE of the CISA list,
// and of a tier CVE the rows of the packages the Alpine devices run), the first fixed release of each source package of each Alpine
// branch ("Alpine:v3.23" → release "3.23"): a "fixed" event, the highest of several; "0" is Alpine's "not affected" (secdb's
// convention). secdb lists fixed releases only: a CVE it does not list for a package has no fix from Alpine yet. The record must be about its file's CVE; a record with a bad package name, no affected package
// of an Alpine branch or too many rows is rejected whole, and a withdrawn record keeps nothing. A release apkver cannot read ("1.9.5p2-r0", in old branches of two KEV CVEs on 2026-11-17) drops that branch's
// row only, counted with its value (also one longer than 100 characters or with spaces): a branch without a row never proves "not
// affected" in findings, so the other branches stay usable.
func ParseAlpineOSV(r io.Reader, want DistroWant) (DistroResult, error) {
	tl := newTally()
	var out []DistroFix
	row := 0
	err := eachZipEntry(r, alpineEntryRE, alpineZipLimits, want.CVE, tl, func(cve string, body io.Reader) error {
		row++
		var rec osvRecord
		if err := json.NewDecoder(body).Decode(&rec); err != nil || rec.ID != "ALPINE-"+cve {
			tl.reject(row, "%s: not an OSV record of this CVE", cve)
			return nil
		}
		if rec.Withdrawn != "" { // OSV.dev withdrew it: no claim about any branch
			tl.Accepted++
			return nil
		}
		type key struct{ release, pkg string }
		got := map[key]DistroFix{}
		branches := 0
		for _, a := range rec.Affected {
			m := alpineEcosystemRE.FindStringSubmatch(a.Package.Ecosystem)
			if m == nil {
				continue
			}
			branches++
			if !apkPackageRE.MatchString(a.Package.Name) {
				tl.reject(row, "%s: package %s is not an Alpine package name", cve, quoteVal(a.Package.Name))
				return nil
			}
			for _, rg := range a.Ranges {
				for _, e := range rg.Events {
					f := DistroFix{Distro: DistroAlpine, Release: m[1], Package: a.Package.Name, CVE: cve, Status: DistroFixed, Fixed: e.Fixed}
					switch {
					case e.Fixed == "":
						continue
					case e.Fixed == "0":
						f.Status, f.Fixed = DistroNotAffected, ""
					case len(e.Fixed) > alpineMaxRelease || strings.TrimSpace(e.Fixed) != e.Fixed || !apkver.Valid(e.Fixed):
						tl.reject(row, "%s: release %s is not an Alpine package release", cve, quoteVal(e.Fixed))
						continue
					}
					if !want.Row(cve, m[1], a.Package.Name) {
						continue
					}
					k := key{m[1], a.Package.Name}
					if old, ok := got[k]; ok && !preferAlpine(f, old) {
						continue
					}
					got[k] = f
				}
			}
		}
		switch {
		case branches == 0 && len(rec.Affected) > 0: // a renamed ecosystem fails loudly (all rejected), never stores nothing
			tl.reject(row, "%s: no affected package of an Alpine branch (ecosystem %s)", cve, quoteVal(rec.Affected[0].Package.Ecosystem))
			return nil
		case len(got) > distroMaxRowsPerCVE:
			tl.reject(row, "%s: more than 20,000 packages", cve)
			return nil
		}
		for _, f := range got {
			out = append(out, f)
		}
		tl.Accepted++
		return nil
	})
	if err != nil {
		return DistroResult{}, err
	}
	return DistroResult{Rows: out, Stats: tl.stats()}, nil
}

// preferAlpine says whether f replaces old for the same branch and package: a fixed release over "not affected" (as findings reads
// Ubuntu's two files), then the higher release in apk order. secdb lists some CVEs under two releases of one branch (13 KEV
// rows on 2026-11-17, docker 29.4.2-r0 and 29.4.3-r0 for CVE-2026-31431): the higher one is the release that has the whole fix.
func preferAlpine(f, old DistroFix) bool {
	if f.Status != old.Status {
		return f.Status == DistroFixed
	}
	a, _ := apkver.Parse(f.Fixed)
	b, _ := apkver.Parse(old.Fixed)
	return apkver.Compare(a, b) > 0
}

// rpmOSV is one of OSV.dev's archives of an rpm distribution that answers for DistroRHEL: Red Hat's own advisories, or AlmaLinux's.
type rpmOSV struct {
	name      string         // "Red Hat", "AlmaLinux": in the error of an archive that names no package of a kept release
	entry     *regexp.Regexp // a file of the archive; submatch 1 is the advisory, the record's id
	ecosystem *regexp.Regexp // a kept ecosystem; submatch 1 is the major release
	own       *regexp.Regexp // an advisory of the distribution's own builds (DistroFix.AlmaOwn); nil for Red Hat
	limits    zipLimits
}

var (
	redhatOSV = rpmOSV{name: "Red Hat Enterprise Linux", entry: redhatEntryRE, ecosystem: redhatEcosystemRE, limits: redhatZipLimits}
	almaOSV   = rpmOSV{name: "AlmaLinux", entry: almaEntryRE, ecosystem: almaEcosystemRE, own: almaOwnRE, limits: almaZipLimits}
)

// rpmOSVRecord is what the rpm readers decode of an OSV record of an advisory: its CVEs are in upstream and related.
type rpmOSVRecord struct {
	ID        string   `json:"id"`
	Withdrawn string   `json:"withdrawn"`
	Upstream  []string `json:"upstream"`
	Related   []string `json:"related"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// cves is the record's CVEs, upstream and related together, each once, in their first order; an id that is not a CVE ("GO-2024-2687")
// is left out.
func (rec rpmOSVRecord) cves() []string {
	var out []string
	seen := map[string]bool{}
	for _, c := range slices.Concat(rec.Upstream, rec.Related) {
		if cveIDRE.MatchString(c) && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// ParseRedHatOSV reads OSV.dev's Red Hat all.zip (parseRPMOSV): the fixed versions of RHEL 8 and 9's mainline streams.
func ParseRedHatOSV(r io.Reader, want DistroWant) (DistroResult, error) {
	return parseRPMOSV(r, want, redhatOSV)
}

// ParseAlmaOSV reads OSV.dev's AlmaLinux all.zip (parseRPMOSV): the fixed versions of AlmaLinux 8 and 9.
func ParseAlmaOSV(r io.Reader, want DistroWant) (DistroResult, error) {
	return parseRPMOSV(r, want, almaOSV)
}

// parseRPMOSV reads one of OSV.dev's archives of advisories of an rpm distribution (one record per advisory, its CVEs in upstream and
// related) and keeps, for the CVEs of want (DistroWant.Row: every row of a CVE of the CISA list, and of a tier CVE the rows of the
// binary packages the devices run in the releases they run), the fixed epoch:version-release of each binary package of each major
// release (Status DistroFixed, Package the binary rpm name as written, case kept). Only the ecosystems of src.ecosystem are read
// (RHEL 8 and 9's mainline streams, AlmaLinux 8 and 9): any other is skipped, and a record that lists none is not an error (most of
// Red Hat's records are about other products or extended support streams). Debug packages (-debuginfo, -debugsource) are skipped:
// no server runs them. A package name or fixed version rpm would not write (rpmver, with a release; at most 100 characters) drops
// its row only, counted. A withdrawn record keeps nothing.
//
// Several advisories can fix one CVE in one package of one release (module streams nodejs 16, 18 and 20; a rebase inside the release,
// openssh 8.7p1 and 9.9p1 in RHEL 9; a later rebuild): each fix is a row, and findings reads the installed build's own line
// (chooseRPM). An advisory's kept rows are bounded as one CVE's are (distroMaxRowsPerCVE). A row of AlmaLinux's own advisory is marked
// (DistroFix.AlmaOwn) unless one of AlmaLinux's rebuilds of Red Hat's advisories states the same fix: then the build is Red Hat's.
// An archive with no fixed version of a kept release's package for any CVE at all fails the pull (a format change never stores
// nothing).
func parseRPMOSV(r io.Reader, want DistroWant, src rpmOSV) (DistroResult, error) {
	tl := newTally()
	type key struct{ release, pkg, cve, fixed string }
	got := map[key]DistroFix{}
	stated, row := 0, 0
	err := eachZipEntry(r, src.entry, src.limits, func(string) bool { return true }, tl, func(adv string, body io.Reader) error {
		row++
		var rec rpmOSVRecord
		if err := json.NewDecoder(body).Decode(&rec); err != nil || rec.ID != adv {
			tl.reject(row, "%s: not an OSV record of this advisory", adv)
			return nil
		}
		if rec.Withdrawn != "" { // OSV.dev withdrew it: no claim about any package
			tl.Accepted++
			return nil
		}
		cves := rec.cves()
		own := src.own != nil && src.own.MatchString(rec.ID)
		type fix struct{ release, pkg, fixed string }
		fixes := map[fix]bool{}
		for _, a := range rec.Affected {
			m := src.ecosystem.FindStringSubmatch(a.Package.Ecosystem)
			name := a.Package.Name
			if m == nil || strings.HasSuffix(name, "-debuginfo") || strings.HasSuffix(name, "-debugsource") {
				continue
			}
			for _, rg := range a.Ranges {
				for _, e := range rg.Events {
					switch {
					case e.Fixed == "":
						continue
					case !rpmPackageRE.MatchString(name):
						tl.reject(row, "%s: package %s is not an rpm package name", adv, name)
						continue
					case !rpmFixed(e.Fixed):
						tl.reject(row, "%s: version %s is not an rpm epoch:version-release", adv, e.Fixed)
						continue
					}
					if len(cves) > 0 {
						stated++
					}
					fixes[fix{m[1], name, e.Fixed}] = true
				}
			}
		}
		// the rows this advisory keeps, counted before any is taken: one record names many CVEs and many packages, and its rows are
		// bounded as one CVE's are (distroMaxRowsPerCVE), whatever the product of the two
		var keep []DistroFix
		for _, c := range cves {
			for f := range fixes {
				if !want.Row(c, f.release, f.pkg) {
					continue
				}
				if len(keep) == distroMaxRowsPerCVE {
					tl.reject(row, "%s: more than 20,000 rows", adv)
					return nil
				}
				keep = append(keep, DistroFix{Distro: DistroRHEL, Release: f.release, Package: f.pkg, CVE: c, Status: DistroFixed, Fixed: f.fixed,
					AlmaOwn: own})
			}
		}
		for _, r := range keep { // every fix is kept: one CVE is fixed on several build lines of a package (findings reads the line)
			k := key{r.Release, r.Package, r.CVE, r.Fixed}
			if old, ok := got[k]; ok && !old.AlmaOwn {
				continue // a rebuild of Red Hat's advisory states this build: it is Red Hat's, whatever AlmaLinux's own advisory says
			}
			got[k] = r
		}
		tl.Accepted++
		return nil
	})
	if err != nil {
		return DistroResult{}, err
	}
	if stated == 0 {
		return DistroResult{}, fail(ErrBadSample, "No record of the archive gives a fixed version of a %s 8 or 9 package for a CVE; OSV.dev may have changed its format.", src.name)
	}
	out := make([]DistroFix, 0, len(got))
	for _, f := range got {
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b DistroFix) int {
		return cmp.Or(cmp.Compare(a.CVE, b.CVE), cmp.Compare(a.Release, b.Release), cmp.Compare(a.Package, b.Package), cmp.Compare(a.Fixed, b.Fixed))
	})
	return DistroResult{Rows: out, Stats: tl.stats()}, nil
}

// rpmFixed says whether v is a fixed version a row keeps: an rpm epoch:version-release (the epoch may be left out: AlmaLinux writes
// none for epoch 0) with a release, at most 100 characters (feeds_distro_fix.fixed_version), as written.
func rpmFixed(v string) bool {
	e, ok := rpmver.Parse(v)
	return ok && e.Release != "" && len(v) <= alpineMaxRelease && strings.TrimSpace(v) == v
}

// preferFix says whether f replaces old for the same release and package: a public fix over a Pro-only one, then the
// higher version (both are valid: checked before).
func preferFix(f, old DistroFix) bool {
	if f.Pro != old.Pro {
		return !f.Pro
	}
	c, _ := debver.Compare(f.Fixed, old.Fixed)
	return c > 0
}

type vexDoc struct {
	// Timestamp and LastUpdated: when the document was made and last changed (RFC 3339): the content time of a file is no later
	Timestamp   string `json:"timestamp"`
	LastUpdated string `json:"last_updated"`
	Statements  []struct {
		Vulnerability struct {
			Name string `json:"name"`
		} `json:"vulnerability"`
		Status   string `json:"status"`
		Products []struct {
			ID string `json:"@id"`
		} `json:"products"`
	} `json:"statements"`
}

// vexStatuses maps each OpenVEX status Canonical's file uses to the row it keeps: the one table of the reader. "fixed" keeps no row
// (it names the archive's current version, not the first fixed one: the OSV file's first fixed version decides) but a key with it
// keeps no "not affected" either (vexRank). A status outside the table rejects the CVE file: it is never guessed.
var vexStatuses = map[string]string{
	"not_affected":        DistroNotAffected,
	"affected":            DistroOpen,
	"under_investigation": DistroTriage,
	"fixed":               DistroFixed,
}

// vexRank orders the statuses a CVE file states for one source package of one release (a plain release and its Ubuntu Pro pockets):
// the highest decides. Any "affected" opens; a triage keeps it undecided; a "fixed" leaves it to the OSV file; "not affected" is kept
// only when nothing else is stated, so it never closes a package another statement of the same file calls affected or fixed.
var vexRank = map[string]int{DistroNotAffected: 1, DistroFixed: 2, DistroTriage: 3, DistroOpen: 4}

// vexProPockets are the pockets of a release whose statements are about the release's own source package as Ubuntu Pro ships it:
// Expanded Security Maintenance of the universe packages (esm-apps) and of main after standard support (esm-infra), and their Legacy
// add-on after ESM. Canonical's VEX names a universe package of an LTS release only under esm-apps. The file's pockets of Ubuntu
// Pro's streams (fips, fips-updates, fips-preview, realtime, bluefield: 2026-11-28, ubuntuVEXStreams) are other builds: their
// statements are kept under the stream's package key (UbuntuStreamPackage), never as the release's. Any other pocket is not read. On
// 24.04 and 26.04 no plain release and esm pocket state different statuses for one package (2026-11-28); vexRank settles it if one
// ever does.
var vexProPockets = map[string]bool{"esm-apps": true, "esm-infra": true, "esm-apps-legacy": true, "esm-infra-legacy": true}

// ParseUbuntuVEX reads Canonical's vex-all.tar.xz and keeps, for the CVEs in want (DistroWant.Row), each source product's stated status
// ("pkg:deb/ubuntu/<source>@<version>?arch=source&distro=<codename>", or distro=<pocket>/<codename> for an Ubuntu Pro pocket) through
// vexStatuses: not affected, affected with no fix (open) and under investigation (triage). One row per release and source package
// (vexRank); Pro is set when only an Ubuntu Pro pocket states the kept status. A pocket of one of Ubuntu Pro's streams
// (ubuntuVEXStreams: "distro=fips-updates/jammy") keeps one row per release and package of its own, under the stream's package key
// (UbuntuStreamPackage), for the devices' packages of its name. Binary products and other pockets are left out. A
// codename this Vedette does not know is rejected with its name; a malformed product or an unknown status rejects the CVE file whole.
func ParseUbuntuVEX(r io.Reader, want DistroWant) (DistroResult, error) {
	tl := newTally()
	var out []DistroFix
	listed := newDistroListed()
	listed.dated = true
	row := 0
	err := eachTarEntry(r, vexEntryRE, want, tl, func(cve string, body io.Reader) error {
		row++
		var doc vexDoc
		if err := json.NewDecoder(body).Decode(&doc); err != nil {
			tl.reject(row, "%s: not an OpenVEX document", cve)
			listed.addUnread(cve) // an entry not read lists its CVE everywhere
			return nil
		}
		listed.dateOf(doc.Timestamp)
		listed.dateOf(doc.LastUpdated)
		decoded := map[string]bool{} // the releases its products name, before the devices' packages narrow them: what its scan must have listed
		unread := false              // an Ubuntu product naming no release this Vedette knows
		for _, st := range doc.Statements {
			for _, p := range st.Products {
				rel, ok, bad := purlRelease(p.ID)
				unread = unread || bad
				if ok {
					decoded[rel] = true
				}
			}
		}
		listed.check(cve, decoded)
		if unread && !listed.unreadLast(cve) {
			listed.addUnread(cve)
		}
		type key struct{ release, pkg string }
		type word struct {
			status string
			public bool // a plain release's product states it
		}
		got := map[key]word{}
		var unknown string
		for _, st := range doc.Statements {
			if n := st.Vulnerability.Name; n != "" && n != cve { // a statement about another CVE is never the file's
				tl.reject(row, "%s: a statement is about %s", cve, quoteVal(n))
				continue
			}
			status, known := vexStatuses[st.Status]
			if !known {
				tl.reject(row, "%s: status %s is not an OpenVEX status this Vedette reads", cve, quoteVal(st.Status))
				listed.addUnread(cve)
				return nil
			}
			for _, p := range st.Products {
				// most products of a CVE file are binaries and packages no device runs: a tier CVE's product of a package not kept is
				// skipped before its query is read (the parse of every statement's products costs most of the pull otherwise)
				if n, named := purlName(p.ID); named && !want.KEV[cve] && !want.Packages[n] {
					continue
				}
				name, codename, pocket, ok, bad := sourcePurl(p.ID)
				if bad {
					tl.reject(row, "%s: product %s is not a Debian package", cve, quoteVal(p.ID))
					listed.addUnread(cve)
					return nil
				}
				if !ok {
					continue
				}
				rel, known := ubuntuCodenames[codename]
				if !known {
					unknown = codename
					continue
				}
				// an older release's "not affected" and "fixed" are left out (Since); its affected and triage words are kept (Unfixed)
				if !want.Row(cve, rel, name) && (status == DistroNotAffected || status == DistroFixed || !want.Unfixed(cve, rel, name)) {
					continue
				}
				pro := vexProPockets[pocket]
				if ubuntuVEXStreams[pocket] { // a stream's build: its own row, under the stream's package key, ranked apart (vexRank)
					sk, fits := UbuntuStreamPackage(name, pocket)
					if !fits {
						continue
					}
					name = sk
				}
				k := key{rel, name}
				old, seen := got[k]
				switch {
				case !seen || vexRank[status] > vexRank[old.status]:
					got[k] = word{status, !pro}
				case status == old.status && !pro:
					got[k] = word{status, true}
				}
			}
		}
		if unknown != "" {
			tl.reject(row, "Ubuntu release %s is not known to this Vedette", quoteVal(unknown))
			if !listed.unreadLast(cve) {
				listed.addUnread(cve) // a release it may affect is one this Vedette cannot name
			}
		}
		if len(got) > distroMaxRowsPerCVE {
			tl.reject(row, "%s: more than 20,000 packages", cve)
			listed.addUnread(cve)
			return nil
		}
		for k, w := range got {
			if w.status == DistroFixed {
				continue
			}
			out = append(out, DistroFix{Distro: DistroUbuntu, Release: k.release, Package: k.pkg, CVE: cve, Status: w.status, Pro: !w.public})
		}
		tl.Accepted++
		return nil
	}, &tarLister{scan: func(cve string) listScan { return vexScan(listed, cve) }, unread: listed.addUnread})
	if err != nil {
		return DistroResult{}, err
	}
	return DistroResult{Rows: out, Stats: tl.stats(), Listed: listed}, nil
}

// purlName is the package name of an Ubuntu product ("pkg:deb/ubuntu/<name>@…"), unescaped; named is false for any other product.
func purlName(id string) (string, bool) {
	rest, found := strings.CutPrefix(id, "pkg:deb/ubuntu/")
	if !found {
		return "", false
	}
	name, _, _ := strings.Cut(rest, "@")
	name, _, _ = strings.Cut(name, "?")
	if strings.Contains(name, "%") {
		n, err := url.PathUnescape(name)
		return n, err == nil
	}
	return name, true
}

// sourcePurl reads an Ubuntu source product. pocket is the pocket its distro qualifier names before the codename ("esm-apps" of
// "esm-apps/noble", "fips-updates" of "fips-updates/jammy"), "" for the release itself. ok is false for a product that is not about a
// source package of a release, of one of its Ubuntu Pro pockets (vexProPockets) or of one of Ubuntu Pro's streams (ubuntuVEXStreams):
// a binary, another pocket; bad is true for one that is not a Debian package at all.
func sourcePurl(id string) (name, codename, pocket string, ok, bad bool) {
	rest, found := strings.CutPrefix(id, "pkg:deb/ubuntu/")
	if !found {
		return "", "", "", false, true
	}
	path, query, _ := strings.Cut(rest, "?")
	name, _, _ = strings.Cut(path, "@")
	name, err := url.PathUnescape(name) // a purl percent-encodes its name (review L4 of #732)
	if err != nil || !debPackageRE.MatchString(name) {
		return "", "", "", false, true
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return "", "", "", false, true
	}
	codename = q.Get("distro")
	if p, base, cut := strings.Cut(codename, "/"); cut {
		if !vexProPockets[p] && !ubuntuVEXStreams[p] {
			return "", "", "", false, false
		}
		codename, pocket = base, p
	}
	if q.Get("arch") != "source" || codename == "" || strings.Contains(codename, "/") {
		return "", "", "", false, false
	}
	return name, codename, pocket, true, false
}

type debianRelease struct {
	Status       string `json:"status"`
	FixedVersion string `json:"fixed_version"`
	Urgency      string `json:"urgency"`
	// NoDSA and NoDSAReason are set when Debian will not publish a security update for the entry ("minor issue", "ignored",
	// "postponed", "end-of-life"); the tracker writes them as strings, a boolean is read too
	NoDSA       json.RawMessage `json:"nodsa"`
	NoDSAReason json.RawMessage `json:"nodsa_reason"`
}

type debianEntry struct {
	Releases map[string]debianRelease `json:"releases"`
}

// noUpdateReason is why Debian has decided not to publish a security update for the entry (DistroReason*): urgency unimportant or
// end-of-life, or a nodsa / nodsa_reason mark; "" when an update is expected.
func (r debianRelease) noUpdateReason() string {
	text := func(m json.RawMessage) string {
		t := strings.TrimSpace(string(m))
		if t == "" || t == "null" || t == "false" || t == `""` {
			return ""
		}
		var s string
		if json.Unmarshal(m, &s) == nil {
			return strings.ToLower(strings.TrimSpace(s))
		}
		return "set"
	}
	switch reason := text(r.NoDSAReason); {
	case r.Urgency == "end-of-life" || reason == "end-of-life":
		return DistroReasonEndOfLife
	case reason == "postponed":
		return DistroReasonPostponed
	case reason == "ignored":
		return DistroReasonIgnored
	case r.Urgency == "unimportant":
		return DistroReasonUnimportant
	case reason != "" || text(r.NoDSA) != "":
		return DistroReasonMinor
	}
	return ""
}

// ParseDebianTracker reads the Debian Security Tracker JSON ({source: {CVE: {releases: {codename: {status,
// fixed_version}}}}}) as a stream and keeps, for the CVEs in want, each release's stated status: "resolved" (fixed in its
// fixed_version, or not affected when that version is "0"), "open" (affected, no fix yet) or "undetermined" (being triaged). sid has no release number and is skipped; a codename this
// Vedette does not know is rejected with its name. A bad package name or version rejects that package's CVE entry.
func ParseDebianTracker(r io.Reader, want DistroWant) (DistroResult, error) {
	body := &bodyErr{r: r}
	res, err := parseDebian(json.NewDecoder(bufio.NewReaderSize(body, 1<<20)), want)
	if err != nil {
		return DistroResult{}, body.or(err)
	}
	return res, nil
}

// parseDebian is ParseDebianTracker on the decoder of the body.
func parseDebian(dec *json.Decoder, want DistroWant) (DistroResult, error) {
	tl := newTally()
	var out []DistroFix
	listed := newDistroListed()
	list := func(cve string, releases []string) { // every release an entry names, any status
		for _, codename := range releases {
			if num, known := debianReleases[codename]; known {
				listed.add(num, cve)
			}
		}
	}
	if !jsonDelim(dec, '{') {
		return DistroResult{}, errNotDistroFile("the Debian Security Tracker JSON")
	}
	row := 0
	for dec.More() {
		pkg, ok := jsonKey(dec)
		if !ok || !jsonDelim(dec, '{') {
			return DistroResult{}, errNotDistroFile("the Debian Security Tracker JSON")
		}
		for dec.More() {
			cve, ok := jsonKey(dec)
			if !ok {
				return DistroResult{}, errNotDistroFile("the Debian Security Tracker JSON")
			}
			if !want.CVE(cve) {
				var names struct {
					Releases map[string]struct{} `json:"releases"`
				}
				if err := dec.Decode(&names); err != nil {
					return DistroResult{}, errNotDistroFile("the Debian Security Tracker JSON")
				}
				list(cve, slices.Collect(maps.Keys(names.Releases)))
				continue
			}
			row++
			var e debianEntry
			if err := dec.Decode(&e); err != nil {
				return DistroResult{}, errNotDistroFile("the Debian Security Tracker JSON")
			}
			list(cve, slices.Collect(maps.Keys(e.Releases)))
			if !debPackageRE.MatchString(pkg) {
				tl.reject(row, "%s: package %s is not a Debian package name", cve, quoteVal(pkg))
				continue
			}
			var rows []DistroFix
			bad := false
			for codename, rel := range e.Releases {
				// open: affected, no fix yet; one Debian will not fix in a security update (unimportant, end-of-life, nodsa, ignored,
				// postponed) is kept with its reason (Debian still says affected, and findings says why no fixed package comes)
				reason := rel.noUpdateReason()
				open, triage := rel.Status == "open", rel.Status == "undetermined" // undetermined: Debian has not triaged it yet
				if codename == "sid" {
					continue
				}
				if rel.Status != "resolved" && !open && !triage { // a status this reader does not know: counted, never guessed
					tl.reject(row, "%s: status %s is not a Debian tracker status this Vedette reads", cve, quoteVal(rel.Status))
					continue
				}
				num, known := debianReleases[codename]
				if !known {
					tl.reject(row, "Debian release %s is not known to this Vedette", quoteVal(codename))
					continue
				}
				f := DistroFix{Distro: DistroDebian, Release: num, Package: pkg, CVE: cve, Status: DistroFixed, Fixed: rel.FixedVersion}
				switch {
				case open:
					f.Status, f.Fixed, f.Reason = DistroOpen, "", reason
				case triage:
					f.Status, f.Fixed = DistroTriage, ""
				case rel.FixedVersion == "0":
					f.Status, f.Fixed = DistroNotAffected, ""
				case !debver.Valid(rel.FixedVersion):
					tl.reject(row, "%s: version %s is not a Debian version", cve, quoteVal(rel.FixedVersion))
					bad = true
				}
				if want.Row(cve, num, pkg) {
					rows = append(rows, f)
				}
			}
			if bad {
				continue
			}
			out = append(out, rows...)
			tl.Accepted++
		}
		if !jsonDelim(dec, '}') {
			return DistroResult{}, errNotDistroFile("the Debian Security Tracker JSON")
		}
	}
	if !jsonDelim(dec, '}') {
		return DistroResult{}, errNotDistroFile("the Debian Security Tracker JSON")
	}
	return DistroResult{Rows: out, Stats: tl.stats(), Listed: listed}, nil
}

// jsonDelim reads the next token and reports whether it is d.
func jsonDelim(dec *json.Decoder, d json.Delim) bool {
	t, err := dec.Token()
	return err == nil && t == d
}

// jsonKey reads an object key.
func jsonKey(dec *json.Decoder) (string, bool) {
	t, err := dec.Token()
	s, ok := t.(string)
	return s, err == nil && ok
}
