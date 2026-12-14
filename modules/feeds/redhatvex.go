package feeds

import (
	"cmp"
	"compress/flate"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/productid"
	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/coredb"
)

// Red Hat's CSAF VEX files (redhat-vex). Red Hat publishes one CSAF 2.0 document per CVE (profile VEX) that states, for each of its
// products and each binary package, whether the package is fixed (with the fixed build), affected (with why no fix comes) or not
// affected. OSV.dev's Red Hat archive (redhat-osv) carries the fixed builds only; these documents add Red Hat's "not affected" and
// "affected, no fix yet", the words findings needs to decide a Red Hat family package for a CVE no advisory fixed.
//
// What is read, through the document's relationships only (a statement names a product id; its relationship names the platform, whose
// CPE says which product, and the component, whose purl says which rpm package): the mainline streams of Red Hat Enterprise Linux 8
// and 9 (cpe:/o:redhat:enterprise_linux:9, cpe:/a:redhat:enterprise_linux:9::appstream, …; extended support streams such as rhel_eus,
// rhel_e4s and rhel_aus, Red Hat Enterprise Linux 10 and every other product are skipped). Source packages (arch src) and debug
// packages are skipped. A fixed statement keeps the build's epoch:version-release; a "not affected" or "affected" statement keeps the
// binary package of the release with no version (a statement naming one build, or a module stream's package, is about that build or
// stream only and is skipped). "Under investigation" alone keeps a triage row. Where the release's own (non-module) statements of one package
// disagree (fixed beside affected or not affected, a triage beside a word, two reasons), the package's statements of that release are
// dropped: Red Hat's data does not say which one holds for a build.
//
// Which documents are read never depends on the devices: the CVEs every box with the same public lists keeps (vexWanted). Red Hat's
// changes.csv lists every document with its last change; a document is asked for when it is new or changed since the copy the box
// read, at most vexDocsPerPull a pull, vexPause apart, and what the box read of each one is remembered (vexMemory) with the rows, so a
// restart reads nothing again. The weekly archive of every document (hundreds of megabytes, zstd) is not read.

const (
	redhatVEXFeedID = "redhat-vex"
	// redhatVEXMemoryKey is the core_setting row of what the box read of each document (vexMemory).
	redhatVEXMemoryKey = "feeds.redhat_vex"
	// vexKernelProduct is the catalogue's Linux kernel: its CVEs (thousands a year) are not asked for unless an exploited list names
	// them (vexWanted).
	vexKernelProduct = "linux-kernel"

	vexListMaxRows = 1_000_000
	// The bounds of one document, together: the nodes of its product tree, its relationships, the product ids its statuses and
	// remediations name, its remediations and its vulnerabilities (one: a per-CVE document).
	vexMaxNodes         = 200_000
	vexMaxRelationships = 200_000
	vexMaxIDs           = 400_000
	vexMaxRemediations  = 20_000
	vexMaxVulns         = 4
	// vexMaxIDLen bounds a product id, CPE or purl read.
	vexMaxIDLen = 2_000
)

// The pace and the byte bounds of a pull. vars: the tests set them.
var (
	// vexListMaxBytes bounds changes.csv after the transport's decoding (4.5 MB, 81,843 documents on 2026-12-11).
	vexListMaxBytes int64 = 32 << 20
	// vexDocMaxBytes bounds one document after the transport's decoding: most are under 1 MB, OpenShift's container images make some
	// a few MB, and the largest a test box keeps was 34.2 MB on 2026-12-11 (CVE-2023-44487, HTTP/2 Rapid Reset, on the CISA list).
	vexDocMaxBytes int64 = 64 << 20
	// vexDocsPerPull is how many documents one pull asks for at most; the rest go on at the next check (vexMemory.Owed).
	vexDocsPerPull = 1_000
	// vexPause is the least time between the starts of two document requests: at most four a second.
	vexPause = 250 * time.Millisecond
	// vexReadBudget bounds the time one pull reads documents, well inside pullBudget (the list, the CVEs to read and the write take the
	// rest): what is read by then is kept, the rest goes on at the next check. About 900 documents fit on a test box (2026-12-11).
	vexReadBudget = 6 * time.Minute
	// vexDocTimeout bounds one document's request (the largest, 34 MB unpacked, took 1.5 s).
	vexDocTimeout = 2 * time.Minute
	// vexAfterRead is the part of pullBudget kept after the reading, to put the rows together: the reading ends that long before the
	// pull's own deadline, so what was read is never lost to it.
	vexAfterRead = 30 * time.Second
)

var (
	// vexPlatformRE is the CPE of a mainline stream of Red Hat Enterprise Linux 8 or 9 (submatch 1 the major release): the release
	// itself (cpe:/o:redhat:enterprise_linux:9, the product unfixed statements name) or one of its repositories (…:9::baseos,
	// …:9::appstream, …:8::crb). Extended support (rhel_eus, rhel_e4s, rhel_aus, enterprise_linux_eus), RHEL 10 (named by minor
	// release) and every other product are not.
	vexPlatformRE = regexp.MustCompile(`^cpe:/[oa]:redhat:enterprise_linux:(8|9)(?:::[a-z0-9_]+)?$`)
	// vexNamedRE is the CPE of a product that is a release of Red Hat Enterprise Linux, in any of its support streams (submatch 1 the
	// major release): the mainline and its repositories (enterprise_linux), extended update support (enterprise_linux_eus, rhel_eus,
	// rhel_eus_long_life), rhel_e4s, rhel_aus, rhel_tus, extended life (rhel_els), rhel_mission_critical and the extras channels
	// (rhel_extras, rhel_extras_*). Every release counts (5, 6, 7, 10 too), not only the two the rows are kept for. The names are a
	// list, not a prefix: a product named after the distribution is not one of its releases (enterprise_linux_ai, a bootable image
	// whose "1" or "3" is its own version; rhel_satellite_client, rhel_software_collections and rhel_dotnet, whose number is the
	// layered product's), nor is any other layered product's or a container's.
	vexNamedRE = regexp.MustCompile(`^cpe:(?:/|2\.3:)[oah]:redhat:(?:enterprise_linux(?:_eus)?|rhel_(?:eus(?:_long_life)?|e4s|aus|tus|els|mission_critical|extras(?:_[a-z0-9_]+)?)):([0-9]{1,2})(?:[.:]|$)`)
	// vexListPathRE is a document of changes.csv: "2024/cve-2024-6387.json" (submatch 1 the folder's year, 2 the file's CVE).
	vexListPathRE = regexp.MustCompile(`^([0-9]{4})/(cve-[0-9]{4}-[0-9]{4,19})\.json$`)
	// vexEpochRE is an rpm epoch as a purl qualifier writes it.
	vexEpochRE = regexp.MustCompile(`^[0-9]{1,9}$`)
)

// csafVEXStatuses maps the CSAF product status lists read to the row each keeps; another list (first_affected, recommended, …) is not
// read. under_investigation keeps a triage row (feeds_distro_triage) when it is the release's only word on the package; beside another
// word it makes the release disagree.
var csafVEXStatuses = map[string]string{
	"fixed":               DistroFixed,
	"known_not_affected":  DistroNotAffected,
	"known_affected":      DistroOpen,
	"under_investigation": DistroTriage,
}

// vexReason is the reason an "affected" statement keeps, by its remediation (category and details as Red Hat writes them; Red Hat's
// own words, https://access.redhat.com/security/updates/classification): "Fix deferred" (a fix may come later), "Will not fix", "Out
// of support scope" (the release's support phase no longer covers it), and plain "Affected" (a fix is expected). Any other affected
// statement keeps no reason.
var vexReason = map[[2]string]string{
	{"none_available", "Fix deferred"}:         DistroReasonPostponed,
	{"none_available", "Affected"}:             "",
	{"no_fix_planned", "Will not fix"}:         DistroReasonIgnored,
	{"no_fix_planned", "Out of support scope"}: DistroReasonEndOfLife,
}

// vexProduct is a node of the product tree that names a product: its id and how it is identified.
type vexProduct struct{ cpe, purl string }

// vexRel is a relationship: product id → (component, platform).
type vexRel struct{ component, platform string }

// vexRemedy is a remediation's category and details, and the product ids it names.
type vexRemedy struct {
	category, details string
	ids               []string
}

// vexRead is what the parser keeps of a document.
type vexRead struct {
	category, trackingID string
	released             string // tracking.current_release_date: when Red Hat last changed the document
	products             map[string]vexProduct
	rels                 map[string]vexRel
	cves                 []string
	status               map[string][]string // CSAF status list → product ids
	relPlat              map[string]string   // every relationship's product id (any category) → its platform's id
	remedies             []vexRemedy
}

// readVEXDocument reads the parts of a CSAF VEX document the feed uses, every list bounded while it is read (jsonStream).
func readVEXDocument(r io.Reader) (vexRead, error) {
	j := newJSONStream(r, "The Red Hat VEX document")
	d := vexRead{products: map[string]vexProduct{}, rels: map[string]vexRel{}, relPlat: map[string]string{}, status: map[string][]string{}}
	var nodes, rels, ids, remedies int
	str := func() (string, error) { return j.str(vexMaxIDLen) }
	var branches func() error
	branches = func() error {
		return j.array(vexMaxNodes, &nodes, "product tree nodes", func() error {
			_, err := j.object(func(k string) error {
				switch k {
				case "branches":
					return branches()
				case "product":
					var id string
					var p vexProduct
					_, err := j.object(func(k string) (err error) {
						switch k {
						case "product_id":
							id, err = str()
						case "product_identification_helper":
							_, err = j.object(func(k string) (err error) {
								switch k {
								case "cpe":
									p.cpe, err = str()
								case "purl":
									p.purl, err = str()
								default:
									err = j.skip()
								}
								return err
							})
						default:
							err = j.skip()
						}
						return err
					})
					if id != "" {
						d.products[id] = p
					}
					return err
				}
				return j.skip()
			})
			return err
		})
	}
	relationships := func() error {
		return j.array(vexMaxRelationships, &rels, "relationships", func() error {
			var full, comp, plat, category string
			_, err := j.object(func(k string) (err error) {
				switch k {
				case "category":
					category, err = j.str(64)
				case "full_product_name":
					_, err = j.object(func(k string) (err error) {
						if k == "product_id" {
							full, err = str()
							return err
						}
						return j.skip()
					})
				case "product_reference":
					comp, err = str()
				case "relates_to_product_reference":
					plat, err = str()
				default:
					err = j.skip()
				}
				return err
			})
			// a component that is part of a platform by default is what the release ships; the other relationships (installed on, …)
			// are not read
			if category == "default_component_of" && full != "" && comp != "" && plat != "" {
				d.rels[full] = vexRel{component: comp, platform: plat}
			}
			if full != "" && plat != "" {
				d.relPlat[full] = plat // which releases the document names counts every relationship, whatever its category
			}
			return err
		})
	}
	idList := func(into *[]string) error {
		return j.array(vexMaxIDs, &ids, "product ids", func() error {
			s, err := str()
			if s != "" {
				*into = append(*into, s)
			}
			return err
		})
	}
	vuln := func() error {
		_, err := j.object(func(k string) (err error) {
			switch k {
			case "cve":
				var c string
				c, err = j.str(64)
				d.cves = append(d.cves, c)
			case "product_status":
				_, err = j.object(func(list string) error {
					var got []string
					err := idList(&got)
					d.status[list] = append(d.status[list], got...)
					return err
				})
			case "remediations":
				err = j.array(vexMaxRemediations, &remedies, "remediations", func() error {
					var rm vexRemedy
					_, err := j.object(func(k string) (err error) {
						switch k {
						case "category":
							rm.category, err = j.str(64)
						case "details":
							rm.details, err = j.str(200)
						case "product_ids":
							err = idList(&rm.ids)
						default:
							err = j.skip()
						}
						return err
					})
					d.remedies = append(d.remedies, rm)
					return err
				})
			default:
				err = j.skip()
			}
			return err
		})
		return err
	}
	ok, err := j.object(func(k string) error {
		switch k {
		case "document":
			_, err := j.object(func(k string) (err error) {
				switch k {
				case "category":
					d.category, err = j.str(64)
				case "tracking":
					_, err = j.object(func(k string) (err error) {
						switch k {
						case "id":
							d.trackingID, err = j.str(64)
						case "current_release_date":
							d.released, err = j.str(64)
						default:
							err = j.skip()
						}
						return err
					})
				default:
					err = j.skip()
				}
				return err
			})
			return err
		case "product_tree":
			_, err := j.object(func(k string) error {
				switch k {
				case "branches":
					return branches()
				case "relationships":
					return relationships()
				}
				return j.skip()
			})
			return err
		case "vulnerabilities":
			return j.array(vexMaxVulns, nil, "vulnerabilities", vuln)
		}
		return j.skip()
	})
	if err != nil {
		return vexRead{}, err
	}
	if !ok {
		return vexRead{}, fail(ErrBadSample, "The Red Hat VEX document is not a JSON object.")
	}
	if err := j.end(); err != nil {
		return vexRead{}, err
	}
	return d, nil
}

// vexPackage is an rpm package as a component's purl names it: "pkg:rpm/redhat/openssh@8.7p1-38.el9_4.1?arch=x86_64",
// "pkg:rpm/redhat/nodejs@22.23.5-1.module%2Bel9.9.0%2B25405%2Bf3e7a8c4?arch=x86_64&epoch=1&rpmmod=nodejs:22:…", or a package with no
// version ("pkg:rpm/redhat/openssh-clients", the unfixed statements' form).
type vexPackage struct {
	name, version, arch string // version is epoch:version-release, "" for none
	module              bool   // rpmmod: a module stream's package
}

// vexPurl reads a component's purl; rpm is false for another kind of package (a container image, a product of another vendor), bad
// is true for an rpm purl Vedette cannot read (counted).
func vexPurl(purl string) (p vexPackage, rpm, bad bool) {
	rest, ok := strings.CutPrefix(purl, "pkg:rpm/redhat/")
	if !ok {
		return p, false, false
	}
	if strings.Contains(rest, "#") {
		return p, true, true
	}
	rest, query, _ := strings.Cut(rest, "?")
	name, ver, hasVer := strings.Cut(rest, "@")
	var err error
	if p.name, err = url.PathUnescape(name); err != nil || strings.Contains(p.name, "/") {
		return p, true, true
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return p, true, true
	}
	p.arch, p.module = q.Get("arch"), q.Has("rpmmod")
	if hasVer {
		v, err := url.PathUnescape(ver)
		epoch := cmp.Or(q.Get("epoch"), "0")
		if err != nil || v == "" || !vexEpochRE.MatchString(epoch) {
			return p, true, true
		}
		p.version = epoch + ":" + v
	}
	return p, true, false
}

// vexDebug says a binary package is a debug package (-debuginfo, -debugsource, -debuginfo-common…): no server runs one.
func vexDebug(name string) bool {
	return strings.HasSuffix(name, "-debuginfo") || strings.HasSuffix(name, "-debugsource") || strings.Contains(name, "-debuginfo-")
}

// ParseRedHatVEX reads Red Hat's CSAF VEX document of cve and keeps its statements about the binary packages of Red Hat Enterprise
// Linux 8 and 9's mainline streams (see the top of this file): fixed with the build, not affected, and affected with Red Hat's reason
// (vexReason), under distro DistroRHEL and the major release. A document that is not CSAF VEX, or not cve's own document, is rejected
// whole (ErrBadSample); a statement whose package name or fixed build rpm would not write drops that row only, counted. A document with
// no statement about those streams keeps no row: most of Red Hat's documents are about other products.
func ParseRedHatVEX(r io.Reader, cve string) (DistroResult, error) {
	tl := newTally()
	rows, _, err := parseRedHatVEX(r, cve, "", tl)
	if err != nil {
		return DistroResult{}, err
	}
	return DistroResult{Rows: rows, Stats: tl.stats()}, nil
}

// errVEXOlderCopy is a document older than the change Red Hat's list names for it: a cache's copy (Red Hat's CDN keeps documents),
// asked for again at the next pull.
var errVEXOlderCopy = fail(ErrBadSample, "The copy is older than the list says.")

// parseRedHatVEX is ParseRedHatVEX counting into the pull's tally. at is the list's change time of the document ("" when none): a
// document Red Hat last changed before it is errVEXOlderCopy (its tracking.current_release_date equals the list's time on every
// document seen; a document with no date, or one that does not read as a time, is not compared). named is the sorted major releases of
// Red Hat Enterprise Linux the document names (vexNamedReleases), never nil for a document that was read.
func parseRedHatVEX(r io.Reader, cve, at string, tl *tally) (rows []DistroFix, named []string, err error) {
	d, err := readVEXDocument(r)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case d.category != "csaf_vex":
		return nil, nil, fail(ErrBadSample, "%s: the document is not CSAF VEX (category %q).", cve, d.category)
	case d.trackingID != cve || len(d.cves) != 1 || d.cves[0] != cve:
		return nil, nil, fail(ErrBadSample, "%s: the document is not this CVE's.", cve)
	case vexOlder(d.released, at):
		return nil, nil, errVEXOlderCopy
	}
	reasons := map[string]map[string]bool{} // product id → the reasons of its "affected" statement (vexReason)
	for _, rm := range d.remedies {
		reason, ok := vexReason[[2]string{rm.category, rm.details}]
		if !ok {
			continue // a vendor fix, a workaround, or remediation words this reader does not know: no reason
		}
		for _, id := range rm.ids {
			if reasons[id] == nil {
				reasons[id] = map[string]bool{}
			}
			reasons[id][reason] = true
		}
	}
	type key struct{ release, pkg string }
	type word struct{ status, fixed, reason string }
	plain := map[key]map[word]bool{} // the release's own statements of a package (no module stream)
	module := map[key]map[string]bool{}
	var order []key
	for list, ids := range d.status {
		status, ok := csafVEXStatuses[list]
		if !ok {
			continue
		}
		for _, id := range ids {
			rel, ok := d.rels[id]
			if !ok {
				continue // a statement about a product itself, not a component of one
			}
			m := vexPlatformRE.FindStringSubmatch(d.products[rel.platform].cpe)
			if m == nil {
				continue // another product, an extended support stream, Red Hat Enterprise Linux 10
			}
			p, rpm, bad := vexPurl(d.products[rel.component].purl)
			switch {
			case bad:
				tl.reject(0, "%s: a component has a package address Vedette cannot read", cve)
				continue
			case !rpm || p.arch == "src" || vexDebug(p.name):
				continue
			case !rpmPackageRE.MatchString(p.name):
				tl.reject(0, "%s: package %s is not an rpm package name", cve, p.name)
				continue
			}
			k := key{m[1], p.name}
			if plain[k] == nil && module[k] == nil {
				order = append(order, k)
			}
			if status == DistroFixed {
				switch {
				case p.version == "":
					continue // a fixed statement names its build
				case !rpmFixed(p.version) || p.module != rpmModuleMarkRE.MatchString(p.version):
					tl.reject(0, "%s: version %s is not an rpm epoch:version-release", cve, p.version)
					continue
				case p.module:
					if module[k] == nil {
						module[k] = map[string]bool{}
					}
					module[k][p.version] = true
					continue
				}
			} else if p.module || p.version != "" {
				continue // about one module stream's package, or one build: not the release's package
			}
			w := word{status: status}
			switch status {
			case DistroFixed:
				w.fixed = p.version
			case DistroOpen:
				rs := reasons[id]
				if len(rs) == 1 {
					for r := range rs {
						w.reason = r
					}
				} else if len(rs) > 1 {
					w.reason = "?" // two reasons for one statement: the release disagrees with itself (below)
				}
			}
			if plain[k] == nil {
				plain[k] = map[word]bool{}
			}
			plain[k][w] = true
		}
	}
	var out []DistroFix
	for _, k := range order {
		ws := plain[k]
		statuses := map[string]bool{}
		reasonsOf := map[string]bool{}
		for w := range ws {
			statuses[w.status] = true
			if w.status == DistroOpen {
				reasonsOf[w.reason] = true
			}
		}
		// the release's word on this package must be one word: else none is kept; a lone "under investigation" is kept as a triage row
		// (findings waits for it), beside another word it is a disagreement
		if agree := len(statuses) == 1 && len(reasonsOf) <= 1 && !reasonsOf["?"]; agree {
			for w := range ws {
				out = append(out, DistroFix{Distro: DistroRHEL, Release: k.release, Package: k.pkg, CVE: cve, Status: w.status, Fixed: w.fixed,
					Reason: w.reason})
			}
		}
		for v := range module[k] { // a module stream's fix is about that stream's builds (findings reads the stream)
			out = append(out, DistroFix{Distro: DistroRHEL, Release: k.release, Package: k.pkg, CVE: cve, Status: DistroFixed, Fixed: v})
		}
	}
	if len(out) > distroMaxRowsPerCVE {
		return nil, nil, fail(ErrBadSample, "%s: the document states more than %s rows.", cve, grouped(distroMaxRowsPerCVE))
	}
	slices.SortFunc(out, func(a, b DistroFix) int {
		return cmp.Or(cmp.Compare(a.Release, b.Release), cmp.Compare(a.Package, b.Package), cmp.Compare(a.Status, b.Status), cmp.Compare(a.Fixed, b.Fixed))
	})
	tl.Accepted++
	return out, vexNamedReleases(d), nil
}

// vexNamedReleases is the sorted major releases of Red Hat Enterprise Linux the document names, in any product family (vexNamedRE),
// for any package and any status (every status list, module streams included): a status statement whose product is a relationship
// names the release by its platform's CPE, one whose product is a platform itself by that product's CPE. An empty, non-nil list is a
// document that names none (Red Hat assesses container and layered products first, and such a document says nothing of the
// distribution's packages).
func vexNamedReleases(d vexRead) []string {
	got := map[string]bool{}
	for _, ids := range d.status {
		for _, id := range ids {
			cpe := ""
			if plat, ok := d.relPlat[id]; ok {
				cpe = d.products[plat].cpe
			} else {
				cpe = d.products[id].cpe
			}
			if m := vexNamedRE.FindStringSubmatch(cpe); m != nil {
				got[m[1]] = true
			}
		}
	}
	out := make([]string, 0, len(got))
	for r := range got {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b)) })
	return out
}

// rpmModuleMarkRE is the mark a module stream's build carries in its release ("1.module+el9.9.0+25405+f3e7a8c4"): findings tells a
// module build from a plain one by it, so a fixed build of a module stream must carry it.
var rpmModuleMarkRE = regexp.MustCompile(`(?i)module[+_]el[0-9]`)

// vexOlder says the document's own change time released is before at, the list's; false when either does not read as a time.
func vexOlder(released, at string) bool {
	r, err1 := time.Parse(time.RFC3339, released)
	a, err2 := time.Parse(time.RFC3339, at)
	return err1 == nil && err2 == nil && r.Before(a)
}

// parseVEXChanges reads changes.csv: one row per document, its path and its last change ("2026/cve-2026-33818.json",
// "2026-12-11T06:58:06+00:00"). It returns each CVE's last change (UTC, RFC 3339); a row Vedette cannot read is counted, and a list
// with no row it can read fails.
func parseVEXChanges(r io.Reader) (map[string]string, Stats, error) {
	tl := newTally()
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = 2
	cr.ReuseRecord = true
	out := map[string]string{}
	row := 0
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, Stats{}, readFail(err, "Red Hat's list of VEX documents could not be read: %v.", err)
		}
		if row++; row > vexListMaxRows {
			return nil, Stats{}, fail(ErrBadSample, "Red Hat's list of VEX documents has more than %s rows.", grouped(vexListMaxRows))
		}
		m := vexListPathRE.FindStringSubmatch(rec[0])
		at, terr := time.Parse(time.RFC3339, rec[1])
		if m == nil || terr != nil {
			tl.reject(row, "a row of the list is not a document and its change time")
			continue
		}
		cve := strings.ToUpper(m[2])
		if cve[4:8] != m[1] || !cveIDRE.MatchString(cve) {
			tl.reject(row, "a document is in another year's folder")
			continue
		}
		t := at.UTC().Format(time.RFC3339)
		if old, ok := out[cve]; !ok || t > old {
			out[cve] = t
		}
		tl.Accepted++
	}
	if len(out) == 0 {
		return nil, Stats{}, fail(ErrBadSample, "Red Hat's list of VEX documents names no document; Red Hat may have changed its format.")
	}
	return out, tl.stats(), nil
}

// vexMemory is what the box remembers of Red Hat's documents (core_setting redhatVEXMemoryKey), written in the transaction that
// writes the rows read: for each CVE the feed keeps, the list's change time of the copy read, and of a document that was gone (404,
// 410) or could not be read, so it is not asked again until it changes; the documents whose request failed (Retry), asked again at
// the next pull after every other; how many documents were still to read after the pull; and whether a pull has read every document
// due (Loaded: until then each pull is part of the first load). A memory of another address is not used: the documents are read again.
type vexMemory struct {
	URL    string              `json:"url"`
	Read   map[string]string   `json:"read"`
	Skip   map[string]string   `json:"skip"`
	Retry  map[string]vexRetry `json:"retry,omitempty"`
	Owed   int                 `json:"owed"`
	Loaded bool                `json:"loaded,omitempty"`
	// Named is, for each CVE whose document the box holds at the copy the list names (Read equals the list's change time, as of the
	// pull that wrote it), the major releases of Red Hat Enterprise Linux the document names (vexNamedReleases). An empty list is a
	// document that names none; a CVE with no entry was not read by a release that records this (or its copy is not the current one).
	// findings' silence about a release reads it (DistroFresh, findings INV-14 for Red Hat).
	Named map[string][]string `json:"named,omitempty"`
	// ListAt is the newest change time any row of the list that pull read names: when the list's content was made, which no other
	// field says (changes.csv carries no header time).
	ListAt string `json:"list_at,omitempty"`
}

// vexRetry is a document whose request failed (vexFailed, vexCorrupt, vexBroken): the list's change time of the copy asked for, in
// how many pulls in a row its request failed, and in how many of the last of them in a row its compressed body did not decode.
type vexRetry struct {
	At      string `json:"at"`
	N       int    `json:"n"`
	Corrupt int    `json:"corrupt,omitempty"`
}

// newVEXMemory is an empty memory of the list at url.
func newVEXMemory(url string) vexMemory {
	return vexMemory{URL: url, Read: map[string]string{}, Skip: map[string]string{}, Retry: map[string]vexRetry{}, Named: map[string][]string{}}
}

// vexMemoryOf reads the memory; an empty one when there is none or it cannot be read.
func vexMemoryOf(ctx context.Context, q coredb.DBTX) (vexMemory, error) {
	m := newVEXMemory("")
	raw, err := coredb.New(q).GetSetting(ctx, redhatVEXMemoryKey)
	if errors.Is(err, sql.ErrNoRows) {
		return m, nil
	}
	if err != nil {
		return m, fmt.Errorf("feeds: read what was read of Red Hat's documents: %w", err)
	}
	if json.Unmarshal([]byte(raw), &m) != nil {
		return newVEXMemory(""), nil // unreadable: every document is read again
	}
	if m.Read == nil {
		m.Read = map[string]string{}
	}
	if m.Skip == nil {
		m.Skip = map[string]string{}
	}
	if m.Retry == nil {
		m.Retry = map[string]vexRetry{}
	}
	if m.Named == nil {
		m.Named = map[string][]string{}
	}
	return m, nil
}

// saveVEXMemory writes the memory in the pull's transaction (or alone, when a pull that read nothing fails: vexKeepRetries).
func saveVEXMemory(ctx context.Context, tx *sql.Tx, m vexMemory, now time.Time) error {
	b, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("feeds: keep what was read of Red Hat's documents: %w", err)
	}
	if err := coredb.New(tx).UpsertSetting(ctx, coredb.UpsertSettingParams{Key: redhatVEXMemoryKey, Value: string(b), UpdatedAt: store.FormatTS(now),
		UpdatedBy: corerun.System}); err != nil {
		return fmt.Errorf("feeds: keep what was read of Red Hat's documents: %w", err)
	}
	return nil
}

// vexListing is changes.csv as the last good pull read it, kept in memory with its validators: a list that did not change (304) is
// read from it. After a restart the list is downloaded again.
type vexListing struct {
	url, etag, lastModified string
	docs                    map[string]string
}

// vexNames is the (vendor, product) names of the ranges whose product a Linux distribution ships as its own package (the catalogue's
// DistroPackaged), the kernel aside, as the ranges store them: NVD's CPE names and the CVE records' names (productid.ByRangeName).
func (s *Store) vexNames(ctx context.Context) ([][2]string, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT DISTINCT vendor, product FROM feeds_cve_range`)
	if err != nil {
		return nil, fmt.Errorf("feeds: Red Hat VEX names: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out [][2]string
	for rows.Next() {
		var v, p string
		if err := rows.Scan(&v, &p); err != nil {
			return nil, fmt.Errorf("feeds: Red Hat VEX names: %w", err)
		}
		for _, part := range []string{"a", "o", "h", ""} {
			if prod, ok := productid.ByRangeName(part, v, p); ok && prod.DistroPackaged && prod.ID != vexKernelProduct {
				out = append(out, [2]string{v, p})
				break
			}
		}
	}
	return out, rows.Err()
}

// vexWanted is the CVEs whose Red Hat document the feed keeps, the same on every box that holds the same public data: every CVE of the
// exploited lists (the CISA list, VulnCheck KEV), and the catalogue's CVEs every box keeps for a public reason (a public list or signal
// names it, or it was published since the window's start: the CVEs the CVE records feed asks for by ID, INV-37) whose ranges name a
// product a Linux distribution ships as its own package, the kernel aside. kev is the exploited lists' CVEs: they are read first.
func (s *Store) vexWanted(ctx context.Context, now time.Time) (want []string, kev map[string]bool, err error) {
	names, err := s.vexNames(ctx)
	if err != nil {
		return nil, nil, err
	}
	w, err := s.Window(ctx, now)
	if err != nil {
		return nil, nil, err
	}
	pairs, err := json.Marshal(names)
	if err != nil {
		return nil, nil, fmt.Errorf("feeds: Red Hat VEX CVEs: %w", err)
	}
	kev, err = stringSet(ctx, s.db.Reader(), missingKEVSQL)
	if err != nil {
		return nil, nil, err
	}
	// the named CVEs through the ranges' product index (each name a seek), then those every box keeps for a public reason: one join of
	// both made the planner scan the ranges of every public CVE against the names (90 s on a test box's copy)
	named, err := stringSet(ctx, s.db.Reader(), `SELECT DISTINCT r.cve FROM json_each(?) j
CROSS JOIN feeds_cve_range r ON r.vendor = json_extract(j.value, '$[0]') AND r.product = json_extract(j.value, '$[1]')`, string(pairs))
	if err != nil {
		return nil, nil, err
	}
	public, err := stringSet(ctx, s.db.Reader(), w.publicListedSQL()+` UNION SELECT cve FROM feeds_cve WHERE published >= ?`, store.FormatTS(w.Cutoff))
	if err != nil {
		return nil, nil, err
	}
	got := map[string]bool{}
	for c := range named {
		if public[c] {
			got[c] = true
		}
	}
	for c := range kev {
		got[c] = true
	}
	for c := range got {
		if cveIDRE.MatchString(c) {
			want = append(want, c)
		}
	}
	slices.Sort(want)
	return want, kev, nil
}

// vexStoredRows is the feed's stored rows, by CVE: its triage rows too (as the status DistroTriage, as applyDistro reads them), so a
// pull that does not read a document again keeps its "under investigation" as it keeps its other words.
func vexStoredRows(ctx context.Context, q queryer, sourceID string) (map[string][]DistroFix, error) {
	rows, err := q.QueryContext(ctx, `SELECT distro, release, package, cve, status, COALESCE(fixed_version, ''), pro, reason, alma_own FROM feeds_distro_fix
WHERE source_id = ?1
UNION ALL SELECT distro, release, package, cve, '`+DistroTriage+`', '', 0, '', 0 FROM feeds_distro_triage WHERE source_id = ?1`, sourceID)
	if err != nil {
		return nil, fmt.Errorf("feeds: Red Hat VEX rows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]DistroFix{}
	for rows.Next() {
		var f DistroFix
		if err := rows.Scan(&f.Distro, &f.Release, &f.Package, &f.CVE, &f.Status, &f.Fixed, &f.Pro, &f.Reason, &f.AlmaOwn); err != nil {
			return nil, fmt.Errorf("feeds: Red Hat VEX rows: %w", err)
		}
		out[f.CVE] = append(out[f.CVE], f)
	}
	return out, rows.Err()
}

// vexDue is the documents of want to ask for, in order: the exploited lists' CVEs first, then the newest IDs, and a document whose
// request failed at an earlier pull after every other (the fewest failures first), so one that keeps failing never holds back the
// rest. A document is due when the list names it and the copy the box read, or the answer it got (gone, unreadable), is of another
// change. A document held at its current copy with no record of the releases it names (read by a release that did not keep it) is due
// too, once: the pull's usual limit spreads those reads over the pulls.
func vexDue(want []string, listed map[string]string, mem vexMemory, kev map[string]bool) []string {
	var due []string
	for _, c := range want {
		t, ok := listed[c]
		if !ok || mem.Skip[c] == t {
			continue
		}
		if _, named := mem.Named[c]; mem.Read[c] == t && named {
			continue
		}
		due = append(due, c)
	}
	slices.SortFunc(due, func(a, b string) int {
		if c := cmp.Compare(vexRetryOf(mem, a, listed[a]).N, vexRetryOf(mem, b, listed[b]).N); c != 0 {
			return c
		}
		if kev[a] != kev[b] {
			if kev[a] {
				return -1
			}
			return 1
		}
		return cmp.Or(-cmp.Compare(a[4:8], b[4:8]), -cmp.Compare(len(a), len(b)), -cmp.Compare(a, b))
	})
	return due
}

// vexDocURL is the address of cve's document beside the list: "<the list's folder>/2024/cve-2024-6387.json" on the list's host (the
// CVE is checked: cveIDRE).
func vexDocURL(list *url.URL, cve string) string {
	u := *list
	u.Path = path.Join(path.Dir(list.Path), cve[4:8], strings.ToLower(cve)+".json")
	u.RawPath, u.RawQuery, u.Fragment = "", "", ""
	return u.String()
}

// The answer to a document's request.
type vexAnswer int

const (
	vexReadOK vexAnswer = iota
	vexGone             // 404, 410: not asked again until the list shows another change
	vexBad              // too large, or not a document Vedette can read: the same
	// vexFailed: the source answered this document with another error status (403, 429, 5xx), its body was cut, it is not a JSON
	// document (an error page served as 200), it is older than the change the list names (a cache's copy: errVEXOlderCopy), or it took
	// longer than vexDocTimeout. Not the document's fault: it keeps its CVE's rows (vexStale) and is asked again at the next pull, after
	// every other.
	vexFailed
	// vexCorrupt: a compressed body that does not decode (gzip's checksum or header, a corrupt deflate stream), most often a fault on
	// the way: as vexFailed, until its body did not decode at vexCorruptPulls pulls in a row, then as vexBad.
	vexCorrupt
	// vexBroken: no answer at all (the connection failed, a redirect to another host refused, a stream reset): the pull stops reading
	// and keeps what it read, and the document goes after every other at the next pull, as vexFailed, so one that never answers
	// never holds back the rest.
	vexBroken
)

// vexFailsInRow is how many documents in a row may fail (vexFailed, vexCorrupt) before the pull stops reading: the source is in
// trouble, not one document. A var: the tests set it.
var vexFailsInRow = 5

const (
	// vexCorruptPulls is in how many pulls in a row a document's compressed body may not decode before it is skipped until it changes.
	vexCorruptPulls = 3
	// vexStaleRuns is in how many pulls in a row the copy the list names may fail (vexRetry.N) before the stored statements of an
	// older copy stop counting (vexStale).
	vexStaleRuns = 3
)

// vexNotJSON is an answer whose first character is not a JSON object's: an error page served with status 200.
var vexNotJSON = fail(ErrBadSample, "Not a JSON document (an error page?).")

// readVEXDoc asks for cve's document, of the list's change time at, and reads it.
func (s *Service) readVEXDoc(ctx context.Context, list *url.URL, cve, at string, tl *tally) ([]DistroFix, []string, int, vexAnswer, error) {
	var (
		res     []DistroFix
		named   []string
		perr    error
		size    int
		parseOK bool
	)
	req := Request{URL: vexDocURL(list, cve), MaxBytes: vexDocMaxBytes}
	cr := &vexBodyReader{}
	req.Stream = func(r io.Reader) error {
		cr.r = r
		c := &countReader{r: &transportReader{r: cr}}
		res, named, perr = parseRedHatVEX(c, cve, at, tl)
		size = c.n
		var te transportErr
		switch {
		case perr == nil:
			parseOK = true
			return nil
		case errors.Is(perr, ErrTooLarge):
			return perr
		case errors.As(perr, &te):
			return te.err // the connection failed, not the document
		}
		return nil // a bad document is counted, not a failed pull
	}
	resp, err := s.Fetcher.Fetch(ctx, req)
	var se *StatusError
	switch {
	case errors.As(err, &se) && (se.Code == http.StatusNotFound || se.Code == http.StatusGone):
		return res, named, size, vexGone, nil
	case errors.As(err, &se):
		return res, named, size, vexFailed, err
	case errors.Is(err, ErrTooLarge):
		return res, named, size, vexBad, err
	case err != nil && resp != nil: // the source answered, then the body stopped
		return res, named, size, vexFailed, err
	case err != nil:
		return res, named, size, vexBroken, err
	case !parseOK && cr.corrupt:
		return res, named, size, vexCorrupt, perr
	case !parseOK && cr.first != '{':
		return res, named, size, vexFailed, vexNotJSON
	case !parseOK && errors.Is(perr, errVEXOlderCopy):
		return res, named, size, vexFailed, perr
	case !parseOK:
		return res, named, size, vexBad, perr
	}
	return res, named, size, vexReadOK, nil
}

// vexBodyReader notes, on a body's way to the reader (which reports both as a document it cannot read, readFail), a compressed body
// that does not decode and the body's first character that is not white space (0 when none came).
type vexBodyReader struct {
	r       io.Reader
	corrupt bool
	first   byte
}

func (c *vexBodyReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	var bad flate.CorruptInputError
	if errors.Is(err, gzip.ErrChecksum) || errors.Is(err, gzip.ErrHeader) || errors.As(err, &bad) {
		c.corrupt = true
	}
	for i := 0; c.first == 0 && i < n; i++ {
		if b := p[i]; b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			c.first = b
		}
	}
	return n, err
}

// vexListingOf reads changes.csv: the list the box keeps in memory when the source says it did not change (304), else the new one.
func (s *Service) vexListingOf(ctx context.Context, src sourceRow) (*vexListing, Stats, int, error) {
	s.advMu.Lock()
	kept := s.vexList
	s.advMu.Unlock()
	req := Request{URL: src.URL, MaxBytes: vexListMaxBytes}
	if kept != nil && kept.url == src.URL && kept.etag == orEmpty(src.ETag) && kept.lastModified == orEmpty(src.LastModified) {
		req.ETag, req.LastModified = kept.etag, kept.lastModified
	}
	var (
		docs map[string]string
		st   Stats
		size int
	)
	req.Stream = func(r io.Reader) error {
		c := &countReader{r: r}
		var err error
		docs, st, err = parseVEXChanges(c)
		size = c.n
		return err
	}
	resp, err := s.Fetcher.Fetch(ctx, req)
	if err != nil {
		return nil, Stats{}, 0, err
	}
	if resp.NotModified {
		return kept, Stats{}, 0, nil
	}
	return &vexListing{url: src.URL, etag: resp.ETag, lastModified: resp.LastModified, docs: docs}, st, size, nil
}

// keepVEXListing keeps the list a good pull read, for the next pull's conditional request.
func (s *Service) keepVEXListing(l *vexListing) {
	s.advMu.Lock()
	defer s.advMu.Unlock()
	s.vexList = l
}

// buildRedHatVEX pulls Red Hat's VEX documents: the list (changes.csv), then each document of the CVEs the feed keeps (vexWanted) that
// is new or changed since the copy the box read (vexDue), at most vexDocsPerPull, vexPause apart, within vexReadBudget. The rows of the
// documents read replace their CVE's rows; every other kept CVE keeps its stored rows, and a CVE the feed no longer keeps loses them.
// Like the other rpm feeds it waits for the CISA list and is fetched only while a device states Red Hat Enterprise Linux, Rocky Linux
// or AlmaLinux (statedOnly). A document that is gone or cannot be read is not asked again until it changes. A document whose request
// fails (an error status, a cut body, an error page, a cache's older copy, its own timeout: vexFailed) is asked again at the next
// pull, after every other; the reading goes on. A request with no answer at all (vexBroken), or vexFailsInRow failures in a row, end
// the reading (what was read is kept, the rest goes on at the next check), and fail the pull when no document was read at all; the
// failed documents still go after the others at the next pull. A CVE whose document was not read keeps its stored rows, but only its
// fixed builds once those rows are of a copy Red Hat no longer serves as its word (vexStale). The reading ends vexAfterRead before the
// pull's own deadline at the latest.
func (s *Service) buildRedHatVEX(ctx context.Context, src sourceRow, p pullPlan) (pullPlan, error) {
	cisa, err := s.st.kevCVEs(ctx)
	if err != nil {
		return p, err
	}
	if len(cisa) == 0 {
		return p, errDistroWaits
	}
	need, _ := s.distroNeeds(ctx, src.ID)
	s.setDistroIdle(src.ID, !need)
	if !need {
		return p, errDistroNoDevice
	}
	list, err := url.Parse(src.URL)
	if err != nil {
		return p, fmt.Errorf("feeds: Red Hat VEX: %w", err)
	}
	mem, err := vexMemoryOf(ctx, s.st.db.Reader())
	if err != nil {
		return p, err
	}
	if mem.URL != src.URL {
		mem = newVEXMemory(src.URL)
	}
	firstLoad := !mem.Loaded
	listing, st, bytes, err := s.vexListingOf(ctx, src)
	if err != nil {
		return p, err
	}
	if listing == nil { // a 304 with no list kept: cannot happen (the validators are sent only with one), read it whole next time
		return p, fail(ErrBadSample, "Red Hat's list of VEX documents did not change, but the box keeps no copy of it.")
	}
	want, kev, err := s.st.vexWanted(ctx, s.now())
	if err != nil {
		return p, err
	}
	stored, err := vexStoredRows(ctx, s.st.db.Reader(), src.ID)
	if err != nil {
		return p, err
	}
	due := vexDue(want, listing.docs, mem, kev)
	tl := newTally() // a row of the list, a document, a statement Vedette cannot read: counted, never stored
	tl.Rejected, tl.Accepted = st.Rejected, st.Accepted
	for _, r := range st.Reasons {
		tl.order, tl.counts[r.Reason], tl.examples[r.Reason] = append(tl.order, r.Reason), r.Count, r.Example
	}
	read := map[string][]DistroFix{}
	learned, asked, failed, inRow := 0, 0, 0, 0
	var stop error
	budget := vexReadBudget // the reading's own budget, inside the pull's: when it ends, what was read is kept
	if dl, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(dl)-vexAfterRead)
	}
	rctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var last time.Time
	for _, c := range due {
		if asked == vexDocsPerPull {
			break
		}
		if asked > 0 { // at most four requests a second, counted from the start of the last one
			if err := s.sleep(rctx, vexPause-s.now().Sub(last)); err != nil {
				if ctx.Err() != nil {
					return p, err
				}
				break // the reading's budget is spent
			}
		}
		if rctx.Err() != nil {
			break
		}
		asked++
		last = s.now()
		dctx, dcancel := context.WithTimeout(rctx, vexDocTimeout)
		res, named, n, answer, err := s.readVEXDoc(dctx, list, c, listing.docs[c], tl)
		timedOut := dctx.Err() != nil // this document's own time, or the reading's, ran out
		dcancel()
		if ctx.Err() != nil {
			return p, ctx.Err()
		}
		if answer >= vexFailed && timedOut && rctx.Err() != nil { // the reading's budget ended during this document: it goes on next time
			asked--
			break
		}
		if answer >= vexFailed && timedOut { // its own time ran out (a large document on a slow line): the others go on
			answer, err = vexFailed, &Error{Err: context.DeadlineExceeded, Detail: fmt.Sprintf("No whole answer within %s.", vexDocTimeout)}
		}
		bytes += n
		if answer == vexCorrupt && vexRetryOf(mem, c, listing.docs[c]).Corrupt+1 >= vexCorruptPulls {
			answer = vexBad // it did not decode at vexCorruptPulls pulls in a row: the document itself is broken
		}
		settled := true // the document's answer stands until the list shows another change
		switch answer {
		case vexReadOK:
			read[c] = res
			mem.Read[c], mem.Named[c] = listing.docs[c], named
			delete(mem.Skip, c)
		case vexGone:
			mem.Skip[c] = listing.docs[c]
			forgetVEXCopy(&mem, c, listing.docs[c])
			tl.reject(0, "%s: Red Hat's list names the document, but it is not there", c)
		case vexBad:
			mem.Skip[c] = listing.docs[c]
			forgetVEXCopy(&mem, c, listing.docs[c])
			if errors.Is(err, ErrTooLarge) {
				tl.reject(0, "%s: the document is larger than Vedette reads", c)
			} else {
				tl.reject(0, "%s: the document could not be read: %s", c, userError(err, ""))
			}
		case vexFailed, vexCorrupt, vexBroken:
			r := vexRetryOf(mem, c, listing.docs[c])
			r.N++
			if answer == vexCorrupt {
				r.Corrupt++
			} else {
				r.Corrupt = 0
			}
			mem.Retry[c] = r
			failed++
			settled = false
			if answer == vexBroken {
				stop = err
				break
			}
			why := userError(err, src.URL)
			tl.reject(0, "%s: the document could not be fetched and is asked again at the next pull: %s", c, why)
			if inRow++; inRow == vexFailsInRow {
				stop = &Error{Err: err, Detail: fmt.Sprintf("%s documents in a row could not be fetched (the last: %s)", grouped(vexFailsInRow),
					strings.TrimSuffix(why, "."))}
			}
		}
		if settled {
			delete(mem.Retry, c)
			learned++
			inRow = 0
		}
		if stop != nil {
			break
		}
	}
	if stop != nil && learned == 0 {
		if failed > 0 { // the documents that failed go after the others at the next pull, though this one fails
			if err := writeDB(ctx, s.st.db, func(tx *sql.Tx) error { return saveVEXMemory(ctx, tx, mem, s.now()) }); err != nil {
				return p, err
			}
		}
		return p, stop
	}
	if stop != nil {
		tl.reject(0, "Stopped reading the documents: %s; the rest are read at the next check", userError(stop, ""))
	}
	keep := make(map[string]bool, len(want))
	var rows []DistroFix
	for _, c := range want {
		keep[c] = true
		switch r, ok := read[c]; {
		case ok:
			rows = append(rows, r...)
		case vexStale(c, listing.docs, mem): // Red Hat's word now may differ: its fixes stand, its statements no longer count
			rows = append(rows, slices.DeleteFunc(slices.Clone(stored[c]), func(f DistroFix) bool { return f.Status != DistroFixed })...)
		default:
			rows = append(rows, stored[c]...)
		}
	}
	for c := range mem.Read {
		if !keep[c] {
			delete(mem.Read, c)
		}
	}
	for c := range mem.Skip {
		if !keep[c] {
			delete(mem.Skip, c)
		}
	}
	for c := range mem.Retry {
		if !keep[c] {
			delete(mem.Retry, c)
		}
	}
	for c := range mem.Named { // only a document held at the copy the list names now has its releases kept
		if !keep[c] || mem.Read[c] != listing.docs[c] {
			delete(mem.Named, c)
		}
	}
	mem.ListAt = ""
	for _, t := range listing.docs {
		mem.ListAt = max(mem.ListAt, t) // RFC 3339 in UTC: the text orders as the time does
	}
	mem.Owed = len(due) - asked
	mem.Loaded = mem.Loaded || mem.Owed == 0
	kevSet := make(map[string]bool, len(cisa))
	for _, c := range cisa {
		kevSet[c] = true
	}
	p.out = outcome{OK: true, ETag: listing.etag, LastModif: listing.lastModified}
	p.out.fill(tl.stats(), len(rows))
	p.out.Bytes = bytes
	p.distro, p.hasDistro, p.distroKEV, p.distroKeep = rows, true, kevSet, nil
	p.vexMem, p.vexList, p.vexFirstLoad = &mem, listing, firstLoad
	s.Log.InfoContext(ctx, "feeds: Red Hat VEX pull read", "feed", src.ID, "wanted", len(want), "due", len(due), "asked", asked, "read", len(read),
		"failed", failed, "owed", mem.Owed, "rows", len(rows))
	return p, nil
}

// forgetVEXCopy drops what the box held of cve's copy at (a document the list names that is now gone or cannot be read): its releases,
// and the read itself when it is of that very copy, so the stored statements stop counting (vexStale reads the skip).
func forgetVEXCopy(mem *vexMemory, cve, at string) {
	delete(mem.Named, cve)
	if mem.Read[cve] == at {
		delete(mem.Read, cve)
	}
}

// vexStale says the stored rows of cve are of a copy of its document Red Hat no longer serves as its word: the list no longer names
// the document (withdrawn), or the newer copy it names was skipped (gone, unreadable, too large) or failed vexStaleRuns pulls in a row.
// Its "not affected" and "affected" then no longer count (a "not affected" may have become "affected" in the copy the box cannot read,
// and a closing proof must not rest on it); a fixed build stays fixed.
func vexStale(cve string, listed map[string]string, mem vexMemory) bool {
	at, ok := listed[cve]
	switch {
	case !ok:
		return true
	case mem.Read[cve] == at:
		return false
	case mem.Skip[cve] == at:
		return true
	}
	return vexRetryOf(mem, cve, at).N >= vexStaleRuns
}

// vexRetryOf is the failures of cve's document so far, counted afresh when the list shows another change (at) than the one that failed.
func vexRetryOf(mem vexMemory, cve, at string) vexRetry {
	if r, ok := mem.Retry[cve]; ok && r.At == at {
		return r
	}
	return vexRetry{At: at}
}

// vexOwed is how many documents the last pull of the feed left to read (vexMemory.Owed); 0 when none or unknown.
func (s *Store) vexOwed(ctx context.Context, src sourceRow) int {
	m, err := vexMemoryOf(ctx, s.db.Reader())
	if err != nil || m.URL != src.URL {
		return 0
	}
	return m.Owed
}

// vexOwedNote is the Feeds page line of the feed while documents are still to read.
func vexOwedNote(n int) string {
	d := "documents are"
	if n == 1 {
		d = "document is"
	}
	return fmt.Sprintf("Partly loaded: %s of Red Hat's VEX %s still to read. Vedette reads up to %s at each check.", grouped(n), d, grouped(vexDocsPerPull))
}
