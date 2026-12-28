package findings

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/content/cpenames"
	"github.com/knt048/vedette/content/programs"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// The match pass compares every device with every CVE of the catalogue that names a product it runs, in one pass: the exploited
// lists' entries and every other catalogue CVE alike. A CVE that matches with version evidence is a finding whatever its urgency;
// the urgency of the finding says how much it matters. There is no second list and no plan kept in memory.

// MatchScope is what the devices run, as the match pass asks the catalogue for it (Feeds.MatchSet): the products their software lines
// are known by (CPE, inventory name, aliases, the names a CVE record writes), and the CVEs findings holds a finding for
// (Pinned), which are compared whatever the devices run now, so a finding whose software went is judged gone.
type MatchScope struct {
	keys    map[string]bool               // productid.NormKey of vendor and product
	loose   map[string]bool               // the lines' loose names (identity.fold): productid.MakerKey + "|" + productid.ProductStem
	makers  map[string]bool               // the MakerKey of each loose name
	further map[string][]*productid.Names // the lines' further names (nameforms.go), by their index keys
	prefix  []identity                    // aliases that match every product starting with them
	windows bool                          // a Windows release row: every Microsoft Windows product
	winRels map[string]bool               // the NVD product names of the devices' Windows releases ("windows_11_23h2")
	records map[string]bool               // the lines' names as a CVE record writes them (recordIdentity)
	fw      scopeNames                    // the devices' own firmware lines (firmware.go): the products their models name, whatever grammar a list writes them in
	devices bool                          // the scope is the match of one or more devices, even ones whose lines name no product
	// Pinned are the CVEs of the findings the devices have (any state).
	Pinned []string
	// Packages are the devices' distribution packages as the distributions' security data names them (DevicePackages): a CVE a
	// distribution fixed in one of them is compared even before NVD names the upstream product.
	Packages []DistroPackage
}

// DistroPackage is a source package of one release as the distributions' security data names it.
type DistroPackage struct{ Distro, Release, Package string }

// NewMatchScope collects the products of every software line of assets, the network OS they state included.
func NewMatchScope(assets []Asset, pinned []string) MatchScope {
	sc := MatchScope{keys: map[string]bool{}, loose: map[string]bool{}, makers: map[string]bool{}, further: map[string][]*productid.Names{}, records: map[string]bool{}, fw: scopeNames{}, Pinned: pinned, devices: len(assets) > 0}
	seenPkg := map[DistroPackage]bool{}
	for _, a := range assets {
		if d, rel, pkgs := DevicePackages(a); d != "" {
			for _, p := range pkgs {
				if k := (DistroPackage{Distro: d, Release: rel, Package: p}); !seenPkg[k] {
					seenPkg[k] = true
					sc.Packages = append(sc.Packages, k)
				}
			}
		}
		for _, s := range deviceSoftware(a) {
			in := swInfoOn(s, a)
			if wd, win := winDevice(in); win {
				sc.windows = true
				if sc.winRels == nil {
					sc.winRels = map[string]bool{}
				}
				sc.winRels[wd.rel.Product] = true
			}
			if in.hasCPE {
				v, _ := in.cpe.Vendor.Literal()
				p, _ := in.cpe.Product.Literal()
				sc.keys[productid.NormKey(v, p)] = true
			}
			for _, id := range in.ids {
				if id.fw != nil {
					sc.fw.add(id.fw)
					continue
				}
				if id.record {
					sc.records[productid.NormKey(id.vendor, id.product)] = true
					continue
				}
				if id.prefix {
					sc.prefix = append(sc.prefix, id)
					continue
				}
				if id.fold {
					sc.loose[productid.NormKey(id.vendor, id.product)], sc.makers[id.vendor] = true, true
					continue
				}
				sc.keys[productid.NormKey(id.vendor, id.product)] = true
			}
			if in.further != nil {
				for _, k := range in.further.Keys() {
					if !slices.Contains(sc.further[k], in.further.Names) { // a fleet's computers share them
						sc.further[k] = append(sc.further[k], in.further.Names)
					}
				}
			}
		}
	}
	return sc
}

// Keep says whether a catalogue range names a product of the scope: vendor and product as the matcher reads the range (a CPE's
// names, or a CVE record's product key as the catalogue resolves it, feeds' MatchName); record says the range is a CVE record's
// without a CPE, which also reaches a line by the names a record writes (recordIdentity).
func (sc MatchScope) Keep(vendor, product string, record bool) bool {
	return sc.keep(vendor, product, record, false)
}

// KeepOld is Keep for the older CVEs feeds keeps for the devices' software (feeds old tier): the Windows rows are kept only for the
// releases the devices run, not for every Windows product.
func (sc MatchScope) KeepOld(vendor, product string, record bool) bool {
	return sc.keep(vendor, product, record, true)
}

func (sc MatchScope) keep(vendor, product string, record, narrow bool) bool {
	if narrow && oldTierSkips(productid.Norm(vendor), productid.Norm(product)) {
		return false
	}
	if sc.fw.keeps(vendor, product) {
		return true
	}
	v, p := productid.Norm(vendor), productid.Norm(product)
	if v == "" || p == "" {
		return false
	}
	if record && sc.records[productid.NormKey(v, p)] {
		return true
	}
	if sc.keys[productid.NormKey(v, p)] || sc.keys[productid.NormKey(v, productid.WithoutKind(p))] { // either spelling of a kind word (kindfold.go)
		return true
	}
	l := productid.ListedNameOf(vendor, product)
	if sc.makers[l.Maker] && sc.loose[productid.NormKey(l.Maker, l.Stem)] { // a line's loose name (withFold)
		return true
	}
	for _, k := range l.Keys() {
		if slices.ContainsFunc(sc.further[k], func(n *productid.Names) bool { return n.Reaches(&l) || n.Shares(&l) }) { // a shared name's row may be about it
			return true
		}
	}
	if sc.windows && v == "microsoft" && strings.HasPrefix(p, "windows") && (!narrow || sc.winRels[p]) {
		return true
	}
	for _, id := range sc.prefix {
		if id.matches(v, p) {
			return true
		}
	}
	return false
}

// linuxOSKeys are the productid.NormKey of the Linux operating systems (the kernel, the distributions NVD lists a package's CVE beside): the
// older CVEs feeds keeps for the devices' software leave them out (KeepOld), since the CVEs they are listed in are of other software, a
// distribution's package is judged by the distribution's data, and a kernel's upstream ranges decide nothing on a distribution's build.
var linuxOSKeys = func() map[string]bool {
	m := map[string]bool{"linux|linux": true, "linux|kernel": true}
	for name, family := range runningOnFamilies {
		if family != "linux" {
			continue
		}
		v, p, _ := strings.Cut(name, ":")
		m[productid.NormKey(v, p)] = true
		m[productid.NormKey(v, "linux")] = true // a CVE record's "Debian Linux"
	}
	return m
}()

// oldTierSkips says the (normalised) vendor and product are a Linux operating system.
func oldTierSkips(vendor, product string) bool {
	return linuxOSKeys[productid.NormKey(vendor, product)]
}

// scopeRule names the rule Keep reads a row's product by. Products holds it, so every box whose last fill of the older CVEs read under an
// earlier rule fills once more (feeds reads a fill for a name its last fill's scope lacks); a change of Keep's rule changes the name: 2 is
// the kind fold and the short model names of NVD's CPE dictionary (productid MatchModelOf), the stamp of whose data the name carries, so a
// regenerated alias file fills every box once more by itself; 3 is the loose name (a maker under any spelling, a product's stem); 5 the
// further names of a program line (productid.Names), which read NVD's dictionary and the reviewed names, so their stamps are carried too.
var scopeRule = "rule:names-6-" + productid.ModelAliasesStamp() + "-" + cpenames.Stamp() + "-" + programs.Stamp()

// Products are the names of the products the scope's devices run, one string each and sorted: a catalogue product (its key), a name a CVE
// record writes, a Windows release, a firmware line's model, an alias that matches a prefix, and the rule Keep reads them by (scopeRule).
// Never a distribution's package. feeds reads the first fill of the older CVEs for them (Reach.Products).
func (sc MatchScope) Products() []string {
	out := []string{scopeRule}
	for k := range sc.keys {
		if !linuxOSKeys[k] {
			out = append(out, k)
		}
	}
	for k := range sc.records {
		if !linuxOSKeys[k] {
			out = append(out, "record:"+k)
		}
	}
	for p := range sc.winRels {
		out = append(out, "windows:"+p)
	}
	for _, id := range sc.prefix {
		out = append(out, "prefix:"+productid.NormKey(id.vendor, id.product))
	}
	for maker, m := range sc.fw {
		for tok := range m.models {
			out = append(out, "firmware:"+maker+":"+tok)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// PinnedOnly says the scope is pinned CVEs alone, of no device (NewMatchScope(nil, pinned)): a reader of a few CVEs' entries. A device
// whose lines name no product is still a device: its match reads the reporting window and the whole exploited list.
func (sc MatchScope) PinnedOnly() bool {
	return !sc.devices && sc.Empty() && len(sc.records) == 0 && len(sc.Pinned) > 0
}

// Empty says the devices run nothing a range or a distribution's data could name.
func (sc MatchScope) Empty() bool {
	return len(sc.keys) == 0 && len(sc.loose) == 0 && len(sc.prefix) == 0 && len(sc.fw) == 0 && !sc.windows && len(sc.Packages) == 0
}

// matchSet is the list one pass compares with, indexed so that each device is compared only with the entries that can concern it:
// every exploited-list entry (CISA's key reaches a row by its name), the catalogue CVEs whose ranges name a vendor of one of its
// rows, and the catalogue CVEs a distribution's data states for one of its packages (whatever vendor the ranges name: Ubuntu's row
// of rabbitmq-server reaches the line its agent read, while NVD names the product under broadcom).
type matchSet struct {
	vulns    []Vuln
	listed   []int            // entries of an exploited list (Vendor set)
	byVendor map[string][]int // normalised CPE vendor -> entries of the catalogue naming it
	byMaker  map[string][]int // productid.MakerKey of a CPE vendor -> entries of the catalogue naming the maker under any spelling
	byPkg    map[string][]int // distribution|source package -> entries of the catalogue its data states anything about (Vuln.Distro)
	// listNames are the list names the catalogue's entries give a product, with their entries, and byName those by the keys a program's further
	// names find them by (productid.ListedName.Keys); read when a device with such a program is first asked for (named).
	nameOnce  sync.Once
	listNames []nameEntries
	byName    map[string][]int
	// backlog and recent are the CVEs of the set's backlog and recent entries (Service.judgedParts), split once per pass at splitAt;
	// every device's entries are split at the same time, so an entry that ages out of RecentKEV during the pass stays in one part.
	splitOnce       sync.Once
	splitAt         time.Time
	backlog, recent map[string]bool
	// hashes are the entries' hashes for the match stamps (entryHash), computed when first asked; hashed[i]: 1 done, 2 not hashable.
	// distroHashes are the entries' distroHash by distribution.
	hashes       [][32]byte
	hashed       []uint8
	distroHashes map[string][][32]byte
	// unnamed are the listed entries on no list: nothing in them names a product (NVD and the record have not yet, or never do), so no row
	// of a device reaches one but a package its distribution data names (devMatch.read, distroCandidates).
	unnamed map[int]bool
	// cves is the set's CVEs (what possibleItems reads as the exploited list), computed when first asked (cveSetOnce).
	cvesOnce sync.Once
	cves     map[string]bool
	// fwVendors are the set's vendors that are a derived firmware line's maker, by the line's maker name (vendorsOf).
	fwMu         sync.Mutex
	fwVendors    map[string][]string
	matchSetOnce // the distribution's rows and the exploited names the coverage reads (coverjudge.go)
	// hold is, by CVE outside the reporting window (Vuln.OutsideWindow), the devices and lines that hold a finding of it (windowHolds):
	// those lines read it in full, every other line for a sure finding only (Asset.windowLines, windowMode).
	hold windowHold
}

// cveSetOnce is the set's CVEs, computed once per pass.
func (m *matchSet) cveSetOnce() map[string]bool {
	m.cvesOnce.Do(func() { m.cves = cveSet(m.vulns) })
	return m.cves
}

// entryHash is a hash of what the match of any device reads of entry i (matchStamp): every field but the distributions' rows and state,
// which only a device with packages of one reads (distroHash), and its EPSS score, which only a finding reads (matchStamp). ok is false
// when it cannot be encoded.
func (m *matchSet) entryHash(i int) ([32]byte, bool) {
	if m.hashes == nil {
		m.hashes, m.hashed = make([][32]byte, len(m.vulns)), make([]uint8, len(m.vulns))
	}
	switch m.hashed[i] {
	case 1:
		return m.hashes[i], true
	case 2:
		return [32]byte{}, false
	}
	v := m.vulns[i]
	rows, loading := v.Distro, v.DistroLoading
	v.Distro, v.DistroLoading, v.DistroKept, v.DistroFirstLoad, v.DistroOn, v.DistroFresh = nil, nil, nil, nil, nil, nil
	if f := platformLimits[v.CVE].Fixed; f != nil { // read on any device: its own text may name the distribution (platformCheck)
		v.Distro, v.DistroLoading = rowsOfDistro(rows, f.Distro), map[string]bool{f.Distro: loading[f.Distro]}
	}
	v.EPSS = 0
	b, err := json.Marshal(v)
	if err != nil {
		m.hashed[i] = 2
		return [32]byte{}, false
	}
	m.hashes[i], m.hashed[i] = sha256.Sum256(b), 1
	return m.hashes[i], true
}

func rowsOfDistro(rows []DistroFix, distro string) (out []DistroFix) {
	for _, r := range rows {
		if r.Distro == distro {
			out = append(out, r)
		}
	}
	return out
}

// distroHash is a hash, by entry, of what the match of a device with packages of distribution d reads beside entryHash: the entry's rows
// of d's data and d's state (whether its feeds are on, loading, fresh and what they kept). ok is false when one cannot be encoded.
func (m *matchSet) distroHash(d string) (out [][32]byte, ok bool) {
	if out, ok = m.distroHashes[d]; ok {
		return out, true
	}
	out = make([][32]byte, len(m.vulns))
	var at [5]uintptr // the maps the last entry's state was read from: the entries of a pass share them
	var state []byte
	for i, v := range m.vulns {
		if now := [5]uintptr{mapAt(v.DistroLoading), mapAt(v.DistroKept), mapAt(v.DistroFirstLoad), mapAt(v.DistroOn), mapAt(v.DistroFresh)}; state == nil || now != at {
			b, err := json.Marshal([]any{v.DistroLoading[d], v.DistroKept[d], v.DistroFirstLoad[d], v.DistroOn[d], v.DistroFresh[d]})
			if err != nil {
				return nil, false
			}
			at, state = now, b
		}
		b := state
		if rows := rowsOfDistro(v.Distro, d); len(rows) > 0 {
			r, err := json.Marshal(rows)
			if err != nil {
				return nil, false
			}
			b = slices.Concat(state, r)
		}
		out[i] = sha256.Sum256(b)
	}
	if m.distroHashes == nil {
		m.distroHashes = map[string][][32]byte{}
	}
	m.distroHashes[d] = out
	return out, true
}

func mapAt[M ~map[K]V, K comparable, V any](m M) uintptr { return reflect.ValueOf(m).Pointer() }

func newMatchSet(vulns []Vuln) *matchSet {
	m := &matchSet{vulns: vulns, unnamed: map[int]bool{}, byVendor: map[string][]int{}, byMaker: map[string][]int{}, byPkg: map[string][]int{}}
	for i, v := range vulns {
		vendors := entryVendors(v)
		if v.Vendor != "" || v.Product != "" || len(vendors) == 0 {
			m.listed = append(m.listed, i)
			m.unnamed[i] = v.Vendor == "" && v.Product == ""
			continue
		}
		for _, vn := range vendors {
			if l := m.byVendor[vn]; len(l) == 0 || l[len(l)-1] != i {
				m.byVendor[vn] = append(l, i)
			}
		}
		for _, f := range v.Distro {
			if k := f.Distro + "|" + f.Package; len(m.byPkg[k]) == 0 || m.byPkg[k][len(m.byPkg[k])-1] != i {
				m.byPkg[k] = append(m.byPkg[k], i)
			}
		}
	}
	for vn, at := range m.byVendor { // a line's maker under another spelling than the rows' (devIdx)
		if mk := productid.MakerKey(vn); mk != "" && mk != vn {
			m.byMaker[mk] = append(m.byMaker[mk], at...)
		}
	}
	return m
}

// forDevice is the entries the matcher reads for a, in list order.
func (m *matchSet) forDevice(a Asset) []Vuln {
	if len(m.listed) == len(m.vulns) {
		return m.vulns
	}
	if out := pick(m.vulns, m.devIdx(a)); out != nil {
		return out
	}
	return []Vuln{}
}

// nameEntries is a name the catalogue's entries give a product, and those entries.
type nameEntries struct {
	name *productid.ListedName
	at   []int
}

// named are the catalogue's entries one of whose rows a further name of n reaches; an entry may repeat.
func (m *matchSet) named(n *productid.Names) (out []int) {
	m.indexNames()
	for _, k := range n.Keys() {
		for _, x := range m.byName[k] {
			if n.Reaches(m.listNames[x].name) {
				out = append(out, m.listNames[x].at...)
			}
		}
	}
	return out
}

// misnamed are the catalogue's entries that name a product the reviewed table says is another one than n's program: the device's match opens
// nothing of them, and its closing step takes back what such a name opened before (misnamedNote).
func (m *matchSet) misnamed(n *productid.Names) (out []int) {
	if !n.HasOthers() {
		return nil
	}
	m.indexNames()
	for _, k := range n.OtherKeys() {
		for _, x := range m.byName[k] {
			if n.Another(m.listNames[x].name) {
				out = append(out, m.listNames[x].at...)
			}
		}
	}
	return out
}

func (m *matchSet) indexNames() {
	m.nameOnce.Do(func() {
		m.byName = map[string][]int{}
		type name struct {
			vendor, product string
			addon           bool
		}
		seen := map[name]int{}
		listed := map[int]bool{}
		for _, i := range m.listed {
			listed[i] = true // every device reads it
		}
		for i, v := range m.vulns {
			if listed[i] {
				continue
			}
			eachListName(v, func(l *productid.ListedName) {
				id := name{l.Vendor, l.Product, l.Addon}
				at, ok := seen[id]
				if !ok {
					at = len(m.listNames)
					seen[id] = at
					m.listNames = append(m.listNames, nameEntries{name: l})
					for _, k := range l.Keys() {
						if x := m.byName[k]; len(x) == 0 || x[len(x)-1] != at {
							m.byName[k] = append(x, at)
						}
					}
				}
				if e := m.listNames[at].at; len(e) == 0 || e[len(e)-1] != i {
					m.listNames[at].at = append(e, i)
				}
			})
		}
	})
}

// devIdx is forDevice as indexes into the set: the entries that can concern a by what it runs, outside the reporting window too (each
// line reads those by its windowMode).
func (m *matchSet) devIdx(a Asset) []int {
	if len(m.listed) == len(m.vulns) {
		at := make([]int, len(m.vulns))
		for i := range at {
			at[i] = i
		}
		return at
	}
	at := slices.Clone(m.listed)
	seen := map[string]bool{}
	for _, s := range deviceSoftware(a) {
		vendors := rowVendors(s)
		if f := firmwareName(a, s); f != nil {
			vendors = append(vendors, m.vendorsOf(f)...)
		}
		for _, vn := range vendors {
			if seen[vn] {
				continue
			}
			seen[vn] = true
			at = append(at, m.byVendor[vn]...)
		}
		if mk := productid.MakerKey(s.Vendor); mk != "" && !seen[makerMark+mk] { // the rows of the line's maker under every spelling
			seen[makerMark+mk] = true
			at = append(at, m.byMaker[mk]...)
		}
		if n := furtherNames(s, vendorPackage(a.OS, s)); n != nil {
			at = append(append(at, m.named(n.Names)...), m.misnamed(n.Names)...)
		}
	}
	if len(m.byPkg) > 0 {
		if d, _, pkgs := DevicePackages(a); d != "" {
			for _, p := range pkgs {
				at = append(at, m.byPkg[d+"|"+p]...)
			}
		}
	}
	slices.Sort(at)
	return slices.Compact(at)
}

// pinnedCVEs is the CVEs findings holds a finding for (any state), sorted: the catalogue keeps them whatever their age (feeds'
// retention rule) and the match pass compares them whatever the devices run now.
func (s *Service) pinnedCVEs(ctx context.Context, assetID string) ([]string, error) {
	q, args := `SELECT DISTINCT cve FROM fnd_finding ORDER BY cve`, []any{}
	if assetID != "" {
		q, args = `SELECT DISTINCT cve FROM fnd_finding WHERE asset_id = ? ORDER BY cve`, []any{assetID}
	}
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the CVEs of the findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, fmt.Errorf("findings: reading the CVEs of the findings: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// PinnedCVEs is the CVEs any finding references (open or handled), read from db: feeds' catalogue keeps them whatever their age
// (feeds Deps.Pins), so nothing ages out from under a finding, its history or a report (selfcheck findings.cve_in_catalogue).
func PinnedCVEs(ctx context.Context, db *store.DB) ([]string, error) {
	rows, err := db.Reader().QueryContext(ctx, `SELECT DISTINCT cve FROM fnd_finding ORDER BY cve`)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the CVEs of the open findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, fmt.Errorf("findings: reading the CVEs of the open findings: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
