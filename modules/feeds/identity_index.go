package feeds

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/domainfence/proofat"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// The identity index (feeds_identity) proposes who made a package that no catalogue names, from the package's own metadata: the
// domain of its maintainer's address, the hosts of its homepage and of the repository it came from, and its archive or rpm vendor
// label. It is derived from data the box already pulls and is never edited by hand:
//
//   - the CVE Program's CNA list: each CNA it types a vendor or an open-source project, with the registrable domains of its contact and advisory addresses
//     (contact rows);
//   - the stored CVE records: the registrable domains a CNA's own records cite and other CNAs' records hardly ever do (reference
//     rows), and the vendor and product of every record row the CNA wrote as the vendor's own CNA (product rows, ownCNA).
//
// A package that a vendor builds in its own repository (a database server from the vendor's apt repository) is named in no
// catalogue; its maintainer's address is the vendor's domain, and the vendor's CNA lists that domain and writes the CVE records of
// the product. The index joins the two.
//
// The index only proposes. Every field it reads from a package is self-declared: any package can write any Maintainer, Homepage,
// apt Origin or rpm Vendor. A caller that identifies a package from these candidates holds a weak identity: it may open an
// "affected" pair from it, it must never decide "not affected" from it (a person confirms such an identity before it can close
// anything), and it must not use it for a package its distribution built (core/observe OriginDistribution), whose distribution's
// own data speaks for it. Several vendors or products for one package are a tie the caller resolves (or asks about), never the index.
// The contact rows alone are the CNA list's own word on its CNAs' domains, not a package's: VendorDomains reads them the other way,
// from a vendor to its domains.

const (
	// identityMaxDomains bounds the domains kept of one CNA of the list (the list's most: 7).
	identityMaxDomains = 16
	// identityPlatformCNAs: an address domain (not an e-mail domain) that more CNAs than this name is a platform many organizations
	// use (a code host, a bug bounty service, a hosted form), not an organization's own; it counts only for a CNA whose own e-mail
	// address is at that domain. Two CNAs of one company share their domains (two short names of one vendor), and stay.
	identityPlatformCNAs = 2
	// identityRefMin and identityRefShare: a domain a CNA's own records cite is that CNA's when at least identityRefMin of them cite
	// it and they are at least identityRefShare (in percent) of all records of any CNA citing it (a vendor's issue tracker is cited by
	// its own records; a code host, a researcher's blog or a mailing list archive by many CNAs').
	identityRefMin   = 2
	identityRefShare = 90
	// identityMaxProducts bounds the products returned for one vendor, those that fit the package's name first.
	identityMaxProducts = 500
	// identityMaxName bounds a package or source name read by IdentityCandidates.
	identityMaxName = 128
)

// Kinds of feeds_identity rows.
const (
	identityContact   = "contact"
	identityReference = "reference"
	identityProduct   = "product"
)

// distributionDomains are the registrable domains of the projects that build operating system distributions. A package maintained
// at one of these domains is the distribution's build (or a person's who also works on the distribution), never a sign of a vendor
// of its own: a domain here is never a signal, and a label naming a CNA with an address at one of them is not either. One row per
// distribution project, never per product.
var distributionDomains = map[string]bool{
	"debian.org": true, "debian.net": true, // Debian
	"ubuntu.com": true, "canonical.com": true, "launchpad.net": true, // Ubuntu and its build service
	"fedoraproject.org": true, "redhat.com": true, "centos.org": true, // Fedora, Red Hat Enterprise Linux, CentOS
	"rockylinux.org": true, "almalinux.org": true, // Rocky Linux, AlmaLinux
	"opensuse.org": true, "suse.com": true, "suse.de": true, // openSUSE, SUSE Linux Enterprise
	"alpinelinux.org": true, "archlinux.org": true, "gentoo.org": true, // Alpine, Arch, Gentoo
}

// sharedDomains are registrable domains of services that many unrelated organizations use for their projects: code hosts, mailing
// list services and hosted pages. Vendor repositories set them as a package's Homepage (a project page on a code host) or Maintainer
// (a code host's noreply address), and a CNA may have its own address there (the code host's CNA, a project whose security list is a
// hosted group), so the CNA list's platform rule (identityPlatformCNAs) keeps them. They say nothing about who made a package: a
// domain here is never a signal. One row per service.
var sharedDomains = map[string]bool{
	"github.com": true, "gitlab.com": true, "bitbucket.org": true, "sourceforge.net": true, // code hosts
	"codeberg.org": true, "gitee.com": true, "sr.ht": true, "pagure.io": true,
	"googlegroups.com": true, "groups.io": true, "openwall.com": true, // mailing list services and archives
	"sharepoint.com": true, // hosted pages and forms
}

// registrableDomain is the domain one label below the longest public suffix of host (the Public Suffix List with its private
// section: "mongodb.org" of repo.mongodb.org, "example.github.io" of a project page), "" for an address, a public suffix itself, or
// what is not a DNS name. Two hosts of one registrable domain are one owner's; two registrable domains are two owners as far as
// names tell (mongodb.com and mongodb.org are not joined by their names).
func registrableDomain(host string) string {
	h := observe.URLHost(host)
	if h == "" {
		return ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	d, ok := proofat.Registered(h)
	if !ok {
		return ""
	}
	return d
}

// mailRegistrable is the registrable domain of an e-mail address, "" when it is none.
func mailRegistrable(addr string) string {
	if !strings.Contains(addr, "@") {
		return ""
	}
	return registrableDomain(observe.MailDomain(addr))
}

// urlRegistrable is the registrable domain of an http(s) address, "" when it is none.
func urlRegistrable(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	return registrableDomain(u.Hostname())
}

// rawLink is an address of the CNA list ({"label": ..., "url": ...}).
type rawLink struct {
	URL string `json:"url"`
}

// rawCNAContact is the part of a list entry's contact data that is read: e-mail addresses and contact pages.
type rawCNAContact struct {
	Email []struct {
		Addr string `json:"emailAddr"`
	} `json:"email"`
	Contact []rawLink `json:"contact"`
	Form    []rawLink `json:"form"`
}

// cnaDomain is one contact row: a CNA's short name and a registrable domain of its addresses.
type cnaDomain struct{ Short, Domain string }

// entryDomains is the registrable domains of a list entry's e-mail addresses and of its other addresses (contact pages, forms,
// disclosure policy, advisories, alerts). A field the list writes in another shape is read as empty: it never refuses the list.
func entryDomains(c rawCNA) (mail, web []string) {
	var contacts []rawCNAContact
	_ = json.Unmarshal(c.Contact, &contacts)
	var policy []rawLink
	_ = json.Unmarshal(c.DisclosurePolicy, &policy)
	var adv struct{ Alerts, Advisories []rawLink }
	_ = json.Unmarshal(c.SecurityAdvisories, &adv)
	add := func(list []string, d string) []string {
		if d == "" || slices.Contains(list, d) {
			return list
		}
		return append(list, d)
	}
	links := slices.Concat(policy, adv.Alerts, adv.Advisories)
	for _, ct := range contacts {
		for _, e := range ct.Email {
			mail = add(mail, mailRegistrable(e.Addr))
		}
		links = append(links, ct.Contact...)
		links = append(links, ct.Form...)
	}
	for _, l := range links {
		web = add(web, urlRegistrable(l.URL))
	}
	return mail, web
}

// cnaDomainsOf is the contact rows of a list: for each CNA kept (rows) that the list types a vendor or an open-source project
// (cnaMaker), the registrable domains of its e-mail addresses, and those of its other addresses that are not a platform's
// (identityPlatformCNAs, counted over every entry of the list), at most identityMaxDomains, e-mail domains first. The rows come
// sorted. A scope that also takes others' reports "unless covered by another CNA" (cnaCoordinator) does not matter here: it limits
// which CVEs the CNA assigns, not who makes the products it ships, so its own domains stay its own.
func cnaDomainsOf(raw []rawCNA, rows []cnaRow) []cnaDomain {
	kept := map[string]bool{}
	for _, r := range rows {
		kept[r.Short] = true
	}
	type doms struct{ mail, web []string }
	of := map[string]doms{}
	named := map[string]map[string]bool{} // domain: the short names naming it
	for _, c := range raw {
		short := strings.ToLower(strings.TrimSpace(c.ShortName))
		if short == "" {
			continue
		}
		mail, web := entryDomains(c)
		for _, d := range slices.Concat(mail, web) {
			if named[d] == nil {
				named[d] = map[string]bool{}
			}
			named[d][short] = true
		}
		if kept[short] && cnaMaker(c.CNA.Type) {
			of[short] = doms{mail, web}
		}
	}
	var out []cnaDomain
	for _, short := range slices.Sorted(maps.Keys(of)) {
		d := of[short]
		list := slices.Clone(d.mail)
		for _, w := range d.web {
			if !slices.Contains(list, w) && len(named[w]) <= identityPlatformCNAs {
				list = append(list, w)
			}
		}
		if len(list) > identityMaxDomains {
			list = list[:identityMaxDomains]
		}
		slices.Sort(list)
		for _, dom := range list {
			out = append(out, cnaDomain{Short: short, Domain: dom})
		}
	}
	return out
}

// applyIdentityContacts replaces the contact rows of the index with those of a list just read.
func applyIdentityContacts(ctx context.Context, tx *sql.Tx, rows []cnaDomain) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_identity WHERE kind = 'contact'`); err != nil {
		return fmt.Errorf("feeds: clear identity contacts: %w", err)
	}
	for _, r := range rows {
		if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_identity (cna, kind, domain) VALUES (?, 'contact', ?) ON CONFLICT DO NOTHING`,
			r.Short, r.Domain); err != nil {
			return fmt.Errorf("feeds: store identity contact: %w", err)
		}
	}
	return nil
}

// identityContactsStored says whether the index holds contact rows (a box that stored the CNA list before it kept them reads the
// whole list again once, not conditionally).
func identityContactsStored(ctx context.Context, q *sql.DB) (bool, error) {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM feeds_identity WHERE kind = 'contact')`).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("feeds: read identity contacts: %w", err)
	}
	return ok, nil
}

// identityRow is one reference or product row of the index.
type identityRow struct {
	CNA, Kind, Domain, Vendor, Product string
	CPE                                string
	Records                            int
}

func (r identityRow) key() string {
	return r.CNA + "\x1f" + r.Kind + "\x1f" + r.Domain + "\x1f" + r.Vendor + "\x1f" + r.Product
}

// identityStats is what one rebuild of the index left in it.
type identityStats struct{ Contacts, References, Products, Written int }

// refAuthority is the authority part of a feeds_cve_ref url (alias f) in lower case: what lies between "://" and the first "/"
// (user, host and port; the host is taken out in Go). Grouped in SQL, the references of the whole catalogue come to a few thousand
// rows.
const refAuthority = `lower(substr(substr(f.url, instr(f.url, '://') + 3), 1, instr(substr(f.url, instr(f.url, '://') + 3) || '/', '/') - 1))`

// rebuildIdentity derives the reference and product rows of the index from the stored records and the CNA list, and writes what
// changed. It reads outside the write transaction (a rebuild that races a pull is put right by the next one) and keeps in memory only
// the grouped rows (tens of thousands of short strings while it runs, nothing after).
func rebuildIdentity(ctx context.Context, db *store.DB) (identityStats, error) {
	var st identityStats
	q := db.Reader()
	orgs, err := identityOrgs(ctx, q, true)
	if err != nil {
		return st, err
	}
	want := map[string]identityRow{}
	own := map[string]bool{} // assigner + "\x1f" + vendor of the rows the assigner wrote as the vendor's own CNA
	rows, err := q.QueryContext(ctx, `SELECT lower(c.assigner), r.vendor, r.product, count(DISTINCT r.cve), ifnull(min(nullif(r.cpe, '')), ''),
	ifnull(max(nullif(r.cpe, '')), '')
FROM feeds_cve_range r JOIN feeds_cve c ON c.cve = r.cve
WHERE r.origin = 'cna' AND c.assigner <> '' AND r.vendor <> '' AND r.product <> ''
GROUP BY 1, 2, 3`)
	if err != nil {
		return st, fmt.Errorf("feeds: read identity products: %w", err)
	}
	for rows.Next() {
		var r identityRow
		var cpeMax string
		if err := rows.Scan(&r.CNA, &r.Vendor, &r.Product, &r.Records, &r.CPE, &cpeMax); err != nil {
			_ = rows.Close()
			return st, fmt.Errorf("feeds: read identity products: %w", err)
		}
		if !identityCNA(r.CNA) || !ownCNA(r.CNA, r.Vendor, orgs[r.CNA]) {
			continue
		}
		if r.CPE != cpeMax { // rows of several CPEs: none is the product's
			r.CPE = ""
		}
		r.Kind = identityProduct
		want[r.key()] = r
		own[r.CNA+"\x1f"+r.Vendor] = true
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return st, fmt.Errorf("feeds: read identity products: %w", err)
	}
	refs, err := identityRefs(ctx, q, own)
	if err != nil {
		return st, err
	}
	for _, r := range refs {
		want[r.key()] = r
	}
	have := map[string]identityRow{}
	hrows, err := q.QueryContext(ctx, `SELECT cna, kind, domain, vendor, product, cpe, records FROM feeds_identity WHERE kind IN ('reference', 'product')`)
	if err != nil {
		return st, fmt.Errorf("feeds: read identity index: %w", err)
	}
	for hrows.Next() {
		var r identityRow
		if err := hrows.Scan(&r.CNA, &r.Kind, &r.Domain, &r.Vendor, &r.Product, &r.CPE, &r.Records); err != nil {
			_ = hrows.Close()
			return st, fmt.Errorf("feeds: read identity index: %w", err)
		}
		have[r.key()] = r
	}
	if err := errors.Join(hrows.Err(), hrows.Close()); err != nil {
		return st, fmt.Errorf("feeds: read identity index: %w", err)
	}
	err = writeDB(ctx, db, func(tx *sql.Tx) error {
		for k, r := range have {
			if _, ok := want[k]; ok {
				continue
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_identity WHERE cna = ? AND kind = ? AND domain = ? AND vendor = ? AND product = ?`,
				r.CNA, r.Kind, r.Domain, r.Vendor, r.Product); err != nil {
				return fmt.Errorf("feeds: drop identity row: %w", err)
			}
			st.Written++
		}
		for k, r := range want {
			if h, ok := have[k]; ok && h == r {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_identity (cna, kind, domain, vendor, product, cpe, records) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (cna, kind, domain, vendor, product) DO UPDATE SET cpe = excluded.cpe, records = excluded.records`,
				r.CNA, r.Kind, r.Domain, r.Vendor, r.Product, r.CPE, r.Records); err != nil {
				return fmt.Errorf("feeds: store identity row: %w", err)
			}
			st.Written++
		}
		return tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE kind = 'contact'), count(*) FILTER (WHERE kind = 'reference'),
	count(*) FILTER (WHERE kind = 'product') FROM feeds_identity`).Scan(&st.Contacts, &st.References, &st.Products)
	})
	return st, err
}

// identityCNA says a short name fits the table (lower case, 1 to 64 bytes).
func identityCNA(s string) bool { return s != "" && len(s) <= cnaMaxShort && s == strings.ToLower(s) }

// identityOrgs is the organization of each CNA of the stored list; with vendorOnly, of each that may be a vendor (ownCNA's third
// rule, which a coordinator's organization name never passes).
func identityOrgs(ctx context.Context, q *sql.DB, vendorOnly bool) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT short_name, organization FROM feeds_cna WHERE may_be_vendor = 1 OR ?`, !vendorOnly)
	if err != nil {
		return nil, fmt.Errorf("feeds: read CNAs: %w", err)
	}
	out := map[string]string{}
	for rows.Next() {
		var s, o string
		if err := rows.Scan(&s, &o); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("feeds: read CNAs: %w", err)
		}
		out[s] = o
	}
	return out, errors.Join(rows.Err(), rows.Close())
}

// identityRefs is the reference rows: per CNA, the registrable domains its own records (a row the CNA wrote as the vendor's own,
// own) cite at least identityRefMin times, where those records are at least identityRefShare percent of all records citing the
// domain. Only the CNA's container's references count (an ADP's are another party's).
func identityRefs(ctx context.Context, q *sql.DB, own map[string]bool) ([]identityRow, error) {
	total := map[string]int{}           // domain: records of any CNA citing it
	mine := map[string]map[string]int{} // domain: CNA: its own records citing it
	read := func(query string, each func(cna, vendor, domain string, n int)) error {
		rows, err := q.QueryContext(ctx, query)
		if err != nil {
			return fmt.Errorf("feeds: read identity references: %w", err)
		}
		for rows.Next() {
			var cna, vendor, auth string
			var n int
			if err := rows.Scan(&cna, &vendor, &auth, &n); err != nil {
				_ = rows.Close()
				return fmt.Errorf("feeds: read identity references: %w", err)
			}
			if d := registrableDomain(auth); d != "" {
				each(cna, vendor, d, n)
			}
		}
		return errors.Join(rows.Err(), rows.Close())
	}
	perCNA := map[string]int{} // cna + domain: records of the CNA citing the domain, own or not (a bound of the own count)
	if err := read(`SELECT lower(c.assigner), '', `+refAuthority+`, count(DISTINCT f.cve) FROM feeds_cve_ref f JOIN feeds_cve c ON c.cve = f.cve
WHERE f.source = 'cna' AND c.assigner <> '' GROUP BY 1, 3`, func(cna, _, d string, n int) {
		total[d] += n
		perCNA[cna+"\x1f"+d] += n
	}); err != nil {
		return nil, err
	}
	if err := read(`SELECT lower(c.assigner), r.vendor, `+refAuthority+`, count(DISTINCT f.cve) FROM feeds_cve_ref f JOIN feeds_cve c ON c.cve = f.cve
JOIN (SELECT DISTINCT cve, vendor FROM feeds_cve_range WHERE origin = 'cna') r ON r.cve = f.cve
WHERE f.source = 'cna' AND c.assigner <> '' GROUP BY 1, 2, 3`, func(cna, vendor, d string, n int) {
		if !own[cna+"\x1f"+vendor] {
			return
		}
		if mine[d] == nil {
			mine[d] = map[string]int{}
		}
		mine[d][cna] += n
	}); err != nil {
		return nil, err
	}
	var out []identityRow
	for d, by := range mine {
		for cna, n := range by {
			n = min(n, perCNA[cna+"\x1f"+d]) // a record of two own vendors is one record
			if n >= identityRefMin && n*100 >= identityRefShare*total[d] && identityCNA(cna) {
				out = append(out, identityRow{CNA: cna, Kind: identityReference, Domain: d, Records: n})
			}
		}
	}
	return out, nil
}

// identityRebuildEvery is how often at most the CVE records' changes rebuild the index (the records feed changes rows nearly every
// hour; a new product of a vendor waits at most this long). A change of the CNA list rebuilds it at once, and so does the first change
// after the box starts.
const identityRebuildEvery = 6 * time.Hour

// identityGate holds the rebuild a pull asked for until the pull's events are out (identityAfterPull).
type identityGate struct {
	mu    sync.Mutex
	feed  string    // the feed whose pull asked for a rebuild; "" when none waits
	cna   bool      // the CNA list changed: rebuild whatever the time
	built time.Time // when this process last rebuilt the index; zero before the first
}

// identityWanted notes that a good pull changed what the index reads: the CNA list (cna), or the CVE records' rows.
func (s *Service) identityWanted(feed string, cna bool) {
	s.identity.mu.Lock()
	defer s.identity.mu.Unlock()
	s.identity.feed, s.identity.cna = feed, s.identity.cna || cna
}

// identityAfterPull rebuilds the index, after a pull's events went out, when a pull asked for it: at once for a change of the CNA
// list, at most every identityRebuildEvery for the records. A failure is logged and the index kept as it was (nothing decides from
// it).
func (s *Service) identityAfterPull(ctx context.Context) {
	g := &s.identity
	g.mu.Lock()
	now := s.now()
	due := g.feed != "" && (g.cna || g.built.IsZero() || now.Sub(g.built) >= identityRebuildEvery)
	feed := g.feed
	if due {
		g.feed, g.cna, g.built = "", false, now
	}
	g.mu.Unlock()
	if !due {
		return
	}
	st, err := rebuildIdentity(ctx, s.DB)
	if err != nil {
		s.Log.ErrorContext(ctx, "rebuilding the identity index failed", "feed", feed, "error", err)
		return
	}
	s.Log.InfoContext(ctx, "identity index rebuilt", "feed", feed, "contacts", st.Contacts, "references", st.References,
		"products", st.Products, "written", st.Written)
}

// IdentityQuery is what one installed package says about who made it: its names and its own metadata (core/observe PkgMeta, as the
// inventory keeps it). Every field may be empty.
type IdentityQuery struct {
	Package string // the binary package's name
	Source  string // its source package's name
	Maint   string // the domain of its maintainer's (deb) or packager's (rpm) address
	Home    string // the host of its homepage
	Repo    string // the host of the repository its installed version came from
	Label   string // the apt archive's Origin label or the rpm Vendor tag
}

// Fields of IdentityQuery a signal comes from (IdentitySignal.Field).
const (
	IdentityMaintainer = "maintainer"
	IdentityHomepage   = "homepage"
	IdentityRepository = "repository"
	IdentityLabel      = "label"
)

// How a signal reached a CNA (IdentitySignal.Via).
const (
	IdentityViaContact      = "contact"      // a domain of the CNA's own addresses in the CVE Program's CNA list
	IdentityViaReference    = "reference"    // a domain the CNA's own records cite and others' hardly ever do
	IdentityViaOrganization = "organization" // the label is a form of the CNA's organization name (cnaOrgForms)
)

// IdentitySignal is one field of the package that points at a CNA.
type IdentitySignal struct {
	Field  string // IdentityMaintainer, IdentityHomepage, IdentityRepository or IdentityLabel
	Domain string // the registrable domain that matched ("" for a label)
	Via    string // IdentityViaContact, IdentityViaReference or IdentityViaOrganization
}

// IdentityProduct is one product the CNA's own records name.
type IdentityProduct struct {
	Vendor, Product string // the record rows' vendor and product as feeds_cve_range stores them (the keys the matcher reads)
	CPE             string // the one CPE the rows give, "" when none or several
	Records         int    // the CNA's stored records naming it
	// Fit is how many words of the package's (or source's) name, beyond the vendor's own name, the product's name spells in a row:
	// "widgetserver" fits acme-widget-server with 2, "server" fits mongodb-org-server with 1, a product named after the vendor fits
	// with 0, and a product whose name the package name does not spell is -1. A larger fit is a more specific product; which one
	// wins, and what a tie means, is the caller's.
	Fit int
	// Left is the words of the package's own name that neither the vendor's name, nor a number, nor the product's spelling there
	// accounts for: "pgvector" of postgresql-16-pgvector for the product "postgresql", none of postgresql-16. A product of Fit 0
	// with words left is not that package's identity (an extension or plug-in shipped beside the vendor's product).
	Left []string
}

// IdentityVendor is one CNA a package's metadata points at, with the signals that point there and the products of its own records.
type IdentityVendor struct {
	CNA          string // the CNA's short name (a record's assignerShortName, lower case)
	Organization string // its organization name as the CNA list writes it ("" when the list no longer holds it)
	Signals      []IdentitySignal
	Products     []IdentityProduct // by Fit, then Records, then name; at most identityMaxProducts
}

// IdentityAnswer is the candidates of one package.
type IdentityAnswer struct {
	Vendors []IdentityVendor // by the number of signals, then short name
	// Distribution names the fields whose domain is a distribution project's (distributionDomains): they point at no vendor.
	Distribution []string
}

// IdentityCandidates proposes the vendors and products a package's metadata points at (see the top of this file: the answer is a
// weak identity; a tie of vendors or products is the caller's to resolve). It reads only the index, by the package's registrable
// domains and label; a package without metadata gets no candidate.
//
// A signal names a vendor, never a product. One repository or vendor domain ships the vendor's product beside add-ons of other
// projects (apt.postgresql.org: postgresql-16 and postgresql-16-pgvector both point at PostgreSQL), so a caller takes a product only
// when the package's name fits it (IdentityProduct.Fit >= 1, or Fit 0 with no word Left): the server's CVEs must never open on an
// extension. A repository host that neither the maintainer nor the homepage agrees with is the weakest signal.
func (s *Store) IdentityCandidates(ctx context.Context, q IdentityQuery) (IdentityAnswer, error) {
	var ans IdentityAnswer
	q.Package, q.Source = identityName(q.Package), identityName(q.Source)
	byCNA := map[string]*IdentityVendor{}
	addSignal := func(cna string, sig IdentitySignal) {
		v := byCNA[cna]
		if v == nil {
			v = &IdentityVendor{CNA: cna}
			byCNA[cna] = v
		}
		if !slices.Contains(v.Signals, sig) {
			v.Signals = append(v.Signals, sig)
		}
	}
	r := s.db.Reader()
	distroCNA := map[string]bool{} // CNAs with an address at a distribution's domain
	if err := eachRow(ctx, r, `SELECT DISTINCT cna FROM feeds_identity WHERE kind = 'contact' AND domain IN (SELECT value FROM json_each(?))`,
		[]any{distributionDomainsJSON()}, func(sc func(...any) error) error {
			var cna string
			if err := sc(&cna); err != nil {
				return err
			}
			distroCNA[cna] = true
			return nil
		}); err != nil {
		return ans, err
	}
	for _, f := range []struct{ field, host string }{{IdentityMaintainer, q.Maint}, {IdentityHomepage, q.Home}, {IdentityRepository, q.Repo}} {
		d := registrableDomain(f.host)
		if d == "" || sharedDomains[d] {
			continue
		}
		if distributionDomains[d] {
			ans.Distribution = append(ans.Distribution, f.field)
			continue
		}
		if err := eachRow(ctx, r, `SELECT cna, kind FROM feeds_identity WHERE domain = ? AND kind IN ('contact', 'reference')`, []any{d},
			func(sc func(...any) error) error {
				var cna, kind string
				if err := sc(&cna, &kind); err != nil {
					return err
				}
				if !distroCNA[cna] {
					addSignal(cna, IdentitySignal{Field: f.field, Domain: d, Via: kind})
				}
				return nil
			}); err != nil {
			return ans, err
		}
	}
	orgs, err := identityOrgs(ctx, r, false)
	if err != nil {
		return ans, err
	}
	if label := identityLabel(q.Label); label != "" {
		makers := map[string]bool{} // the CNAs with contact rows: those the list types a vendor or an open-source project
		if err := eachRow(ctx, r, `SELECT DISTINCT cna FROM feeds_identity WHERE kind = 'contact'`, nil, func(sc func(...any) error) error {
			var cna string
			if err := sc(&cna); err != nil {
				return err
			}
			makers[cna] = true
			return nil
		}); err != nil {
			return ans, err
		}
		for _, cna := range slices.Sorted(maps.Keys(makers)) {
			if !distroCNA[cna] && slices.Contains(orgFormsOf(orgs[cna]), label) {
				addSignal(cna, IdentitySignal{Field: IdentityLabel, Via: IdentityViaOrganization})
			}
		}
	}
	words := [][]string{nameWords(q.Package), nameWords(q.Source)}
	for cna, v := range byCNA {
		v.Organization = orgs[cna]
		if err := eachRow(ctx, r, `SELECT vendor, product, cpe, records FROM feeds_identity WHERE cna = ? AND kind = 'product'`, []any{cna},
			func(sc func(...any) error) error {
				var p IdentityProduct
				if err := sc(&p.Vendor, &p.Product, &p.CPE, &p.Records); err != nil {
					return err
				}
				p.Fit, p.Left = productFit(p.Vendor, p.Product, words)
				v.Products = append(v.Products, p)
				return nil
			}); err != nil {
			return ans, err
		}
		slices.SortFunc(v.Products, func(a, b IdentityProduct) int {
			return cmp.Or(cmp.Compare(b.Fit, a.Fit), cmp.Compare(b.Records, a.Records), cmp.Compare(a.Vendor, b.Vendor), cmp.Compare(a.Product, b.Product))
		})
		if len(v.Products) > identityMaxProducts {
			v.Products = v.Products[:identityMaxProducts]
		}
		ans.Vendors = append(ans.Vendors, *v)
	}
	slices.SortFunc(ans.Vendors, func(a, b IdentityVendor) int {
		return cmp.Or(cmp.Compare(len(b.Signals), len(a.Signals)), cmp.Compare(a.CNA, b.CNA))
	})
	return ans, nil
}

// IdentityStamp changes whenever what IdentityCandidates answers may have changed: the index's rows (their count, their records and
// the length of their names), read in one pass of the table. A consumer keeps the answers it read for one stamp.
func (s *Store) IdentityStamp(ctx context.Context) (string, error) {
	var stamp string
	err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*) || '/' || ifnull(sum(records), 0) || '/' ||
	ifnull(sum(length(cna) + length(kind) + length(domain) + length(vendor) + length(product) + length(cpe)), 0) FROM feeds_identity`).Scan(&stamp)
	if err != nil {
		return "", fmt.Errorf("feeds: identity index stamp: %w", err)
	}
	return stamp, nil
}

// VendorDomains is the registrable domains (Public Suffix List, both sections) the CVE Program's CNA list gives for the vendors' own
// CNAs: the contact rows of each CNA the list types a vendor or an open-source project (cnaDomainsOf keeps rows of those only) whose
// short name or organization name is one of the vendors' names (ownCNA's first and third rules), without the domains of services many
// organizations use (sharedDomains). A scope that also takes others' reports "not in another CNA's scope" does not matter: it limits
// which CVEs the CNA assigns, not whose its domains are ("All Cisco products, and any third-party research targets..."). Sorted,
// each once; empty when the list holds no CNA of theirs (not pulled yet, or the vendor is no CNA). The domains come from the CNA list
// only, never from package metadata: a consumer may read them as where the vendor publishes its own documents.
func (s *Store) VendorDomains(ctx context.Context, vendors []string) ([]string, error) {
	orgs, err := identityOrgs(ctx, s.db.Reader(), false) // contact rows exist only for the makers (cnaDomainsOf)
	if err != nil {
		return nil, err
	}
	var cnas []string
	for short, org := range orgs {
		if cnaOfVendors(short, org, vendors) {
			cnas = append(cnas, short)
		}
	}
	if len(cnas) == 0 {
		return nil, nil
	}
	list, _ := json.Marshal(cnas)
	var out []string
	err = eachRow(ctx, s.db.Reader(), `SELECT DISTINCT domain FROM feeds_identity WHERE kind = 'contact' AND cna IN (SELECT value FROM json_each(?))
	ORDER BY domain`, []any{string(list)}, func(scan func(...any) error) error {
		var d string
		if err := scan(&d); err != nil {
			return err
		}
		if !sharedDomains[d] {
			out = append(out, d)
		}
		return nil
	})
	return out, err
}

// cnaOfVendors says the CNA short (organization org) is one of the vendors' own by name: its short name or a form of its organization
// name is one of theirs (ownCNA's first and third rules). The caller keeps only the CNAs the list types a vendor or an open-source
// project.
func cnaOfVendors(short, org string, vendors []string) bool {
	return slices.ContainsFunc(vendors, func(v string) bool {
		n := productid.NormVendor(v)
		return n != "" && productid.NormVendor(short) == n || orgNamesVendor(org, v)
	})
}

// CNAListURL is the address of the CVE Program's CNA list the box pulls (feed cve-cna-list), and CNAListMaxBytes its cap.
const (
	CNAListURL      = cnaListURL
	CNAListMaxBytes = cnaMaxBytes
)

// CNAIndex is the CVE Program's CNA list held in memory, for a program that reads the list itself and keeps no database (the shared
// research feed's aggregator, cmd/vedette-feed): it answers VendorDomains as Store.VendorDomains does from the stored list, so the
// aggregator and every box agree on which domains are a vendor's own, and it keeps the sites each CNA's own addresses name
// (VendorSites), which the stored list does not.
type CNAIndex struct {
	org     map[string]string               // short name of each CNA the list types a vendor or an open-source project: its organization
	domains map[string][]string             // short name: the contact rows' domains (cnaDomainsOf), sorted
	sites   map[string][]communityfeed.Site // short name: the sites of its addresses on its own domains
	asked   sync.Map                        // the vendors asked ("\x00"-joined): their domains, so a run asks the list once per vendor
	cnas    int                             // CNAs kept of the list
	digest  string                          // sha256 of the list as read, hex
}

// ReadCNAIndex reads the list as the box's pull does (readCNAList: at most CNAListMaxBytes, refused whole when it is not the list).
func ReadCNAIndex(r io.Reader) (*CNAIndex, error) {
	h := sha256.New()
	l, err := readCNAList(io.TeeReader(r, h), cnaMaxBytes)
	if err != nil {
		return nil, err
	}
	x := &CNAIndex{org: map[string]string{}, domains: map[string][]string{}, sites: map[string][]communityfeed.Site{}, cnas: len(l.Rows),
		digest: hex.EncodeToString(h.Sum(nil))}
	for _, d := range l.Domains {
		x.domains[d.Short] = append(x.domains[d.Short], d.Domain)
	}
	for _, row := range l.Rows {
		if len(x.domains[row.Short]) > 0 { // a maker: cnaDomainsOf keeps domains only of those
			x.org[row.Short] = row.Org
		}
	}
	for _, c := range l.raw {
		short := strings.ToLower(strings.TrimSpace(c.ShortName))
		if _, ok := x.org[short]; ok {
			x.sites[short] = entrySites(c, x.domains[short])
		}
	}
	return x, nil
}

// entrySites is the sites (communityfeed.SiteOf) of a list entry's web addresses (contact pages, forms, disclosure policy, advisories,
// alerts) whose registrable domain is one of the CNA's own (domains: the contact rows, without the platforms many CNAs name), each once.
// An e-mail address names a domain, never a site: the vendor publishes on a site it names.
func entrySites(c rawCNA, domains []string) []communityfeed.Site {
	var contacts []rawCNAContact
	_ = json.Unmarshal(c.Contact, &contacts)
	var policy []rawLink
	_ = json.Unmarshal(c.DisclosurePolicy, &policy)
	var adv struct{ Alerts, Advisories []rawLink }
	_ = json.Unmarshal(c.SecurityAdvisories, &adv)
	links := slices.Concat(policy, adv.Alerts, adv.Advisories)
	for _, ct := range contacts {
		links = append(links, ct.Contact...)
		links = append(links, ct.Form...)
	}
	var out []communityfeed.Site
	for _, l := range links {
		s, ok := communityfeed.SiteOf(l.URL)
		if ok && slices.Contains(domains, urlRegistrable(l.URL)) && !sharedDomains[urlRegistrable(l.URL)] && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// VendorDomains is Store.VendorDomains of this list: the contact domains of the vendors' own CNAs, without sharedDomains; sorted,
// each once.
func (x *CNAIndex) VendorDomains(vendors []string) []string {
	key := strings.Join(vendors, "\x00")
	if d, ok := x.asked.Load(key); ok {
		return slices.Clone(d.([]string))
	}
	var out []string
	for short, org := range x.org {
		if cnaOfVendors(short, org, vendors) {
			out = append(out, x.domains[short]...)
		}
	}
	out = slices.DeleteFunc(out, func(d string) bool { return sharedDomains[d] })
	slices.Sort(out)
	out = slices.Compact(out)
	x.asked.Store(key, out)
	return slices.Clone(out)
}

// VendorSites is the sites the vendors' own CNAs name in the list (their advisories, policy and contact pages on their own domains).
func (x *CNAIndex) VendorSites(vendors []string) []communityfeed.Site {
	var out []communityfeed.Site
	for _, short := range slices.Sorted(maps.Keys(x.org)) {
		if cnaOfVendors(short, x.org[short], vendors) {
			out = append(out, x.sites[short]...)
		}
	}
	return out
}

// VendorCNA says the CNA of short name short (any case) is one of the vendors' own: the list types it a vendor or an open-source
// project and its short name or organization name is one of theirs. A CNA that assigns for an ecosystem of others' products (a
// language's packages, a CMS's plugins) is the vendor of none of them.
func (x *CNAIndex) VendorCNA(short string, vendors []string) bool {
	short = strings.ToLower(strings.TrimSpace(short))
	org, ok := x.org[short]
	return ok && cnaOfVendors(short, org, vendors)
}

// Summary is how many CNAs the list holds and the sha256 of the file read: what a reviewer compares with the list of the day.
func (x *CNAIndex) Summary() (cnas int, digest string) { return x.cnas, x.digest }

// eachRow runs a query and calls each with every row's Scan.
func eachRow(ctx context.Context, q *sql.DB, query string, args []any, each func(scan func(...any) error) error) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("feeds: read identity index: %w", err)
	}
	for rows.Next() {
		if err := each(rows.Scan); err != nil {
			_ = rows.Close()
			return fmt.Errorf("feeds: read identity index: %w", err)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("feeds: read identity index: %w", err)
	}
	return nil
}

// distributionDomainsJSON is distributionDomains as a JSON array, for json_each.
func distributionDomainsJSON() string {
	b, _ := json.Marshal(slices.Sorted(maps.Keys(distributionDomains)))
	return string(b)
}

// identityName is a package name as the index reads it: lower case, at most identityMaxName bytes of valid UTF-8, else "".
func identityName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) > identityMaxName || !utf8.ValidString(s) {
		return ""
	}
	return s
}

// identityLabel is an archive or rpm vendor label as one form of an organization name compares it ("MongoDB, Inc." is
// "mongodbinc"), "" when it is no label.
func identityLabel(s string) string {
	if len(s) > cnaMaxOrg || !utf8.ValidString(s) {
		return ""
	}
	return productid.Norm(s)
}

// nameWords is the [a-z0-9] words of a package name ("mongodb-org-server" is mongodb, org, server).
func nameWords(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') })
}

// productFit is IdentityProduct.Fit and Left of a product (vendor and product keys) for the words of the package's name and of its
// source's (names[0], names[1]): the most words of a run of one name's words that spell the product, not counting a word that is the
// vendor's name; and the package name's words that are neither the vendor's name, nor a number, nor in the product's run there.
func productFit(vendor, product string, names [][]string) (int, []string) {
	best := -1
	var runFrom, runTo int // the product's longest run in the package's own name; runTo 0: none
	for k, words := range names {
		for i := range words {
			spelled := ""
			for j := i; j < len(words) && len(spelled) < len(product); j++ {
				spelled += words[j]
				if spelled != product {
					continue
				}
				n := 0
				for _, w := range words[i : j+1] {
					if w != vendor {
						n++
					}
				}
				best = max(best, n)
				if k == 0 && (runTo == 0 || j+1-i > runTo-runFrom) {
					runFrom, runTo = i, j+1
				}
			}
		}
	}
	var left []string
	if len(names) > 0 {
		for i, w := range names[0] {
			if (i < runFrom || i >= runTo) && w != vendor && strings.Trim(w, "0123456789") != "" {
				left = append(left, w)
			}
		}
	}
	return best, left
}
