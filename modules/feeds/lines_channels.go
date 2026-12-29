package feeds

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/bulletinfacts"
	"github.com/knt048/vedette/core/productid"
)

// Microsoft's security update notes for Microsoft 365 Apps and Office (office-updates): per month the fixed build of every update
// channel and the CVEs of the month. The CVE records give a link where the version should stand, so without this page nothing about a
// Click-to-Run Office could be compared. A box never reads the page: the project reads it into channel-builds.json
// (core/bulletinfacts Channels, written by cmd/vedette-feed) and publishes it signed with the release key in the feed repository's
// releases; the box downloads it only while a device runs the product, checks the signature before it reads it, and refuses a
// version older than the one it applied, as it does for the device makers' bulletin facts.
//
// Each CVE becomes the affected ranges of the product's versions that the page states (ChannelSource.Affected), read as a vendor's
// ranges: inside one, affected, fixed by the build that ends it; outside every one, not affected. The line source speaks only for
// Click-to-Run installs (line-sources.json only_builds): an MSI edition is updated file by file and keeps its version, so its build
// says nothing about this page.
//
// Two more statements settle CVEs of the product the page does not list, from what the box holds. One published before the page's
// first entry is fixed in the builds that entry and later ones list (ChannelSource.Floor): a row "fixed" from such a build on, and
// nothing below it. One whose maker's record names only editions apart (another platform, a hosted service, an edition updated another way) is not affected: a row
// "unaffected". A CVE with no publication date, or no such record, gets neither.

const (
	officeFeedID = "office-updates"

	// channelsURL is the channel build facts of the latest release of the feed repository; its signature is channelsURL + ".minisig".
	channelsURL    = "https://github.com/KNT048/vedette-feed/releases/latest/download/" + bulletinfacts.ChannelsFile
	channelsNotice = "Facts from Microsoft's public security update notes for Microsoft 365 Apps and Office (dates, build numbers, CVE ids " +
		"and the page's address; none of its text), read by the Vedette project and published signed in its feed releases on GitHub; the box " +
		"never reads the page itself. Microsoft Terms of Use. Not endorsed by Microsoft."

	channelsUnpublished = "The Vedette project has not published the Office update facts yet; Vedette checks again at the next pull."
)

// buildChannelLines pulls the channel build facts while a device runs a product they are read for (buildBulletinLines' way).
func (s *Service) buildChannelLines(ctx context.Context, src sourceRow, p pullPlan) (pullPlan, error) {
	cat, err := lineCat()
	if err != nil {
		return p, err
	}
	need := s.osvNeeds(ctx, cat.keys[src.ID])
	s.setDistroIdle(src.ID, !need)
	if !need {
		return p, errDistroNoDevice
	}
	data, sig, published, err := s.signedFacts(ctx, src, bulletinfacts.MaxBytes, "Office update facts")
	if err != nil {
		return p, err
	}
	if !published {
		p.out = outcome{OK: true, Note: channelsUnpublished}
		return p, nil
	}
	stmts, st, version, err := channelsRead(data, sig, s.VerifyRelease, orEmpty(src.CatalogVersion), src.ID, boxRecords{ctx, s.DB.Reader()})
	if err != nil {
		return p, err
	}
	p.lines, p.hasLines = stmts, true
	p.factsHash = factsHash(data, sig)
	p.out = outcome{OK: true, Bytes: len(data) + len(sig), CatalogVersion: version}
	p.out.fill(st, len(stmts))
	return p, nil
}

// channelsRead reads a downloaded channel build facts file and its signature for source id (bulletinsRead's order: signature, then
// the whole file, then its version), then one statement per CVE and product.
func channelsRead(data, sig []byte, verify func(msg, sig []byte) error, applied, id string, records channelRecords) (stmts []lineStatement, st Stats, version string, err error) {
	cat, err := lineCat()
	if err != nil {
		return nil, Stats{}, "", err
	}
	stmt, err := bulletinfacts.ChannelStatement(bulletinfacts.VersionOf(data), data)
	if err != nil {
		return nil, Stats{}, "", fail(ErrBadSample, "The Office update facts have no valid version, so they were refused; the stored statements were kept.")
	}
	if err := verify(stmt, sig); err != nil {
		return nil, Stats{}, "", fail(ErrBadSample, "The Office update facts' signature does not verify with the release keys, so they were refused; the stored statements were kept.")
	}
	f, err := bulletinfacts.ParseChannels(data)
	if err != nil {
		return nil, Stats{}, "", fail(ErrBadSample, "The signed Office update facts are not well formed, so they were refused; the stored statements were kept.")
	}
	if bulletinfacts.NewerVersion(applied, f.Version) {
		return nil, Stats{}, "", fail(ErrBadSample, "The Office update facts offered (%s) are older than the ones already applied (%s), so they were refused.", f.Version, applied)
	}
	for i, src := range f.Sources {
		vendor, _, _ := strings.Cut(src.Product, "|")
		fixed, err := records.builds(vendor, src.Prefix, src.Records)
		if err != nil {
			return nil, Stats{}, "", err
		}
		f.Sources[i] = src.Complete(fixed)
	}
	tl := newTally()
	for _, key := range cat.keys[id] {
		for _, src := range f.Sources {
			if src.Product != key {
				continue
			}
			listed := channelStatements(src, cat.sources[id].OnlyBuilds, tl)
			other, err := unlistedStatements(src, cat.sources[id].OnlyBuilds, listed, records, tl)
			if err != nil {
				return nil, Stats{}, "", err
			}
			stmts = append(append(stmts, listed...), other...)
		}
	}
	st = tl.stats()
	if err := accepted(st); err != nil {
		return nil, Stats{}, "", err
	}
	return stmts, st, f.Version, nil
}

// channelStatements is the statements of what one source's page lists: per CVE one, with one affected row per range.
func channelStatements(src bulletinfacts.ChannelSource, only []string, tl *tally) []lineStatement {
	newest := map[string]string{}
	for _, r := range src.Releases {
		for _, c := range r.CVEs {
			newest[c] = r.Date
		}
	}
	affected := src.Affected()
	var out []lineStatement
	for _, cve := range slices.SortedFunc(maps.Keys(affected), bulletinfacts.CompareCVE) {
		st := lineStatement{CVE: cve, Product: src.Product, Ref: src.URL, StatedAt: newest[cve], OnlyBuilds: only}
		for _, sp := range affected[cve] {
			st.Rows = append(st.Rows, lineRow{Line: cmp.Or(sp.From, "0"), Status: "affected", Introduced: sp.From, Fixed: sp.Fixed, Explicit: true})
		}
		tl.Accepted++
		out = append(out, st)
	}
	return out
}

// unlistedStatements is the statements of CVEs of the source's product its page does not list (listed): not affected where the
// maker's record names only editions apart, else, for one published before the page's first entry, fixed in the builds that hold
// every earlier fix.
func unlistedStatements(src bulletinfacts.ChannelSource, only []string, listed []lineStatement, records channelRecords, tl *tally) ([]lineStatement, error) {
	p, ok := productid.ByKey(src.Product)
	if !ok {
		return nil, nil
	}
	cves, err := records.productCVEs(p)
	if err != nil {
		return nil, err
	}
	for _, st := range listed {
		delete(cves, st.CVE)
	}
	day, held := src.Floor()
	vendor, _, _ := strings.Cut(src.Product, "|")
	var out []lineStatement
	for _, cve := range slices.SortedFunc(maps.Keys(cves), bulletinfacts.CompareCVE) {
		c := cves[cve]
		st := lineStatement{CVE: cve, Product: src.Product, Ref: src.URL, OnlyBuilds: only}
		switch {
		case allApart(c.named, vendor, src.Apart):
			st.StatedAt = src.Releases[len(src.Releases)-1].Date
			all := src.All()
			st.Rows = []lineRow{{Line: all.From, Status: "unaffected", Introduced: all.From, Fixed: all.Before, Explicit: true}}
		case c.published != "" && c.published < day:
			st.StatedAt = day
			for _, h := range held {
				st.Rows = append(st.Rows, lineRow{Line: h.From, Status: "fixed", Introduced: h.From, Fixed: h.Before, Explicit: true})
			}
		default:
			continue
		}
		tl.Accepted++
		out = append(out, st)
	}
	return out, nil
}

// allApart says the maker's record names products, each an edition apart (ChannelSource.Apart): none is one the page speaks for.
func allApart(named []string, vendor string, apart []string) bool {
	if len(named) == 0 || len(apart) == 0 {
		return false
	}
	for _, n := range named {
		if !slices.ContainsFunc(apart, func(w string) bool { return strings.Contains(n, RecordProductKey(vendor, w).Product) }) {
			return false
		}
	}
	return true
}

// channelRecords is what the box holds of the CVEs a channel build source is read against.
type channelRecords interface {
	// builds is, per CVE, the highest build the records of these product names end their affected versions at, without prefix.
	builds(vendor, prefix string, names []string) (map[string]string, error)
	// productCVEs are the catalogue CVEs whose ranges name one of product p's CPE names, or an exploited list names p for.
	productCVEs(p productid.Product) (map[string]productCVE, error)
}

// productCVE is one of them: its publication day (YYYY-MM-DD, "" when not known) and the products the rows of its maker's own
// CVE record name, as stored.
type productCVE struct {
	published string
	named     []string
}

// boxRecords reads them from the box's catalogue.
type boxRecords struct {
	ctx context.Context
	q   queryer
}

func (b boxRecords) productCVEs(p productid.Product) (map[string]productCVE, error) {
	out := map[string]productCVE{}
	vendor := productid.NormVendor(p.Vendor)
	for _, c := range p.CPEs {
		if c.Prefix || c.Vendor == "" || c.Product == "" {
			continue
		}
		err := b.each(func(f []string) {
			cve := out[f[0]]
			cve.published = f[1]
			out[f[0]] = cve
		}, `SELECT DISTINCT r.cve, ifnull(substr(c.published, 1, 10), '') FROM feeds_cve_range r JOIN feeds_cve c ON c.cve = r.cve WHERE r.vendor = ? AND r.product = ?`,
			c.Vendor, c.Product)
		if err != nil {
			return nil, err
		}
	}
	// an exploited list reaches the product's lines by its own name of it, whatever products NVD's rows name
	for _, key := range p.KEV {
		err := b.each(func(f []string) {
			cve := out[f[0]]
			cve.published = f[1]
			out[f[0]] = cve
		}, `SELECT DISTINCT k.cve, ifnull(substr(c.published, 1, 10), '') FROM feeds_kev k JOIN feeds_cve c ON c.cve = k.cve WHERE lower(k.vendor) || '|' || lower(k.product) = ?`, key)
		if err != nil {
			return nil, err
		}
	}
	list, err := json.Marshal(slices.Sorted(maps.Keys(out)))
	if err != nil {
		return nil, fmt.Errorf("feeds: read product CVEs: %w", err)
	}
	err = b.each(func(f []string) {
		cve := out[f[0]]
		cve.named = append(cve.named, f[1])
		out[f[0]] = cve
	}, `SELECT DISTINCT cve, product FROM feeds_cve_range WHERE origin = 'cna' AND vendor = ? AND cve IN (SELECT value FROM json_each(?))`, vendor, string(list))
	return out, err
}

// each calls f with the two columns of every row of query.
func (b boxRecords) each(f func([]string), query string, args ...any) error {
	rows, err := b.q.QueryContext(b.ctx, query, args...)
	if err != nil {
		return fmt.Errorf("feeds: read product CVEs: %w", err)
	}
	for rows.Next() {
		var x, y string
		if err := rows.Scan(&x, &y); err != nil {
			_ = rows.Close()
			return fmt.Errorf("feeds: read product CVEs: %w", err)
		}
		f([]string{x, y})
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("feeds: read product CVEs: %w", err)
	}
	return nil
}

func (b boxRecords) builds(vendor, prefix string, names []string) (map[string]string, error) {
	out := map[string]string{}
	for _, name := range names {
		k := RecordProductKey(vendor, name)
		rows, err := b.q.QueryContext(b.ctx, `SELECT cve, end_excl FROM feeds_cve_range WHERE vendor = ? AND product = ? AND origin = 'cna' AND end_excl GLOB ?`,
			k.Vendor, k.Product, prefix+"*")
		if err != nil {
			return nil, fmt.Errorf("feeds: read record builds: %w", err)
		}
		for rows.Next() {
			var cve, end string
			if err := rows.Scan(&cve, &end); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("feeds: read record builds: %w", err)
			}
			if end := strings.TrimPrefix(end, prefix); end > out[cve] {
				out[cve] = end
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("feeds: read record builds: %w", err)
		}
	}
	return out, nil
}
