package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// The identity feed (identity.json): what boxes found a program's cleaned publisher and name to be, mapped to the product key a
// public CVE names, shared so other boxes match the same name without asking their own model. Its own step of the run, with its own
// directories and files: the relay stores identity submissions in a top-level directory of their own (YYYY/MM/DD/<contributor>-<sha8>.json,
// communityfeed.IdentitySchema), never under the research submissions, and each reader refuses the other's schema.
//
// An item (its lookup, communityfeed.IdentityLookup, and the product key it maps to) is published when
//   - every file and item reads strictly and passes communityfeed's Identity.Validate (refused items are counted by reason);
//   - its first stored day (the relay's day directory, UTC) ended at least identityHold before the run: a day's submissions wait the
//     same full hold whatever their hour, and the hold is counted here, never by the sender;
//   - a CVE it carries names the key in the full public data (identity_check.go): the CISA KEV catalogue for a kev key, the CVE's
//     cvelistV5 record for a record key, the record or NVD's CVE API for a cpe key; a fetch that fails leaves it pending;
//   - its lookup has no other mapping that is published or checked too (a conflict): a published side is kept and the challenger
//     listed, otherwise neither is published;
//   - the maintainer has not withdrawn it (IdentityWithdrawalSchema, read only from the maintainer's own identity directory).
//
// Nothing published leaves the feed except by a withdrawal. Contributors (distinct contributor ids) are informational only: they never
// decide anything. Every new mapping is listed in the summary, which the maintainer reviews before signing the file.

// identityHold is how long after the end of its first stored day an item waits before it may be published.
const identityHold = 72 * time.Hour

// maxIdentityCVEs is the distinct CVEs of one item that are checked against the public data in one run (the earliest sent first).
const maxIdentityCVEs = 3

// IdentityWithdrawalSchema is a file of the maintainer's own identity directory that takes items out of the identity feed:
//
//	{"schema": "vedette.identity.withdrawal.v1",
//	 "withdrawals": [{"item": {"key_version": 1, "publisher": "...", "name": "...", "maps_to": {"kind": "cpe", "vendor": "...",
//	   "product": "..."}}, "reason": "maps to the wrong product", "withdrawn_at": "2026-12-18"}]}
//
// A withdrawal is in force while its file is there: the item leaves the feed and boxes that send it again are held back. Withdrawing
// one side of a conflict lets the other side be published. withdrawn_at is a day no later than the day after the run's UTC day.
const IdentityWithdrawalSchema = "vedette.identity.withdrawal.v1"

// identityRef names one item: its lookup and the product it maps to.
type identityRef struct {
	KeyVersion int                       `json:"key_version"`
	Publisher  string                    `json:"publisher"`
	Name       string                    `json:"name"`
	MapsTo     communityfeed.IdentityKey `json:"maps_to"`
}

var (
	identityItemShape       = shapeOf(reflect.TypeFor[communityfeed.Identity]())
	identitySubmissionShape = &shape{fields: map[string]*shape{"schema": nil, "contributor": nil, "box_version": nil, "items": {}}}
	identityWithdrawalEntry = &shape{fields: map[string]*shape{"item": shapeOf(reflect.TypeFor[identityRef]()), "reason": nil, "withdrawn_at": nil}}
	identityWithdrawalFile  = &shape{fields: map[string]*shape{"schema": nil, "withdrawals": {elem: identityWithdrawalEntry}}}
)

const (
	errIdentityResearch      = "a research submission: read only from the research submissions"
	errIdentityDay           = "not in a YYYY/MM/DD day directory of the relay"
	errIdentityMaintainerAny = "the maintainer's identity files hold identity withdrawals only"
	errIdentityElsewhere     = "an identity withdrawal is read only from the maintainer's own identity files"
	reasonNotPublic          = "key not in public data"
)

// idKey is an item's identity: its lookup and the product it maps to (communityfeed's dedup key).
func idKey(keyVersion int, publisher, name string, k communityfeed.IdentityKey) string {
	return communityfeed.IdentityLookup(keyVersion, publisher, name) + "\x00" + k.Kind + "\x00" + k.Vendor + "\x00" + k.Product
}

func itemKey(it communityfeed.Identity) string {
	return idKey(it.KeyVersion, it.Publisher, it.Name, it.MapsTo)
}

func lookupOf(it communityfeed.Identity) string {
	return communityfeed.IdentityLookup(it.KeyVersion, it.Publisher, it.Name)
}

// idSubmitted is one valid item of a submission, with who sent it and the day the relay stored it.
type idSubmitted struct {
	communityfeed.Identity
	contributor string
	day         string // the relay's day directory ("2026-12-18")
	file        string
	index       int
}

// idWithdrawal is one valid withdrawal of the maintainer's identity files, and what this run did with it.
type idWithdrawal struct {
	ref    identityRef
	key    string
	reason string
	at     string
	file   string
	index  int

	removed bool // the item left the feed this run
	held    int  // contributors that sent it again (held back)
	later   bool // a later withdrawal of the same item applies instead
}

func (w *idWithdrawal) result() string {
	switch {
	case w.later:
		return "a later withdrawal of the same item applies"
	case w.removed && w.held > 0:
		return fmt.Sprintf("removed from the feed; held back from %d contributors that sent it again", w.held)
	case w.removed:
		return "removed from the feed"
	case w.held > 0:
		return fmt.Sprintf("held back from %d contributors that sent it again", w.held)
	}
	return "in force, matched nothing this run"
}

// idSubmissions is everything read from the identity submissions and the maintainer's identity directory.
type idSubmissions struct {
	files       int
	badFiles    int
	items       []idSubmitted
	withdrawals []*idWithdrawal
	rejected    []rejection
}

// readIdentityDir reads every JSON file under dir in path order: submissions, or (maintainer) the maintainer's identity withdrawals.
// A file or item that fails is listed, never fatal; only dir itself not being listable is an error.
func readIdentityDir(dir string, maintainer bool) (idSubmissions, error) {
	var out idSubmissions
	paths, rejected, err := jsonFiles(dir)
	out.rejected = rejected
	if err != nil {
		return out, err
	}
	for _, p := range paths {
		out.files++
		name := rel(dir, p)
		if maintainer {
			name = "maintainer/" + name
		}
		data, err := readCapped(p)
		if err == nil {
			if maintainer {
				err = readIdentityWithdrawals(data, name, &out)
			} else {
				err = readIdentityFile(data, name, &out)
			}
		}
		if err != nil {
			out.badFiles++
			out.rejected = append(out.rejected, rejection{file: name, index: -1, withdrawal: maintainer, reason: err.Error()})
		}
	}
	return out, nil
}

// readIdentityFile reads one identity submission: schema communityfeed.IdentitySchema (a research submission or any other schema
// refuses the whole file), keys exactly the schema's, a valid contributor, a stored day from the relay's layout, and each item read on
// its own (keys exactly the item's, then Identity.Validate).
func readIdentityFile(data []byte, name string, out *idSubmissions) error {
	switch schema := schemaOf(data); {
	case schema == communityfeed.Schema:
		return errors.New(errIdentityResearch)
	case schema == IdentityWithdrawalSchema:
		return errors.New(errIdentityElsewhere)
	case schema != communityfeed.IdentitySchema && schema != "":
		return errors.New("schema")
	}
	if err := checkKeys(data, identitySubmissionShape); err != nil {
		return err
	}
	var sub struct {
		Schema      string            `json:"schema"`
		Contributor string            `json:"contributor"`
		BoxVersion  string            `json:"box_version"`
		Items       []json.RawMessage `json:"items"`
	}
	if err := decodeStrict(data, &sub); err != nil {
		return err
	}
	switch {
	case sub.Schema != communityfeed.IdentitySchema:
		return errors.New("schema")
	case !communityfeed.ValidContributor(sub.Contributor):
		return errors.New("contributor")
	case !boxVersionRE.MatchString(sub.BoxVersion):
		return errors.New("box_version")
	case len(sub.Items) == 0:
		return errors.New("items: none")
	case len(sub.Items) > communityfeed.MaxIdentities:
		return fmt.Errorf("items: more than %d", communityfeed.MaxIdentities)
	}
	m := dayPathRE.FindStringSubmatch(name)
	if m == nil {
		return errors.New(errIdentityDay)
	}
	day := m[1] + "-" + m[2] + "-" + m[3]
	if _, err := time.Parse(time.DateOnly, day); err != nil {
		return errors.New(errIdentityDay)
	}
	for i, raw := range sub.Items {
		var it communityfeed.Identity
		err := checkKeys(raw, identityItemShape)
		if err == nil {
			err = decodeStrict(raw, &it)
		}
		if err == nil {
			if verr := it.Validate(); verr != nil {
				err = validationError(verr)
			}
		}
		if err != nil {
			out.rejected = append(out.rejected, rejection{file: name, index: i, reason: err.Error()})
			continue
		}
		out.items = append(out.items, idSubmitted{Identity: it, contributor: sub.Contributor, day: day, file: name, index: i})
	}
	return nil
}

// readIdentityWithdrawals reads a withdrawal file of the maintainer's identity directory (IdentityWithdrawalSchema).
func readIdentityWithdrawals(data []byte, name string, out *idSubmissions) error {
	if schemaOf(data) != IdentityWithdrawalSchema {
		return errors.New(errIdentityMaintainerAny)
	}
	if err := checkKeys(data, identityWithdrawalFile); err != nil {
		return err
	}
	var f struct {
		Schema      string `json:"schema"`
		Withdrawals []struct {
			Item        identityRef `json:"item"`
			Reason      string      `json:"reason"`
			WithdrawnAt string      `json:"withdrawn_at"`
		} `json:"withdrawals"`
	}
	if err := decodeStrict(data, &f); err != nil {
		return err
	}
	switch {
	case len(f.Withdrawals) == 0:
		return errors.New("withdrawals: none")
	case len(f.Withdrawals) > communityfeed.MaxIdentities:
		return fmt.Errorf("withdrawals: more than %d", communityfeed.MaxIdentities)
	}
	for i, e := range f.Withdrawals {
		reason := ""
		switch {
		case !validRef(e.Item):
			reason = "item"
		case !plainReason(e.Reason):
			reason = "reason"
		default:
			if _, err := time.Parse(time.DateOnly, e.WithdrawnAt); err != nil {
				reason = "withdrawn_at"
			}
		}
		if reason != "" {
			out.rejected = append(out.rejected, rejection{file: name, index: i, withdrawal: true, reason: reason})
			continue
		}
		r := e.Item
		out.withdrawals = append(out.withdrawals, &idWithdrawal{ref: r, key: idKey(r.KeyVersion, r.Publisher, r.Name, r.MapsTo),
			reason: e.Reason, at: e.WithdrawnAt, file: name, index: i})
	}
	return nil
}

// validRef: a withdrawal names an item in the shape a feed item has (the maintainer may withdraw anything a feed could hold).
func validRef(r identityRef) bool {
	tidy := func(s string, n int) bool {
		return s != "" && len(s) <= n && s == strings.Join(strings.Fields(s), " ") && plainReason(s)
	}
	switch r.MapsTo.Kind {
	case communityfeed.KeyCPE, communityfeed.KeyRecord, communityfeed.KeyKEV:
	default:
		return false
	}
	return r.KeyVersion >= 1 && (r.Publisher == "" || tidy(r.Publisher, 200)) && tidy(r.Name, 200) && tidy(r.MapsTo.Vendor, 100) &&
		tidy(r.MapsTo.Product, 100)
}

// identityInForce is the withdrawals that apply this run, by item key: one dated after the next UTC day is refused, and of two of
// one item the later applies.
func identityInForce(ws []*idWithdrawal, now time.Time) (map[string]*idWithdrawal, []*idWithdrawal, []rejection) {
	out := map[string]*idWithdrawal{}
	var read []*idWithdrawal
	var rejected []rejection
	latest := now.UTC().AddDate(0, 0, 1).Format(time.DateOnly)
	for _, w := range ws {
		if w.at > latest {
			rejected = append(rejected, rejection{file: w.file, index: w.index, withdrawal: true, reason: "withdrawn_at: after the next UTC day"})
			continue
		}
		read = append(read, w)
		if cur := out[w.key]; cur == nil || w.at > cur.at {
			if cur != nil {
				cur.later = true
			}
			out[w.key] = w
		} else {
			w.later = true
		}
	}
	slices.SortFunc(read, func(a, b *idWithdrawal) int {
		return cmp.Or(cmp.Compare(a.file, b.file), cmp.Compare(a.index, b.index))
	})
	return out, read, rejected
}

// idGroup is every submission of one item, and the item's state after the run.
type idGroup struct {
	key, lookup  string
	members      []idSubmitted // by day, file, place
	first        string        // the earliest stored day
	contributors int
	published    *communityfeed.FeedIdentity // in the previous feed
	verified     *idSubmitted                // the member whose CVE names the key in public data
	source       string                      // where the key was found
	pending      string                      // why the check could not finish this run
	refused      bool                        // no CVE of the item names the key in public data
	withdrawn    bool
}

// idEntry is one item as the summary lists it.
type idEntry struct {
	item   communityfeed.FeedIdentity
	source string // where the key was found
	note   string // a pending item's reason, or the mapping a new one replaces
}

// idConflict is one lookup with more than one mapping: kept is the published side (nil: none published), sides every other one.
type idConflict struct {
	publisher, name string
	kept            []communityfeed.FeedIdentity
	sides           []idEntry
}

// idReport is what the identity step did, for its summary.
type idReport struct {
	subs         idSubmissions
	oldVersion   string
	newVersion   string
	feedItems    int // items of the new feed (of the old one when unchanged)
	added        []idEntry
	removed      []idEntry
	conflicts    []idConflict
	pendingHold  []idEntry
	pendingFetch []idEntry
	refusedKey   []idEntry
	withdrawals  []*idWithdrawal
	checks       checkStats
}

// identityRun is the identity step's inputs: the directories and files the command was given.
type identityRun struct {
	subs, maintainer, out, known, summary string
}

// identity is the identity feed's step: the submissions read, checked and merged into the feed at out, the verdict cache and the
// summary written.
func (a *aggregator) identity(ctx context.Context, in identityRun, maxTime time.Duration) (*idReport, error) {
	ctx, cancel := context.WithTimeout(ctx, maxTime)
	defer cancel()
	known, err := readKnown(in.known)
	if err != nil {
		return nil, err
	}
	chk := a.newChecker(known)
	rep, feed, err := a.aggregateIdentities(ctx, in.subs, in.maintainer, in.out, chk)
	if err != nil {
		return nil, err
	}
	if feed != nil {
		if err := writeFile(in.out, feed); err != nil {
			return nil, err
		}
	}
	if chk.changed {
		data, err := encodeKnown(chk.known)
		if err != nil {
			return nil, err
		}
		if err := writeFile(in.known, data); err != nil {
			return nil, err
		}
	}
	if err := writeFile(in.summary, []byte(identitySummary(rep))); err != nil {
		return nil, err
	}
	return rep, nil
}

// aggregateIdentities reads the current identity feed at outPath, the submissions and the maintainer's withdrawals, and returns the
// report and the new feed file (nil when it does not change).
func (a *aggregator) aggregateIdentities(ctx context.Context, subsDir, maintainer, outPath string, chk *checker) (*idReport, []byte, error) {
	old, err := readIdentityFeed(outPath)
	if err != nil {
		return nil, nil, err
	}
	subs, err := readIdentityDir(subsDir, false)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the identity submissions: %w", err)
	}
	if maintainer != "" {
		own, err := readIdentityDir(maintainer, true)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, fmt.Errorf("reading the maintainer's identity files: %w", err)
		}
		subs.files += own.files
		subs.badFiles += own.badFiles
		subs.rejected = append(subs.rejected, own.rejected...)
		subs.withdrawals = own.withdrawals
	}
	now := a.now()
	active, read, bad := identityInForce(subs.withdrawals, now)
	subs.rejected = append(subs.rejected, bad...)
	rep := &idReport{subs: subs, oldVersion: old.Version, withdrawals: read}

	groups := groupIdentities(subs.items, old.Items)
	for _, g := range groups {
		if w := active[g.key]; w != nil {
			g.withdrawn = true
			w.held += g.contributors
			if g.published != nil {
				w.removed = true
				rep.removed = append(rep.removed, idEntry{item: *g.published, note: w.reason})
			}
			continue
		}
		if g.published != nil {
			continue
		}
		if until := holdEnds(g.first); now.Before(until) {
			rep.pendingHold = append(rep.pendingHold, idEntry{item: feedItem(g, g.members[0]), note: "publishable from " + until.Format(time.DateOnly)})
			continue
		}
		verify(ctx, chk, g)
		switch {
		case g.verified != nil:
		case g.pending != "":
			rep.pendingFetch = append(rep.pendingFetch, idEntry{item: feedItem(g, g.members[0]), note: g.pending})
		default:
			g.refused = true
			rep.refusedKey = append(rep.refusedKey, idEntry{item: feedItem(g, g.members[0])})
		}
	}
	rep.checks = chk.stats

	items := decideIdentities(groups, rep)
	if len(rep.added) == 0 && len(rep.removed) == 0 {
		rep.newVersion, rep.feedItems = old.Version, len(old.Items)
		return rep, nil, nil
	}
	version, err := nextVersion(old.Version, now)
	if err != nil {
		return nil, nil, err
	}
	rep.newVersion, rep.feedItems = version, len(items)
	out, err := encodeIdentityFeed(communityfeed.IdentityFeed{Schema: communityfeed.IdentityFeedSchema, Version: version,
		Published: now.UTC().Format(time.RFC3339), Items: items})
	if err != nil {
		return nil, nil, err
	}
	return rep, out, nil
}

// groupIdentities groups the submissions by item, in key order, with the previous feed's items (a published item without a
// submission is a group of its own).
func groupIdentities(items []idSubmitted, published []communityfeed.FeedIdentity) []*idGroup {
	by := map[string]*idGroup{}
	get := func(it communityfeed.Identity) *idGroup {
		k := itemKey(it)
		if by[k] == nil {
			by[k] = &idGroup{key: k, lookup: lookupOf(it)}
		}
		return by[k]
	}
	for _, s := range items {
		g := get(s.Identity)
		g.members = append(g.members, s)
	}
	for i := range published {
		g := get(published[i].Identity)
		if g.published == nil {
			g.published = &published[i]
		}
	}
	out := slices.Collect(maps.Values(by))
	slices.SortFunc(out, func(a, b *idGroup) int { return strings.Compare(a.key, b.key) })
	for _, g := range out {
		slices.SortFunc(g.members, func(a, b idSubmitted) int {
			return cmp.Or(cmp.Compare(a.day, b.day), cmp.Compare(a.file, b.file), cmp.Compare(a.index, b.index))
		})
		g.contributors = contributorsOf(g.members)
		if len(g.members) > 0 {
			g.first = g.members[0].day
		}
	}
	return out
}

// contributorsOf is the distinct contributor ids of members (informational, never a gate).
func contributorsOf(members []idSubmitted) int {
	seen := map[string]bool{}
	for _, m := range members {
		seen[m.contributor] = true
	}
	return len(seen)
}

// holdEnds is when an item first stored on day may be published: identityHold after the end of that UTC day.
func holdEnds(day string) time.Time {
	d, err := time.Parse(time.DateOnly, day)
	if err != nil {
		return time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	return d.Add(24*time.Hour + identityHold)
}

// verify checks the item's CVEs (distinct, the earliest sent first, at most maxIdentityCVEs) until one names the key in public data.
func verify(ctx context.Context, chk *checker, g *idGroup) {
	var tried []string
	for i := range g.members {
		m := &g.members[i]
		if slices.Contains(tried, m.CVE) {
			continue
		}
		if len(tried) == maxIdentityCVEs {
			break
		}
		tried = append(tried, m.CVE)
		v := chk.check(ctx, m.MapsTo, m.CVE)
		switch v.state {
		case keyKnown:
			g.verified, g.source, g.pending = m, v.source, ""
			return
		case keyPending:
			if g.pending == "" {
				g.pending = v.note
			}
		}
	}
}

// feedItem is the item a group publishes: the member's item, with the group's contributors and first stored day.
func feedItem(g *idGroup, m idSubmitted) communityfeed.FeedIdentity {
	return communityfeed.FeedIdentity{Identity: m.Identity, Contributors: max(1, g.contributors), First: g.first}
}

// decideIdentities settles each lookup's mappings and returns the new feed's items, sorted. The sides of a lookup are its published
// items (not withdrawn) and its newly checked ones: one new side alone is published; a published side is kept and every new one is a
// listed challenger; two or more new sides and none published publish nothing. Published items keep their fields; their contributors
// are refreshed only when the feed changes anyway (a count alone never asks for a new signature).
func decideIdentities(groups []*idGroup, rep *idReport) []communityfeed.FeedIdentity {
	byLookup := map[string][]*idGroup{}
	var lookups []string
	for _, g := range groups {
		if g.withdrawn || g.published == nil && g.verified == nil {
			continue
		}
		if byLookup[g.lookup] == nil {
			lookups = append(lookups, g.lookup)
		}
		byLookup[g.lookup] = append(byLookup[g.lookup], g)
	}
	slices.Sort(lookups)
	removedBy := map[string][]string{} // lookup -> the mappings withdrawn this run
	for _, e := range rep.removed {
		l := lookupOf(e.item.Identity)
		removedBy[l] = append(removedBy[l], keyText(e.item.MapsTo))
	}
	var items []communityfeed.FeedIdentity
	kept := map[string]int{} // published item -> its contributors in the submissions
	for _, l := range lookups {
		var pub, fresh []*idGroup
		for _, g := range byLookup[l] {
			if g.published != nil {
				pub = append(pub, g)
			} else {
				fresh = append(fresh, g)
			}
		}
		for _, g := range pub {
			items = append(items, *g.published)
			kept[g.key] = g.contributors
		}
		switch {
		case len(pub) == 0 && len(fresh) == 1:
			g := fresh[0]
			it := feedItem(g, *g.verified)
			items = append(items, it)
			rep.added = append(rep.added, idEntry{item: it, source: g.source, note: strings.Join(removedBy[l], ", ")})
		case len(fresh) > 0:
			c := idConflict{publisher: fresh[0].verified.Publisher, name: fresh[0].verified.Name}
			for _, g := range pub {
				c.kept = append(c.kept, *g.published)
			}
			for _, g := range fresh {
				c.sides = append(c.sides, idEntry{item: feedItem(g, *g.verified), source: g.source})
			}
			rep.conflicts = append(rep.conflicts, c)
		}
	}
	if len(rep.added) > 0 || len(rep.removed) > 0 {
		for i := range items {
			if n, ok := kept[itemKey(items[i].Identity)]; ok {
				items[i].Contributors = max(items[i].Contributors, n)
			}
		}
	}
	slices.SortFunc(items, func(a, b communityfeed.FeedIdentity) int {
		return strings.Compare(itemKey(a.Identity), itemKey(b.Identity))
	})
	sortEntriesID(rep.added)
	sortEntriesID(rep.removed)
	return items
}

func sortEntriesID(es []idEntry) {
	slices.SortFunc(es, func(a, b idEntry) int { return strings.Compare(itemKey(a.item.Identity), itemKey(b.item.Identity)) })
}

// keyText is a product key as the summary shows it: kind, vendor and product.
func keyText(k communityfeed.IdentityKey) string { return k.Kind + " " + k.Vendor + ":" + k.Product }

// readIdentityFeed reads the current identity feed; a missing file is an empty feed. A feed this aggregator cannot read whole is an
// error: it never writes over published items it would drop.
func readIdentityFeed(path string) (communityfeed.IdentityFeed, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the feed file the command was given
	if errors.Is(err, fs.ErrNotExist) {
		return communityfeed.IdentityFeed{Schema: communityfeed.IdentityFeedSchema}, nil
	}
	if err != nil {
		return communityfeed.IdentityFeed{}, fmt.Errorf("reading the current identity feed: %w", err)
	}
	f, dropped, err := communityfeed.ParseIdentityFeed(data)
	if err != nil {
		return communityfeed.IdentityFeed{}, fmt.Errorf("the current identity feed: %w", err)
	}
	if dropped > 0 {
		return communityfeed.IdentityFeed{}, fmt.Errorf("the current identity feed has %d items that do not validate: fix them by hand first", dropped)
	}
	return f, nil
}

// encodeIdentityFeed writes the identity feed file: indented, a final newline; it must read back whole.
func encodeIdentityFeed(f communityfeed.IdentityFeed) ([]byte, error) {
	if len(f.Items) > communityfeed.MaxFeedIdentities {
		return nil, fmt.Errorf("the identity feed would have %d items, more than a box reads (%d)", len(f.Items), communityfeed.MaxFeedIdentities)
	}
	if f.Items == nil {
		f.Items = []communityfeed.FeedIdentity{}
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	back, dropped, err := communityfeed.ParseIdentityFeed(b)
	if err != nil {
		return nil, fmt.Errorf("the new identity feed does not read back: %w", err)
	}
	if dropped > 0 || len(back.Items) != len(f.Items) {
		return nil, fmt.Errorf("the new identity feed does not read back whole: %d items dropped", dropped)
	}
	return b, nil
}
