package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// CommunitySchema is a file of community/ on the feed repository's main branch: research anyone proposes with a pull request, the
// answer to an unresolved CVE. One file per CVE and contributor, at community/CVE-YYYY-NNNN/NAME.json (NAME: letters, digits, ".",
// "_" and "-", at most 100 characters):
//
//	{"schema": "vedette.research.community.v1", "items": [{...an item, one per product...}]}
//
// The files are untrusted like the relay's submissions, whoever merged them: keys matched exactly, the same size caps, every item
// through Item.Validate and of the CVE its directory names; its page is read again and its quote checked, and it enters the feed
// only by the rules of decide. A quote a person read (communityfeed.QuotePerson) and a withdrawal (WithdrawalSchema) are refused
// here: they are the maintainer's alone. Every community file counts as one contributor (communityContributor), whoever wrote it:
// nothing tells two authors apart.
const CommunitySchema = "vedette.research.community.v1"

// communityContributor is the contributor id of every community item: never a box's id (communityfeed.ValidContributor), so it
// counts once beside the boxes that sent the same fact in the month of the run.
const communityContributor = "community"

// communityPathRE is where a community file is read from, under the community directory; its first group is the CVE.
var communityPathRE = regexp.MustCompile(`^(CVE-[0-9]{4}-[0-9]{4,7})/[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.json$`)

var communityShape = &shape{fields: map[string]*shape{"schema": nil, "items": {}}} // each item is checked on its own

// communityPrefix is how the summary names the files of the community directory.
const communityPrefix = "community/"

// readCommunity reads every JSON file under dir (the community directory) in path order, as readSubmissions reads the relay's: a
// file or an item that fails is skipped and listed, never fatal. Its items carry communityContributor and the month and day of now
// (UTC).
func readCommunity(dir string, now time.Time) (submissions, error) {
	var out submissions
	paths, rejected, err := jsonFiles(dir)
	for _, r := range rejected {
		r.file = communityPrefix + r.file
		out.rejected = append(out.rejected, r)
	}
	if err != nil {
		return out, fmt.Errorf("reading the community files: %w", err)
	}
	month, day := now.UTC().Format("2006-01"), now.UTC().Format(time.DateOnly)
	for _, p := range paths {
		out.files++
		name := communityPrefix + rel(dir, p)
		items, bad, err := readCommunityFile(p, rel(dir, p))
		if err != nil {
			out.badFiles++
			out.rejected = append(out.rejected, rejection{file: name, index: -1, reason: err.Error()})
			continue
		}
		for _, x := range items {
			out.items = append(out.items, submitted{Item: x.item, contributor: communityContributor, community: true, month: month, day: day,
				file: name, index: x.index})
		}
		for _, r := range bad {
			r.file = name
			out.rejected = append(out.rejected, r)
		}
	}
	return out, nil
}

type indexedItem struct {
	item  communityfeed.Item
	index int
}

// readCommunityFile reads one community file at name (its path under the community directory).
func readCommunityFile(path, name string) ([]indexedItem, []rejection, error) {
	m := communityPathRE.FindStringSubmatch(name)
	if m == nil {
		return nil, nil, errors.New("not at community/CVE-YYYY-NNNN/NAME.json")
	}
	data, err := readCapped(path)
	if err != nil {
		return nil, nil, err
	}
	if schemaOf(data) == WithdrawalSchema {
		return nil, nil, errors.New(errWithdrawalElsewhere)
	}
	if err := checkKeys(data, communityShape); err != nil {
		return nil, nil, err
	}
	var f struct {
		Schema string            `json:"schema"`
		Items  []json.RawMessage `json:"items"`
	}
	if err := decodeStrict(data, &f); err != nil {
		return nil, nil, err
	}
	switch {
	case f.Schema != CommunitySchema:
		return nil, nil, errors.New("schema")
	case len(f.Items) == 0:
		return nil, nil, errors.New("items: none")
	case len(f.Items) > communityfeed.MaxItems:
		return nil, nil, fmt.Errorf("items: more than %d", communityfeed.MaxItems)
	}
	var items []indexedItem
	var bad []rejection
	for i, raw := range f.Items {
		it, err := decodeItem(raw, false) // a quote a person read is refused, as from the relay
		switch {
		case err != nil:
			bad = append(bad, rejection{index: i, reason: err.Error()})
		case it.CVE != m[1]:
			bad = append(bad, rejection{index: i, reason: "cve: not the CVE of its directory"})
		default:
			items = append(items, indexedItem{item: it, index: i})
		}
	}
	return items, bad, nil
}

// communityResult is what a run did with one community item, or with a whole community file that was not read.
type communityResult struct {
	file   string
	index  int                 // -1: the whole file
	item   *communityfeed.Item // nil for a whole file, or an item that did not decode
	result string
	// broken: the file or its evidence must change before the item can be accepted (refused, quote not found, page not read);
	// otherwise it is accepted, already in the feed, or waits by the rules (held)
	broken bool
}

// communityResults is what this run did with every community file and item, in file order.
func communityResults(subs submissions, rep *report, pages map[string]pageResult, known map[string]bool, groups []*group,
	feed []communityfeed.FeedItem,
) []communityResult {
	var out []communityResult
	for _, r := range subs.rejected {
		if strings.HasPrefix(r.file, communityPrefix) {
			out = append(out, communityResult{file: r.file, index: r.index, result: "refused: " + r.reason, broken: true})
		}
	}
	notFound := map[string]string{}
	for _, n := range rep.notFound {
		notFound[n.item.file+"\x00"+fmt.Sprint(n.item.index)] = n.where
	}
	byKey := map[string]*group{}
	for _, g := range groups {
		byKey[g.key] = g
	}
	added, inFeed := map[string]bool{}, map[string]bool{}
	for _, e := range rep.added {
		added[groupKey(e.item.Item)] = true
	}
	for _, it := range feed {
		inFeed[groupKey(it.Item)] = true
	}
	for _, s := range subs.items {
		if !s.community {
			continue
		}
		r := communityResult{file: s.file, index: s.index, item: &s.Item}
		g := byKey[groupKey(s.Item)]
		switch where, nf := notFound[s.file+"\x00"+fmt.Sprint(s.index)]; {
		case nf:
			r.result, r.broken = "quote not found: "+where, true
		case s.URL != communityfeed.RecordURL(s.CVE) && !known[s.URL+"\x00"+s.Quote] && !pages[s.URL].ok:
			r.result, r.broken = "page not read: "+pages[s.URL].note, true
		case g == nil: // not reached: every checked item is in a group
			r.result = "not decided this run"
		case g.withdrawn:
			r.result = "held: " + withdrawnHeld
		case g.conflict:
			r.result = "held: the feed or another submission states the opposite verdict on this release line"
		case added[g.key]:
			r.result = "accepted: " + g.accepted
		case inFeed[g.key]:
			r.result = "already in the feed"
		default:
			r.result = "held: " + g.held
		}
		out = append(out, r)
	}
	return out
}
