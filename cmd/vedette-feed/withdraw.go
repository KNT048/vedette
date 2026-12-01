package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/knt048/vedette/core/communityfeed"
)

// WithdrawalSchema is a file of the feed maintainer's own directory (maintainer/ on the submissions branch) that takes published
// facts out of the feed. It is read from there only; a file with this schema under the relay's submissions is refused.
//
//	{"schema": "vedette.research.withdrawal.v1",
//	 "withdrawals": [{"item": {...the item as the feed publishes it...}, "reason": "the vendor corrected its advisory", "withdrawn_at": "2026-12-01"}]}
//
// item is matched by the fact it states (groupKey: the CVE, the product, the verdict, the basis, the scheme and the ranges or the
// line and its scope), not by its evidence: every feed item and every submission that states the same fact is withdrawn, whatever
// its page, quote or dates. The contributors field of a feed item may be copied with it and is ignored.
//
// A withdrawal is in force while its file is in maintainer/: the item leaves the feed, and boxes that send the same fact again are
// held back. The maintainer publishes the fact again with an item in their own files whose researched_at is a later day than
// withdrawn_at (on the same day the withdrawal wins; the item counts as soon as it is valid, even on a run that cannot read its page),
// or by deleting the withdrawal. Of two withdrawals of one fact the later withdrawn_at applies. withdrawn_at is a day no later than
// the day after the run's UTC day.
const WithdrawalSchema = "vedette.research.withdrawal.v1"

// maxReason is the characters of a withdrawal's reason.
const maxReason = 300

const withdrawnHeld = "withdrawn by the feed's maintainer"

var (
	feedItemShape   = shapeOf(reflect.TypeFor[communityfeed.FeedItem]())
	withdrawalEntry = &shape{fields: map[string]*shape{"item": nil, "reason": nil, "withdrawn_at": nil}} // item is checked on its own
	withdrawalFile  = &shape{fields: map[string]*shape{"schema": nil, "withdrawals": {elem: withdrawalEntry}}}
)

// withdrawal is one valid withdrawal of the maintainer's files, and what this run did with it.
type withdrawal struct {
	item   communityfeed.Item
	key    string
	reason string
	at     string // withdrawn_at
	file   string
	index  int

	removed     int    // feed items this run removed
	held        int    // boxes that sent the fact again (held back; the maintainer's own copies are not counted)
	republished string // the researched_at of the maintainer's later item that publishes the fact again; "" when none
	later       bool   // a later withdrawal of the same fact applies instead
}

// result is what a withdrawal did this run, as the summary says it.
func (w *withdrawal) result() string {
	switch {
	case w.later:
		return "a later withdrawal of the same fact applies"
	case w.republished != "":
		return "not in force: the maintainer's item researched on " + w.republished + " publishes the fact again"
	}
	var parts []string
	if w.removed > 0 {
		parts = append(parts, "removed from the feed")
	}
	if w.held > 0 {
		parts = append(parts, fmt.Sprintf("held back from %d boxes that sent it again", w.held))
	}
	if len(parts) == 0 {
		return "in force, matched nothing this run"
	}
	return strings.Join(parts, "; ")
}

// removal is one feed item a withdrawal removed.
type removal struct {
	item communityfeed.FeedItem
	w    *withdrawal
}

// readWithdrawalFile reads a withdrawal file of the maintainer's directory: its keys exactly the schema's, at most
// communityfeed.MaxItems withdrawals, each one checked on its own (a bad one is listed and skipped).
func readWithdrawalFile(data []byte, name string) (fileContent, error) {
	var out fileContent
	if err := checkKeys(data, withdrawalFile); err != nil {
		return out, err
	}
	var f struct {
		Schema      string            `json:"schema"`
		Withdrawals []json.RawMessage `json:"withdrawals"`
	}
	if err := decodeStrict(data, &f); err != nil {
		return out, err
	}
	switch {
	case f.Schema != WithdrawalSchema:
		return out, errors.New("schema")
	case len(f.Withdrawals) == 0:
		return out, errors.New("withdrawals: none")
	case len(f.Withdrawals) > communityfeed.MaxItems:
		return out, fmt.Errorf("withdrawals: more than %d", communityfeed.MaxItems)
	}
	for i, raw := range f.Withdrawals {
		w, err := decodeWithdrawal(raw)
		if err != nil {
			out.rejected = append(out.rejected, rejection{file: name, index: i, withdrawal: true, reason: err.Error()})
			continue
		}
		w.file, w.index = name, i
		out.withdrawals = append(out.withdrawals, w)
	}
	return out, nil
}

// decodeWithdrawal reads one withdrawal: its keys exactly the schema's, the item as the maintainer's own item is read (Validate, a
// quote a person checked allowed), a plain-text reason and a real day.
func decodeWithdrawal(raw json.RawMessage) (*withdrawal, error) {
	if err := checkKeys(raw, withdrawalEntry); err != nil {
		return nil, err
	}
	var e struct {
		Item        json.RawMessage `json:"item"`
		Reason      string          `json:"reason"`
		WithdrawnAt string          `json:"withdrawn_at"`
	}
	if err := decodeStrict(raw, &e); err != nil {
		return nil, err
	}
	if len(e.Item) == 0 || string(e.Item) == "null" {
		return nil, errors.New("item: none")
	}
	if err := checkKeys(e.Item, feedItemShape); err != nil {
		return nil, fmt.Errorf("item: %w", err)
	}
	var it communityfeed.FeedItem
	if err := decodeStrict(e.Item, &it); err != nil {
		return nil, fmt.Errorf("item: %w", err)
	}
	if err := it.Validate(); err != nil {
		return nil, fmt.Errorf("item: %w", validationError(err))
	}
	if !plainReason(e.Reason) {
		return nil, errors.New("reason")
	}
	if _, err := time.Parse(time.DateOnly, e.WithdrawnAt); err != nil {
		return nil, errors.New("withdrawn_at")
	}
	return &withdrawal{item: it.Item, key: groupKey(it.Item), reason: e.Reason, at: e.WithdrawnAt}, nil
}

// plainReason: valid UTF-8, not blank, at most maxReason characters, no control or format characters.
func plainReason(s string) bool {
	if !utf8.ValidString(s) || strings.TrimSpace(s) == "" || utf8.RuneCountInString(s) > maxReason {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// inForce is the withdrawals that apply this run, by fact. A withdrawal dated after the next UTC day (now plus one day, so a
// maintainer ahead of UTC can write their own date) is refused: it would keep the maintainer's own items from publishing the fact
// again. Of two of one fact the later applies. A fact the maintainer's own valid item researched after the withdrawal publishes
// again is not withdrawn: decided from the items as read, before any quote is checked, so a page or a CVE record that cannot be
// read on one run never brings the withdrawal back (the item would leave the feed and return on the next run).
func inForce(ws []*withdrawal, items []submitted, now time.Time) (map[string]*withdrawal, []*withdrawal, []rejection) {
	out := map[string]*withdrawal{}
	var read []*withdrawal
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
	for _, s := range items {
		if !s.maintainer {
			continue
		}
		k := groupKey(s.Item)
		if w := out[k]; w != nil && s.ResearchedAt > w.at {
			w.republished = max(w.republished, s.ResearchedAt)
		}
	}
	for k, w := range out {
		if w.republished != "" {
			delete(out, k)
		}
	}
	sortWithdrawals(read)
	return out, read, rejected
}

// holdWithdrawn holds every group whose fact is withdrawn: a box that sends it again never brings it back.
func holdWithdrawn(groups []*group, active map[string]*withdrawal) {
	for _, g := range groups {
		if w := active[g.key]; w != nil {
			g.accepted, g.held, g.withdrawn = "", withdrawnHeld, true
			boxes := slices.DeleteFunc(slices.Clone(g.members), func(m candidate) bool { return m.maintainer })
			w.held += distinctContributors(boxes)
		}
	}
}

// withdrawFromFeed is the reviewed items without those whose fact is withdrawn; each removed one is listed in rep.
func withdrawFromFeed(feed []communityfeed.FeedItem, active map[string]*withdrawal, rep *report) []communityfeed.FeedItem {
	kept := make([]communityfeed.FeedItem, 0, len(feed))
	for _, it := range feed {
		if w := active[groupKey(it.Item)]; w != nil {
			w.removed++
			rep.withdrawn = append(rep.withdrawn, removal{item: it, w: w})
			continue
		}
		kept = append(kept, it)
	}
	return kept
}

// sortWithdrawals orders the summary's withdrawals by file and place.
func sortWithdrawals(ws []*withdrawal) {
	slices.SortFunc(ws, func(a, b *withdrawal) int { return cmp.Or(cmp.Compare(a.file, b.file), cmp.Compare(a.index, b.index)) })
}
