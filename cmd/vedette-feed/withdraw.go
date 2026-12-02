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
// facts out of the feed; the maintainer's directory holds nothing else. It is read from there only; a file with this schema under the
// relay's submissions is refused.
//
//	{"schema": "vedette.research.withdrawal.v2",
//	 "withdrawals": [{"claim": {"cve": ..., "product": {...}, "scheme": ..., "scope": ..., "status": ..., "introduced": ..., "fixed": ...,
//	   "last_affected": ...}, "reason": "the vendor corrected its advisory", "withdrawn_at": "2026-12-01"}]}
//
// claim is the fact (communityfeed.Fact) and is matched by its group key, never by evidence: every feed claim and every submission
// that states the same fact is withdrawn, whatever its page, quote or dates.
//
// A withdrawal is in force while its file is in maintainer/: the fact leaves the feed, and boxes that send it again are held back.
// The maintainer publishes the fact again by deleting the withdrawal. Of two withdrawals of one fact the later withdrawn_at applies.
// withdrawn_at is a day no later than the day after the run's UTC day.
const WithdrawalSchema = communityfeed.WithdrawalSchema

// maxReason is the characters of a withdrawal's reason.
const maxReason = 300

const withdrawnHeld = "withdrawn by the feed's maintainer"

var (
	factShape       = shapeOf(reflect.TypeFor[communityfeed.Fact]())
	withdrawalEntry = &shape{fields: map[string]*shape{"claim": nil, "reason": nil, "withdrawn_at": nil}} // claim is checked on its own
	withdrawalFile  = &shape{fields: map[string]*shape{"schema": nil, "withdrawals": {elem: withdrawalEntry}}}
)

// withdrawal is one valid withdrawal of the maintainer's files, and what this run did with it.
type withdrawal struct {
	fact   communityfeed.Fact
	key    string
	reason string
	at     string // withdrawn_at
	file   string
	index  int

	removed int  // feed claims this run removed
	held    int  // boxes that sent the fact again (held back)
	later   bool // a later withdrawal of the same fact applies instead
}

// result is what a withdrawal did this run, as the summary says it.
func (w *withdrawal) result() string {
	switch {
	case w.later:
		return "a later withdrawal of the same fact applies"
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

// removal is one feed claim a withdrawal removed.
type removal struct {
	claim communityfeed.FeedClaim
	w     *withdrawal
}

// readWithdrawalFile reads a withdrawal file of the maintainer's directory: its keys exactly the schema's, at most
// communityfeed.MaxClaims withdrawals, each one checked on its own (a bad one is listed and skipped).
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
	case len(f.Withdrawals) > communityfeed.MaxClaims:
		return out, fmt.Errorf("withdrawals: more than %d", communityfeed.MaxClaims)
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

// decodeWithdrawal reads one withdrawal: its keys exactly the schema's, the fact valid (communityfeed.Fact.Validate), a plain-text
// reason and a real day.
func decodeWithdrawal(raw json.RawMessage) (*withdrawal, error) {
	if err := checkKeys(raw, withdrawalEntry); err != nil {
		return nil, err
	}
	var e struct {
		Claim       json.RawMessage `json:"claim"`
		Reason      string          `json:"reason"`
		WithdrawnAt string          `json:"withdrawn_at"`
	}
	if err := decodeStrict(raw, &e); err != nil {
		return nil, err
	}
	if len(e.Claim) == 0 || string(e.Claim) == "null" {
		return nil, errors.New("claim: none")
	}
	if err := checkKeys(e.Claim, factShape); err != nil {
		return nil, fmt.Errorf("claim: %w", err)
	}
	var f communityfeed.Fact
	if err := decodeStrict(e.Claim, &f); err != nil {
		return nil, fmt.Errorf("claim: %w", err)
	}
	if err := f.Validate(); err != nil {
		return nil, fmt.Errorf("claim: %w", validationError(err))
	}
	if !plainReason(e.Reason) {
		return nil, errors.New("reason")
	}
	if _, err := time.Parse(time.DateOnly, e.WithdrawnAt); err != nil {
		return nil, errors.New("withdrawn_at")
	}
	return &withdrawal{fact: f, key: communityfeed.GroupKey(f), reason: e.Reason, at: e.WithdrawnAt}, nil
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
// maintainer ahead of UTC can write their own date) is refused. Of two of one fact the later applies.
func inForce(ws []*withdrawal, now time.Time) (map[string]*withdrawal, []*withdrawal, []rejection) {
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
	sortWithdrawals(read)
	return out, read, rejected
}

// holdWithdrawn holds every group whose fact is withdrawn: a box that sends it again never brings it back.
func holdWithdrawn(groups []*group, active map[string]*withdrawal) {
	for _, g := range groups {
		if w := active[g.key]; w != nil {
			g.accepted, g.held, g.withdrawn = "", withdrawnHeld, true
			w.held += distinctContributors(g.members)
		}
	}
}

// withdrawFromFeed is the reviewed claims without those whose fact is withdrawn; each removed one is listed in rep.
func withdrawFromFeed(feed []communityfeed.FeedClaim, active map[string]*withdrawal, rep *report) []communityfeed.FeedClaim {
	kept := make([]communityfeed.FeedClaim, 0, len(feed))
	for _, c := range feed {
		if w := active[communityfeed.GroupKey(c.Fact)]; w != nil {
			w.removed++
			rep.withdrawn = append(rep.withdrawn, removal{claim: c, w: w})
			continue
		}
		kept = append(kept, c)
	}
	return kept
}

// sortWithdrawals orders the summary's withdrawals by file and place.
func sortWithdrawals(ws []*withdrawal) {
	slices.SortFunc(ws, func(a, b *withdrawal) int { return cmp.Or(cmp.Compare(a.file, b.file), cmp.Compare(a.index, b.index)) })
}
