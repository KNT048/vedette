package findings

import (
	"context"
	"fmt"
	"slices"
)

// The groups of Needs review. Every possible CVE is in exactly one of them, computed here and nowhere else: the page's chips, the tab's
// number, the device page, Home and the lists read this one answer, so they cannot disagree. A group says who moves the CVE next: a
// person (you, confirm), the box's AI (checking), a named party outside (waiting), nobody (undecided), or the update the program needs
// already (update).
const (
	GroupYou       = "you"       // a version, system or package release to give, an exploited CVE no source decides, a rejected AI answer
	GroupConfirm   = "confirm"   // an AI answer, affected or not affected, a person accepts or rejects
	GroupChecking  = "checking"  // the AI reads its pages by itself, soon or once its budget renews
	GroupWaiting   = "waiting"   // the distribution is triaging it or has not listed it yet, NVD has not listed the versions yet
	GroupUndecided = "undecided" // no published source says whether this version is affected, and nothing is under way
	GroupUpdate    = "update"    // the program needs an update already: the CVE is judged again once it is installed (markDeferred)
)

// distroUnderway are the distribution's silences that end by themselves: it states that it is still triaging the CVE, or has no row of
// it yet. The others (another build, another package or release) last until something else speaks.
var distroUnderway = []string{DistroTriaging, DistroNotListed}

// reviewGroup is the group of one possible CVE, "" for a settled one. An item of a line that waits for its version, or of a program
// out of support, is part of its line's one item (versionWaiting, supportEnded) and asks for no group of its own.
func reviewGroup(it PossibleItem, rs ReadState) string {
	silent := GroupUndecided // nothing under way: an exploited CVE is never left there, a person looks at it
	if it.Exploited {
		silent = GroupYou
	}
	switch {
	case it.State == PossibleSettled, it.SupportEnded != nil:
		return ""
	case it.State == PossibleProposal:
		return GroupConfirm
	case it.Deferred != nil:
		return GroupUpdate
	case it.DistroPending():
		if slices.Contains(distroUnderway, it.Question.Detail.Undecided.Reason) {
			return GroupWaiting
		}
		return silent
	case it.Check != nil && it.Check.RejectedBy != "":
		return GroupYou
	}
	switch PossibleCause(it, rs) {
	case CauseVersionNeeded, CauseNeedsPerson:
		return GroupYou
	case CausePendingNVD:
		return GroupWaiting
	case CauseNeedsReading, CauseAIBudget:
		// only a question the AI is asked; held with no time, only a person's check reads it again
		if rs.Ready && rs.Auto && it.Question.CheckKey != "" && it.Question.Detail.Check != nil && checkable(it.Question) &&
			(it.Held == nil || !it.Held.Until.IsZero()) {
			return GroupChecking
		}
	}
	return silent
}

// ReviewGroups is contract.ts ReviewGroups: how many items Needs review lists in each group.
type ReviewGroups struct {
	You       int `json:"you"`
	Confirm   int `json:"confirm"`
	Checking  int `json:"checking"`
	Waiting   int `json:"waiting"`
	Undecided int `json:"undecided"`
	Update    int `json:"update"`
}

func (g *ReviewGroups) add(group string, n int) {
	switch group {
	case GroupYou:
		g.You += n
	case GroupConfirm:
		g.Confirm += n
	case GroupChecking:
		g.Checking += n
	case GroupWaiting:
		g.Waiting += n
	case GroupUndecided:
		g.Undecided += n
	case GroupUpdate:
		g.Update += n
	}
}

// onCountLine says the item is not listed by itself: the count line of its distribution and release stands for it (distroWaiting).
func onCountLine(it PossibleItem) bool {
	u, d := it.Question.Detail.Undecided, it.Question.Detail.Distro
	return it.DistroPending() && !it.Exploited && u.Reason == DistroTriaging && d != nil
}

// reviewGroups counts c's groups as Needs review lists them, from the items c was counted from: a row per item, one per count line, one
// per line that waits for its version and per program out of support a person did not skip. Under "you" the CVEs of a software line that
// wait for one input (its version, its system, its package release: one Undecided reason each) are one: the person answers once for all
// of them. answers is how many AI answers wait for a person (GET /findings/review), those beside an open finding included, which items
// leave out.
func reviewGroups(items []PossibleItem, c PossibleCounts, rs ReadState, answers int) ReviewGroups {
	var g ReviewGroups
	asked := map[[3]string]bool{} // device, software line and reason of an input a person gives once
	for _, it := range items {
		if it.VersionWaiting || it.SupportEnded != nil || onCountLine(it) {
			continue
		}
		group := reviewGroup(it, rs)
		if u := it.Question.Detail.Undecided; group == GroupYou && u != nil && PossibleCause(it, rs) == CauseVersionNeeded {
			k := [3]string{it.Question.AssetID, it.Question.SoftwareID, u.Reason}
			if asked[k] {
				continue
			}
			asked[k] = true
		}
		if group != GroupConfirm {
			g.add(group, 1)
		}
	}
	g.Confirm = answers
	for _, w := range c.DistroWaiting {
		if w.Rows > 0 {
			g.Waiting++
		}
	}
	for _, w := range c.VersionWaiting {
		if !w.Skipped {
			g.You++
		}
	}
	for _, w := range c.SupportEnded {
		if !w.Skipped {
			g.You++
		}
	}
	return g
}

// possibleCounts is every count of the possible CVEs of one device (every device when device is "") from its items: what the lists,
// the badges' links and Home show.
func (s *Service) possibleCounts(ctx context.Context, device string, items []PossibleItem, rs ReadState) (PossibleCounts, error) {
	c := countPossible(items, rs)
	if err := s.nameDistroDevices(ctx, &c); err != nil {
		return c, err
	}
	var err error
	if c.VersionWaiting, err = s.versionWaiting(ctx, items); err != nil {
		return c, err
	}
	if c.SupportEnded, err = s.supportEnded(ctx, items); err != nil {
		return c, err
	}
	// the answers beside an open finding are in no item above: the items are read again only while a question of that kind is open
	all := items
	var beside bool
	if err := s.rd(ctx).QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM fnd_question WHERE answer IS NULL AND json_extract(detail, '$.review') = 1
		AND `+eqOrAll("asset_id", "?1", device)+`)`, device).Scan(&beside); err != nil {
		return c, fmt.Errorf("findings: reading the answers beside a finding: %w", err)
	}
	if beside {
		if all, err = s.possibleItemsOf(ctx, device, true); err != nil {
			return c, err
		}
	}
	answers := 0
	for _, it := range all {
		if reviewable(it) {
			answers++
		}
	}
	c.Groups = reviewGroups(items, c, rs, answers)
	return c, nil
}
