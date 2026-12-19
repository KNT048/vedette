package findings

import (
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/productid"
)

// The ai module keeps every question the box asks its AI by itself (its ledger, ai CONTRACT INV-4c): a question is asked once for the
// same input. Findings names its questions there: the research of a CVE's release line (AskKindResearch) and the identification of an
// installed program (AskKindSoftware). The ledger is the only memory of a failed call: a restart does not ask again.

// The kinds of questions findings asks.
const (
	AskKindResearch = "research"
	AskKindSoftware = "software-identity"
)

// AskQuery is one question: Item its stable key, Print the fingerprint of what the answer is read from, Have whether findings holds
// the answer made for this print (true when it does not tell).
type AskQuery struct {
	Item, Print string
	Have        bool
}

// AskState is how a question stands in the ledger (ai.AskState).
type AskState struct {
	Known, Due, Kept, Final, Alone bool
	Asking                         bool      // a call is running now (ai's state asking)
	Resume                         string    // a research a stop cut halfway: the layer still to run
	Until                          time.Time // held until then (zero when due or final)
	Fail, Mark                     string
}

// AskLedger is the ai module's ledger as findings reads and writes it; the checker implements it (the binary's adapter). Without it
// (tests, the AI module off) nothing is held.
type AskLedger interface {
	// AskStates is each question's state, by item.
	AskStates(ctx context.Context, kind string, qs []AskQuery) (map[string]AskState, error)
	// AskHeld is each item's state by its newest question, whatever the print (only items with one).
	AskHeld(ctx context.Context, kind string, items []string) (map[string]AskState, error)
	// AskAdopt records each question as answered by the answer findings holds, without asking.
	AskAdopt(ctx context.Context, kind string, qs []AskQuery) error
	// AskDone records that findings kept the answers of the questions.
	AskDone(ctx context.Context, kind string, qs []AskQuery) error
	// AskMark keeps findings' change marker on each item: an item the gate refused is not taken again until the marker changes.
	AskMark(ctx context.Context, kind string, items []string, mark string) error
}

// ledger is the checker's ledger, nil when it has none.
func (s *Service) ledger() AskLedger {
	if s.cfg.Checker == nil {
		return nil
	}
	l, _ := s.cfg.Checker.(AskLedger)
	return l
}

// researchItem is the question key of a CVE's release line: what one research answers.
func researchItem(cve string, id CheckID) string { return cve + "\x1f" + id.Product + "\x1f" + id.Line }

// researchPrint is the fingerprint of what the research of a line reads in the CVE record: the research's version, the description,
// the solution and workaround, the line's product's own rows and the set of reference addresses. NVD's change time and status, a
// reference's tags, other products' rows and the text of the pages are not in it: they change without changing what the record says of
// the line. extra marks a once-only reason to ask again (a decided reading whose quote left its page, the old-CVE rule).
func researchPrint(rec CVERecordText, product, extra string) string {
	urls := make([]string, 0, len(rec.Refs))
	for _, r := range rec.Refs {
		urls = append(urls, strings.TrimSpace(r.URL))
	}
	slices.Sort(urls)
	urls = slices.Compact(urls)
	vendor, name, _ := strings.Cut(product, "|")
	var own []string
	for _, r := range rec.Rows {
		if productid.Norm(r.Vendor) == productid.Norm(vendor) && productid.Norm(r.Product) == productid.Norm(name) {
			own = append(own, strings.TrimSpace(r.Text))
		}
	}
	slices.Sort(own)
	return hashHex(strings.Join([]string{"rf1", strconv.Itoa(researchReader), rec.Description, rec.Solution, rec.Workaround, strings.Join(own, "\n"),
		strings.Join(urls, "\n"), extra}, "\x1f"))
}

// adoptStanding records in the ledger, without asking, the box's own research of every line the ledger does not know yet whose CVE
// record has not changed since that research (the reading's record identity is the record's stamp now): the answer stands for the
// record as it is, so the line is not asked again for it. It runs once per start of the service, before the first automatic research
// (dueUnits): after it, a line the ledger does not know whose record moved is researched once. A reading made to be researched once
// (an older research version, the old-CVE rule, a research a stop cut, a shared reading) is never adopted.
func (s *Service) adoptStanding(ctx context.Context) error {
	l := s.ledger()
	if l == nil {
		return nil
	}
	sts, err := statementsWhere(ctx, s.rd(ctx), `1 = 1`)
	if err != nil {
		return err
	}
	newest := map[string]LineStatement{} // by research item: the line's newest reading
	for _, st := range sts {
		it := researchItem(st.CVE, CheckID{Product: st.Product, Line: st.Line})
		if was, ok := newest[it]; !ok || st.AskedAt.After(was.AskedAt) {
			newest[it] = st
		}
	}
	for it, st := range newest {
		if st.Research == nil || st.IsCommunity() || st.toResearch() || st.webBeforeOldRule() || st.Research.Detail.Partial != "" {
			delete(newest, it) // not the box's own research, or one made to be researched once
		}
	}
	if len(newest) == 0 {
		return nil
	}
	known, err := l.AskHeld(ctx, AskKindResearch, slices.Collect(maps.Keys(newest)))
	if err != nil {
		return err
	}
	var cves []string
	for it, st := range newest {
		if _, ok := known[it]; ok {
			delete(newest, it)
		} else if !slices.Contains(cves, st.CVE) {
			cves = append(cves, st.CVE)
		}
	}
	recs := map[string]CVERecordText{}
	if rr, ok := s.cfg.Checker.(RecordsReader); ok {
		if got, err := rr.Records(ctx, cves); err == nil {
			recs = got
		}
	}
	var adopt []AskQuery
	for it, st := range newest {
		rec, ok := recs[st.CVE]
		if !ok {
			if rec, err = s.cfg.Checker.Record(ctx, st.CVE); err != nil {
				continue // unread: the line is looked at when it is due
			}
		}
		if st.RecordHash != recordHash(rec.Stamp) {
			continue // the record moved since the research: it is researched once
		}
		adopt = append(adopt, AskQuery{Item: it, Print: researchPrint(rec, st.Product, ""), Have: true})
	}
	return l.AskAdopt(ctx, AskKindResearch, adopt)
}

// askHeldOf is the Held a list shows for a ledger state: until a time, or (zero Until) until a person checks it. ok false when the
// automatic research does not leave the item.
func askHeldOf(st AskState, now time.Time) (Held, bool) {
	reason := HeldAIFailed
	switch st.Fail {
	case "hook_question":
		reason = HeldHookRefused
	case "request_refused":
		reason = HeldRequestRefused
	case "cut_off", "bad_format", "hook_answer", "run_limit", "model_refused", "not_kept", "lost":
		reason = HeldAnswerUnusable
	}
	switch {
	case st.Final && st.Fail != "":
		return Held{Reason: reason}, true
	case st.Until.After(now) && st.Fail != "":
		return Held{Until: st.Until, Reason: reason}, true
	}
	return Held{}, false
}

// heldKeys is, by check key, the questions whose lines the ledger holds after a failed call (until a time, or until a person checks
// them): what the lists show. Empty without a ledger or when it cannot be read.
func (s *Service) heldKeys(ctx context.Context, qs []Question, now time.Time) map[string]Held {
	l := s.ledger()
	if l == nil {
		return nil
	}
	byItem := map[string][]string{}
	for _, q := range qs {
		if q.CheckKey == "" || q.Detail.Check == nil {
			continue
		}
		it := researchItem(q.CVE, *q.Detail.Check)
		byItem[it] = append(byItem[it], q.CheckKey)
	}
	if len(byItem) == 0 {
		return nil
	}
	states, err := l.AskHeld(ctx, AskKindResearch, slices.Collect(maps.Keys(byItem)))
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: reading the research questions failed", "error", err)
		return nil
	}
	out := map[string]Held{}
	for it, st := range states {
		if h, ok := askHeldOf(st, now); ok {
			for _, k := range byItem[it] {
				out[k] = h
			}
		}
	}
	return out
}
