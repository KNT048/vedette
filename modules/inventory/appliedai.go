package inventory

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// The AI layer of the identity applier (CONTRACT INV-68). A device that every layer of the box left without a stated maker or model
// (its effective identity: a person, an agent, SNMP, a scan, the passive sensor or a Recog value applied above the AI's) and that kept
// a text it says about itself within SaysTTL has that text read by the customer's AI: one call per distinct text, never per device,
// through the binary's DeviceReader (the inventory imports neither the ai module nor the catalogue of CVE products). The reader keeps
// one reading per text; the job applies, per device, the union of the readings of the texts it keeps now as the source "ai", through
// the same rules as every applying source (SetApplied: the gate table, the rejections, SaysTTL, the maker and card checks). It runs as
// the job "ai-identity", never on a request: every pass derives every device's AI values again from the kept readings, so a person's
// undone "Not this", a reset gate or the source switched on applies at the next pass without asking the AI again.

// DeviceReader is the AI layer's reading of what devices say about themselves, as the binary wires it (the ai module and the feeds
// catalogue).
type DeviceReader interface {
	// State says whether the AI's values may stay (the AI module on and its automatic reading on) and whether the AI may be asked now
	// (a profile can run it, and the identification's share of today's automatic reads is left).
	State(ctx context.Context) (hold, ask bool)
	// Candidates are, for each text, the catalogue products whose maker the text names (at most 20 each).
	Candidates(ctx context.Context, texts []string) ([][]TextCandidate, error)
	// Read asks the AI about at most 5 texts in one call (actor system); a value a text does not hold comes back empty.
	Read(ctx context.Context, items []TextAsk) ([]TextReading, error)
	// ReportPending says how many calls the texts due still need (0: none), so the other automatic AI jobs leave that many of today's
	// reads to the reading, within the identifications' share.
	ReportPending(calls int)
	// Kept, Keep and Forget are the readings kept per text hash: read, replaced, and deleted for every text not in keep.
	Kept(ctx context.Context, hashes []string) (map[string]KeptReading, error)
	Keep(ctx context.Context, rs []KeptReading) error
	Forget(ctx context.Context, keep []string) error
}

// AskQuery is one text's question in the ai module's ledger of the questions the box asks by itself: Item the text's hash, Print what
// the reading reads beyond the text (textPrint), Have whether the kept reading was made for this print.
type AskQuery struct {
	Item, Print string
	Have        bool
}

// AskState is how a text's question stands in the ledger: due, known (asked before, for any print), and whether to ask it alone.
type AskState struct{ Known, Due, Alone bool }

// AskLedger is the ledger as the AI layer uses it; a DeviceReader that has one implements it (the binary's adapter). Without it a text
// is asked when it has no reading made for its print, and a failed call is not remembered.
type AskLedger interface {
	AskStates(ctx context.Context, qs []AskQuery) (map[string]AskState, error)
	// AskAdopt records each text as answered by the reading kept for it, without asking (a reading from before the ledger).
	AskAdopt(ctx context.Context, qs []AskQuery) error
	// AskDone records that the readings of the texts were kept.
	AskDone(ctx context.Context, qs []AskQuery) error
}

// ErrReadsUsedUp marks a Read refused because today's automatic AI reads, or the identifications' share of them, ran out (the reader
// wraps it): the texts of the call stay pending. Any other stop (the AI unavailable or unreachable, the pass's time up) leaves none.
var ErrReadsUsedUp = errors.New("inventory: today's automatic AI reads are used up")

// TextCandidate is one catalogue product offered for a text: its id in the call, a readable name and the CVE data's "vendor:product".
type TextCandidate struct{ ID, Title, Product string }

// TextAsk is one text of a call.
type TextAsk struct {
	Index      int
	Kind, Text string
	Candidates []TextCandidate
	Ask        *AskQuery // the text's question in the ledger (never sent)
}

// TextReading is the AI's reading of one text, checked against it: Product is a candidate's id or "".
type TextReading struct {
	Index                                      int
	CannotTell                                 bool
	Maker, Model, Version, Product, Confidence string
	Type                                       string   // of a profile only: the device type
	CouldBe                                    []string // of a profile only: the other types it may be
}

// KeptReading is the reading kept of a text: Set names the candidates it was read with, Product is the chosen candidate's
// "vendor:product" or "".
type KeptReading struct {
	Hash, Set                                  string
	At                                         time.Time
	CannotTell                                 bool
	Maker, Model, Version, Product, Confidence string
	Type                                       string
	CouldBe                                    []string
}

// SetDeviceReader sets the door the AI's reading goes through (the binary sets it once while wiring, before the jobs start).
func (s *Service) SetDeviceReader(r DeviceReader) { s.reader = r }

// The limits of the AI's reading of device texts.
const (
	readTextsPerCall = 5 // the texts of one call
	readCallsPerRun  = 4 // the calls of one pass
	readFailStreak   = 3 // failed calls in a row that end the pass's asking
	readCandidateMax = 20
)

// readKind says the AI reads texts of kind k: a family token of a web request names the system a person runs, not the device, and an
// object id holds no word a value could be checked against.
func readKind(k string) bool {
	kind := observe.SaysKind(k)
	return kind != observe.SaysWebUA && kind != observe.SaysSysObjID && !observe.SaysDerivedOnly(kind)
}

// readDevice is a device the AI reads for, with the texts it keeps.
type readDevice struct {
	id    string
	texts []saysText
}

// saysText is one text a device keeps: its kind, hash, text and when the device last said it.
type saysText struct {
	kind, hash, text, heard string
	// careful is, for a profile, whether a type read from it stands next to the other types it may be (carefulTypes); nil otherwise
	careful func(typ string, others []string) bool
}

// readText is one distinct text a pass may ask about, with the devices that keep it.
type readText struct {
	hash, kind, text string
	holders          []string
	cands            []TextCandidate
	q                AskQuery // the text's question (textPrint)
	alone            bool     // a call of its own: a batch it was in was refused in a way one text may cause
}

// AIIdentityPass is the job "ai-identity". With the source switched off, or the AI's values not to be held (no AI layer, the AI module
// or its automatic reading off), it withdraws every value of the source. Otherwise it reads the devices that need the AI and the
// rejections a person made of them, asks the AI about the texts that are due (as far as the reader may ask now), applies each device's
// union and withdraws the values of every other device, then lets the reader forget the readings of texts no device keeps. It reports
// the calls the texts due need (DeviceReader.ReportPending) whether or not it may ask now, and again after asking, the calls left.
func (s *Service) AIIdentityPass(ctx context.Context) error {
	on, err := sourceOn(ctx, s.db.Reader(), SourceAI)
	if err != nil {
		return err
	}
	hold, ask := false, false
	if s.reader != nil {
		hold, ask = s.reader.State(ctx)
	}
	if !on || !hold {
		if s.reader != nil {
			s.reader.ReportPending(0) // nothing is asked while the source or the AI's values are off
		}
		why := "the AI's automatic reading is off"
		if !on {
			why = "the source is switched off"
		}
		return s.pageApplied(ctx, SourceAI, func(tx *sql.Tx, o *outbox, id string) error {
			_, err := s.setApplied(ctx, tx, o, id, SourceAI, nil, why)
			return err
		})
	}
	devs, err := s.readDevices(ctx)
	if err != nil {
		return err
	}
	if devs, err = s.addProfiles(ctx, devs); err != nil {
		return err
	}
	ids := make([]string, len(devs))
	for i, d := range devs {
		ids[i] = d.id
	}
	rejected, err := s.readRejected(ctx, ids)
	if err != nil {
		return err
	}
	texts := groupTexts(devs)
	hashes := make([]string, len(texts))
	for i, t := range texts {
		hashes[i] = t.hash
	}
	kept, err := s.reader.Kept(ctx, hashes)
	if err != nil {
		return err
	}
	if kept == nil {
		kept = map[string]KeptReading{}
	}
	due, err := s.dueTexts(ctx, texts, kept, rejected)
	if err != nil {
		return err
	}
	s.reader.ReportPending(readCalls(len(due)))
	if ask {
		if err := s.askTexts(ctx, due, kept); err != nil {
			return err
		}
	}
	if err := s.applyReadings(ctx, devs, kept, rejected); err != nil {
		return err
	}
	all, err := s.saysHashes(ctx)
	if err != nil {
		return err
	}
	for _, t := range texts {
		if t.kind == saysProfile { // no device keeps a profile in the store: it is what the box holds now
			all = append(all, t.hash)
		}
	}
	return s.reader.Forget(ctx, all)
}

// readDevices are the devices the AI reads for: not ignored, not the box, with a text of a kind it reads heard within SaysTTL, and
// whose effective identity has no maker or no model of a source ranked above the AI (a card's maker is not one).
func (s *Service) readDevices(ctx context.Context) ([]readDevice, error) {
	q := s.db.Reader()
	cut := store.FormatTS(s.clock().UTC().Add(-SaysTTL))
	rows, err := q.QueryContext(ctx, `SELECT a.id, coalesce(v.source, ''), a.model_obs_id IS NOT NULL FROM inv_asset a
		LEFT JOIN inv_observation v ON v.id = a.vendor_obs_id
		WHERE a.ignored_at IS NULL AND a.is_box = 0 AND EXISTS (SELECT 1 FROM inv_says s WHERE s.asset_id = a.id AND s.last_seen >= ?) ORDER BY a.id`, cut)
	if err != nil {
		return nil, fmt.Errorf("inventory: list devices for the AI: %w", err)
	}
	var maybe []string
	for rows.Next() {
		var id, vendorSource string
		var model bool
		if err := rows.Scan(&id, &vendorSource, &model); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if vendorSource != "" && !CardVendor(vendorSource) && model {
			continue // a source states both: nothing to ask
		}
		maybe = append(maybe, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: list devices for the AI: %w", err)
	}
	need := map[string]bool{}
	for start := 0; start < len(maybe); start += identityPage {
		page := maybe[start:min(start+identityPage, len(maybe))]
		args := make([]any, len(page))
		for i, id := range page {
			args[i] = id
		}
		items, err := s.loadDevices(ctx, q, `WHERE a.id IN (`+strings.TrimSuffix(strings.Repeat("?,", len(page)), ",")+`)`, 0, args...)
		if err != nil {
			return nil, err
		}
		for _, d := range items {
			recog, err := appliedRowsOf(ctx, q, d.ID, SourceRecog)
			if err != nil {
				return nil, err
			}
			ei := effectiveIdentity(d.AssetCore, nil, map[AppliedSource]map[string]appliedRow{SourceRecog: recog})
			// a card's maker is no maker, unless the device's own vouched announcement states it (vendorStated): the AI's maker would
			// never show above it, so its texts are not sent for one
			vendor := ei.Vendor != nil && (ei.Vendor.Applied || !CardVendor(ei.Vendor.Source) || d.Vendor != nil && d.Vendor.Basis == basisStated)
			if !vendor || ei.Model == nil {
				need[d.ID] = true
			}
		}
	}
	if len(need) == 0 {
		return nil, nil
	}
	trows, err := q.QueryContext(ctx, `SELECT asset_id, kind, text_hash, text, last_seen FROM inv_says WHERE last_seen >= ? ORDER BY asset_id, kind, text_hash`, cut)
	if err != nil {
		return nil, fmt.Errorf("inventory: read texts for the AI: %w", err)
	}
	by := map[string]*readDevice{}
	var out []*readDevice
	for trows.Next() {
		var id string
		var t saysText
		if err := trows.Scan(&id, &t.kind, &t.hash, &t.text, &t.heard); err != nil {
			_ = trows.Close()
			return nil, err
		}
		if !need[id] || !readKind(t.kind) {
			continue
		}
		d := by[id]
		if d == nil {
			d = &readDevice{id: id}
			by[id] = d
			out = append(out, d)
		}
		d.texts = append(d.texts, t)
	}
	if err := errors.Join(trows.Err(), trows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read texts for the AI: %w", err)
	}
	list := make([]readDevice, len(out))
	for i, d := range out {
		list[i] = *d
	}
	return list, nil
}

// readRejected is, per device, the values a person said "Not this" of for the AI (a rejection of a source ranked above it holds for
// it too: RejectApplied writes it for both), as (field, value key).
func (s *Service) readRejected(ctx context.Context, ids []string) (map[string]map[[2]string]bool, error) {
	all, err := s.RejectedApplied(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := map[string]map[[2]string]bool{}
	for id, keys := range all {
		for _, k := range keys {
			if k.Source != SourceAI {
				continue
			}
			if out[id] == nil {
				out[id] = map[[2]string]bool{}
			}
			out[id][[2]string{k.Field, k.ValueKey}] = true
		}
	}
	return out, nil
}

// groupTexts is every distinct text of the devices once, by hash, with the devices that keep it (an SNMP description first when the
// same text came as two kinds).
func groupTexts(devs []readDevice) []*readText {
	by := map[string]*readText{}
	var out []*readText
	for _, d := range devs {
		for _, t := range d.texts {
			x := by[t.hash]
			if x == nil {
				x = &readText{hash: t.hash, kind: t.kind, text: t.text}
				by[t.hash] = x
				out = append(out, x)
			}
			if t.kind == string(observe.SaysSysDescr) {
				x.kind = t.kind
			}
			if !slices.Contains(x.holders, d.id) {
				x.holders = append(x.holders, d.id)
			}
		}
	}
	return out
}

// dueTexts are the texts to ask the AI about, the texts the most devices keep first: a text is asked once for its print (textPrint: the
// products every device that keeps it rejected), so a reading that told nothing is final until a person rejects or restores a value or
// the text changes, and a failed call waits as the ai module's ledger says (a restart asks nothing again). A text is never asked again
// when every device that keeps it rejected every value its reading gives, and is not sent when today's redaction with the names of a
// device that keeps it would change it.
func (s *Service) dueTexts(ctx context.Context, texts []*readText, kept map[string]KeptReading, rejected map[string]map[[2]string]bool) ([]*readText, error) {
	var may []*readText
	for _, t := range texts {
		k, ok := kept[t.hash]
		if ok && everyValueRejected(k, t, rejected) {
			continue
		}
		pr := textPrint(t.holders, rejected)
		t.q = AskQuery{Item: t.hash, Print: pr, Have: ok && k.Set == textTag(pr)}
		may = append(may, t)
	}
	may, err := s.askable(ctx, may, kept)
	if err != nil || len(may) == 0 {
		return nil, err
	}
	words := make([]string, len(may))
	for i, t := range may {
		words[i] = t.text
	}
	cands, err := s.reader.Candidates(ctx, words)
	if err != nil {
		return nil, err
	}
	var due []*readText
	for i, t := range may {
		if i < len(cands) && t.kind != saysProfile { // a profile is read for the type only
			t.cands = withoutRejectedLines(cands[i], t.holders, rejected)
		}
		if !s.sendable(ctx, t) {
			continue
		}
		due = append(due, t)
	}
	slices.SortStableFunc(due, func(a, b *readText) int {
		return cmp.Or(cmp.Compare(len(b.holders), len(a.holders)), strings.Compare(a.hash, b.hash))
	})
	return due, nil
}

// askable is the texts of may the ledger lets the box ask now; a text with a reading kept before the ledger is adopted, not asked.
// Without a ledger: the texts with no reading made for their print.
func (s *Service) askable(ctx context.Context, may []*readText, kept map[string]KeptReading) ([]*readText, error) {
	l, _ := s.reader.(AskLedger)
	if l == nil {
		return slices.DeleteFunc(may, func(t *readText) bool { return t.q.Have }), nil
	}
	qs := make([]AskQuery, len(may))
	for i, t := range may {
		qs[i] = t.q
	}
	states, err := l.AskStates(ctx, qs)
	if err != nil {
		return nil, err
	}
	var adopt []AskQuery
	var tagged []KeptReading
	out := may[:0]
	for _, t := range may {
		st := states[t.hash]
		k, found := kept[t.hash]
		switch {
		case !st.Known && found && !strings.HasPrefix(k.Set, "p1:"):
			// a reading from before the ledger stands for this text, and is tagged with its print so the next pass holds it as such
			adopt = append(adopt, t.q)
			k.Set = textTag(t.q.Print)
			kept[t.hash] = k
			tagged = append(tagged, k)
		case st.Due:
			t.alone = st.Alone
			out = append(out, t)
		}
	}
	if err := l.AskAdopt(ctx, adopt); err != nil {
		return nil, err
	}
	if len(tagged) > 0 {
		if err := s.reader.Keep(ctx, tagged); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// textPrint is the fingerprint of what the reading of a text reads beyond the text: the values every device that keeps it said "Not
// this" of (an undone one gives the earlier print back). The catalogue's candidates moving with the feeds and the reading's age are
// no new input.
func textPrint(holders []string, rejected map[string]map[[2]string]bool) string {
	var common []string
	for i, h := range holders {
		var mine []string
		for k := range rejected[h] {
			mine = append(mine, k[0]+"="+k[1])
		}
		if i == 0 {
			common = mine
			continue
		}
		common = slices.DeleteFunc(common, func(c string) bool { return !slices.Contains(mine, c) })
	}
	slices.Sort(common)
	h := sha256.Sum256([]byte("dt1\x1f" + strings.Join(common, "\x1f")))
	return hex.EncodeToString(h[:])
}

// textTag is how a kept reading names the print it was read for (KeptReading.Set).
func textTag(input string) string { return "p1:" + input[:32] }

// readCalls is the calls n texts due need, readTextsPerCall a call, at most one pass's (readCallsPerRun): a larger backlog is reported
// again by every pass, so the reads held for it never exceed what the next pass can use.
func readCalls(n int) int { return min((n+readTextsPerCall-1)/readTextsPerCall, readCallsPerRun) }

// askTexts asks the AI about the texts due (dueTexts), at most readCallsPerRun calls of readTextsPerCall texts, and keeps each answer
// (in kept too). A call refused for its text or answer is asked again one text a call in the same pass (the daily share still holds
// every call), so one bad text does not hold the others back; a text of a call that failed otherwise waits as the ai module's ledger
// says (each text of a batch answered out of format: alone, a day later). The AI unavailable, a
// budget reached or the pass's time up ends the asking; what was kept stays. At the end it reports the calls the texts not taken by a
// call still need: none when the asking stopped for anything but today's reads (ErrReadsUsedUp), so an AI that cannot run holds no
// read of the other jobs.
func (s *Service) askTexts(ctx context.Context, due []*readText, kept map[string]KeptReading) error {
	now := s.clock().UTC()
	beyond := max(0, len(due)-readCallsPerRun*readTextsPerCall) // due, past this pass's calls
	if beyond > 0 {
		due = due[:readCallsPerRun*readTextsPerCall]
	}
	var queue [][]*readText
	var cur []*readText
	for _, t := range due {
		if t.alone { // a batch it was in was refused: it is asked alone, so one text does not hold the others back
			queue = append(queue, []*readText{t})
			continue
		}
		if cur = append(cur, t); len(cur) == readTextsPerCall {
			queue, cur = append(queue, cur), nil
		}
	}
	if len(cur) > 0 {
		queue = append(queue, cur)
	}
	defer func() { // the texts no call took: still pending
		left := beyond
		for _, b := range queue {
			left += len(b)
		}
		s.reader.ReportPending(readCalls(left))
	}()
	streak := 0
	for len(queue) > 0 {
		batch := queue[0]
		queue = queue[1:]
		items := make([]TextAsk, len(batch))
		for j, t := range batch {
			items[j] = TextAsk{Index: j + 1, Kind: t.kind, Text: t.text, Candidates: t.cands, Ask: &t.q}
		}
		readings, err := s.reader.Read(ctx, items)
		if err != nil {
			if readStops(ctx, err) {
				s.log.InfoContext(ctx, "inventory: the AI's reading of device texts stops for this pass", "error", err)
				if errors.Is(err, ErrReadsUsedUp) {
					queue = append(queue, batch) // never read: its texts are still pending
				} else {
					queue, beyond = nil, 0 // the AI cannot run now: nothing is held for it, the next pass reports again
				}
				return nil
			}
			hook, _ := readRefused(err)
			if !hook { // a hook's block says nothing of whether the AI can read: it does not count toward the streak
				streak++
			}
			if hook && len(batch) > 1 { // one text may be the cause (nothing was sent): each is asked alone, now, and only one refused alone waits
				s.log.InfoContext(ctx, "inventory: a reading of device texts was refused; its texts are asked one at a time", "texts", len(batch), "error", err)
				singles := make([][]*readText, len(batch))
				for j, t := range batch {
					singles[j] = []*readText{t}
				}
				queue = append(singles, queue...)
			} else {
				// the ai module's ledger keeps when its texts are asked again (an answer out of format of a batch: each alone, a day later)
				s.log.WarnContext(ctx, "inventory: a reading of device texts failed; the AI module keeps when its texts are asked again", "texts", len(batch), "error", err)
			}
			if streak >= readFailStreak {
				return nil
			}
			continue
		}
		streak = 0
		got := keptFrom(batch, readings, now)
		if err := s.reader.Keep(ctx, got); err != nil {
			return err
		}
		if l, ok := s.reader.(AskLedger); ok {
			qs := make([]AskQuery, len(batch))
			for j, t := range batch {
				qs[j] = t.q
			}
			if err := l.AskDone(ctx, qs); err != nil {
				s.log.WarnContext(ctx, "inventory: recording kept readings of device texts failed", "error", err)
			}
		}
		for _, k := range got {
			kept[k.Hash] = k
		}
	}
	return nil
}

// keptFrom is what is kept of the readings of a batch: a text the answer has no reading of is kept as one that tells nothing (asked
// asked again only for a new input), a chosen product by the candidate's "vendor:product".
func keptFrom(batch []*readText, readings []TextReading, now time.Time) []KeptReading {
	by := map[int]TextReading{}
	for _, r := range readings {
		if _, dup := by[r.Index]; !dup {
			by[r.Index] = r
		}
	}
	out := make([]KeptReading, len(batch))
	for j, t := range batch {
		k := KeptReading{Hash: t.hash, Set: textTag(t.q.Print), At: now, CannotTell: true, Confidence: "low"}
		if r, ok := by[j+1]; ok {
			k = KeptReading{Hash: t.hash, Set: textTag(t.q.Print), At: now, CannotTell: r.CannotTell, Maker: r.Maker, Model: r.Model, Version: r.Version, Type: r.Type, CouldBe: r.CouldBe, Confidence: r.Confidence}
			if i := slices.IndexFunc(t.cands, func(c TextCandidate) bool { return c.ID == r.Product }); r.Product != "" && i >= 0 {
				k.Product = t.cands[i].Product
			}
		}
		out[j] = k
	}
	return out
}

// readUsable says a kept reading gives a value: it tells, it is sure enough (high or medium) and it holds a maker, a model, a product or a type.
func readUsable(k KeptReading) bool {
	return !k.CannotTell && (k.Confidence == "high" || k.Confidence == "medium") && (k.Maker != "" || k.Model != "" || k.Product != "" || k.Type != "")
}

// withoutRejectedLines leaves out the candidates every device that keeps the text rejected as its system, so the AI is never asked
// about a rejected product again, and caps them.
func withoutRejectedLines(cs []TextCandidate, holders []string, rejected map[string]map[[2]string]bool) []TextCandidate {
	var out []TextCandidate
	for _, c := range cs {
		if p, ok := catalogueLine(c.Product); ok && !slices.ContainsFunc(holders, func(h string) bool { return !rejected[h][[2]string{"os", ValueKey("os", p.Key)}] }) {
			continue
		}
		out = append(out, c)
	}
	if len(out) > readCandidateMax {
		out = out[:readCandidateMax]
	}
	return out
}

// everyValueRejected says every device that keeps t rejected every value its reading k gives (a reading that gives none is not).
func everyValueRejected(k KeptReading, t *readText, rejected map[string]map[[2]string]bool) bool {
	if !readUsable(k) {
		return false
	}
	if t.kind == saysProfile {
		return !slices.ContainsFunc(t.holders, func(h string) bool { return !rejected[h][[2]string{"kind", ValueKey("kind", k.Type)}] })
	}
	for _, h := range t.holders {
		if len(textValues(k, saysText{kind: t.kind, hash: t.hash, text: t.text}, rejected[h])) > 0 {
			return false
		}
	}
	return true
}

// sendable says text t may go to the AI as it is: the redaction of today with the names of each device that keeps it leaves it
// unchanged (a name heard since, a rule of a newer release). The kept texts were redacted when kept; this is the check at send time.
func (s *Service) sendable(ctx context.Context, t *readText) bool {
	set := s.recogSet()
	if set == nil {
		return false
	}
	for _, h := range t.holders {
		n, err := s.ownNamesOf(ctx, s.db.Reader(), h)
		if err != nil {
			s.log.WarnContext(ctx, "inventory: the names of a device could not be read; its text is not sent", "error", err)
			return false
		}
		if redactAgain(set, observe.SaysKind(t.kind), t.text, n) != t.text {
			return false
		}
	}
	return true
}

// readStops says the error of a call ends the pass's asking: its time is up, the AI is unavailable (409), a budget or today's share is
// reached (429) or the provider cannot be reached. A refusal of the call's text or answer is that call's alone.
func readStops(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return true
	}
	ae, ok := apierr.As(err)
	if !ok {
		return false
	}
	switch ae.Code {
	case "blocked_by_hook", "ai_bad_format", "ai_cut_off", "run_limit", "repeat_limit", "already_asked":
		return false // that call's text, answer or input alone: the pass goes on with the next texts
	}
	return ae.Status == http.StatusConflict || ae.Status == http.StatusTooManyRequests || ae.Code == "unreachable"
}

// readRefused says the error refused the call's text or answer (a hook's block, an answer out of format or cut off): that text alone
// may be the cause. hook: a hook's block, which says nothing of whether the AI can read at all.
func readRefused(err error) (hook, refused bool) {
	ae, ok := apierr.As(err)
	if !ok {
		return false, false
	}
	switch ae.Code {
	case "blocked_by_hook":
		return ae.Extra["retry_after"] == nil, ae.Extra["retry_after"] == nil // hooks that could not finish decided nothing
	case "ai_bad_format", "ai_cut_off":
		return false, true
	}
	return false, false
}

// readCertainty is the certainty of a value of a reading of that confidence; 0 for one that applies nothing.
func readCertainty(confidence string) float64 {
	switch confidence {
	case "high":
		return 0.9
	case "medium":
		return 0.7
	}
	return 0
}

// textValues are the values reading k of text t gives the device that keeps it, without the ones it rejected: the maker and the model
// of a reading that is sure enough, and the system only from an SNMP description whose reading chose a product of the catalogue and
// states its version, as that catalogue line. A value the text does not hold is never given, whatever the reader kept (the ai module
// checks it too): the model as one or more whole runs of the text's letters and digits side by side, the version as a whole word, the
// maker as whole runs of the text or the vendor of the chosen product.
func textValues(k KeptReading, t saysText, rej map[[2]string]bool) []AppliedValue {
	if t.kind == saysProfile {
		v, ok := profileValue(k, t)
		if !ok || rej[[2]string{"kind", ValueKey("kind", v.Value)}] {
			return nil
		}
		return []AppliedValue{v}
	}
	cert := readCertainty(k.Confidence)
	if k.CannotTell || cert == 0 {
		return nil
	}
	runs := textRuns(t.text)
	holds := func(v string) bool { return runsHold(runs, strings.Join(textRuns(v), "")) }
	chosen, _, _ := strings.Cut(k.Product, ":")
	var out []AppliedValue
	add := func(v AppliedValue, held bool) {
		v.Value = strings.TrimSpace(v.Value)
		if !held || v.Value == "" || len(v.Value) > 200 || !cleanText(v.Value) {
			return
		}
		key := ValueKey(v.Field, v.Value)
		if key == "" || rej[[2]string{v.Field, key}] || (v.Product != "" && rej[[2]string{v.Field, ValueKey(v.Field, v.Product)}]) {
			return
		}
		out = append(out, v)
	}
	add(AppliedValue{Field: "vendor", Value: k.Maker, Evidence: t.hash, Certainty: cert, HeardAt: t.heard},
		holds(k.Maker) || (chosen != "" && normText(chosen) == normText(k.Maker)))
	add(AppliedValue{Field: "model", Value: k.Model, Evidence: t.hash, Certainty: cert, HeardAt: t.heard}, holds(k.Model))
	if t.kind == string(observe.SaysSysDescr) && k.Product != "" && k.Version != "" && cleanText(k.Version) {
		if p, ok := catalogueLine(k.Product); ok {
			add(AppliedValue{Field: "os", Value: cmp.Or(p.Display, p.Product) + " " + k.Version, Evidence: t.hash, Product: p.Key, Version: k.Version,
				Certainty: cert, HeardAt: t.heard}, versionWritten(t.text, k.Version))
		}
	}
	return out
}

// textRuns are the runs of letters and digits of s, lower-cased ("DCP-T720DW" is dcp, t720dw).
func textRuns(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// runsHold says folded value f is one or more runs side by side, whole: "dcpt720dw" is dcp and t720dw, but "hp" is no part of "php"
// and "r7000" none of "r7000p".
func runsHold(runs []string, f string) bool {
	if f == "" {
		return false
	}
	for i := range runs {
		joined := ""
		for _, r := range runs[i:] {
			if joined += r; len(joined) >= len(f) {
				break
			}
		}
		if joined == f {
			return true
		}
	}
	return false
}

// versionWritten says text writes version v as a whole word, case aside: "JUNOS 15.1R7.9" writes "15.1R7.9" but not "15.1".
func versionWritten(text, v string) bool {
	t, v := strings.ToLower(text), strings.ToLower(v)
	part := func(b byte) bool { return b == '.' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' }
	for from := 0; ; {
		i := strings.Index(t[from:], v)
		if i < 0 {
			return false
		}
		i += from
		if (i == 0 || !part(t[i-1])) && (i+len(v) == len(t) || !part(t[i+len(v)])) {
			return true
		}
		from = i + 1
	}
}

// catalogueLine is the product of Vedette's catalogue a candidate's "vendor:product" names: by its key, else as a CVE range names it
// (an operating system, hardware, an application, or a CVE record's product key).
func catalogueLine(product string) (productid.Product, bool) {
	v, p, ok := strings.Cut(product, ":")
	if !ok || v == "" || p == "" {
		return productid.Product{}, false
	}
	if pr, ok := productid.ByKey(productid.Key(v, p)); ok && pr.Key != "" {
		return pr, true
	}
	for _, part := range []string{"o", "h", "a", ""} {
		if pr, ok := productid.ByRangeName(part, v, p); ok && pr.Key != "" {
			return pr, true
		}
	}
	return productid.Product{}, false
}

// applyReadings makes the AI's values of each device the union of the readings of the texts it keeps now (one reading going does not
// take another's value), and withdraws the values of every device the AI no longer reads for (a source states its maker and model now,
// it was ignored, or its texts lapsed). A value left out because its text is no longer the device's is logged.
func (s *Service) applyReadings(ctx context.Context, devs []readDevice, kept map[string]KeptReading, rejected map[string]map[[2]string]bool) error {
	want := map[string][]AppliedValue{}
	for _, d := range devs {
		facts, err := readDeviceFacts(ctx, s.db.Reader(), d.id)
		if err != nil {
			return err
		}
		var vals []AppliedValue
		for _, t := range d.texts {
			k, ok := kept[t.hash]
			if !ok {
				continue
			}
			tv := textValues(k, t, rejected[d.id])
			// a text whose maker is another machine's (a network chip's Server line) takes only its own values out; the applier's own
			// check of the union would take every value of the device
			if slices.ContainsFunc(tv, func(v AppliedValue) bool { return v.Field == "vendor" && facts.contradicts(v.Value) != "" }) {
				continue
			}
			vals = append(vals, tv...)
		}
		want[d.id] = vals
	}
	apply := func(tx *sql.Tx, o *outbox, id string) error {
		vals, read := want[id]
		why := ""
		if !read {
			why = "the AI no longer reads for it"
		}
		res, err := s.setApplied(ctx, tx, o, id, SourceAI, vals, why)
		if err != nil {
			return err
		}
		if len(res.Dropped) > 0 {
			s.log.DebugContext(ctx, "inventory: the AI's values left out, their text is no longer the device's", "device", id, "evidence", res.Dropped)
		}
		return nil
	}
	done := map[string]bool{}
	if err := s.pageApplied(ctx, SourceAI, func(tx *sql.Tx, o *outbox, id string) error {
		done[id] = true
		return apply(tx, o, id)
	}); err != nil {
		return err
	}
	var rest []string
	for _, d := range devs {
		if !done[d.id] && len(want[d.id]) > 0 {
			rest = append(rest, d.id)
		}
	}
	for start := 0; start < len(rest); start += identityPage {
		page := rest[start:min(start+identityPage, len(rest))]
		if err := s.write(ctx, func(tx *sql.Tx, o *outbox) error {
			for _, id := range page {
				if err := apply(tx, o, id); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// saysHashes is the hash of every text some device keeps.
func (s *Service) saysHashes(ctx context.Context) ([]string, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT DISTINCT text_hash FROM inv_says`)
	if err != nil {
		return nil, fmt.Errorf("inventory: read the texts kept: %w", err)
	}
	var out []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, h)
	}
	return out, errors.Join(rows.Err(), rows.Close())
}
