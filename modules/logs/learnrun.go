package logs

// Learning a source (learned.go): which one is due, the lines a model labels, and the rules derived from its labels. A model only points
// at words of stored lines; the rules are derived and proven by learn, and no line leaves here unmasked.

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/learn"
	"github.com/knt048/vedette/modules/logs/signature"
)

// Bounds of a try to learn.
const (
	learnMinLines = 50             // a source with fewer stored lines is not looked at
	learnMinAge   = 24 * time.Hour // nor one heard from for less than this
	learnWindow   = 7 * 24 * time.Hour
	// learnRetry is how long after a try, or a person's decision, the next try is due while no sign-in is read; learnAfresh the same when
	// sign-ins are read and the device writes about them in new words. Both double with each try, up to learnRetryMost.
	learnRetry     = 7 * 24 * time.Hour
	learnAfresh    = 24 * time.Hour
	learnRetryMost = 8 * learnRetry
	newWordsMost   = 200 // kinds of message looked at for that
	packBytes      = 64 << 10
	packKinds      = 600              // kinds of message a stored line is looked for
	sinceSpan      = 10 * time.Minute // how long after a person began to try their line is looked for
	sinceLines     = 40
	learnLines     = 20000 // lines rules are proven on (learn's own bound)
	maxLabels      = 60
	learnTime      = 2 * time.Minute
)

// LearnDue are the sources whose lines the AI should look at now, the one that waited longest first.
func (s *Service) LearnDue(ctx context.Context) ([]string, error) {
	sources, err := s.loadSources(ctx)
	if err != nil {
		return nil, err
	}
	pol, err := s.policies(ctx)
	if err != nil {
		return nil, err
	}
	learned, err := s.learnedByID(ctx)
	if err != nil {
		return nil, err
	}
	type due struct{ id, tried, first string }
	var found []due
	for _, src := range sources {
		row := learned[src.ID]
		// What the lines look like is compared with the known device types first, which costs nothing (learnlike.go).
		if !s.sigs.Unwritten(src.Kind) || !pol[src.ID].SaveLines || row.waits() != "" || row.lookedAt == "" {
			continue
		}
		first, is, err := s.isDue(ctx, src, row)
		if err != nil {
			return nil, err
		}
		if is {
			found = append(found, due{src.ID, row.triedAt, first})
		}
	}
	slices.SortFunc(found, func(a, b due) int {
		return cmp.Or(strings.Compare(a.tried, b.tried), strings.Compare(a.first, b.first))
	})
	out := make([]string, len(found))
	for i, d := range found {
		out[i] = d.id
	}
	return out, nil
}

// isDue says whether a try is due for a source of which nothing waits for a person, and since when it is heard.
func (s *Service) isDue(ctx context.Context, src sourceRow, row learnedRow) (first string, due bool, err error) {
	now := s.now()
	var last time.Time // when it was last tried, or a person last decided about it
	for _, at := range []string{row.triedAt, row.decidedAt} {
		if at == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return "", false, fmt.Errorf("logs: reading what was learned: %w", err)
		}
		if t.After(last) {
			last = t
		}
	}
	waited := func(wait time.Duration) bool {
		for i := 1; i < row.tries && wait < learnRetryMost; i++ {
			wait *= 2
		}
		return last.IsZero() || last.After(now) || now.Sub(last) >= min(wait, learnRetryMost) // a moment to come: the clock was wrong
	}
	if !waited(learnAfresh) {
		return "", false, nil
	}
	first, enough, err := s.heard(ctx, src.ID)
	if err != nil || !enough || first == "" || first > store.FormatTS(now.Add(-learnMinAge)) {
		return first, false, err
	}
	var reads bool
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_sec_events WHERE source_id = ? AND type = 'signin' AND ok = 1 AND at >= ?)`,
		src.ID, store.FormatTS(now.Add(-learnWindow))).Scan(&reads); err != nil {
		return first, false, fmt.Errorf("logs: reading events: %w", err)
	}
	if !reads || row.stale { // no sign-in is read, or it was by rules this build does not know
		return first, waited(learnRetry), nil
	}
	if len(row.used) == 0 || last.IsZero() { // others read them: nothing is missed
		return first, false, nil
	}
	if since := now.Add(-learnWindow); len(s.missed.of(src.ID, later(last, since))) > 0 {
		return first, true, nil
	}
	due, err = s.newWords(ctx, src, last)
	return first, due, err
}

// newWords says whether a source has sent a kind of message since a moment that it never sent before, that speaks of signing in and that
// nothing reads: after an update the device may write its sign-ins in another way, or somebody is refused for the first time.
func (s *Service) newWords(ctx context.Context, src sourceRow, since time.Time) (bool, error) {
	rows, err := texts(ctx, s.cfg.Volume.Reader(), `SELECT sample FROM logs_signature_daily d WHERE source_id = ?1 AND first_seen > ?2 AND signature <> ?3 AND NOT EXISTS
		(SELECT 1 FROM logs_signature_daily o WHERE o.source_id = ?1 AND o.signature = d.signature AND o.first_seen <= ?2) ORDER BY first_seen DESC LIMIT ?4`,
		src.ID, store.FormatTS(since), OtherSignature, newWordsMost)
	if err != nil {
		return false, err
	}
	use := s.inUse(ctx)
	return slices.ContainsFunc(rows, func(line string) bool { return learn.SpeaksOfSignin(line) && !toAI(line) && s.unread(use, src, line) }), nil
}

// heard is when the oldest counted line of a source came ("" for none) and whether enough of its lines are stored.
func (s *Service) heard(ctx context.Context, source string) (first string, enough bool, err error) {
	db := s.cfg.Volume.Reader()
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(min(first_seen), '') FROM logs_signature_daily WHERE source_id = ?`, source).Scan(&first); err != nil {
		return "", false, fmt.Errorf("logs: reading signature counts: %w", err)
	}
	var lines int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM logs_events WHERE source_id = ? LIMIT ?)`, source, learnMinLines).Scan(&lines); err != nil {
		return "", false, fmt.Errorf("logs: counting lines: %w", err)
	}
	return first, lines >= learnMinLines, nil
}

// unread says whether nothing reads a stored line today: no shipped reader and no rule in use.
func (s *Service) unread(use learnedUse, src sourceRow, text string) bool {
	r := s.readAs(use, src.ID, src.Kind, text)
	return !r.Read && r.Event.Type == ""
}

// forPack says whether a stored line may be shown to whoever labels: one that nothing reads, was not cut and says nothing to a model.
func (s *Service) forPack(r *reader, src sourceRow, l rawLine) bool {
	return !r.expired(l.source, l.at) && !strings.HasSuffix(l.text, signature.CutMark) && !toAI(l.text) && s.unread(r.use, src, l.text)
}

// newestLines are the newest stored lines of a source, at most limit, newest first.
func (s *Service) newestLines(ctx context.Context, where string, limit int, args ...any) ([]rawLine, error) {
	return scanLines(ctx, s.cfg.Volume.Reader(), `SELECT id, ts, source_id, line FROM logs_events WHERE `+where+` ORDER BY ts DESC, id DESC LIMIT ?`,
		append(args, limit), nil, 0)
}

// candidates are the stored lines of the last week a pack is chosen from, oldest first and no text twice: a stored line of each kind of
// message, however rare in a flood, the newest lines, and those the rules in use nearly read.
func (s *Service) candidates(ctx context.Context, r *reader, src sourceRow) ([]rawLine, error) {
	now := s.now()
	rows, err := s.cfg.Volume.Reader().QueryContext(ctx, `SELECT signature, first_seen, sample, count FROM logs_signature_daily WHERE source_id = ? AND day >= ? AND signature <> ?`,
		src.ID, now.Add(-learnWindow).UTC().Format(time.DateOnly), OtherSignature)
	if err != nil {
		return nil, fmt.Errorf("logs: reading signature counts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	type kind struct {
		anomaly
		signin bool
		n      int
	}
	var kinds []kind
	for rows.Next() {
		var sig, first, sample string
		var n int
		if err := rows.Scan(&sig, &first, &sample, &n); err != nil {
			return nil, fmt.Errorf("logs: reading signature counts: %w", err)
		}
		at, err := time.Parse(time.RFC3339Nano, first)
		if err != nil {
			return nil, fmt.Errorf("logs: reading signature counts: %w", err)
		}
		kinds = append(kinds, kind{anomaly{SourceID: src.ID, Signature: sig, First: at}, learn.SpeaksOfSignin(sample), n})
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("logs: reading signature counts: %w", err)
	}
	// Those that speak of signing in first, the rarest of them first.
	slices.SortFunc(kinds, func(a, b kind) int {
		if a.signin != b.signin {
			if a.signin {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.n, b.n), a.First.Compare(b.First), strings.Compare(a.Signature, b.Signature))
	})
	found := kindLines{s: s, now: now, read: map[string]map[string]keptLine{}}
	var all []rawLine
	for _, k := range kinds[:min(len(kinds), packKinds)] {
		l, err := found.of(ctx, k.anomaly, src.Kind, false)
		if err != nil {
			return nil, err
		}
		if l.id != 0 {
			all = append(all, rawLine{id: l.id, at: l.at, source: src.ID, text: l.text})
		}
	}
	newest, err := s.newestLines(ctx, `source_id = ? AND ts >= ?`, lineSearch, src.ID, store.FormatTS(now.Add(-learnWindow)))
	if err != nil {
		return nil, err
	}
	all = append(append(all, newest...), s.missed.of(src.ID, now.Add(-learnWindow))...)
	slices.SortFunc(all, inTime)
	had := map[string]bool{}
	out := all[:0]
	for _, l := range all {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !had[l.text] && s.forPack(r, src, l) {
			had[l.text] = true
			out = append(out, l)
		}
	}
	return out, nil
}

// packed are the candidates learn chooses to be labelled, in the order they came.
func packed(lines []rawLine) []rawLine {
	seen := make([]learn.Seen, len(lines))
	byText := make(map[string]rawLine, len(lines))
	for i, l := range lines {
		seen[i] = learn.Seen{Line: l.text, Day: l.at.UTC().Format(time.DateOnly)}
		byText[l.text] = l
	}
	chosen := learn.Pack(seen)
	out := make([]rawLine, len(chosen))
	for i, text := range chosen {
		out[i] = byText[text]
	}
	return out
}

// tried are the lines that came while a person tried a wrong password on the device: a few of each kind, so that they are among them
// though the device wrote much else in that time. all are the candidates, which hold a line of each kind.
func (s *Service) tried(ctx context.Context, r *reader, src sourceRow, since time.Time, all []rawLine) ([]rawLine, error) {
	until := since.Add(sinceSpan) // the run may come long after it
	lines, err := s.newestLines(ctx, `source_id = ? AND ts >= ? AND ts <= ?`, lineSearch, src.ID, store.FormatTS(since), store.FormatTS(until))
	if err != nil {
		return nil, err
	}
	had := map[string]bool{}
	var out []rawLine
	for _, l := range all {
		if !l.at.Before(since) && !l.at.After(until) {
			had[l.text] = true
			out = append(out, l)
		}
	}
	for _, l := range lines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !had[l.text] && s.forPack(r, src, l) {
			had[l.text] = true
			out = append(out, l)
		}
	}
	slices.SortFunc(out, inTime)
	return aboutSignin(packed(out), sinceLines), nil
}

// aboutSignin cuts lines to at most n: those that speak of signing in stay.
func aboutSignin(lines []rawLine, n int) []rawLine {
	if len(lines) <= n {
		return lines
	}
	slices.SortStableFunc(lines, func(a, b rawLine) int {
		x, y := learn.SpeaksOfSignin(a.text), learn.SpeaksOfSignin(b.text)
		if x == y {
			return 0
		}
		if x {
			return -1
		}
		return 1
	})
	lines = lines[:n]
	slices.SortFunc(lines, inTime)
	return lines
}

func inTime(a, b rawLine) int { return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.id, b.id)) }

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// LabelPack are the lines of a source to label, a few of each kind; those since a moment (zero: none) stand first.
func (s *Service) LabelPack(ctx context.Context, source string, since time.Time) (LabelPack, error) {
	src, err := s.toLearn(ctx, source)
	if err != nil {
		return LabelPack{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, learnTime)
	defer cancel()
	out := LabelPack{Source: src.Name, Kind: src.Kind, Lines: []ReadLine{}}
	r, err := s.newReader(ctx)
	if err != nil {
		return out, err
	}
	release, err := s.aiSlot(ctx, false)
	if err != nil {
		return out, err
	}
	defer release()
	all, err := s.candidates(ctx, r, src)
	if err != nil {
		return out, err
	}
	var first []rawLine // what came while the person tried
	if !since.IsZero() {
		if first, err = s.tried(ctx, r, src, since, all); err != nil {
			return out, err
		}
	}
	out.Since = len(first)
	// What the rules in use nearly read is what the source is learned again for: it stands before the choice of the others.
	had := map[string]bool{}
	for _, l := range first {
		had[l.text] = true
	}
	for _, l := range s.missed.of(src.ID, s.now().Add(-learnWindow)) {
		if !had[l.text] && s.forPack(r, src, l) {
			had[l.text] = true
			first = append(first, l)
		}
	}
	rest := aboutSignin(packed(slices.DeleteFunc(all, func(l rawLine) bool { return had[l.text] })), learn.PackSize-len(first))
	size := 0
	for _, l := range append(first, rest...) {
		line := r.line(l.id, l.at, l.source, l.text)
		line.Text = standFor(MaskLine(l.text), r.packNames(source, l.text))
		out.Lines = append(out.Lines, line)
		size += len(line.Text)
	}
	for size > packBytes { // the longest go: more lines say more than a long one
		longest := 0
		for i, l := range out.Lines {
			if len(l.Text) > len(out.Lines[longest].Text) {
				longest = i
			}
		}
		size -= len(out.Lines[longest].Text)
		if longest < out.Since {
			out.Since--
		}
		out.Lines = slices.Delete(out.Lines, longest, longest+1)
	}
	return out, nil
}

// packNames are the names to hide in a line of a pack, in one order: nobody knows yet which of the device's lines refuse somebody, and a
// password is often typed where the name goes. So whatever stands in a field for one is hidden, unless it is an account known here.
func (r *reader) packNames(source, raw string) []string {
	_, names := r.maskedNames(source, raw)
	names = append(names, slices.DeleteFunc(learn.NamesIn(raw), func(v string) bool {
		_, domain, at := strings.Cut(v, "@")
		return r.knownName(v) && (!at || strings.Contains(domain, ".")) // "Admin@Home" may be what somebody typed
	})...)
	slices.SortFunc(names, longestFirst)
	return slices.Compact(names)
}

// standFor puts "name1", "name2" in the place of names, and nameOf puts them back.
func standFor(text string, names []string) string {
	i := 0
	return hideAs(text, names, func(string) string { i++; return "name" + strconv.Itoa(i) })
}

func nameOf(text string, names []string) string {
	for i := len(names) - 1; i >= 0; i-- {
		text = replaceWord(text, "name"+strconv.Itoa(i+1), names[i])
	}
	return text
}

// labelled turns what a model said about masked lines into labels of the stored ones: hidden names are put back, and a label whose texts do
// not stand in its stored line is dropped.
func labelled(r *reader, source string, lines []storedLine, labels []LineLabel) []learn.Label {
	byID := map[int64]storedLine{}
	for _, l := range lines {
		byID[l.id] = l
	}
	var out []learn.Label
	for _, x := range labels {
		id, from, _, ok := parseRef(x.Ref)
		l, found := byID[id]
		if !ok || !found || from != source {
			continue
		}
		names := r.packNames(source, l.text)
		stands := func(value *string) bool {
			*value = nameOf(*value, names)
			return strings.Contains(l.text, *value)
		}
		if stands(&x.Account) && stands(&x.Address) && stands(&x.Object) && stands(&x.Says) {
			out = append(out, learn.Label{Line: l.text, Type: x.Type, OK: x.OK, Account: x.Account, Address: x.Address, Object: x.Object, Says: x.Says})
		}
	}
	return out
}

// Learn derives rules from labels, proves them on the source's own lines and keeps them until a person looks.
func (s *Service) Learn(ctx context.Context, source string, labels []LineLabel) (Learnt, error) {
	src, err := s.toLearn(ctx, source)
	if err != nil {
		return Learnt{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, learnTime)
	defer cancel()
	r, err := s.newReader(ctx)
	if err != nil {
		return Learnt{}, err
	}
	release, err := s.aiSlot(ctx, false)
	if err != nil {
		return Learnt{}, err
	}
	defer release()
	labels = labels[:min(len(labels), maxLabels)]
	refs := make([]string, len(labels))
	for i, l := range labels {
		refs[i] = l.Ref
	}
	stored, err := s.storedLines(ctx, refs)
	if err != nil {
		return Learnt{}, err
	}
	labs := labelled(r, source, stored, labels)

	// The newest lines, and before them the older ones that show the other kinds of line (a rule is proven on them too).
	newest, err := s.newestLines(ctx, `source_id = ?`, learnLines, source)
	if err != nil {
		return Learnt{}, err
	}
	slices.Reverse(newest)
	older, err := s.candidates(ctx, r, src)
	if err != nil {
		return Learnt{}, err
	}
	older = packed(older)
	for _, l := range stored {
		older = append(older, rawLine{id: l.id, at: l.at, source: l.source, text: l.text})
	}
	have := map[int64]bool{}
	for _, l := range newest {
		have[l.id] = true
	}
	older = slices.DeleteFunc(older, func(l rawLine) bool { return l.source != source || have[l.id] })
	newest = newest[max(0, len(newest)-(learnLines-len(older))):]
	lines := slices.DeleteFunc(append(older, newest...), func(l rawLine) bool {
		return r.expired(l.source, l.at) || strings.HasSuffix(l.text, signature.CutMark)
	})
	texts := make([]string, len(lines))
	for i, l := range lines {
		texts[i] = l.text
	}
	reading, _ := learn.Derive(ctx, labs, texts)
	if err := ctx.Err(); err != nil {
		return Learnt{}, fmt.Errorf("logs: deriving rules: %w", err)
	}

	// A rule is kept when it reads a line that nothing reads today.
	count := map[*learn.Rule]int{}
	last := map[*learn.Rule]rawLine{}
	if len(reading.Rules) > 0 {
		for i, l := range lines {
			if i%256 == 0 && ctx.Err() != nil {
				return Learnt{}, fmt.Errorf("logs: deriving rules: %w", ctx.Err())
			}
			if !s.unread(r.use, src, l.text) {
				continue
			}
			if _, by := reading.Read(l.text); by != nil {
				count[by]++
				if x, ok := last[by]; !ok || l.at.After(x.at) {
					last[by] = l
				}
			}
		}
	}
	var keep []storedRule
	for i := range reading.Rules {
		rule := &reading.Rules[i]
		if count[rule] == 0 {
			continue
		}
		x := last[rule]
		c := *rule
		c.Example = "" // no line goes into the main database
		keep = append(keep, storedRule{ID: ruleID(c), Lines: count[rule], Ref: lineRef(x.id, x.source, x.at), Rule: c})
	}

	got := Learnt{Outcome: LearnReady, Rules: len(keep)}
	switch {
	case len(keep) > 0:
	case len(labels) == 0 && len(lines) < learnMinLines:
		got.Outcome = LearnNoLines
	case len(labels) == 0:
		got.Outcome = LearnNothing
	case len(reading.Rules) > 0, len(labs) > 0 && !slices.ContainsFunc(labs, func(l learn.Label) bool { return s.unread(r.use, src, l.Line) }):
		got.Outcome = LearnSame
	default:
		got.Outcome = LearnUnproven
	}
	if err := s.keepLearnt(ctx, src, got.Outcome, len(lines), keep); err != nil {
		return Learnt{}, err
	}
	return got, nil
}

// keepLearnt notes a try, and the rules that now wait for a person. Rules that waited stay when the try found none.
func (s *Service) keepLearnt(ctx context.Context, src sourceRow, outcome string, lines int, rules []storedRule) error {
	column, err := encodeRules(rules, "")
	if err != nil {
		return err
	}
	now := store.FormatTS(s.ts())
	err = s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
		var there bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_sources WHERE id = ? AND kind = ?)`, src.ID, src.Kind).Scan(&there); err != nil {
			return fmt.Errorf("logs: reading a source: %w", err)
		}
		if !there {
			return errGone
		}
		row, err := learnedOf(ctx, tx, src.ID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO logs_learned (source_id, tried_at, tries, outcome, lines) VALUES (?1, ?2, 1, ?3, ?4)
			ON CONFLICT (source_id) DO UPDATE SET tried_at = ?2, tries = tries + 1, outcome = ?3, lines = ?4`, src.ID, now, outcome, lines); err != nil {
			return fmt.Errorf("logs: noting a try to learn: %w", err)
		}
		if row.stale { // rules of a version this build does not know are gone once the source was tried again
			if _, err := tx.ExecContext(ctx, `UPDATE logs_learned SET used = '', used_at = NULL, used_by = '' WHERE source_id = ?`, src.ID); err != nil {
				return fmt.Errorf("logs: dropping old learned rules: %w", err)
			}
		}
		if column != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE logs_learned SET ready = ?, ready_at = ? WHERE source_id = ?`, column, now, src.ID); err != nil {
				return fmt.Errorf("logs: keeping learned rules: %w", err)
			}
		}
		return nil
	})
	if errors.Is(err, errGone) {
		return notFound()
	}
	return err
}
