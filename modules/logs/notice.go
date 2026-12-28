package logs

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// What the AI noticed goes back to the logs as rows of type noticed, and the rules make it a step of a story or a story of its own.
// Who it is about and from where come from the lines it names, read by the box: never from the AI. What people already did about the
// same is asked first, so that the same is not told again.

// Finding is what the AI noticed.
type Finding struct {
	Run   string   // the run that says so
	Story string   // the story it belongs to (a check of an incident); "": the rules decide
	What  string   // break_in, takeover, data_leaving, malware, logging_off
	Level string   // medium | high; "" only with Story: a line that belongs to it
	Refs  []string // the stored lines it rests on, at most MaxFindingRefs
}

// Told is what came of a finding.
type Told struct {
	Outcome string
	Story   string // the story it is a step of; "" when nothing was written
	Who     string // whom it is about, in words of the box
}

// Outcomes of a finding.
const (
	OutcomeTold     = "told"     // a step of a story, or a new one
	OutcomeKnown    = "known"    // the same was said about the same person within knownSpan, or its incident is open
	OutcomeResolved = "resolved" // a person resolved the same within resolvedSpan
	OutcomeExpected = "expected" // a person said it is expected
	OutcomeLimit    = "limit"    // the AI opened enough stories today
	OutcomeNoLine   = "no_line"  // none of its lines is kept, or the story it names is gone
)

const (
	// MaxFindingRefs is how many lines a finding names.
	MaxFindingRefs = 10
	maxFindingRows = 3 // one for each source named
	// MaxNoticedMedium is how many stories of medium level the findings open in a day: nobody is sent them, and they never use the room
	// of a high one.
	MaxNoticedMedium = 3
	// MaxNoticedHigh is the same for high ones.
	MaxNoticedHigh = 5
	knownSpan      = 72 * time.Hour
	resolvedSpan   = 7 * 24 * time.Hour
)

// Handled is what people did about the incidents of a story (the fields of notify's StoryHandled).
type Handled struct {
	Open, Acknowledged bool // an incident of it is not resolved; a person acknowledged one
	// Resolved is when a person last resolved one (zero: never; closed by Vedette does not count); Answer (yes | no) and Answered
	// what a person last answered.
	Resolved, Answered time.Time
	Answer             string
}

func (s *Service) handled(ctx context.Context, id string) (Handled, error) {
	if s.cfg.Handled == nil || id == "" {
		return Handled{}, nil
	}
	h, err := s.cfg.Handled(ctx, id)
	if err != nil {
		return Handled{}, fmt.Errorf("logs: reading what was done about a story: %w", err)
	}
	return h, nil
}

// storedLine is a line that a reference names.
type storedLine struct {
	id     int64
	source string
	at     time.Time
	text   string
}

// storedLines reads the lines that the references name; one that is no longer kept is left out.
func (s *Service) storedLines(ctx context.Context, refs []string) ([]storedLine, error) {
	pol, err := s.policies(ctx)
	if err != nil {
		return nil, err
	}
	var out []storedLine
	for _, ref := range refs {
		id, source, at, ok := parseRef(ref)
		if !ok {
			continue
		}
		if p, ok := pol[source]; ok && at.Before(s.now().Add(-p.keep())) {
			continue
		}
		l := storedLine{id: id, source: source, at: at}
		err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT line FROM logs_events WHERE id = ? AND source_id = ? AND ts = ?`, id, source, store.FormatTS(at)).Scan(&l.text)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			continue
		case err != nil:
			return nil, fmt.Errorf("logs: reading lines: %w", err)
		}
		if !slices.ContainsFunc(out, func(x storedLine) bool { return x.id == l.id }) {
			out = append(out, l)
		}
	}
	return out, nil
}

// whom is whom a finding is about, as the box reads its lines.
type whom struct {
	named, account string       // the account a line names; that, or whose VPN session the address was
	accounts       []string     // all of them, as the rules compare them
	computers      []netip.Addr // every address inside that a line says
	// says is the address as a line says it, address the one that stands for it: through a VPN, the address its user came from.
	says, address netip.Addr
	// shows is everybody who got in or changed something in the lines, and the addresses of the internet they did it from: the same finding
	// that shows more than before is news, whatever was done about the earlier one.
	shows []string
}

// places are the address a finding is about and every other one of the internet it shows: a yes about one says nothing about another.
func (w whom) places() []netip.Addr {
	out := []netip.Addr{w.address}
	for _, x := range w.shows {
		from, ok := strings.CutPrefix(x, story.ShowsFrom)
		if a, err := netip.ParseAddr(from); ok && err == nil && (!w.address.IsValid() || a != signature.ActorAddr(w.address)) {
			out = append(out, a)
		}
	}
	return out
}

// lineWho reads one line: the account of an accepted sign-in or of a change, and the address it came from (of a connection, the computer
// inside that made it). A name that was only refused is never taken, nor the sender of the log, the box or its gateway.
func (s *Service) lineWho(use learnedUse, src sourceRow, text string, never func(netip.Addr) bool) (account string, from netip.Addr) {
	res := s.readAs(use, src.ID, src.Kind, text)
	ev, _ := cleanEvent(res.Event)
	if ev.Type == signature.EventSignin && ev.OK || slices.Contains(changeTypes, ev.Type) {
		account = ev.Account
	}
	for _, a := range []netip.Addr{ev.From, res.Inside.Src, res.Conn.Local} {
		if !from.IsValid() {
			from = a.Unmap().WithZone("")
		}
	}
	if from.IsValid() && (from.String() == src.SenderIP || never(from)) {
		from = netip.Addr{}
	}
	return account, from
}

// insideOf is the computer inside that a line of a device the box cannot read is about: on a firewall of an unknown maker every line
// would else be about the firewall, and two computers one matter.
func (s *Service) insideOf(use learnedUse, src sourceRow, text string, never func(netip.Addr) bool) netip.Addr {
	if res := s.readAs(use, src.ID, src.Kind, text); res.Read || res.Event.Type != "" {
		return netip.Addr{}
	}
	a := s.sigs.InsideOf(src.Kind, text)
	if a.IsValid() && (a.String() == src.SenderIP || never(a)) {
		return netip.Addr{}
	}
	return a
}

// inIncidents says whether everybody a finding shows is in an incident already: each of several accounts in a live story of medium or more,
// one of which knows each address of the internet it shows, or, where nobody is named, each computer in an open one that is high. A finding that is not sure tells nothing new then.
func (w whom) inIncidents(rules rulesCopy, r story.Row) (id string, all bool) {
	switch {
	case len(w.accounts) > 1:
		return rules.engine.AllInStories(rules.world, w.accounts, r)
	case len(w.accounts) == 1 || len(w.computers) == 0:
		return "", false
	}
	return "", !slices.ContainsFunc(w.computers, func(a netip.Addr) bool { return !rules.world.Alarmed(a, "") })
}

// place is where a line says that something came from.
type place struct {
	says, is netip.Addr
	who      string // whose VPN session it was
}

// whoOf says whom the lines, the newest first, are about. An account that came from the internet is about that address, the newest of
// several; one that did not, about an address only when it is the only one. Several accounts are nobody by name, but all of them from one
// address are that address: one person who uses them all. Without an account it is the address more than half of the lines that say one
// say. An address a VPN handed out is another one in the next session: it counts as the one its user came from.
func (s *Service) whoOf(ctx context.Context, lines []storedLine, sources map[string]sourceRow, rules rulesCopy) whom {
	never, use := s.neverCounted(ctx), s.inUse(ctx)
	var out whom
	accounts := map[string]string{}
	var all, theirs []place // of every line, and of those that name an account
	for _, l := range lines {
		account, from := s.lineWho(use, sources[l.source], l.text, never)
		if account != "" {
			who := clip(signature.NormAccount(account), 64)
			accounts[who] = cmp.Or(accounts[who], account)
			out.shows = append(out.shows, story.ShowsAccount+who)
		}
		if !from.IsValid() && account == "" {
			from = s.insideOf(use, sources[l.source], l.text, never)
		}
		if !from.IsValid() {
			continue
		}
		p := place{says: from}
		p.who, p.is = rules.engine.Whom(rules.world, story.Row{Event: signature.Event{Type: story.RowNoticed, From: from}, SourceID: l.source, At: l.at})
		all = append(all, p)
		if !rules.world.Public(p.is) && !slices.Contains(out.computers, p.is) {
			out.computers = append(out.computers, p.is)
		}
		if account != "" {
			theirs = append(theirs, p)
			if rules.world.Public(p.is) {
				out.shows = append(out.shows, story.ShowsFrom+p.is.String())
			}
		}
	}
	slices.Sort(out.shows)
	out.shows = slices.Compact(out.shows)
	out.accounts = slices.Sorted(maps.Keys(accounts))
	var is netip.Addr
	if len(accounts) > 1 {
		is = onlyPlace(theirs)
	} else {
		for _, a := range accounts {
			out.named, out.account = a, a
		}
		is = mainPlace(all, theirs, out.named != "", rules.world.Public)
	}
	for _, p := range all {
		if !is.IsValid() || p.is != is {
			continue
		}
		out.account = cmp.Or(out.account, p.who)
		if !out.says.IsValid() || signature.ActorAddr(p.says) == is { // as a line says it, best by a line that says this very address
			out.says = p.says
		}
	}
	if out.address = out.says; out.says.IsValid() && signature.ActorAddr(out.says) != is {
		out.address = is
	}
	return out
}

// onlyPlace is the one address that all places are; none when there are none or two.
func onlyPlace(places []place) netip.Addr {
	if len(places) == 0 || slices.ContainsFunc(places, func(p place) bool { return p.is != places[0].is }) {
		return netip.Addr{}
	}
	return places[0].is
}

// mainPlace is the address a finding is about, of the places of all its lines and of those that name its account (whoOf); none when no
// one stands out.
func mainPlace(all, theirs []place, named bool, public func(netip.Addr) bool) netip.Addr {
	if named {
		if i := slices.IndexFunc(theirs, func(p place) bool { return public(p.is) }); i >= 0 {
			return theirs[i].is
		}
		if len(theirs) == 0 {
			theirs = all
		}
		return onlyPlace(theirs)
	}
	lines := map[netip.Addr]int{}
	for _, p := range all {
		if lines[p.is]++; 2*lines[p.is] > len(all) {
			return p.is
		}
	}
	return netip.Addr{}
}

// whoWord names whom a finding is about: the account, else the device at the address, else the source.
func (s *Service) whoWord(ctx context.Context, account string, address netip.Addr, source string) (string, error) {
	if account != "" {
		return account, nil
	}
	if address.IsValid() {
		found, err := s.namedDevices(ctx, []netip.Addr{address})
		if err != nil {
			return "", err
		}
		if d, ok := found[address]; ok {
			return d.Name, nil
		}
		return address.String(), nil
	}
	names, _, err := s.sourceNames(ctx)
	if err != nil {
		return "", err
	}
	return orID(names[source], source), nil
}

// whomOf is whom an earlier finding was about: what was kept with its row, else what its line says.
func whomOf(r story.Row) (who string, address netip.Addr) {
	who, address = r.Who, r.From
	if n := r.Noticed; n.Account != "" {
		who = clip(signature.NormAccount(n.Account), 64)
	}
	if n := r.Noticed; n.Addr.IsValid() {
		address = n.Addr
	}
	if address.IsValid() {
		address = signature.ActorAddr(address)
	}
	return who, address
}

// sameWho says whether an earlier finding was about the same: the same account, or, where one has no account, the same address; with
// neither, the same source. And it showed all that this one shows.
func (w whom) sameWho(about string, r story.Row) bool {
	addr := netip.Addr{}
	if w.address.IsValid() {
		addr = signature.ActorAddr(w.address)
	}
	if slices.ContainsFunc(w.shows, func(x string) bool { return !slices.Contains(r.Noticed.Shows, x) }) {
		return false
	}
	who, other := whomOf(r)
	switch {
	case w.account != "" && who != "":
		return who == clip(signature.NormAccount(w.account), 64)
	case addr.IsValid() || other.IsValid():
		return addr == other
	}
	return w.account == "" && who == "" && r.Noticed.About == about
}

type earlierFinding struct {
	row   story.Row
	story string
}

// findings are the noticed rows that are kept (30 days), the latest first.
func (s *Service) findings(ctx context.Context) ([]earlierFinding, error) {
	db := s.cfg.Volume.Reader()
	rows, err := secRows(ctx, db, `SELECT `+secColumns+` FROM logs_sec_events WHERE type = ? ORDER BY id DESC LIMIT 1000`, story.RowNoticed)
	if err != nil {
		return nil, err
	}
	out := make([]earlierFinding, 0, len(rows))
	for _, r := range rows {
		if r.Noticed == nil {
			continue
		}
		e := earlierFinding{row: r}
		if err := db.QueryRowContext(ctx, `SELECT story FROM logs_sec_events WHERE id = ?`, r.ID).Scan(&e.story); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("logs: reading events: %w", err)
		}
		if e.story == "" {
			e.story = r.Noticed.Story
		}
		out = append(out, e)
	}
	return out, nil
}

// toldBefore says why a finding is not told: a person expects it, resolved the same lately, or it was said before at this level.
func (s *Service) toldBefore(ctx context.Context, what string, level story.Level, w whom, about string, earlier []earlierFinding) (outcome, id string, err error) {
	// What is expected of a device, an address or a person says nothing about several accounts used there.
	if len(w.accounts) <= 1 {
		expected := true
		for _, from := range w.places() {
			if expected, err = s.isExpected(ctx, what, level, w.account, from, about); err != nil {
				return "", "", err
			}
			if !expected {
				break
			}
		}
		if expected {
			return OutcomeExpected, "", nil
		}
	}
	now := s.ts()
	for _, e := range earlier {
		n := e.row.Noticed
		if n.What != what || n.Level < level || !w.sameWho(about, e.row) {
			continue // a higher level than was said is told
		}
		h, err := s.handled(ctx, e.story)
		if err != nil {
			return "", "", err
		}
		// A yes was said about where it came from then: from elsewhere it is news.
		_, then := whomOf(e.row)
		if h.Answer == story.AnswerYes && w.address.IsValid() && then.IsValid() && signature.ActorAddr(w.address) != then {
			continue
		}
		switch {
		case !h.Resolved.IsZero() && now.Sub(h.Resolved) < resolvedSpan:
			return OutcomeResolved, e.story, nil
		case now.Sub(n.Told) < knownSpan || h.Open:
			return OutcomeKnown, e.story, nil
		}
	}
	return "", "", nil
}

// Notice hands a finding to the rules. It answers what came of it before anything is written: the same known, resolved or expected, or
// enough stories opened today.
func (s *Service) Notice(ctx context.Context, f Finding) (Told, error) {
	level := map[string]story.Level{"": story.LevelNone, "medium": story.LevelMedium, "high": story.LevelHigh}
	lv, ok := level[f.Level]
	if !ok || f.Story == "" && (lv == story.LevelNone || story.NoticedPhrase(f.What) == "") || lv != story.LevelNone && story.NoticedPhrase(f.What) == "" {
		return Told{}, fmt.Errorf("logs: a finding of %q at level %q cannot become a step", f.What, f.Level)
	}
	lines, err := s.storedLines(ctx, f.Refs[:min(len(f.Refs), MaxFindingRefs)])
	if err != nil {
		return Told{}, err
	}
	if len(lines) == 0 {
		return Told{Outcome: OutcomeNoLine}, nil
	}
	rows, err := s.loadSources(ctx)
	if err != nil {
		return Told{}, err
	}
	sources := map[string]sourceRow{}
	for _, r := range rows {
		sources[r.ID] = r
	}
	// The newest line of each source. The source most of the lines are of, of equal ones the one that spoke last, comes first: it is what
	// a finding with no person is about.
	slices.SortFunc(lines, func(a, b storedLine) int { return cmp.Or(b.at.Compare(a.at), cmp.Compare(b.id, a.id)) })
	var newest []storedLine
	of := map[string]int{}
	for _, l := range lines {
		if of[l.source]++; of[l.source] == 1 {
			newest = append(newest, l)
		}
	}
	slices.SortStableFunc(newest, func(a, b storedLine) int { return cmp.Compare(of[b.source], of[a.source]) })
	newest = newest[:min(len(newest), maxFindingRows)]
	about := newest[0].source
	what, run := f.What, clip(f.Run, 64)
	now := s.ts()
	rules, err := s.rulesNow(ctx, now)
	if err != nil {
		return Told{}, err
	}
	is := s.whoOf(ctx, lines, sources, rules)
	// A device that sends its log is one thing, whether a line comes from it or another device names its address.
	via := ""
	if is.address.IsValid() {
		var theirs []string
		for _, r := range rows {
			if r.SenderIP == is.address.String() {
				theirs = append(theirs, r.ID)
			}
		}
		switch {
		case len(theirs) != 1: // several behind one address are nobody
		case is.account == "":
			about, is.says, is.address = theirs[0], netip.Addr{}, netip.Addr{}
		default:
			via = theirs[0]
		}
	}
	found := story.Noticed{Story: f.Story, What: what, Level: lv, Run: run, Lines: len(lines), About: about, Via: via, Told: now,
		Account: clip(is.account, 64), Addr: is.address, Shows: is.shows}
	add := make([]story.Row, len(newest))
	for i, l := range newest {
		n := found
		ev, _ := cleanEvent(signature.Event{Type: story.RowNoticed, Account: is.named, From: is.says})
		add[i] = story.Row{Event: ev, SourceID: l.source, FirstAt: l.at, At: l.at, Count: 1, Who: clip(signature.NormAccount(ev.Account), 64),
			LineFirst: l.id, LineLast: l.id, LineAt: l.at, Noticed: &n}
	}
	who, err := s.whoWord(ctx, is.account, is.address, about)
	if err != nil {
		return Told{}, err
	}
	// The same run that says the same again (a run tried twice) writes nothing.
	fold := func(r story.Row) string {
		return clip(strings.Join([]string{"nt", run, what, r.SourceID, f.Story}, "|"), 200)
	}
	var there string
	switch err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT story FROM logs_sec_events WHERE fold = ?`, fold(add[0])).Scan(&there); {
	case err == nil:
		if there == "" {
			there = f.Story
		}
		return Told{Outcome: OutcomeTold, Story: there, Who: who}, nil
	case !errors.Is(err, sql.ErrNoRows):
		return Told{}, fmt.Errorf("logs: reading events: %w", err)
	}

	var earlier []earlierFinding
	if f.Story != "" {
		var there bool
		if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_story WHERE id = ?)`, f.Story).Scan(&there); err != nil {
			return Told{}, fmt.Errorf("logs: reading stories: %w", err)
		}
		if !there {
			return Told{Outcome: OutcomeNoLine, Who: who}, nil
		}
	} else {
		if earlier, err = s.findings(ctx); err != nil {
			return Told{}, err
		}
		outcome, id, err := s.toldBefore(ctx, what, lv, is, about, earlier)
		if err != nil {
			return Told{}, err
		}
		if outcome != "" {
			return Told{Outcome: outcome, Story: id, Who: who}, nil
		}
		if lv <= story.LevelMedium {
			if id, known := is.inIncidents(rules, add[0]); known {
				return Told{Outcome: OutcomeKnown, Story: id, Who: who}, nil
			}
		}
	}
	id, opens, err := s.foresee(ctx, rules, add)
	if err != nil {
		return Told{}, err
	}
	if opens {
		day := now.Truncate(24 * time.Hour)
		opened := 0
		for _, e := range earlier {
			if n := e.row.Noticed; n.Opens && !n.Told.Before(day) && (n.Level >= story.LevelHigh) == (lv >= story.LevelHigh) {
				opened++
			}
		}
		most := MaxNoticedMedium
		if lv >= story.LevelHigh {
			most = MaxNoticedHigh
		}
		if opened >= most {
			return Told{Outcome: OutcomeLimit, Who: who}, nil
		}
		add[0].Noticed.Opens = true
	}
	var first int64
	if err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		ps := newPrepared(tx)
		defer ps.close()
		for i, r := range add {
			seq, err := nextSeq(ctx, tx, 1)
			if err != nil {
				return err
			}
			if err := insertSec(ctx, ps, r, seq, fold(r)); err != nil {
				return err
			}
			if i == 0 {
				if err := tx.QueryRowContext(ctx, `SELECT id FROM logs_sec_events WHERE seq = ?`, seq).Scan(&first); err != nil {
					return fmt.Errorf("logs: storing an event: %w", err)
				}
			}
		}
		return nil
	}); err != nil {
		return Told{}, fmt.Errorf("logs: taking a finding: %w", err)
	}
	s.wakeStories()
	return Told{Outcome: OutcomeTold, Story: id(first), Who: who}, nil
}

// foreseen is the id a story would get from the row that opens it, before the row has one.
const foreseen = int64(1) << 60

// rules are the rules as they are after all that is stored, in a copy that is thrown away: what they say changes nothing.
type rulesCopy struct {
	engine *story.Engine
	world  *world
	seq    int64 // the last change counter they have seen
}

func (s *Service) rulesNow(ctx context.Context, now time.Time) (rulesCopy, error) {
	var none rulesCopy
	var st secState
	db := s.cfg.Volume.Reader()
	if err := db.QueryRowContext(ctx, `SELECT epoch, cursor FROM logs_sec_state WHERE id = 1`).Scan(&st.epoch, &st.cursor); err != nil {
		return none, fmt.Errorf("logs: reading the state of the stories: %w", err)
	}
	engine, _, _, err := s.engineAt(ctx, st, now)
	if err != nil {
		return none, err
	}
	pending, err := secAfter(ctx, db, st.cursor, storyBatch)
	if err != nil {
		return none, err
	}
	w := s.newWorld(ctx, now)
	if err := w.readSources(); err != nil {
		return none, err
	}
	seq := st.cursor
	for _, r := range pending {
		seq = max(seq, r.Seq)
		if err := engine.Step(w, r, now); err != nil {
			return none, fmt.Errorf("logs: the rules of the stories: %w", err)
		}
	}
	engine.Take() // the pending ones are the loop's to tell
	return rulesCopy{engine: engine, world: w, seq: seq}, w.err
}

// foresee runs the rows on a copy of the rules: the story the first of them becomes a step of, and whether it is a new one. id gives
// the story's id once the first row is stored with the id it is given.
func (s *Service) foresee(ctx context.Context, rules rulesCopy, add []story.Row) (id func(first int64) string, opens bool, err error) {
	now := s.ts()
	engine, w, seq := rules.engine, rules.world, rules.seq
	stored, err := texts(ctx, s.cfg.Volume.Reader(), `SELECT id FROM logs_story`)
	if err != nil {
		return nil, false, err
	}
	for i, r := range add {
		r.ID, r.Seq = foreseen+int64(i), seq+1+int64(i)
		n := *r.Noticed
		r.Noticed = &n
		if err := engine.Step(w, r, now); err != nil {
			return nil, false, fmt.Errorf("logs: the rules of the stories: %w", err)
		}
	}
	if w.err != nil {
		return nil, false, w.err
	}
	got := ""
	for _, m := range engine.Take().Rows {
		if m.ID == foreseen {
			got = m.Story
		}
	}
	temp := fmt.Sprintf("-%s%d", story.KindActor[:1], foreseen)
	if prefix, found := strings.CutSuffix(got, temp); found {
		return func(first int64) string { return fmt.Sprintf("%s-%s%d", prefix, story.KindActor[:1], first) }, true, nil
	}
	return func(int64) string { return got }, got != "" && !slices.Contains(stored, got), nil
}
