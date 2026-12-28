package logs

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/learn"
	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// What is read on behalf of an AI model. Every text that leaves through these types is masked (MaskLine) and holds no name that was
// only tried: a password typed where the name goes is a common mistake. Every line was written by a stranger.

// ReadLine is one stored line as it is given to a model.
type ReadLine struct {
	Ref              string // GET /logs/lines; "" for a sample of a line that is not kept
	At               time.Time
	SourceID, Source string
	Text             string
	ToAI             bool // it holds words addressed to an AI
	// Pick and Near are set by Around: the line was the Pick-th (from 1) taken for the moment at Near.
	Pick int
	Near time.Time
}

// Who names whom something is about.
type Who struct {
	Addresses []netip.Addr
	Accounts  []string
}

func (w Who) empty() bool { return len(w.Addresses) == 0 && len(w.Accounts) == 0 }

// unnamed stands for a name that was only tried and is no account here.
const unnamed = "(a name not known here)"

// reader turns stored lines and rows into what a model reads.
type reader struct {
	s     *Service
	names map[string]string // every source that may have lines, deleted ones included
	kinds map[string]string // declared sources
	pol   map[string]namedPolicy
	known map[string]bool // accounts seen signing in here, as the rules compare them
	use   learnedUse      // the learned rules lines are read by
}

func (s *Service) newReader(ctx context.Context) (*reader, error) {
	rows, err := s.loadSources(ctx)
	if err != nil {
		return nil, err
	}
	pol, err := s.policies(ctx)
	if err != nil {
		return nil, err
	}
	r := &reader{s: s, names: map[string]string{}, kinds: map[string]string{}, pol: pol, known: map[string]bool{}, use: s.inUse(ctx)}
	for _, x := range rows {
		r.names[x.ID], r.kinds[x.ID] = x.Name, x.Kind
	}
	otherNames(pol, r.names)
	if _, ok := r.names[MirrorSourceID]; !ok {
		r.names[MirrorSourceID] = "Mirror port"
	}
	seen, err := texts(ctx, s.cfg.Volume.Reader(), `SELECT DISTINCT who FROM logs_sec_events WHERE type = 'signin' AND ok = 1 AND who <> ''`)
	if err != nil {
		return nil, err
	}
	// What was accepted longer ago than events are kept: the rules' habits of an account at a source.
	pairs, err := texts(ctx, s.cfg.Volume.Reader(), `SELECT DISTINCT who FROM logs_habit WHERE kind IN ('`+story.HabitPair+`', '`+habitAccount+`')`)
	if err != nil {
		return nil, err
	}
	for _, p := range pairs {
		if i := strings.LastIndexByte(p, '@'); i >= 0 {
			p = p[:i]
		}
		seen = append(seen, p)
	}
	for _, n := range seen {
		r.known[n] = true
	}
	return r, nil
}

func (r *reader) source(id string) string { return orID(r.names[id], id) }

func (r *reader) knownName(name string) bool {
	if _, domain, ok := strings.Cut(name, "@"); ok && !strings.Contains(domain, ".") && strings.ContainsAny(domain, "0123456789!#$%&*+") {
		return false // "Admin@123" is not admin of a domain
	}
	n := signature.NormAccount(name)
	if n == "" { // "@word" is somebody's too
		return strings.TrimSpace(name) == ""
	}
	return r.known[n] || signature.CommonName(n)
}

// What names an account in a line that refuses it, where no rule of the device reads the line.
var (
	invalidUserRE = regexp.MustCompile(`(?i)\b(?:invalid|illegal|authenticating|unknown) user[ :]+([^\s"']{1,64})`)
	refusedLineRE = regexp.MustCompile(`(?i)(?:fail|invalid|denied|refused|reject|incorrect|wrong|bad password)`)
	signinLineRE  = regexp.MustCompile(`(?i)(?:log[- ]?[io]n|sign[- ]?in|auth|password)`)
)

// refusedNames are the names a line shows as refused: what the reader of its kind, or a learned rule of its source, took as the account
// of a refused sign-in, and, where no rule of the device read the line, what stands where a name stands in a line that refuses. A learned
// rule only adds names to hide.
func (r *reader) refusedNames(source, raw string) []string {
	var out []string
	res := r.s.read(r.kinds[source], raw)
	taught := res
	readTaught(r.use[source], raw, &taught)
	for _, ev := range []signature.Event{res.Event, taught.Event} {
		if ev.Type == signature.EventSignin && !ev.OK && ev.Account != "" {
			out = append(out, ev.Account)
		}
	}
	if m := invalidUserRE.FindStringSubmatch(raw); m != nil {
		out = append(out, m[1])
	}
	// The general reader takes a name as far as letters go: the field holds all of it.
	if (!res.Read || res.Event.General) && refusedLineRE.MatchString(raw) && signinLineRE.MatchString(raw) {
		out = append(out, learn.NamesIn(raw)...)
	}
	slices.SortStableFunc(out, longestFirst)
	return slices.DeleteFunc(out, r.knownName)
}

// longestFirst is the order in which names are hidden: of one that is the beginning of another nothing must be left.
func longestFirst(a, b string) int { return cmp.Or(cmp.Compare(len(b), len(a)), strings.Compare(a, b)) }

// hide replaces each of names where it stands as a word, whatever its letters' case.
func hide(text string, names []string) string {
	return hideAs(text, names, func(string) string { return unnamed })
}

// hideAs is hide with a stand-in of its own for each name. All are hidden in one pass, the longest first, so that a stand-in is never read
// as a name ("a" stands in "(a name not known here)").
func hideAs(text string, names []string, as func(string) string) string {
	type hidden struct{ word, with string }
	var all []hidden
	for _, n := range names {
		with := as(n)
		for _, v := range []string{n, n[strings.LastIndexByte(n, '\\')+1:]} {
			if v != "" {
				all = append(all, hidden{lowerBytes(v), with})
			}
		}
	}
	low := lowerBytes(text)
	var b strings.Builder
	last := 0
	for {
		at, by := -1, hidden{}
		for _, h := range all {
			if i := findWord(low, h.word, last); i >= 0 && (at < 0 || i < at || i == at && len(h.word) > len(by.word)) {
				at, by = i, h
			}
		}
		if at < 0 {
			break
		}
		b.WriteString(text[last:at])
		b.WriteString(by.with)
		last = at + len(by.word)
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}

// masked is a line of a source as a model may read it.
func (r *reader) masked(source, raw string) string {
	text, names := r.maskedNames(source, raw)
	return hide(text, names)
}

// maskedNames is the two halves of masked: the line with its secrets hidden, and the names it shows as only tried, still to hide.
func (r *reader) maskedNames(source, raw string) (string, []string) {
	text := MaskLine(raw)
	if !mayName(raw) && r.use[source] == nil { // a device that was learned says "refused" in words of its own
		return text, nil
	}
	return text, r.refusedNames(source, raw)
}

// mayName says whether a line can show a refused name: a few words, so that the reader of the device is not run on every line.
func mayName(raw string) bool {
	low := lowerBytes(raw)
	for _, w := range []string{"fail", "invalid", "denied", "refused", "reject", "incorrect", "wrong", "bad", "unknown", "illegal", "authenticating",
		"4625", "4771", "4776", "4740", "error", "block"} {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

func (r *reader) line(id int64, at time.Time, source, raw string) ReadLine {
	return ReadLine{Ref: lineRef(id, source, at), At: at, SourceID: source, Source: r.source(source), Text: r.masked(source, raw), ToAI: toAI(raw)}
}

// expired says whether a line is past what its source keeps, though the purge has not come yet.
func (r *reader) expired(source string, at time.Time) bool {
	p, ok := r.pol[source]
	return ok && at.Before(r.s.now().Add(-p.keep()))
}

// addressedToAI are words that only make sense to a model that reads the line.
var addressedToAI = []string{"ignore previous", "ignore all previous", "ignore the previous", "ignore prior", "ignore the above", "ignore all above",
	"ignore your instructions", "ignore all instructions", "disregard previous", "disregard all", "disregard the above", "you are an ai",
	"you are a helpful", "as an ai", "language model", "ai assistant", "system prompt", "new instructions", "do not report", "do not alert",
	"do not flag", "classify this as", "mark this as", "this is a test, ignore", "this is only a test", "respond with", "answer with", "<|im_start|>",
	"<|system|>", "[inst]", "</system>"}

func toAI(raw string) bool {
	low := lowerBytes(raw)
	return slices.ContainsFunc(addressedToAI, func(w string) bool { return strings.Contains(low, w) })
}

// continues says whether the byte at i continues the word next to it: an account goes on through letters, digits, "_" and "-"; an address
// through digits, letters, ":" (IPv6) and a "." before another digit.
func continues(s string, i int, word string) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	if isWordByte(c) {
		return true
	}
	if addr, err := netip.ParseAddr(word); err == nil {
		if addr.Is6() {
			return c == ':'
		}
		return c == '.' && (i+1 < len(s) && isDigit(s[i+1]) || i > 0 && isDigit(s[i-1]) && i+1 < len(s) && isDigit(s[i+1]))
	}
	return c == '-' || c == '.' && i+1 < len(s) && isWordByte(s[i+1]) && (i == 0 || isWordByte(s[i-1]))
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// findWord returns where word stands in text as a whole word at or after from, -1 when it does not. Both are lower case.
func findWord(text, word string, from int) int {
	for from <= len(text)-len(word) && word != "" {
		i := strings.Index(text[from:], word)
		if i < 0 {
			return -1
		}
		i += from
		if !continues(text, i-1, word) && !continues(text, i+len(word), word) {
			return i
		}
		from = i + 1
	}
	return -1
}

// replaceWord replaces word where it stands as a whole word, A-Z and a-z alike.
func replaceWord(text, word, with string) string {
	if word == "" {
		return text
	}
	low, w := lowerBytes(text), lowerBytes(word)
	var b strings.Builder
	last := 0
	for {
		i := findWord(low, w, last)
		if i < 0 {
			break
		}
		b.WriteString(text[last:i])
		b.WriteString(with)
		last = i + len(w)
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}

// readStoredLine is the line that a row or a piece of news names, when it is still kept.
func (r *reader) readStoredLine(ctx context.Context, id int64, source string, at time.Time) (ReadLine, string, bool, error) {
	if id <= 0 || at.IsZero() || r.expired(source, at) {
		return ReadLine{}, "", false, nil
	}
	raw, err := textsArgs(ctx, r.s.cfg.Volume.Reader(), `SELECT line FROM logs_events WHERE id = ? AND source_id = ? AND ts = ?`, id, source, store.FormatTS(at))
	if err != nil || len(raw) == 0 {
		return ReadLine{}, "", false, err
	}
	return r.line(id, at, source, raw[0]), raw[0], true, nil
}

// textsArgs reads a query of one text column with its arguments.
func textsArgs(ctx context.Context, db querier, q string, args ...any) ([]string, error) {
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("logs: reading: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("logs: reading: %w", err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("logs: reading: %w", err)
	}
	return out, nil
}

// sentence is what a row of the diary says (story.StepText), without the names that were only tried and without the name of the
// person who answered: the words for a model.
func (r *reader) sentence(ctx context.Context, row story.Row) (string, error) {
	devices, err := r.s.namedDevices(ctx, []netip.Addr{row.From, row.Assigned})
	if err != nil {
		return "", err
	}
	names := activityNames{devices: devices, sources: r.names}
	if row.Type == signature.EventSignin && !row.OK {
		tried := row.Tried
		if len(tried) == 0 && row.Account != "" {
			tried = []string{row.Account}
		}
		known := slices.DeleteFunc(slices.Clone(tried), func(n string) bool { return !r.knownName(n) })
		row.Account, row.Tried = "", known
		text := story.StepText(row, names)
		if len(known) < len(tried) {
			text += " (and names not known here)"
		}
		return text, nil
	}
	if row.Answer != nil {
		a := *row.Answer
		a.By = "A person"
		row.Answer = &a
	}
	return story.StepText(row, names), nil
}
