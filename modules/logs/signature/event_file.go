package signature

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Event files (modules/logs/data/events) say what the lines of a device mean: which of them are a sign-in, a change of an account or
// of settings. They are data like the signature profiles, apart from them (the apps and facilities of a signature rule do not apply
// here), and as strict: an unknown field, a broken limit, a bad reference or a sample that does not give what it says is an error at
// load that names the file and the rule.

// Limits of the event files.
const (
	MaxEventFiles     = 64
	MaxEventFileBytes = 96 << 10
	MaxEventRules     = 60
	MaxEventSamples   = 120

	maxEventKinds  = 8
	maxConditions  = 8
	maxCondValues  = 32
	maxSampleBytes = maxScan
)

// Rule types that are no event type.
const (
	ruleSkip = "skip" // the line is read and nothing happened
	ruleConn = "conn" // the line is about a connection between two addresses of the office network
)

// EventFile is one file as it is written.
//
// A file reads the lines of its kinds with its rules, then with those of the files it includes. The first rule that fits wins. A file
// with no kinds is only there to be included; a file with no rules of any kind leaves its kinds to the general reader.
type EventFile struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Source  string   `json:"source"` // where the format is documented
	Kinds   []string `json:"kinds"`
	Include []string `json:"include,omitempty"`
	// Programs: every rule names the programs that write its lines (apps), and reads them from a source of any kind: the box cannot know
	// that "other device" is a Linux machine, but sshd is sshd. One file at most.
	Programs bool `json:"programs,omitempty"`
	// NameFirst: a message can begin with what a stranger typed (the guest of a captive portal). A syslog header inside the message is
	// then no header, but a name.
	NameFirst bool `json:"name_first,omitempty"`
	// Skip: a line whose field (a reference) has one of these values is read, is no event and costs no more.
	Skip map[string][]string `json:"skip,omitempty"`
	// IDs says where the number of the event is, tried in order: a pattern that starts with ^ and has the group "id" (run on the
	// message), or a field reference. Openings gives, for a line that has no number, the first sentence of the message of a number.
	// The reference "id" reads what these find.
	IDs      []string          `json:"ids,omitempty"`
	Openings map[string]string `json:"openings,omitempty"`
	Rules    []EventRule       `json:"rules"`
	Samples  []EventSample     `json:"samples"`
}

// EventRule is one rule. A rule fits a line when every part it has fits: apps, has, when, not, like, pattern.
//
// Field references (in when, not, like, on, take, and in the skip and ids of the file):
//
//	name              the value of name=value, name="value" or name:"value"; the first one when written twice
//	name()            the text in the last parentheses of that value: ui="https(45.9.1.1)"
//	name|addr         the address in front of ":port:interface" of that value
//	csv:9             the field of the message read as CSV, counted from 0
//	cef:name, cef:id  the name and signature id of a CEF or LEEF header; cef:key is a key of its extension, also cef:key() and
//	                  cef:key|addr. In such a line every other field reference but app, msgid and sd: has no value
//	data:Name         a member of the message read as a JSON object
//	win:Section/Label what stands after "Label:" behind "Section:" in the English text of a Windows event (also inside data:Message);
//	                  win:/Label when the label stands only once
//	id, app, msgid    the event number (see ids), the syslog program, the RFC 5424 message id
//	sd:name           a parameter of the RFC 5424 structured data
//	cut               "yes" when the line goes on past what the box received
//	first             the name of the first name=value or name:"value" of the line: which form of line this is
type EventRule struct {
	// Type is an event type, "skip" or "conn"; a rule that only says copy has none and marks the event of the rule that wins after it.
	Type   string `json:"type,omitempty"`
	OK     *bool  `json:"ok,omitempty"` // a sign-in: accepted or refused
	Class  string `json:"class,omitempty"`
	Action string `json:"action,omitempty"`
	Admin  bool   `json:"admin,omitempty"`
	// Change: the words of the object decide the type (changeType); Type is settings_changed, which stays when no word says more.
	Change bool `json:"change,omitempty"`
	Copy   bool `json:"copy,omitempty"`
	// Partial: the device tells the same sign-in in another line that also says from where.
	Partial bool   `json:"partial,omitempty"`
	Weight  int    `json:"weight,omitempty"`
	Form    string `json:"form,omitempty"`

	Apps []string `json:"apps,omitempty"` // lower-case syslog programs
	Has  string   `json:"has,omitempty"`  // text the line has: a test for speed, never the anchor of a pattern
	// When and Not name a reference and values: the field has one of them (When), or none (Not). Like: the field matches the pattern
	// as a whole. A key that a condition reads must be one the device writes before free text.
	When map[string][]string `json:"when,omitempty"`
	Not  map[string][]string `json:"not,omitempty"`
	Like map[string]string   `json:"like,omitempty"`

	// Pattern (RE2) runs on the field On, or on the message. Named groups: account, from, object, group, assigned (conn: src, dst,
	// port). A pattern with a group starts with ^, and what follows a name in it goes to the end ($) or to fixed words up to it, so
	// that the last occurrence wins and a name cannot supply the address.
	On      string `json:"on,omitempty"`
	Pattern string `json:"pattern,omitempty"`
	// Take names, for a field the pattern does not give, references tried in order; the first with a value wins. "a+b" joins two.
	Take map[string][]string `json:"take,omitempty"`
}

// EventSample is a line and what the rules of the file make of it: an event, or none; inside is the connection, when it has one.
type EventSample struct {
	Line   string      `json:"line"`
	Event  *Event      `json:"event,omitempty"`
	None   bool        `json:"none,omitempty"`
	Inside *InsideConn `json:"inside,omitempty"`
	// Stranger is a text of the line that anybody can choose without signing in (a guest's name, the name of a computer, a browser):
	// the tests put the text of other lines there. The account of a sign-in needs no such mark.
	Stranger string `json:"stranger,omitempty"`
}

type condition struct {
	ref    fieldRef
	values []string
}

type likeness struct {
	ref fieldRef
	re  *regexp.Regexp
}

type takenField struct {
	name string
	alts [][]fieldRef
}

type eventRule struct {
	EventRule
	number    int // 1-based, in its own file
	apps      []string
	when, not []condition
	like      []likeness
	on        *fieldRef
	pattern   *regexp.Regexp
	inText    bool // the pattern gives the name or the address: they stand in a sentence, not in fields
	take      []takenField
}

type idSource struct {
	pattern *regexp.Regexp
	ref     fieldRef
}

type opening struct{ id, sentence string }

// eventReader is one compiled event file.
type eventReader struct {
	file     EventFile
	name     string // the file name, for errors
	skip     []condition
	ids      []idSource
	openings []opening
	rules    []*eventRule // its own, then the included ones
	own      int
	programs map[string]bool // the programs its rules name, when they hold for a source of any kind
}

// LoadEvents adds the event files (*.json of dir in fsys) to the set. An error names the file: a rule whose own samples do not give what
// they say is never loaded. On an error the set is as before.
func (s *Set) LoadEvents(fsys fs.FS, dir string) error {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return fmt.Errorf("signature: reading event files: %w", err)
	}
	var readers []*eventReader
	var programs *eventReader
	byID, byKind := map[string]*eventReader{}, map[string]*eventReader{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if len(readers) >= MaxEventFiles {
			return fmt.Errorf("signature: more than %d event files", MaxEventFiles)
		}
		rd, err := loadEventFile(fsys, dir+"/"+e.Name())
		if err != nil {
			return fmt.Errorf("signature: event file %s: %w", e.Name(), err)
		}
		rd.name = e.Name()
		if other := byID[rd.file.ID]; other != nil {
			return fmt.Errorf("signature: event file %s has the id %q of %s", e.Name(), rd.file.ID, other.name)
		}
		byID[rd.file.ID] = rd
		if rd.programs != nil {
			if programs != nil {
				return fmt.Errorf("signature: event files %s and %s both read programs of every kind", programs.name, rd.name)
			}
			programs = rd
		}
		for _, k := range rd.file.Kinds {
			if other := byKind[k]; other != nil {
				return fmt.Errorf("signature: event file %s: kind %q is already read by %s", e.Name(), k, other.name)
			}
			byKind[k] = rd
		}
		readers = append(readers, rd)
	}
	if len(readers) == 0 {
		return errors.New("signature: no event file found")
	}
	for _, rd := range readers {
		for _, id := range rd.file.Include {
			other := byID[id]
			if other == nil || len(other.file.Include) > 0 {
				return fmt.Errorf("signature: event file %s includes %q, which is no file without includes of its own", rd.name, id)
			}
			rd.rules = append(rd.rules, other.rules[:other.own]...)
		}
	}
	before, beforePrograms := s.events, s.programs
	s.events, s.programs = byKind, programs
	for _, rd := range readers {
		if err := s.checkSamples(rd); err != nil {
			s.events, s.programs = before, beforePrograms
			return fmt.Errorf("signature: event file %s: %w", rd.name, err)
		}
	}
	return nil
}

func loadEventFile(fsys fs.FS, name string) (*eventReader, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, MaxEventFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxEventFileBytes {
		return nil, fmt.Errorf("larger than %d bytes", MaxEventFileBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var file EventFile
	if err := dec.Decode(&file); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the event file")
	}
	return compileEventFile(file)
}

func compileEventFile(f EventFile) (*eventReader, error) {
	switch {
	case !idRE.MatchString(f.ID):
		return nil, fmt.Errorf("id %q is not a lower-case name", f.ID)
	case len(f.Title) == 0 || len(f.Title) > 120 || len(f.Source) == 0 || len(f.Source) > 300:
		return nil, errors.New("a title of 1 to 120 bytes and a source of 1 to 300")
	case len(f.Kinds) > maxEventKinds || slices.ContainsFunc(f.Kinds, func(k string) bool { return !idRE.MatchString(k) }):
		return nil, fmt.Errorf("kinds: at most %d lower-case names", maxEventKinds)
	case len(f.Rules) > MaxEventRules || len(f.Samples) > MaxEventSamples:
		return nil, fmt.Errorf("at most %d rules and %d samples", MaxEventRules, MaxEventSamples)
	case len(f.IDs) > maxConditions || len(f.Openings) > maxCondValues*2:
		return nil, errors.New("too many ids or openings")
	}
	rd := &eventReader{file: f, own: len(f.Rules)}
	var err error
	if rd.skip, err = compileConditions(f.Skip); err != nil {
		return nil, fmt.Errorf("skip: %w", err)
	}
	for _, src := range f.IDs {
		var id idSource
		if strings.HasPrefix(src, "^") {
			if id.pattern, err = compileAnchored(src); err == nil && id.pattern.SubexpIndex("id") < 0 {
				err = errors.New(`no group "id"`)
			}
		} else if id.ref, err = parseRef(src); err == nil && id.ref.kind == refID {
			err = errors.New("an id cannot come from the id")
		}
		if err != nil {
			return nil, fmt.Errorf("ids %q: %w", src, err)
		}
		rd.ids = append(rd.ids, id)
	}
	for _, id := range slices.Sorted(maps.Keys(f.Openings)) {
		if !validID(id) || len(f.Openings[id]) < 10 || len(f.Openings[id]) > 200 {
			return nil, fmt.Errorf("openings %q: an event number and a sentence of 10 to 200 bytes", id)
		}
		rd.openings = append(rd.openings, opening{id, f.Openings[id]})
	}
	for i, r := range f.Rules {
		c, err := compileRule(r)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		c.number = i + 1
		rd.rules = append(rd.rules, c)
		if f.Programs {
			if len(c.apps) == 0 {
				return nil, fmt.Errorf("rule %d: a file of programs names them in every rule", i+1)
			}
			if rd.programs == nil {
				rd.programs = map[string]bool{}
			}
			for _, a := range c.apps {
				rd.programs[a] = true
			}
		}
	}
	return rd, nil
}

// eventTypes says for every type a rule may give which actions it takes.
var eventTypes = map[string][]string{
	EventSignin: nil, EventSignout: nil, EventSession: nil, EventAccountAdded: nil, EventSettings: nil,
	EventConfigExported: nil, EventScriptAdded: nil, EventServiceAdded: nil, EventVMOff: nil,
	EventSnapshotRemoved: nil, ruleSkip: nil, ruleConn: nil,
	EventLoggingOff:    {ActionCleared, ActionOff, ActionRemoved, ActionAdded, ActionChanged},
	EventAccountRights: {ActionGranted, ActionReset, ActionRemoved, ActionChanged, ActionRoot},
	EventAccessOpened:  {ActionAdded, ActionChanged},
	EventMgmtChanged:   {ActionDNS, ActionManage},
	EventBackupDeleted: {ActionMachine},
}

// mayStaySilent are the types whose action a rule leaves out when the line does not say it.
var mayStaySilent = []string{EventAccessOpened, EventMgmtChanged, EventBackupDeleted}

var (
	textGroups = []string{"account", "from", "object", "group", "assigned"}
	connGroups = []string{"src", "dst", "port"}
)

func compileRule(r EventRule) (*eventRule, error) {
	c := &eventRule{EventRule: r}
	actions, known := eventTypes[r.Type]
	switch {
	case r.Type == "" && (!r.Copy || r.OK != nil || r.Class != "" || r.Action != "" || r.Change || len(r.Take) > 0 || r.Pattern != ""):
		return nil, errors.New("a rule without a type only marks a copy")
	case r.Type != "" && !known:
		return nil, fmt.Errorf("unknown type %q", r.Type)
	case (r.Type == EventSignin) != (r.OK != nil):
		return nil, errors.New("ok is said by a sign-in rule and no other")
	case r.Type == EventSignin && !slices.Contains([]string{ClassAdmin, ClassVPN, ClassServer, ClassOther}, r.Class),
		r.Type != EventSignin && r.Type != EventSignout && r.Class != "":
		return nil, fmt.Errorf("class %q: a sign-in has one of admin, vpn, server, other", r.Class)
	case r.Action != "" && !slices.Contains(actions, r.Action), r.Action == "" && len(actions) > 0 && !r.Change && !slices.Contains(mayStaySilent, r.Type):
		return nil, fmt.Errorf("action %q is not one of type %q", r.Action, r.Type)
	case r.Partial && r.Type != EventSignin:
		return nil, errors.New("partial goes with a sign-in")
	case r.Change && r.Type != EventSettings:
		return nil, errors.New("change goes with type settings_changed")
	case r.Weight < 0 || r.Weight > 100 || len(r.Form) > 16 || len(r.Has) > 100 || len(r.Apps) > maxConditions:
		return nil, errors.New("weight, form, has or apps out of bounds")
	case r.Type == "" || r.Type == ruleSkip:
		if len(r.Take) > 0 {
			return nil, errors.New("such a rule takes nothing")
		}
	}
	for _, a := range r.Apps {
		if a == "" || a != strings.ToLower(a) {
			return nil, fmt.Errorf("app %q is not a lower-case program name", a)
		}
		c.apps = append(c.apps, a)
	}
	var err error
	if c.when, err = compileConditions(r.When); err != nil {
		return nil, fmt.Errorf("when: %w", err)
	}
	if c.not, err = compileConditions(r.Not); err != nil {
		return nil, fmt.Errorf("not: %w", err)
	}
	if len(r.Like) > maxConditions {
		return nil, fmt.Errorf("like: at most %d fields", maxConditions)
	}
	for _, k := range slices.Sorted(maps.Keys(r.Like)) {
		ref, err := parseRef(k)
		if err != nil {
			return nil, fmt.Errorf("like: %w", err)
		}
		if len(r.Like[k]) > MaxPatternBytes {
			return nil, fmt.Errorf("like %q: a pattern of at most %d bytes", k, MaxPatternBytes)
		}
		re, err := regexp.Compile(`^(?:` + r.Like[k] + `)$`)
		if err != nil {
			return nil, fmt.Errorf("like %q: %w", k, err)
		}
		c.like = append(c.like, likeness{ref, re})
	}
	if r.On != "" {
		ref, err := parseRef(r.On)
		if err != nil {
			return nil, fmt.Errorf("on: %w", err)
		}
		if r.Pattern == "" {
			return nil, errors.New("on names what a pattern runs on")
		}
		c.on = &ref
	}
	groups := textGroups
	if r.Type == ruleConn {
		groups = connGroups
	}
	if r.Pattern != "" {
		if r.Has == "" && len(r.When) == 0 && len(r.Apps) == 0 {
			return nil, errors.New("a pattern stands behind a cheap test: has, when or apps")
		}
		if c.pattern, err = compilePattern(r.Pattern); err != nil {
			return nil, err
		}
		if (r.Type == ruleSkip || r.Type == ruleConn) && len(r.Apps)+len(r.When)+len(r.Like) == 0 && !strings.HasPrefix(flagsRE.ReplaceAllString(r.Pattern, ""), "^") {
			return nil, errors.New("words anywhere in a line may be a stranger's: a rule that makes the box look away reads a field, or its pattern starts with ^")
		}
		for _, g := range c.pattern.SubexpNames() {
			if g != "" && !slices.Contains(groups, g) {
				return nil, fmt.Errorf("unknown group %q", g)
			}
			c.inText = c.inText || g == "account" || g == "from"
		}
	}
	for _, name := range slices.Sorted(maps.Keys(r.Take)) {
		if !slices.Contains(groups, name) || len(r.Take[name]) == 0 || len(r.Take[name]) > maxConditions {
			return nil, fmt.Errorf("take %q: one of %v, with 1 to %d references", name, groups, maxConditions)
		}
		f := takenField{name: name}
		for _, alt := range r.Take[name] {
			var parts []fieldRef
			for _, src := range strings.Split(alt, "+") {
				ref, err := parseRef(src)
				if err != nil {
					return nil, fmt.Errorf("take %q: %w", name, err)
				}
				parts = append(parts, ref)
			}
			f.alts = append(f.alts, parts)
		}
		c.take = append(c.take, f)
	}
	return c, nil
}

func compileConditions(m map[string][]string) ([]condition, error) {
	if len(m) > maxConditions {
		return nil, fmt.Errorf("at most %d fields", maxConditions)
	}
	var out []condition
	for _, k := range slices.Sorted(maps.Keys(m)) {
		ref, err := parseRef(k)
		if err != nil {
			return nil, err
		}
		if len(m[k]) == 0 || len(m[k]) > maxCondValues {
			return nil, fmt.Errorf("%q: 1 to %d values", k, maxCondValues)
		}
		out = append(out, condition{ref, m[k]})
	}
	return out, nil
}

var flagsRE = regexp.MustCompile(`^\(\?[is]+\)`)

// compilePattern compiles a pattern of a rule. One with a named group starts with ^ (after the flags i and s), and is wrapped so that no
// alternative of it escapes the anchor.
func compilePattern(src string) (*regexp.Regexp, error) {
	if len(src) > MaxPatternBytes {
		return nil, fmt.Errorf("a pattern of at most %d bytes", MaxPatternBytes)
	}
	re, err := regexp.Compile(src) // RE2: linear time
	if err != nil {
		return nil, fmt.Errorf("pattern %q: %w", src, err)
	}
	if !slices.ContainsFunc(re.SubexpNames(), func(n string) bool { return n != "" }) {
		return re, nil
	}
	return compileAnchored(src)
}

func compileAnchored(src string) (*regexp.Regexp, error) {
	flags := flagsRE.FindString(src)
	rest, anchored := strings.CutPrefix(src[len(flags):], "^")
	if !anchored || len(src) > MaxPatternBytes {
		return nil, fmt.Errorf("pattern %q: a pattern that takes a value starts with ^", src)
	}
	return regexp.Compile(flags + "^(?:" + rest + ")")
}

// checkSamples runs the samples of a file and requires that each of its rules is shown at work by one.
func (s *Set) checkSamples(rd *eventReader) error {
	fired := map[*eventRule]bool{}
	for i, sample := range rd.file.Samples {
		if len(sample.Line) == 0 || len(sample.Line) > maxSampleBytes || (sample.Event == nil) != sample.None {
			return fmt.Errorf("sample %d: a line of at most %d bytes, and either an event or none", i+1, maxSampleBytes)
		}
		if !strings.Contains(sample.Line, sample.Stranger) {
			return fmt.Errorf("sample %d: the stranger's text is not in the line", i+1)
		}
		var r Result
		var used []*eventRule
		if len(rd.file.Kinds) > 0 {
			r, used = s.of(rd.file.Kinds[0], sample.Line, strings.HasSuffix(sample.Line, CutMark))
		} else { // a file that is only included: its own rules
			used = rd.read(newLine(sample.Line), &r)
		}
		var want Event
		var inside InsideConn
		if sample.Event != nil {
			want = *sample.Event
		}
		if sample.Inside != nil {
			inside = *sample.Inside
		}
		if r.Event != want || r.Inside != inside {
			number := 0
			if len(used) > 0 {
				number = used[len(used)-1].number
			}
			return fmt.Errorf("sample %d: rule %d gives %+v inside %+v, the sample says %+v inside %+v", i+1, number, r.Event, r.Inside, want, inside)
		}
		for _, u := range used {
			fired[u] = true
		}
	}
	for _, c := range rd.rules[:rd.own] {
		if !fired[c] {
			return fmt.Errorf("rule %d: no sample shows it at work", c.number)
		}
	}
	return nil
}
