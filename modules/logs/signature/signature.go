// Package signature turns a received log line into the short, stable text that the digest counts ("signature") and,
// where the device's format is known, the address it was aimed at. A device kind with a profile (a JSON file in
// modules/logs/data/profiles) is read with the rule of that file; every other kind, and every line a profile does not
// recognise, is mined by the generic template miner (Mine). It has no database and no network, like modules/logs/listen, so
// it can move to the sensor unchanged.
//
// Lines are untrusted (INV-1, SYS-6). Of is total and bounded whatever it is given: the result is valid UTF-8 without control
// characters, a signature is at most MaxSignatureBytes bytes, an address at most MaxDestBytes. Profiles are data and are
// untrusted too: Load refuses unknown fields, oversized files and rules whose own samples do not give the answer they claim,
// and a bad profile is an error at load, never a rule that half works.
package signature

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Limits (ponytail: starting points, one constant each).
const (
	MaxSignatureBytes = 240
	MaxDestBytes      = 64
	MaxProfileBytes   = 64 << 10 // one profile file
	MaxProfiles       = 32
	MaxFields         = 12
	MaxPatterns       = 8
	MaxPatternBytes   = 768 // anchored whole-line readers of CSV and fixed-phrase formats are long; RE2 keeps them linear
	MaxTitles         = 256
	MaxVocab          = 512
	MaxSamples        = 8
	// GenericProfile is the Result.Profile of a line read by the template miner.
	GenericProfile = "generic"
	// CutMark ends a line that is not all there.
	CutMark = " ...[cut]"

	maxScan      = 4096                 // bytes of a line that a rule looks at (lines are stored at 2 KiB; this is the bound for a caller that passes more)
	maxEventScan = 8<<10 + len(CutMark) // of the whole line, as far as the listener takes it

	maxValue = 48  // bytes of a plain key=value value in a signature
	maxPairs = 256 // key=value pairs looked at in one line

	maxRemoteMatches = 8 // matches of one remote pattern that are looked at
)

// Rule types.
const (
	TypeKV       = "kv"       // key=value pairs: the signature is the chosen keys, in order
	TypeEventID  = "event_id" // an event number found by a pattern, named by a table (Windows Security)
	TypeTemplate = "template" // a leading tag (such as RouterOS topics) and the mined message
)

// File is one profile as it is written in a JSON file.
type File struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Kinds   []string `json:"kinds"`
	Rule    Rule     `json:"rule"`
	Samples []Sample `json:"samples"`
}

// Rule is the signature rule of a profile. Which fields apply depends on Type; the others must be empty.
type Rule struct {
	Type string `json:"type"`
	// kv
	Fields []string `json:"fields,omitempty"` // keys that make the signature, in order; the line matches when the first is present
	Mined  []string `json:"mined,omitempty"`  // keys (among Fields) whose value is mined instead of kept as it is
	// Vocab lists, for a key of Fields, the only values the signature takes: a value that is not listed is left out of the signature (for
	// the first field, which decides whether the line is in the format, the line is not read by the profile). A rule whose every field
	// has a vocabulary and none is mined has a signature that shipped data bounds: Result.Bounded.
	Vocab map[string][]string `json:"vocab,omitempty"`
	// Shapes gives, for the first field, an RE2 pattern for a value that is not in Vocab but is well formed (a ten-digit FortiGate log id):
	// the line is still read by the profile, the signature keeps that value, and it is not Bounded (it counts in the quota of the miner).
	Shapes   map[string]string `json:"shapes,omitempty"`
	SrcField string            `json:"src_field,omitempty"` // key that holds the source address
	DstField string            `json:"dst_field,omitempty"` // key that holds the destination address
	// RemoteFields are the keys that hold the address of the remote peer the line is about (the client of a login, the source of a
	// blocked connection), in order of preference: the first that holds a countable address wins. Not the sender of the log.
	RemoteFields []string `json:"remote_fields,omitempty"`
	// event_id
	Patterns []string          `json:"patterns,omitempty"` // each with a named group "id"; tried in order
	Titles   map[string]string `json:"titles,omitempty"`   // id -> what the event is: the vocabulary, an id that is not here is not read
	// template
	Prefix    string   `json:"prefix,omitempty"`     // matches at the start, with a named group "head"
	HeadVocab []string `json:"head_vocab,omitempty"` // the words the head (split at commas) is made of; a head with another word is not read
	// template and event_id
	SrcPattern string `json:"src_pattern,omitempty"` // named group "src"
	DstPattern string `json:"dst_pattern,omitempty"` // named group "dst"
	// RemotePatterns (any type) find the remote peer's address by a pattern with a named group "addr"; tried in order after RemoteFields.
	// A line the profile does not settle goes to the generic reader (ParseAddr over the usual daemon layouts).
	RemotePatterns []string `json:"remote_patterns,omitempty"`
	// The connection a line is about (conn.go). A kv rule: LocalField is the key of the LAN device that made it, DestIPField the key
	// of the address it went to, DestHostFields the keys of the names it asked for (a DNS query, a web host); each is read only when it is
	// written exactly once outside quotes. A template rule: ConnPattern has the named groups "local" and "dest" (addresses) and must match
	// exactly once. Not the sender of the log; a line that these do not settle has no connection.
	LocalField     string   `json:"local_field,omitempty"`
	DestIPField    string   `json:"dest_ip_field,omitempty"`
	DestHostFields []string `json:"dest_host_fields,omitempty"`
	// LookupFields (kv) are the keys of DestHostFields whose name was only asked for (a DNS query): no connection to it is known.
	LookupFields []string `json:"lookup_fields,omitempty"`
	ConnPattern  string   `json:"conn_pattern,omitempty"`
	// ConnPatterns (template) are anchored (the loader wraps each in ^(?:...)), whole-line readers for formats with positional or fixed-phrase fields (a pfSense filterlog record, an ASA
	// "Built outbound" message): has the named groups "local" and "dest", and says whether the device stopped the connection
	// (Blocked). The first that matches, exactly once, gives the connection; the "->" and quote guards of ConnPattern do not apply because an
	// anchored pattern with strict character classes cannot be fed by text that a user wrote further along the line.
	ConnPatterns []ConnPattern `json:"conn_patterns,omitempty"`
	// Apps (any type) lists the syslog programs whose lines the profile reads (lower case, such as "filterlog" or "kernel"): a line from another
	// program, or with no program name, is not read by it. A device kind that also sends other programs (a Linux host) needs it so that
	// text another program wrote at the start of its message is never taken for a firewall record.
	Apps []string `json:"apps,omitempty"`
	// Facilities (any type) lists the syslog facilities (0 to 23) the profile reads: kern is 0. A line from another facility, or with no PRI, is not
	// read. The kernel's firewall log is facility 0; a user process that writes "kernel: [UFW BLOCK] ..." with logger is facility 1 or more.
	Facilities []int `json:"facilities,omitempty"`
	// ConnWhen (kv): a line has a connection only when each key listed is written once and holds one of the values (FortiGate: type traffic or utm, not event
	// lines, whose fields an attacker partly writes). ConnRefuse (template): a line that matches it has none (MikroTik: a connection that is not new).
	ConnWhen   map[string][]string `json:"conn_when,omitempty"`
	ConnRefuse string              `json:"conn_refuse,omitempty"`
	// ConnBlocked (kv): the connection of a line was stopped by the device that logged it (the line records an attempt) when any key
	// listed is written once and holds one of the values (FortiGate: action deny, dropped, blocked, block, reset). A line it does not settle
	// is not blocked: "connected" is said unless the format says otherwise, never guessed.
	ConnBlocked map[string][]string `json:"conn_blocked,omitempty"`
}

// ConnPattern is one anchored connection reader of a template rule.
type ConnPattern struct {
	Pattern string `json:"pattern"`
	Blocked bool   `json:"blocked,omitempty"`
}

// Sample is a documented line and what the rule must make of it; Load runs every sample.
type Sample struct {
	Line      string   `json:"line"`
	Signature string   `json:"signature"`
	Src       string   `json:"src,omitempty"`
	Dest      string   `json:"dest,omitempty"`
	Remote    string   `json:"remote,omitempty"`    // the remote peer's address the rule must find (empty: none)
	Local     string   `json:"local,omitempty"`     // the LAN device of the connection the rule must find (empty: none)
	Dests     []string `json:"dests,omitempty"`     // its destinations as "ip:<address>" or "domain:<name>"
	Blocked   bool     `json:"blocked,omitempty"`   // the connection was stopped by the device (conn_blocked)
	LookedUp  bool     `json:"looked_up,omitempty"` // the name was only asked for (lookup_fields)
}

type compiledConn struct {
	re      *regexp.Regexp
	blocked bool
}

type profile struct {
	File
	patterns   []*regexp.Regexp
	prefix     *regexp.Regexp
	src, dst   *regexp.Regexp
	remote     []*regexp.Regexp
	conn       *regexp.Regexp
	connPats   []compiledConn
	apps       map[string]bool
	facilities map[int]bool
	connRefuse *regexp.Regexp
	connWanted map[string]bool
	mined      map[string]bool
	wanted     map[string]bool
	vocab      map[string]map[string]bool
	shape      *regexp.Regexp // of the first field
	headVocab  map[string]bool
	bounded    bool
}

// Set is the loaded profiles, by device kind.
type Set struct {
	profiles []*profile
	byKind   map[string]*profile
	events   map[string]*eventReader // by device kind; nil until LoadEvents
	programs *eventReader            // reads the lines of its programs from a source of any kind
}

// Result is what Of makes of a line.
type Result struct {
	Signature string // never empty
	Src, Dest string // a plain address or name, or empty
	// Remote is the address of the remote peer the line is about: never the device that sent the log. Unmapped, no zone,
	// Countable; the zero Addr when the line has none or the text is not an address.
	Remote netip.Addr
	// Conn is the connection the line is about: zero when the line has none.
	Conn    Conn
	Profile string // the profile id, or GenericProfile
	// Bounded says that the signature comes from a vocabulary that shipped data bounds (a known log id, a known event id): the number
	// of signatures a device can make is small whatever it sends. Every other result (the miner, a profile whose text is free) is
	// counted in the quota of the miner.
	Bounded bool
	// Event is what the line says happened (event.go); Read says that a rule of the device's own format knew the line, whether or not
	// anything happened in it; Inside is the connection between two addresses of the office network it is about. Partial: the device
	// tells the same sign-in in another line, which also says from where.
	Event   Event
	Read    bool
	Partial bool
	Inside  InsideConn
}

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Load reads every *.json file of dir in fsys. It is an error when there is none, when more than MaxProfiles, or when any file
// is bigger than MaxProfileBytes, has a field the schema does not know, breaks a limit, repeats an id or a kind of another file,
// or has a sample that the rule does not turn into the signature the sample says.
func Load(fsys fs.FS, dir string) (*Set, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("signature: reading profiles: %w", err)
	}
	set := &Set{byKind: map[string]*profile{}}
	ids := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if len(set.profiles) >= MaxProfiles {
			return nil, fmt.Errorf("signature: more than %d profiles", MaxProfiles)
		}
		p, err := loadOne(fsys, dir+"/"+e.Name())
		if err != nil {
			return nil, fmt.Errorf("signature: profile %s: %w", e.Name(), err)
		}
		if other, dup := ids[p.ID]; dup {
			return nil, fmt.Errorf("signature: profile %s has the id %q of %s", e.Name(), p.ID, other)
		}
		ids[p.ID] = e.Name()
		for _, k := range p.Kinds {
			if other, dup := set.byKind[k]; dup {
				return nil, fmt.Errorf("signature: profile %s: kind %q already has the profile %s", e.Name(), k, other.ID)
			}
			set.byKind[k] = p
		}
		set.profiles = append(set.profiles, p)
	}
	if len(set.profiles) == 0 {
		return nil, errors.New("signature: no profile found")
	}
	// The samples run against the whole set: a kind that is not its own would be read by the generic miner.
	for _, p := range set.profiles {
		for i, s := range p.Samples {
			r := set.Of(p.Kinds[0], s.Line)
			remote := ""
			if r.Remote.IsValid() {
				remote = r.Remote.String()
			}
			local, dests := "", []string(nil)
			if r.Conn.Local.IsValid() {
				local = r.Conn.Local.String()
				for _, d := range r.Conn.Dests {
					dests = append(dests, d.Kind+":"+d.Value)
				}
			}
			if r.Profile != p.ID || r.Signature != s.Signature || r.Src != s.Src || r.Dest != s.Dest || remote != s.Remote || local != s.Local || !slices.Equal(dests, s.Dests) || r.Conn.Blocked != s.Blocked || r.Conn.LookedUp != s.LookedUp {
				return nil, fmt.Errorf("signature: profile %s sample %d: the rule gives profile %q signature %q src %q dest %q remote %q local %q dests %q blocked %t looked up %t, the sample says signature %q src %q dest %q remote %q local %q dests %q blocked %t looked up %t",
					p.ID, i+1, r.Profile, r.Signature, r.Src, r.Dest, remote, local, dests, r.Conn.Blocked, r.Conn.LookedUp, s.Signature, s.Src, s.Dest, s.Remote, s.Local, s.Dests, s.Blocked, s.LookedUp)
			}
		}
	}
	return set, nil
}

func loadOne(fsys fs.FS, name string) (*profile, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, MaxProfileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxProfileBytes {
		return nil, fmt.Errorf("larger than %d bytes", MaxProfileBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var file File
	if err := dec.Decode(&file); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the profile")
	}
	return compile(file)
}

func compile(f File) (*profile, error) {
	if !idRE.MatchString(f.ID) {
		return nil, fmt.Errorf("id %q is not a lower-case name", f.ID)
	}
	if len(f.Title) == 0 || len(f.Title) > 120 {
		return nil, errors.New("title must be 1 to 120 bytes")
	}
	if len(f.Kinds) == 0 || len(f.Kinds) > 8 {
		return nil, errors.New("kinds must list 1 to 8 device kinds")
	}
	for _, k := range f.Kinds {
		if !idRE.MatchString(k) {
			return nil, fmt.Errorf("kind %q is not a lower-case name", k)
		}
	}
	if len(f.Samples) == 0 || len(f.Samples) > MaxSamples {
		return nil, fmt.Errorf("a profile needs 1 to %d samples: a rule that is not shown to work is not shipped", MaxSamples)
	}
	for _, s := range f.Samples {
		if len(s.Line) == 0 || len(s.Line) > 2048 || s.Signature == "" || len(s.Signature) > MaxSignatureBytes {
			return nil, errors.New("a sample needs a line (at most 2048 bytes) and a signature")
		}
	}
	p := &profile{File: f, mined: map[string]bool{}, wanted: map[string]bool{}}
	r := f.Rule
	var err error
	switch r.Type {
	case TypeKV:
		if len(r.Fields) == 0 || len(r.Fields) > MaxFields {
			return nil, fmt.Errorf("a kv rule needs 1 to %d fields", MaxFields)
		}
		if len(r.Patterns)+len(r.Titles)+len(r.HeadVocab) != 0 || r.Prefix != "" || r.SrcPattern != "" || r.DstPattern != "" || r.ConnPattern != "" || len(r.ConnPatterns) != 0 || r.ConnRefuse != "" {
			return nil, errors.New("a kv rule takes only fields, mined, vocab, src_field, dst_field, remote_fields, remote_patterns, local_field, dest_ip_field and dest_host_fields")
		}
		if err := p.compileConnFields(r); err != nil {
			return nil, err
		}
		for _, k := range r.Fields {
			if !validKey(k) {
				return nil, fmt.Errorf("field %q is not a key name", k)
			}
			p.wanted[k] = true
		}
		for _, k := range r.Mined {
			if !slices.Contains(r.Fields, k) {
				return nil, fmt.Errorf("mined field %q is not in fields", k)
			}
			p.mined[k] = true
		}
		p.vocab = map[string]map[string]bool{}
		for k, values := range r.Vocab {
			if !slices.Contains(r.Fields, k) || len(values) == 0 || len(values) > MaxVocab {
				return nil, fmt.Errorf("vocab of %q: a field of the rule and 1 to %d values", k, MaxVocab)
			}
			p.vocab[k] = map[string]bool{}
			for _, v := range values {
				if v == "" || len(v) > maxValue || clean(v) != v {
					return nil, fmt.Errorf("vocab of %q: %q is not a plain value", k, v)
				}
				p.vocab[k][v] = true
			}
		}
		for k, src := range r.Shapes {
			if k != r.Fields[0] || p.vocab[k] == nil {
				return nil, fmt.Errorf("shapes: only the first field, which has a vocab, can have one (%q)", k)
			}
			re, err := regexp.Compile(src)
			if err != nil || len(src) > MaxPatternBytes {
				return nil, fmt.Errorf("shape of %q: a pattern of at most %d bytes: %w", k, MaxPatternBytes, err)
			}
			p.shape = re
		}
		p.bounded = len(r.Mined) == 0
		for _, k := range r.Fields {
			p.bounded = p.bounded && p.vocab[k] != nil
		}
		if len(r.RemoteFields) > MaxFields {
			return nil, fmt.Errorf("remote_fields takes at most %d keys", MaxFields)
		}
		for _, k := range append([]string{r.SrcField, r.DstField}, r.RemoteFields...) {
			if k != "" {
				if !validKey(k) {
					return nil, fmt.Errorf("field %q is not a key name", k)
				}
				p.wanted[k] = true
			}
		}
	case TypeEventID:
		if len(r.Patterns) == 0 || len(r.Patterns) > MaxPatterns {
			return nil, fmt.Errorf("an event_id rule needs 1 to %d patterns", MaxPatterns)
		}
		if len(r.Fields)+len(r.Mined)+len(r.Vocab)+len(r.HeadVocab)+len(r.RemoteFields)+len(r.DestHostFields)+len(r.LookupFields) != 0 || r.SrcField != "" || r.DstField != "" || r.Prefix != "" ||
			r.LocalField != "" || r.DestIPField != "" || r.ConnPattern != "" || len(r.ConnPatterns) != 0 || len(r.ConnWhen)+len(r.ConnBlocked) != 0 || r.ConnRefuse != "" {
			return nil, errors.New("an event_id rule takes only patterns, titles, src_pattern, dst_pattern and remote_patterns")
		}
		if len(r.Titles) == 0 || len(r.Titles) > MaxTitles {
			return nil, fmt.Errorf("an event_id rule needs 1 to %d titles: they are its vocabulary", MaxTitles)
		}
		p.bounded = true
		for id, title := range r.Titles {
			if !validID(id) || title == "" || len(title) > 80 {
				return nil, fmt.Errorf("title of %q: an id is 1 to 6 digits and a title 1 to 80 bytes", id)
			}
		}
		for _, src := range r.Patterns {
			re, err := compileGroup(src, "id")
			if err != nil {
				return nil, err
			}
			p.patterns = append(p.patterns, re)
		}
	case TypeTemplate:
		if len(r.Fields)+len(r.Mined)+len(r.Patterns)+len(r.Titles)+len(r.Vocab)+len(r.RemoteFields)+len(r.DestHostFields)+len(r.LookupFields) != 0 || r.SrcField != "" || r.DstField != "" ||
			r.LocalField != "" || r.DestIPField != "" || len(r.ConnWhen)+len(r.ConnBlocked) != 0 {
			return nil, errors.New("a template rule takes only prefix, head_vocab, src_pattern, dst_pattern, remote_patterns and conn_pattern")
		}
		if len(r.ConnPatterns) > MaxPatterns {
			return nil, fmt.Errorf("conn_patterns takes at most %d patterns", MaxPatterns)
		}
		for _, cp := range r.ConnPatterns {
			if len(cp.Pattern) > MaxPatternBytes {
				return nil, fmt.Errorf("a pattern is 1 to %d bytes", MaxPatternBytes)
			}
			re, err := compileGroup("^(?:"+cp.Pattern+")", "local") // anchored whatever the pattern says (an alternation cannot escape it)
			if err != nil {
				return nil, err
			}
			if re.SubexpIndex("dest") < 0 {
				return nil, errors.New("a conn_patterns pattern has the named groups \"local\" and \"dest\"")
			}
			p.connPats = append(p.connPats, compiledConn{re, cp.Blocked})
		}
		if r.ConnPattern != "" || len(r.ConnPatterns) != 0 {
			if r.ConnPattern != "" {
				if p.conn, err = compileGroup(r.ConnPattern, "local"); err != nil {
					return nil, err
				}
			}
			if r.ConnRefuse != "" {
				if len(r.ConnRefuse) > MaxPatternBytes {
					return nil, fmt.Errorf("conn_refuse: a pattern of at most %d bytes", MaxPatternBytes)
				}
				if p.connRefuse, err = regexp.Compile(r.ConnRefuse); err != nil {
					return nil, fmt.Errorf("conn_refuse: %w", err)
				}
			}
			if p.conn != nil && p.conn.SubexpIndex("dest") < 0 {
				return nil, errors.New("conn_pattern needs the named groups \"local\" and \"dest\"")
			}
		}
		if len(r.HeadVocab) > MaxVocab {
			return nil, fmt.Errorf("head_vocab has more than %d words", MaxVocab)
		}
		if len(r.HeadVocab) > 0 {
			p.headVocab = map[string]bool{}
			for _, v := range r.HeadVocab {
				if !validKey(v) {
					return nil, fmt.Errorf("head_vocab: %q is not a word", v)
				}
				p.headVocab[v] = true
			}
		}
		if p.prefix, err = compileGroup(r.Prefix, "head"); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown rule type %q", r.Type)
	}
	if len(r.Apps) > MaxFields {
		return nil, fmt.Errorf("apps takes at most %d names", MaxFields)
	}
	for _, a := range r.Apps {
		if !validKey(a) || a != strings.ToLower(a) {
			return nil, fmt.Errorf("app %q is not a lower-case program name", a)
		}
		if p.apps == nil {
			p.apps = map[string]bool{}
		}
		p.apps[a] = true
	}
	if len(r.Facilities) > 24 {
		return nil, errors.New("facilities takes at most 24 numbers")
	}
	for _, n := range r.Facilities {
		if n < 0 || n > 23 {
			return nil, fmt.Errorf("facility %d is not 0 to 23", n)
		}
		if p.facilities == nil {
			p.facilities = map[int]bool{}
		}
		p.facilities[n] = true
	}
	if len(r.RemotePatterns) > MaxPatterns {
		return nil, fmt.Errorf("remote_patterns takes at most %d patterns", MaxPatterns)
	}
	for _, src := range r.RemotePatterns {
		re, err := compileGroup(src, "addr")
		if err != nil {
			return nil, err
		}
		p.remote = append(p.remote, re)
	}
	if r.SrcPattern != "" {
		if p.src, err = compileGroup(r.SrcPattern, "src"); err != nil {
			return nil, err
		}
	}
	if r.DstPattern != "" {
		if p.dst, err = compileGroup(r.DstPattern, "dst"); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func compileGroup(src, group string) (*regexp.Regexp, error) {
	if src == "" || len(src) > MaxPatternBytes {
		return nil, fmt.Errorf("a pattern is 1 to %d bytes", MaxPatternBytes)
	}
	re, err := regexp.Compile(src) // RE2: linear time, so a pattern cannot make a line expensive
	if err != nil {
		return nil, fmt.Errorf("pattern %q: %w", src, err)
	}
	if re.SubexpIndex(group) < 0 {
		return nil, fmt.Errorf("pattern %q has no named group %q", src, group)
	}
	return re, nil
}

func validKey(k string) bool {
	if k == "" || len(k) > 32 {
		return false
	}
	for i := 0; i < len(k); i++ {
		if !isAtomByte(k[i]) || k[i] == ':' {
			return false
		}
	}
	return true
}

func validID(s string) bool {
	if s == "" || len(s) > 6 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

// HasProfile says whether a kind is read by a profile of its own (not by the generic miner).
func (s *Set) HasProfile(kind string) bool { return s.byKind[kind] != nil }

// Kinds lists the device kinds that have a profile, sorted.
func (s *Set) Kinds() []string {
	out := make([]string, 0, len(s.byKind))
	for k := range s.byKind {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Of returns the signature of a line from a device of the given kind, and what the line says happened. It never fails.
func (s *Set) Of(kind, line string) Result {
	r, _ := s.of(kind, line, false)
	return r
}

// OfCut is Of for a line of which only the start is kept: the signature and the addresses come from kept, which is what is stored, and
// what happened from full, the same line as far as it was received; beyond says that the line went on past that.
func (s *Set) OfCut(kind, kept, full string, beyond bool) Result {
	r := s.signatureOf(kind, newLine(strings.ToValidUTF8(clip(kept, maxScan), "?")))
	if s.events != nil {
		l := newLine(strings.ToValidUTF8(clip(full, maxEventScan), "?"))
		l.beyond = beyond
		s.readEvent(kind, l, &r)
	}
	return r
}

// of is Of that also returns the event rules that read the line, for the check of their samples.
func (s *Set) of(kind, raw string, beyond bool) (Result, []*eventRule) {
	l := newLine(strings.ToValidUTF8(clip(raw, maxScan), "?"))
	l.beyond = beyond
	r := s.signatureOf(kind, l)
	if s.events == nil {
		return r, nil
	}
	used := s.readEvent(kind, l, &r)
	return r, used
}

func (s *Set) signatureOf(kind string, l *line) Result {
	msg := l.env.Msg
	if p := s.byKind[kind]; p != nil {
		if r, ok := p.read(l); ok {
			if !r.Remote.IsValid() && !p.hasRemote() {
				r.Remote = genericRemote(msg) // a profile with no rule for it: the layouts that daemons share
			}
			return r
		}
		if p.hasRemote() { // a line the profile does not read has no address: nothing it says about one is a field of the format
			return Result{Signature: Mine(msg), Profile: GenericProfile}
		}
	}
	return Result{Signature: Mine(msg), Profile: GenericProfile, Remote: genericRemote(msg)}
}

// read applies the rule; ok is false when the line is not in the format of the profile.
func (p *profile) read(l *line) (Result, bool) {
	var r Result
	msg, app, facility := l.env.Msg, l.env.App, l.env.Facility
	if p.apps != nil && !p.apps[strings.ToLower(app)] || p.facilities != nil && !p.facilities[facility] {
		return r, false
	}
	settled := false // the remote address is decided (found, or ambiguous): the patterns do not run
	switch p.Rule.Type {
	case TypeKV:
		var kv map[string]string
		var dup map[string]bool
		if msg != "" { // a structured line without a message has no pairs for a signature
			kv, dup = l.wanted(p.wanted)
		}
		if _, has := kv[p.Rule.Fields[0]]; !has {
			return r, false
		}
		var parts []string
		bounded := p.bounded
		for i, k := range p.Rule.Fields {
			v, has := kv[k]
			if !has {
				continue
			}
			if voc := p.vocab[k]; voc != nil && !voc[v] {
				if i == 0 {
					if p.shape == nil || !p.shape.MatchString(v) {
						return r, false // the key of the format is not one the data knows: not this profile's line
					}
					bounded = false // well formed but unknown: read, kept, counted in the quota of the miner
				} else {
					continue
				}
			}
			if p.mined[k] {
				v = Mine(v)
			} else {
				v = clean(cut(v, maxValue))
			}
			parts = append(parts, k+"="+v)
		}
		r.Signature = strings.Join(parts, " ")
		r.Src, r.Dest = addr(kv[p.Rule.SrcField]), addr(kv[p.Rule.DstField])
		for _, k := range p.Rule.RemoteFields { // in order of preference; a key written twice with two values is ambiguous: no address
			if dup[k] {
				settled = true
				break
			}
			if a, ok := ParseAddr(kv[k]); ok && Countable(a) {
				r.Remote, settled = a, true
				break
			}
		}
		r.Bounded = bounded
	case TypeEventID:
		id, title := "", ""
		for _, re := range p.patterns {
			if m := re.FindStringSubmatch(msg); m != nil {
				if v := m[re.SubexpIndex("id")]; validID(v) {
					v = strings.TrimLeft(v, "0")
					if t, known := p.Rule.Titles[v]; known {
						id, title = v, t
						break
					}
				}
			}
		}
		if id == "" {
			return r, false // not an event id the table knows: the miner reads the line
		}
		r.Signature = id + ": " + title
		r.Bounded = true
	case TypeTemplate:
		m := p.prefix.FindStringSubmatchIndex(msg)
		if m == nil || m[0] != 0 {
			return r, false
		}
		i := p.prefix.SubexpIndex("head")
		if m[2*i] < 0 {
			return r, false
		}
		head := msg[m[2*i]:m[2*i+1]]
		if p.headVocab != nil {
			for _, w := range strings.Split(head, ",") {
				if !p.headVocab[w] {
					return r, false
				}
			}
		}
		r.Signature = clean(cut(head, 64)) + ": " + Mine(msg[m[1]:])
	}
	if p.src != nil {
		r.Src = group(p.src, msg, "src")
	}
	if p.dst != nil {
		r.Dest = group(p.dst, msg, "dst")
	}
	r.Signature = clean(cut(r.Signature, MaxSignatureBytes))
	if r.Signature == "" {
		return Result{}, false
	}
	if !settled && len(p.remote) > 0 {
		r.Remote = p.remoteByPatterns(msg)
	}
	switch {
	case p.connWanted != nil:
		r.Conn, r.Inside = p.connByFields(msg)
		if r.Inside.Dst.IsValid() {
			r.Inside.Port = portOf(l)
		}
	case p.conn != nil || len(p.connPats) > 0:
		r.Conn, r.Inside = p.connByPattern(msg)
	}
	r.Profile = p.ID
	return r, true
}

// compileConnFields checks the connection fields of a kv rule: all or none of the local field and a destination field.
func (p *profile) compileConnFields(r Rule) error {
	if r.LocalField == "" && r.DestIPField == "" && len(r.DestHostFields) == 0 {
		if len(r.ConnWhen)+len(r.ConnBlocked)+len(r.LookupFields) != 0 {
			return errors.New("conn_when, conn_blocked and lookup_fields need local_field")
		}
		return nil
	}
	for _, k := range r.LookupFields {
		if !slices.Contains(r.DestHostFields, k) {
			return fmt.Errorf("lookup_fields %q is not one of dest_host_fields", k)
		}
	}
	if r.LocalField == "" || r.DestIPField == "" && len(r.DestHostFields) == 0 || len(r.DestHostFields) > MaxDests {
		return fmt.Errorf("local_field and at least one destination field (dest_ip_field, dest_host_fields: at most %d) go together", MaxDests)
	}
	p.connWanted = map[string]bool{}
	for name, m := range map[string]map[string][]string{"conn_when": r.ConnWhen, "conn_blocked": r.ConnBlocked} {
		for k, vals := range m {
			if !validKey(k) || len(vals) == 0 || len(vals) > 8 {
				return fmt.Errorf("%s %q: a key name and 1 to 8 values", name, k)
			}
			for _, v := range vals {
				if v == "" || len(v) > maxValue || clean(v) != v {
					return fmt.Errorf("%s %q: %q is not a plain value", name, k, v)
				}
			}
			p.connWanted[k] = true
		}
	}
	for _, k := range append([]string{r.LocalField, r.DestIPField}, r.DestHostFields...) {
		if k == "" {
			continue
		}
		if !validKey(k) || p.connWanted[k] {
			return fmt.Errorf("connection field %q is not a key name, or is listed twice", k)
		}
		p.connWanted[k] = true
	}
	return nil
}

// hasRemote says whether the profile has rules of its own for the remote address: then no other reader looks at its lines.
func (p *profile) hasRemote() bool { return len(p.Rule.RemoteFields)+len(p.remote) > 0 }

// remoteByPatterns counts the SITES of the remote patterns in the line, whatever the value (a "-" is a site too). Exactly one site and
// an address in it is the address; two or more sites, or none, is no address: a user name or a workstation name that an
// attacker writes ("x Source Network Address: 8.8.8.8") makes a second site, and one unparseable site ("-") next to it is enough to say
// that the line has a field the attacker could have written.
func (p *profile) remoteByPatterns(msg string) netip.Addr {
	var site string
	sites := 0
	for _, re := range p.remote {
		i := re.SubexpIndex("addr")
		for _, m := range re.FindAllStringSubmatch(msg, maxRemoteMatches) {
			if sites++; sites > 1 {
				return netip.Addr{}
			}
			site = m[i]
		}
	}
	if sites == 0 {
		return netip.Addr{}
	}
	if a, ok := ParseAddr(site); ok && Countable(a) {
		return a
	}
	return netip.Addr{}
}

func group(re *regexp.Regexp, msg, name string) string {
	if m := re.FindStringSubmatch(msg); m != nil {
		return addr(m[re.SubexpIndex(name)])
	}
	return ""
}

// addr returns v when it is a plain address or name (letters, digits and . : _ - up to MaxDestBytes), else "": what a device
// writes into an address field is not stored unless it can only be an address.
func addr(v string) string {
	if v == "" || len(v) > MaxDestBytes {
		return ""
	}
	for i := 0; i < len(v); i++ {
		if !isAtomByte(v[i]) {
			return ""
		}
	}
	return v
}

// clean makes s valid UTF-8 without control characters and trims it.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 {
			return ' '
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// wanted returns the first value of each wanted key among the pairs of the line, and which of them are written twice with two values.
func (l *line) wanted(want map[string]bool) (out map[string]string, dup map[string]bool) {
	out, dup = map[string]string{}, map[string]bool{}
	for _, p := range l.keyValues() {
		if !want[p.key] {
			continue
		}
		if prev, seen := out[p.key]; !seen {
			out[p.key] = p.val
		} else if prev != p.val {
			dup[p.key] = true // written twice with two values: which one is the device's is not known
		}
	}
	return out, dup
}

// portOf is the destination port of a connection, under the keys the makers use; 0 when none says it.
func portOf(l *line) uint16 {
	for _, k := range []string{"dstport", "dst_port", "dpt"} {
		if v, ok, dup := find(l.keyValues(), k); ok && !dup {
			n, _ := strconv.ParseUint(v, 10, 16)
			return uint16(n)
		}
	}
	return 0
}

func isKeyByte(c byte) bool { return isAtomByte(c) && c != ':' }
