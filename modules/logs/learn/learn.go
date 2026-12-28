// Package learn derives, from a few labelled lines of a device, rules that read more lines like them.
//
// Somebody (a model, or a person) only points: in this line, this is the account, this the address, and these words say what
// happened. No expression, condition or list comes from outside. A rule is derived here, proven on the source's own lines, and then
// reads a line only when the program is the same, its conditions hold, and each value stands at exactly one place. Lines are written
// by strangers: whatever cannot be read for sure gives no event.
package learn

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/knt048/vedette/modules/logs/signature"
)

// Label is what somebody says about one line.
type Label struct {
	Line    string // the line as it was stored
	Type    string // signin, signout or account_added
	OK      bool   // of a sign-in: it was accepted
	Account string // as it stands in the line; of account_added who did it, "" when the line does not say
	Address string // as it stands in the line; "" only for account_added and signout
	Object  string // of account_added: the new account
	Says    string // the words or the field of the line that say what happened
}

// Reading is what the box learned from one source.
type Reading struct {
	Rules []Rule `json:"rules"`
}

// Rule reads one kind of line.
type Rule struct {
	Type string `json:"type"`
	OK   bool   `json:"ok,omitempty"`
	App  string `json:"app,omitempty"` // the program of the syslog header
	Form string `json:"form"`
	// Where are fields that must have these values.
	Where []Condition `json:"where,omitempty"`
	// On is the field the template runs on, "" for the message.
	On string `json:"on,omitempty"`
	// Text is the template, read from the first character on.
	Text []Part `json:"text,omitempty"`
	// Account, Address and Object are the keys of the fields that hold the values; of several, every one the line has must agree.
	// A value without keys comes from a slot of the template, or the rule has none.
	Account []string `json:"account,omitempty"`
	Address []string `json:"address,omitempty"`
	Object  []string `json:"object,omitempty"`
	// First is what the first value of a list looks like, without its numbers and addresses: the record's own tag or date.
	First string `json:"first,omitempty"`
	// Columns is how many values a line of a list must have, when one is taken by its position.
	Columns int `json:"columns,omitempty"`
	// Have, Known and Stray say what a line with named fields looks like (key=value, "key: value", JSON, CEF): the names all
	// examples have, the names any line of the kind has, and how many words of the examples belong to no field.
	Have  []string `json:"have,omitempty"`
	Known []string `json:"known,omitempty"`
	Stray int      `json:"stray,omitempty"`
	// Others are other values the field of Says has in the source's lines, for the person who looks at the rule.
	Others []string `json:"others,omitempty"`
	// Example is one stored (masked) line the rule was made from: it must still read it after an update of the box.
	Example string `json:"example"`
}

// Condition is one field that must have one value.
type Condition struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Part is one piece of a template.
type Part struct {
	Is   string `json:"is"`             // lit, word, num, addr, or the slot of account, address or object
	Text string `json:"text,omitempty"` // of lit
}

// The kinds of Part.
const (
	partLit     = "lit"  // exactly this text
	partWord    = "word" // any one word
	partNum     = "num"  // any one run with a digit
	partAddr    = "addr" // any one address
	slotAccount = "account"
	slotAddress = "address"
	slotObject  = "object"
)

// Reason says why a rule was not kept.
type Reason string

// Why a rule was not kept.
const (
	ReasonType     Reason = "type"         // not a sign-in, a sign-out or a new account
	ReasonProgram  Reason = "program"      // the program repeats what strangers send, or the line is broken
	ReasonNotFound Reason = "not_in_line"  // a labelled value or the words do not stand in the line
	ReasonUnclear  Reason = "unclear"      // where a value or the words stand is not clear
	ReasonMissing  Reason = "missing"      // a sign-in without account or address, a new account without its name
	ReasonValue    Reason = "value"        // the value is hidden by masking, or is none the box keeps
	ReasonUnread   Reason = "unread"       // the rule does not read the line it was made from as labelled
	ReasonOther    Reason = "other_kind"   // the rule reads a line that was labelled as something else
	ReasonFailure  Reason = "failure_word" // accepted, but lines of this rule speak of a failure
	ReasonHostile  Reason = "hostile"      // a stranger's text in another line, or as account name, would be believed
)

// Refused is a label no rule was made from, or a rule that was not kept.
type Refused struct {
	Line   string
	Type   string
	OK     bool
	Reason Reason
}

// Read says what a line says happened, and by which rule. No event (Type "") when no rule reads it, or two read it differently.
func (r *Reading) Read(line string) (signature.Event, *Rule) {
	p, ok := parse(line)
	if !ok {
		return signature.Event{}, nil
	}
	var event signature.Event
	var by *Rule
	for i := range r.Rules {
		e, ok := r.Rules[i].read(p)
		switch {
		case !ok:
		case by == nil:
			event, by = e, &r.Rules[i]
		case e != event:
			return signature.Event{}, nil
		}
	}
	return event, by
}

// read applies one rule to a parsed line.
func (c *Rule) read(p *parsed) (signature.Event, bool) {
	none := signature.Event{}
	if p.app != c.App || p.form != c.Form || c.Columns > 0 && p.columns != c.Columns {
		return none, false
	}
	if first, _ := p.get("#0"); c.First != shape(first) {
		return none, false
	}
	for _, w := range c.Where {
		if v, ok := p.get(w.Key); !ok || v != w.Value {
			return none, false
		}
	}
	// A sentence that a device may have cut says nothing for sure: what it lost may be that it failed (signature.DeviceCut).
	if p.long && p.form == formText && (len(p.fields) == 0 || len(c.Text) > 0) {
		return none, false
	}
	if !c.looksAlike(p) {
		return none, false
	}
	var got slots
	tail := ""
	if len(c.Text) > 0 {
		text, ok := p.text(c.On)
		if !ok {
			return none, false
		}
		var end int
		if got, end, ok = match(c.Text, text); !ok {
			return none, false
		}
		tail = text[end:]
	}
	account, ok1 := c.value(p, c.Account, got.account)
	address, ok2 := c.value(p, c.Address, got.address)
	object, ok3 := c.value(p, c.Object, got.object)
	if !ok1 || !ok2 || !ok3 {
		return none, false
	}
	e := signature.Event{Type: c.Type, OK: c.OK, Taught: true}
	if c.Type == signature.EventSignin {
		e.Class = signature.ClassOther
	}
	if account != "" {
		if e.Account = clean(account, 64); e.Account == "" {
			return none, false
		}
	}
	if object != "" {
		if e.Object = clean(object, 120); e.Object == "" {
			return none, false
		}
	}
	if address != "" {
		a, ok := signature.ParseAddr(address)
		if !ok || !signature.Countable(a) {
			return none, false
		}
		e.From = a
	}
	if c.OK && failureSaid(c, p, got, tail) {
		return none, false
	}
	return e, true
}

// How far a line may be from the examples of a rule, so that an update of the device that moves, drops or adds fields is still
// read, and a line of another program or module that merely holds the rule's sentence is not.
const (
	maxMissing = 1 // of the names all examples have
	maxNew     = 2 // names no line of the kind had
)

// looksAlike says whether a line with named fields has the names of the rule's kind.
func (c *Rule) looksAlike(p *parsed) bool {
	if len(c.Have) == 0 {
		return true
	}
	names := p.names()
	// A value that begins with one of the rule's own "name=" is a line that was put into a field.
	for _, f := range p.fields {
		if name, _, ok := strings.Cut(f.val, "="); ok && slices.Contains(c.Have, name) {
			return false
		}
	}
	missing, added := 0, 0
	for _, n := range c.Have {
		if !slices.Contains(names, n) {
			missing++
		}
	}
	for _, n := range names {
		if !slices.Contains(c.Known, n) {
			added++
		}
	}
	// A device that writes fields writes no new words between them; a line that does is some other sentence. A template says
	// itself which words a line has.
	return missing <= maxMissing && added <= maxNew && (len(c.Text) > 0 || p.stray <= c.Stray)
}

// value takes a value from its fields, or from the slot of the template. ok is false when the rule wants one and the line does not
// give exactly one.
func (c *Rule) value(p *parsed, keys []string, slot *string) (string, bool) {
	if len(keys) == 0 {
		if slot == nil {
			return "", true
		}
		return *slot, true
	}
	found := ""
	for _, k := range keys {
		v, ok := p.get(k)
		if !ok {
			if slices.ContainsFunc(p.fields, func(f field) bool { return f.key == k }) {
				return "", false // written twice differently, or not sure where it ends
			}
			continue
		}
		if found != "" && v != found {
			return "", false
		}
		found = v
	}
	return found, !noValue(found)
}

func noValue(v string) bool {
	switch v {
	case "", "-", "N/A", "n/a", "none", "(null)":
		return true
	}
	return false
}

// clean is an account or object as the box keeps it: "" when the value is hidden, too long, or not one line of plain text.
func clean(s string, most int) string {
	s = strings.TrimSpace(s)
	if noValue(s) || utf8.RuneCountInString(s) > most || masked(s) ||
		strings.IndexFunc(s, func(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) }) >= 0 {
		return ""
	}
	return s
}

func masked(s string) bool { return strings.Contains(s, "[masked") || strings.Contains(s, "***") }

// failureWords are what a line that reports an accepted sign-in does not say.
var failureWords = []string{"invalid", "illegal", "fail", "denied", "deny", "refused", "refuse", "reject", "wrong", "incorrect",
	"unsuccessful", "bad password", "bad user", "unknown user", "no such", "not found", "mismatch", "error", "locked", "blocked"}

func speaksOfFailure(s string) bool {
	s = strings.ToLower(s)
	return slices.ContainsFunc(failureWords, func(w string) bool { return strings.Contains(s, w) })
}

// statusKey says whether a field of this name tells how something ended.
func statusKey(key string) bool {
	if i := strings.LastIndexByte(key, '.'); i >= 0 {
		key = key[i+1:]
	}
	switch strings.ToLower(key) {
	case "status", "result", "outcome", "success", "ok", "res", "rc", "code", "error", "err", "state", "verdict":
		return true
	}
	return false
}

// failureSaid looks for a failure where the device speaks: the words of the template, what follows it outside quotes, the fields of
// the conditions and the fields that tell how something ended. Values a stranger chooses (the account, quoted texts) are not looked
// at, so that no name or browser hides a sign-in.
func failureSaid(c *Rule, p *parsed, got slots, tail string) bool {
	for _, part := range c.Text {
		if part.Is == partLit && speaksOfFailure(part.Text) {
			return true
		}
	}
	for _, w := range c.Where {
		if speaksOfFailure(w.Value) {
			return true
		}
	}
	if p.form == formText && speaksOfFailure(withoutPairs(unquotedText(tail))) {
		return true
	}
	for _, f := range p.fields {
		if !statusKey(f.key) {
			continue
		}
		if speaksOfFailure(f.val) {
			return true
		}
		switch strings.ToLower(f.val) {
		case "false", "no":
			if strings.HasSuffix(strings.ToLower(f.key), "success") || strings.HasSuffix(strings.ToLower(f.key), "ok") {
				return true
			}
		}
	}
	return false
}

// withoutPairs drops the key=value words of a text: what is left is what the device says in words.
func withoutPairs(s string) string {
	words := strings.Fields(s)
	return strings.Join(slices.DeleteFunc(words, func(w string) bool { return strings.Contains(w, "=") }), " ")
}
