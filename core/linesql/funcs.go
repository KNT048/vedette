package linesql

import (
	"database/sql/driver"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"

	"modernc.org/sqlite"
)

// registerFunctions adds our functions to the driver. It is called only in the child (and once): the registration is for every
// connection the process opens afterwards.
func registerFunctions() error {
	scalar := func(name string, nargs int32, f func([]driver.Value) (driver.Value, error)) error {
		return sqlite.RegisterFunction(name, &sqlite.FunctionImpl{NArgs: nargs, Deterministic: true,
			Scalar: func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) { return f(args) }})
	}
	rxs := &patterns{}
	return errors.Join(
		scalar("rx", -1, rxs.rx),
		scalar("kv", -1, kvFunc),
		scalar("inside", 1, insideFunc),
		scalar("kind", 1, kindFunc),
		sqlite.RegisterFunction("ndistinct", &sqlite.FunctionImpl{NArgs: 1, Deterministic: true,
			MakeAggregate: func(sqlite.FunctionContext) (sqlite.AggregateFunction, error) {
				return &distinct{seen: map[driver.Value]int{}}, nil
			}}),
	)
}

// textOf is the text of a value; false for NULL.
func textOf(v driver.Value) (string, bool) {
	switch v := v.(type) {
	case nil:
		return "", false
	case string:
		return v, true
	case []byte:
		return string(v), true
	}
	return fmt.Sprint(v), true
}

// maxPattern and maxPatterns bound what compiling can cost: a pattern can come from a column.
const (
	maxPattern  = 1000
	maxPatterns = 100
)

type patterns struct{ compiled map[string]*regexp.Regexp }

func (p *patterns) get(pattern string) (*regexp.Regexp, error) {
	if re, ok := p.compiled[pattern]; ok {
		return re, nil
	}
	if len(pattern) > maxPattern {
		return nil, fmt.Errorf("rx: the pattern is longer than %d bytes", maxPattern)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("rx: bad pattern (RE2 syntax, no lookaround or backreference): %w", err)
	}
	if p.compiled == nil || len(p.compiled) >= maxPatterns {
		p.compiled = map[string]*regexp.Regexp{}
	}
	p.compiled[pattern] = re
	return re, nil
}

// rx(text, pattern[, group]): the first group when the pattern has one, else the whole match; NULL when nothing matches.
func (p *patterns) rx(args []driver.Value) (driver.Value, error) {
	if len(args) != 2 && len(args) != 3 {
		return nil, errors.New("rx takes (text, pattern[, group])")
	}
	pattern, ok := textOf(args[1])
	if !ok {
		return nil, nil
	}
	re, err := p.get(pattern)
	if err != nil {
		return nil, err
	}
	group := int64(min(1, re.NumSubexp()))
	if len(args) == 3 {
		if group, ok = args[2].(int64); !ok || group < 0 || group > int64(re.NumSubexp()) {
			return nil, fmt.Errorf("rx: the pattern has groups 0 to %d", re.NumSubexp())
		}
	}
	text, ok := textOf(args[0])
	if !ok {
		return nil, nil
	}
	m := re.FindStringSubmatchIndex(text)
	if m == nil || m[2*group] < 0 {
		return nil, nil
	}
	return text[m[2*group]:m[2*group+1]], nil
}

// kv(text, key[, i])
func kvFunc(args []driver.Value) (driver.Value, error) {
	if len(args) != 2 && len(args) != 3 {
		return nil, errors.New("kv takes (text, key[, i])")
	}
	i := int64(1)
	if len(args) == 3 {
		var ok bool
		if i, ok = args[2].(int64); !ok || i < 1 {
			return nil, errors.New("kv: i counts from 1")
		}
	}
	text, ok1 := textOf(args[0])
	key, ok2 := textOf(args[1])
	if !ok1 || !ok2 {
		return nil, nil
	}
	if v, ok := kv(text, key, i); ok {
		return v, nil
	}
	return nil, nil
}

// wordByte says whether c can be part of a key: "src-ip" and "user.name" are one word each.
func wordByte(c byte) bool {
	return isLetter(c) || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c >= utf8.RuneSelf
}

// kv is the i-th value written after key as key=value, key="value", "key":"value" or key: value; the key is a whole word.
func kv(text, key string, i int64) (string, bool) {
	if key == "" {
		return "", false
	}
	for from := 0; ; {
		at := strings.Index(text[from:], key)
		if at < 0 {
			return "", false
		}
		at += from
		from = at + 1
		if at > 0 && wordByte(text[at-1]) {
			continue
		}
		p := at + len(key)
		quoted := at > 0 && text[at-1] == '"' && p < len(text) && text[p] == '"'
		if quoted {
			p++
			p = skipSpaces(text, p)
		}
		if p >= len(text) || text[p] != '=' && text[p] != ':' {
			continue
		}
		colon := text[p] == ':'
		p++
		if colon {
			p = skipSpaces(text, p)
		}
		value, end := valueAt(text, p)
		if i--; i == 0 {
			return value, true
		}
		from = max(from, end)
	}
}

func skipSpaces(s string, p int) int {
	for p < len(s) && (s[p] == ' ' || s[p] == '\t') {
		p++
	}
	return p
}

// valueAt reads the value that starts at p and returns it and where it ends. A quoted one ends at its quote (\" and \\ are read);
// another ends at a space, a comma, a semicolon or a bracket it did not open.
func valueAt(s string, p int) (string, int) {
	if p >= len(s) {
		return "", p
	}
	if q := s[p]; q == '"' || q == '\'' {
		var b strings.Builder
		start := p + 1
		for j := start; j < len(s); j++ {
			switch {
			case s[j] == '\\' && j+1 < len(s) && (s[j+1] == q || s[j+1] == '\\'):
				b.WriteString(s[start:j])
				j++
				start = j
			case s[j] == q:
				b.WriteString(s[start:j])
				return b.String(), j + 1
			}
		}
		b.WriteString(s[start:])
		return b.String(), len(s)
	}
	depth := 0
	j := p
loop:
	for ; j < len(s); j++ {
		switch s[j] {
		case ' ', '\t', '\n', '\r', ',', ';':
			break loop
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				break loop
			}
			depth--
		}
	}
	return s[p:j], j
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// inside(address): 1 for an address of an inside network, 0 for another address, NULL for what is no address.
func insideFunc(args []driver.Value) (driver.Value, error) {
	s, ok := textOf(args[0])
	if !ok {
		return nil, nil
	}
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return nil, nil //nolint:nilerr // no address is NULL
	}
	a = a.Unmap().WithZone("")
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a) {
		return int64(1), nil
	}
	return int64(0), nil
}

// distinct is ndistinct(x): how many different values are in the group or the window.
type distinct struct{ seen map[driver.Value]int }

func distinctKey(v driver.Value) (driver.Value, bool) {
	if b, ok := v.([]byte); ok {
		return "\x00blob" + string(b), true
	}
	return v, v != nil
}

func (d *distinct) Step(_ *sqlite.FunctionContext, args []driver.Value) error {
	if k, ok := distinctKey(args[0]); ok {
		d.seen[k]++
	}
	return nil
}

func (d *distinct) WindowInverse(_ *sqlite.FunctionContext, args []driver.Value) error {
	if k, ok := distinctKey(args[0]); ok {
		if d.seen[k]--; d.seen[k] <= 0 {
			delete(d.seen, k)
		}
	}
	return nil
}

func (d *distinct) WindowValue(*sqlite.FunctionContext) (driver.Value, error) {
	return int64(len(d.seen)), nil
}

func (d *distinct) Final(*sqlite.FunctionContext) {}
