// Package recog reads a short text a device sent about itself (an SNMP description, an mDNS record, a DHCP vendor class) against
// the fingerprints of Rapid7's Recog project (BSD-2-Clause, embedded: content/recog) and gives what the text says: a vendor, a
// model, an operating system with a version, a kind of device in plain words.
//
// What comes out is a SUGGESTION for a person to confirm, and nothing else. No package that matches findings, chooses scan
// policy, decides a device's kind or builds an AI context may import this one (the keystone test TestRecogIsReadByNoMatchingCode in
// modules/inventory). Our own loader, no dependency: the XML is read with bounds, patterns compile with the standard library's
// RE2, and every value that leaves is checked against a shape.
package recog

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	recogdata "github.com/knt048/vedette/content/recog"
)

// rulesVersion is bumped when the way a result is rendered or checked changes, so the box re-reads what it kept (Revision).
const rulesVersion = "7"

// Set is the loaded data: every file's fingerprints in reading order (our overlay, then upstream), and the deny list.
type Set struct {
	prints     map[File][]Fingerprint
	deny       map[string]bool
	denyField  map[string]bool // "<fingerprint id> <field>": that field of the fingerprint's reading is never applied (deny.txt)
	hwVendor   map[string]bool // the fingerprints that name a hardware vendor (a fixed or captured hw.vendor parameter)
	pen        map[int]string
	successors map[string]successor
	oidFamily  map[string]oidRow // sysobjid.tsv rows that name a product line: they cover a sub-tree
	oidModel   map[string]oidRow // sysobjid.tsv rows that name a model: they cover exactly one object id
	revision   string
	panics     atomic.Int64
	makersOnce sync.Once
	makers     map[string]bool
}

// Shared is Load, once for the process: the readers of the box hold one copy of the compiled patterns.
var Shared = sync.OnceValues(Load)

// Load reads the embedded data, compiling every pattern now, so no read ever compiles one.
func Load() (*Set, error) { return LoadFS(recogdata.Files) }

// LoadFS is Load over another file system with the same layout (tests).
func LoadFS(fsys fs.FS) (*Set, error) {
	s := &Set{prints: map[File][]Fingerprint{}, deny: map[string]bool{}, denyField: map[string]bool{}, hwVendor: map[string]bool{}, pen: map[int]string{}}
	h := sha256.New()
	h.Write([]byte("rules " + rulesVersion + "\n"))
	overlay := map[File][]xmlPrint{}
	if raw, err := fs.ReadFile(fsys, "overlay.xml"); err == nil {
		o, err := parseOverlay(raw)
		if err != nil {
			return nil, fmt.Errorf("overlay.xml: %w", err)
		}
		overlay = o
		h.Write(raw)
	}
	for _, f := range Files {
		var fps []Fingerprint
		for _, p := range overlay[f] {
			fp, err := compile(f, p, true)
			if err != nil {
				return nil, fmt.Errorf("overlay %s: %w", f, err)
			}
			fps = append(fps, fp)
		}
		gz, err := fs.ReadFile(fsys, string(f)+".xml.gz")
		if err != nil {
			return nil, err
		}
		raw, err := gunzip(gz)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		h.Write(raw)
		prints, err := parseFile(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, p := range prints {
			fp, err := compile(f, p, false)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			fps = append(fps, fp)
		}
		s.prints[f] = fps
		for i := range fps {
			for _, p := range fps[i].params {
				if p.name == "hw.vendor" {
					s.hwVendor[fps[i].ID] = true
				}
			}
		}
	}
	if gz, err := fs.ReadFile(fsys, "pen.tsv.gz"); err == nil {
		h.Write(gz)
		if s.pen, err = loadPEN(gz); err != nil {
			return nil, fmt.Errorf("pen.tsv.gz: %w", err)
		}
	}
	if raw, err := fs.ReadFile(fsys, "pen-successor.tsv"); err == nil {
		h.Write(raw)
		if s.successors, err = loadSuccessors(raw); err != nil {
			return nil, fmt.Errorf("pen-successor.tsv: %w", err)
		}
	}
	if raw, err := fs.ReadFile(fsys, "sysobjid.tsv"); err == nil {
		h.Write(raw)
		if s.oidFamily, s.oidModel, err = loadOIDRows(raw); err != nil {
			return nil, fmt.Errorf("sysobjid.tsv: %w", err)
		}
	}
	if raw, err := fs.ReadFile(fsys, "deny.txt"); err == nil {
		h.Write(raw)
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if id, field, ok := strings.Cut(line, " "); ok { // the field form: the fingerprint is read, that field never applied
				s.denyField[id+" "+strings.TrimSpace(field)] = true
				continue
			}
			s.deny[line] = true
		}
	}
	s.revision = hex.EncodeToString(h.Sum(nil))[:16]
	return s, nil
}

// Revision identifies the data, the overlay, the deny list and the rendering rules: what a box kept derived under another revision is
// derived again.
func (s *Set) Revision() string { return s.revision }

// Denied says fingerprint id is on the deny list.
func (s *Set) Denied(id string) bool { return s.deny[id] }

// FieldDenied says the deny list names field ("vendor", "model", "hint") of fingerprint id: the field is read and suggested, never
// applied without a click (a JetDirect card's firmware code read as the printer's model).
func (s *Set) FieldDenied(id, field string) bool { return s.denyField[id+" "+field] }

// HardwareVendor says fingerprint id names a hardware vendor: its maker is who built the device, not only who wrote its system.
func (s *Set) HardwareVendor(id string) bool { return s.hwVendor[id] }

// Fingerprints returns the fingerprints of a file in reading order (tests and tools).
func (s *Set) Fingerprints(f File) []Fingerprint { return s.prints[f] }

// Recovered counts reads that panicked and gave no result.
func (s *Set) Recovered() int64 { return s.panics.Load() }

// Match is the first fingerprint that matches a text and the checked values it gives.
type Match struct {
	ID        string
	Certainty float64 // 0..1; 1 when the data says nothing
	Values    map[string]string
}

// Read finds the first fingerprint of file f that matches text and gives its checked values. A fingerprint on the deny list that
// matches ends the read with no result (a wider fingerprint after it must not answer for it). A text longer than maxTextBytes, one
// that is not valid UTF-8 or a read that panics gives no result.
func (s *Set) Read(f File, text string) (m Match, ok bool) {
	if s == nil || len(text) == 0 || len(text) > maxTextBytes || !utf8.ValidString(text) {
		return Match{}, false
	}
	defer func() {
		if r := recover(); r != nil {
			s.panics.Add(1)
			m, ok = Match{}, false
		}
	}()
	for i := range s.prints[f] {
		fp := &s.prints[f][i]
		sub := fp.re.FindStringSubmatch(text)
		if sub == nil {
			continue
		}
		if s.deny[fp.ID] {
			return Match{}, false
		}
		raw := evaluate(fp, sub)
		return Match{ID: fp.ID, Certainty: certaintyOf(fp, raw), Values: sanitize(raw)}, true
	}
	return Match{}, false
}

// evaluate gives every parameter of fp for a match (sub: the whole match then the groups): literals, captures, and {name} references
// resolved from the others. A parameter whose references cannot be resolved is left out. Nothing is checked here.
func evaluate(fp *Fingerprint, sub []string) map[string]string {
	out := map[string]string{}
	var pending []param
	for _, p := range fp.params {
		v := p.value
		if p.pos > 0 {
			v = sub[p.pos]
		}
		if v == "" {
			continue
		}
		if strings.Contains(v, "{") {
			pending = append(pending, param{name: p.name, value: v})
			continue
		}
		out[p.name] = v
	}
	for round := 0; round < 3 && len(pending) > 0; round++ {
		var rest []param
		for _, p := range pending {
			if v, ok := interpolate(p.value, out); ok {
				out[p.name] = v
			} else {
				rest = append(rest, p)
			}
		}
		pending = rest
	}
	return out
}

var refRE = regexp.MustCompile(`\{([A-Za-z0-9_.]{1,64})\}`)

func interpolate(v string, from map[string]string) (string, bool) {
	ok := true
	out := refRE.ReplaceAllStringFunc(v, func(m string) string {
		r, has := from[m[1:len(m)-1]]
		if !has {
			ok = false
		}
		return r
	})
	return out, ok && !strings.Contains(out, "{")
}

// certaintyOf is the certainty a result carries: the fingerprint's own attribute, else the smaller of its os.certainty and
// hw.certainty parameters, else 1.
func certaintyOf(fp *Fingerprint, raw map[string]string) float64 {
	if fp.Certainty > 0 {
		return fp.Certainty
	}
	c := 1.0
	for _, k := range []string{"os.certainty", "hw.certainty"} {
		if v, ok := raw[k]; ok {
			var f float64
			if _, err := fmt.Sscanf(v, "%f", &f); err == nil && f > 0 && f <= 1 && f < c {
				c = f
			}
		}
	}
	return c
}

// Evaluate gives the unchecked parameters fp gives for text (tests: the examples of the data state them).
func (fp *Fingerprint) Evaluate(text string) (map[string]string, bool) {
	sub := fp.re.FindStringSubmatch(text)
	if sub == nil {
		return nil, false
	}
	return evaluate(fp, sub), true
}

// MakerNames is every maker name the data states, lower case: the fixed hw.vendor and os.vendor values of the fingerprints and the values
// their examples give, each whole and by its first word of three letters or more ("juniper networks" and "juniper"). A word of it in a
// device's text names a product's maker, never a name the device gave itself (the inventory keeps such a word when it masks the
// device's own names). Built once, at the first call.
func (s *Set) MakerNames() map[string]bool {
	s.makersOnce.Do(func() {
		m := map[string]bool{}
		add := func(v string) {
			v = strings.ToLower(strings.TrimSpace(v))
			if v == "" {
				return
			}
			m[v] = true
			if w, _, _ := strings.Cut(v, " "); len(w) >= 3 && w != "the" {
				m[strings.TrimRight(w, ",.")] = true
			}
		}
		for _, fps := range s.prints {
			for i := range fps {
				for _, p := range fps[i].params {
					if p.pos == 0 && (p.name == "hw.vendor" || p.name == "os.vendor") {
						add(p.value)
					}
				}
				for _, e := range fps[i].Examples {
					add(e.Attrs["hw.vendor"])
					add(e.Attrs["os.vendor"])
				}
			}
		}
		s.makers = m
	})
	return s.makers
}

// Matches says the text matches this fingerprint's pattern.
func (fp *Fingerprint) Matches(text string) bool { return fp.re.MatchString(text) }

// IDsOf lists the fingerprint ids of a file, sorted (to build the deny list).
func (s *Set) IDsOf(f File) []string {
	var out []string
	for _, fp := range s.prints[f] {
		out = append(out, fp.ID)
	}
	slices.Sort(out)
	return out
}

// privateParams are the parameters whose value names a machine, not a product: the text is kept without them (Redact).
var privateParams = map[string]bool{
	"host.name": true, "host.domain": true, "host.mac": true, "hw.serial_number": true, "system.time": true, "system.time.format": true,
}

// Redact returns text with what the first matching fingerprint says names the machine (its host name, MAC address, serial number,
// time) replaced by "-": the same fingerprint reads the result again, and the stored copy of a description never holds a name or a
// serial. A text no fingerprint matches comes back as it is.
func (s *Set) Redact(f File, text string) string {
	if s == nil || text == "" || len(text) > maxTextBytes || !utf8.ValidString(text) {
		return text
	}
	out := text
	func() {
		defer func() {
			if recover() != nil {
				s.panics.Add(1)
			}
		}()
		for i := range s.prints[f] {
			fp := &s.prints[f][i]
			idx := fp.re.FindStringSubmatchIndex(text)
			if idx == nil {
				continue
			}
			var spans [][2]int
			for _, p := range fp.params {
				if privateParams[p.name] && p.pos > 0 && 2*p.pos+1 < len(idx) && idx[2*p.pos] >= 0 {
					spans = append(spans, [2]int{idx[2*p.pos], idx[2*p.pos+1]})
				}
			}
			slices.SortFunc(spans, func(a, b [2]int) int { return b[0] - a[0] }) // last first: earlier offsets stay valid
			end := len(text) + 1
			for _, sp := range spans {
				if sp[1] > end { // inside a span already replaced
					continue
				}
				out = out[:sp[0]] + "-" + out[sp[1]:]
				end = sp[0]
			}
			return
		}
	}()
	return out
}
