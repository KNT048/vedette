package versionscheme

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	catalogdata "github.com/knt048/vedette/content/catalog"
)

// Notations: the version notations of makers whose releases the generic comparison reads wrongly or not at all, as data
// (content/catalog/notations.json), never code per maker. D-Link writes a build after its version ("1.14B06"), which the generic reading
// takes for a beta of 1.14 and so orders before 1.14; Check Point counts its hotfix Takes inside each release ("R81.20 Take 54");
// SonicWall writes the build after four numbers ("10.2.1.2-24sv"); Tenda names the region build ("15.03.05.20_multi"); Brother's CVE
// record adds its model's letter to a firmware release ("1.20(L)"), which only the number orders. A row claims a
// pair of versions of its maker's products when one of the two is written in its notation (NotationFor), and the pair is then ordered
// only in it: by the release, then by the build inside one release; two variants (regions) never; a text without its build never against
// a build of the same release. Every row carries the maker's page its meaning comes from and test rows that prove it.

// notationRow is one row of notations.json.
type notationRow struct {
	ID      string   `json:"id"`
	Vendors []string `json:"vendors"`
	RE      string   `json:"re"`
	Line    string   `json:"line"`
	Build   []string `json:"build"`
	Variant []string `json:"variant"`
	Claims  []string `json:"claims"`
	Missing string   `json:"missing"`
	Proof   struct {
		URL string `json:"url"`
		Why string `json:"why"`
	} `json:"proof"`
	Tests [][3]string `json:"tests"`
}

// notation is a row read: its grammar and the indexes of its groups.
type notation struct {
	id                     string
	vendors                []string
	re                     *regexp.Regexp
	line                   int
	build, variant, claims []int
	missingUnknown         bool
	scheme                 *Scheme
}

// notationPrefix names a notation's scheme ("notation:dlink-build"): a scheme of its own, apart from the product catalogue's (Names).
const notationPrefix = "notation:"

var notations, notationSchemes = func() ([]*notation, map[string]*Scheme) {
	ns, err := parseNotations(catalogdata.Notations)
	if err != nil {
		panic(fmt.Sprintf("versionscheme: notations.json: %v", err)) // embedded data, checked by TestNotations_EveryRowsOwnExamples
	}
	byName := make(map[string]*Scheme, len(ns))
	for _, n := range ns {
		byName[n.scheme.Name] = n.scheme
	}
	return ns, byName
}()

// parseNotations reads notations.json: a row without its maker, a grammar, proof or tests, a group the grammar lacks, or a test row its
// own grammar does not read or order as stated is an error.
func parseNotations(data []byte) ([]*notation, error) {
	var f struct {
		About     string        `json:"_about"` // the file's note to its maintainers
		Notations []notationRow `json:"notations"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields() // a misspelt key ("claim") would silently drop what the row says
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("data after the table")
	}
	var out []*notation
	seen := map[string]bool{}
	for _, r := range f.Notations {
		n, err := readNotation(r)
		if err != nil {
			return nil, fmt.Errorf("row %q: %w", r.ID, err)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("row %q twice", r.ID)
		}
		seen[r.ID] = true
		out = append(out, n)
	}
	return out, nil
}

func readNotation(r notationRow) (*notation, error) {
	switch {
	case r.ID == "" || len(r.Vendors) == 0 || r.RE == "" || r.Line == "":
		return nil, errors.New("id, vendors, re and line are required")
	case !strings.HasPrefix(r.Proof.URL, "https://") || strings.TrimSpace(r.Proof.Why) == "":
		return nil, errors.New("no proof: the maker's page (https) and why the notation means this")
	case len(r.Tests) < 2:
		return nil, errors.New("at least two test rows")
	case (len(r.Variant) > 0 || len(r.Build) > 0 && r.Missing == "unknown") && !slices.ContainsFunc(r.Tests, func(t [3]string) bool { return t[1] == "?" }):
		// a row that leaves some pairs unordered (two variants, a release without its build) proves it with one of them
		return nil, errors.New("a row that leaves pairs unordered needs a \"?\" test row")
	case r.Missing != "" && r.Missing != "unknown":
		return nil, fmt.Errorf("missing %q: \"\" or \"unknown\"", r.Missing)
	}
	re, err := regexp.Compile(r.RE)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(r.RE, "^") || !strings.HasSuffix(r.RE, "$") {
		return nil, errors.New("re must match the whole text (^...$)")
	}
	group := func(name string) (int, error) {
		if i := re.SubexpIndex(name); i > 0 {
			return i, nil
		}
		return 0, fmt.Errorf("re has no group %q", name)
	}
	groups := func(names []string) ([]int, error) {
		var out []int
		for _, g := range names {
			i, err := group(g)
			if err != nil {
				return nil, err
			}
			out = append(out, i)
		}
		return out, nil
	}
	n := &notation{id: r.ID, re: re, missingUnknown: r.Missing == "unknown"}
	for _, v := range r.Vendors {
		n.vendors = append(n.vendors, normVendor(v))
	}
	if n.line, err = group(r.Line); err != nil {
		return nil, err
	}
	if n.build, err = groups(r.Build); err != nil {
		return nil, err
	}
	if n.variant, err = groups(r.Variant); err != nil {
		return nil, err
	}
	if n.claims, err = groups(r.Claims); err != nil {
		return nil, err
	}
	n.scheme = &Scheme{Name: notationPrefix + r.ID, About: r.Proof.Why + " (" + r.Proof.URL + ")", parse: n.parse, bound: n.bound, compare: n.order}
	for _, t := range r.Tests {
		a, okA := n.parse(t[0])
		b, okB := n.parse(t[2])
		if !okA || !okB {
			return nil, fmt.Errorf("test %q: the grammar does not read it", t)
		}
		c, ok := n.order(a, b)
		got := "?"
		if ok {
			got = [3]string{"<", "=", ">"}[c+1]
		}
		if got != t[1] {
			return nil, fmt.Errorf("test %q: ordered %s", t, got)
		}
	}
	return n, nil
}

// parse reads text in the notation: the release's numbers (Line), the build's (Build; Partial when the notation has a build and the text
// states none), the variant (lower case).
func (n *notation) parse(text string) (Version, bool) {
	text = strings.TrimSpace(text)
	m := n.re.FindStringSubmatch(text)
	if m == nil {
		return Version{}, false
	}
	line, ok := nums(m[n.line])
	if !ok {
		return Version{}, false
	}
	v := Version{Line: line, Train: lineName(line), Label: text, Display: text}
	for _, i := range n.build {
		if m[i] == "" {
			break
		}
		b, ok := nums(m[i])
		if !ok || len(b) != 1 {
			return Version{}, false
		}
		v.Build = append(v.Build, b[0])
	}
	v.Partial = n.missingUnknown && len(n.build) > 0 && len(v.Build) == 0
	var variant []string
	for _, i := range n.variant {
		variant = append(variant, strings.ToLower(m[i]))
	}
	v.Variant = strings.Join(variant, " ")
	if v.Variant != "" {
		v.Train += " " + v.Variant
	}
	return v, true
}

// bareLine is a range bound written as a line's numbers only ("10.3", "9.1"): the start of the line the generic reading names next.
var bareLine = regexp.MustCompile(`^[0-9]{1,4}(?:\.[0-9]{1,4}){0,5}$`)

// bound reads a range bound the grammar does not read but written as bare line numbers ("10.3" for SonicWall's four-number releases):
// the start of that line, before every release and build of it, in every variant (Bound).
func (n *notation) bound(text string) (Version, bool) {
	if _, ok := n.parse(text); ok || !bareLine.MatchString(text) {
		return Version{}, false
	}
	line, ok := nums(text)
	if !ok {
		return Version{}, false
	}
	return Version{Line: line, LineStart: true, Train: lineName(line), Label: text, Display: text}, true
}

// order orders two versions of the notation: a bare line's start (bound) before every release of its line and after every earlier one,
// whatever the variant; else two variants never; by the release; inside one release by the build, a version without its build never
// against one with it.
func (n *notation) order(a, b Version) (int, bool) {
	if a.LineStart || b.LineStart {
		if c := cmpNums(a.Line, b.Line); c != 0 {
			return c, true
		}
		switch {
		case a.LineStart && b.LineStart:
			return 0, true
		case a.LineStart:
			return -1, true
		}
		return 1, true
	}
	if a.Variant != b.Variant {
		return 0, false
	}
	if c := cmpNums(a.Line, b.Line); c != 0 {
		return c, true
	}
	if a.Partial != b.Partial {
		return 0, false
	}
	return cmpNums(a.Build, b.Build), true
}

// claimed says text is written in the notation: the grammar reads it and it carries one of the parts only this notation has (a build, a
// region; any text the grammar reads when the row names none).
func (n *notation) claimed(text string) bool {
	m := n.re.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return false
	}
	if len(n.claims) == 0 {
		return true
	}
	for _, i := range n.claims {
		if m[i] != "" {
			return true
		}
	}
	return false
}

// NotationFor is the notation of vendor (a maker's name, company words dropped: "D-Link", "Check Point") that claims one of texts
// (written in it); ok is false when the vendor has no notation or no text is written in one of its notations: the generic comparison then
// orders the texts as before.
func NotationFor(vendor string, texts ...string) (*Scheme, bool) {
	v := normVendor(vendor)
	if v == "" {
		return nil, false
	}
	for _, n := range notations {
		if !slices.Contains(n.vendors, v) {
			continue
		}
		for _, t := range texts {
			if len(t) <= 100 && n.claimed(t) {
				return n.scheme, true
			}
		}
	}
	return nil, false
}

// NotationScheme is the notation scheme of this name ("notation:dlink-build"), as NotationFor gives it; ok is false for another name.
func NotationScheme(name string) (*Scheme, bool) {
	s, ok := notationSchemes[name]
	return s, ok
}

// Order compares a version with a bound of scheme s: a notation's own order (a missing build, a variant), else ComparePatch.
func (s *Scheme) Order(v, bound Version) (int, bool) {
	if s.compare != nil {
		return s.compare(v, bound)
	}
	return ComparePatch(v, bound)
}

// Bound reads text as a range bound of s: its bound-only forms (a notation's bare line start, "10.3"), else what Parse reads.
func (s *Scheme) Bound(text string) (Version, bool) {
	return s.parseBound(text)
}

// OrderTexts reads a and b in s and orders them (Order); ok is false when either does not read.
func (s *Scheme) OrderTexts(a, b string) (int, bool) {
	va, okA := s.Parse(a)
	vb, okB := s.Parse(b)
	if !okA || !okB {
		return 0, false
	}
	return s.Order(va, vb)
}

// normVendor is a maker's name as notations.json writes it: lower case letters and digits only ("D-Link" is "dlink").
func normVendor(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
