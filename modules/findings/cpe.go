// Package findings holds the pure logic of the findings module: CPE and version
// handling, matching KEV entries against an asset's software, and the finding
// lifecycle. It does no I/O and touches no database; the module service wraps it.
//
// Everything here treats its input as untrusted (software strings from agents,
// CPEs and version ranges from feeds): parsers are fail-closed and size-limited.
package findings

import (
	"errors"
	"fmt"
	"strings"

	"github.com/knt048/vedette/core/productid"
)

// ErrInvalidCPE is returned (wrapped) for a CPE 2.3 formatted string that is
// malformed, too long or uses characters the format does not allow.
var ErrInvalidCPE = errors.New("invalid CPE 2.3 formatted string")

const (
	cpePrefix = "cpe:2.3:"
	maxCPELen = 1024
)

// Kind says how an attribute of a CPE is bound (NISTIR 7695 section 5.3.3).
type Kind uint8

const (
	// Any is the logical value ANY, written "*".
	Any Kind = iota
	// NA is the logical value NA ("not applicable"), written "-".
	NA
	// Value is a literal string, possibly with leading/trailing wildcards.
	Value
)

// Attr is one CPE attribute. For Kind Value, Value is canonical: lower case,
// every character outside [a-z0-9_.-] backslash-quoted, wildcards ('*', '?')
// unquoted. Use Literal to get the plain text back.
type Attr struct {
	Kind  Kind
	Value string
}

// CPE is a parsed CPE 2.3 name.
type CPE struct {
	Part, Vendor, Product, Version, Update, Edition Attr
	Language, SWEdition, TargetSW, TargetHW, Other  Attr
	// names: the normalised vendor and product, read once for a list's CPEs (ParseCPEs); nil: read when asked (normNames)
	names *normedNames
}

// normedNames are a CPE's vendor and product literals as names compare them, with the attributes they were read from: a CPE whose vendor
// or product changed since reads them again.
type normedNames struct {
	of   [3]Attr // vendor, product and target_sw
	list productid.ListedName
}

// withNames is c with its normalised names kept (normNames and listName read them for every software line the matcher compares c with).
func (c CPE) withNames() CPE {
	v, okV := c.Vendor.Literal()
	p, okP := c.Product.Literal()
	if okV && okP {
		l := productid.ListedNameOf(productid.Norm(v), productid.Norm(p))
		l.Addon = c.addon()
		c.names = &normedNames{of: c.namedBy(), list: l}
	}
	return c
}

// namedBy are the attributes a CPE's list name is read from.
func (c CPE) namedBy() [3]Attr { return [3]Attr{c.Vendor, c.Product, c.TargetSW} }

// addon says c names no program: its target_sw is another program it extends ("wordpress", "chrome", "jenkins"), or a language, while its
// vendor is only the package's own name ("http_server_project" "http_server" for "node.js": NVD's name for a package of a collection that
// no company makes). A program written in a language ("electronjs" "electron" for "node.js") is a program.
func (c CPE) addon() bool {
	t, ok := c.TargetSW.Literal()
	if t = strings.ToLower(t); !ok || t == "" || osFamilies[t] != "" || platformTargets[t] || familyOf(strings.ReplaceAll(t, "_", " ")) != "" {
		return false
	}
	if !runtimes[t] {
		return true
	}
	v, p, ok := c.normNames()
	return ok && v == p+"project"
}

// platformTargets are the target_sw values that name neither a system of osFamilies nor another program: other systems, processors, the
// hypervisor, container or cloud a program runs on, and editions NVD writes there.
var platformTargets = map[string]bool{"unix": true, "solaris": true, "aix": true, "hp-ux": true, "freebsd": true, "openbsd": true, "netbsd": true,
	"bsd": true, "z/os": true, "ibm_i": true, "os/2": true, "netware": true, "x86": true, "x64": true, "x86_64": true, "arm64": true, "win32": true,
	"win64": true, "cygwin": true, "vmware": true, "vsphere": true, "vmware_vsphere": true, "vcenter": true, "vmware_vcenter": true, "hyper-v": true,
	"kvm": true, "xenserver": true, "docker": true, "kubernetes": true, "openshift": true, "openstack": true, "azure": true, "aws": true, "cloud": true,
	"saas": true, "nas": true, "mac": true, "macintosh": true, "chrome_os": true, "tvos": true, "watchos": true, "visionos": true, "android_tv": true,
	"fire_os": true, "tizen": true, "webos": true, "blackberry": true, "symbian": true, "windows_phone": true, "windows_mobile": true, "desktop": true,
	"enterprise": true, "education": true, "community": true, "professional": true, "pro": true, "qt": true}

// normNames is productid.Norm of c's vendor and product literals; false when either is not a literal (ANY, NA, a wildcard).
func (c CPE) normNames() (vendor, product string, ok bool) {
	if n := c.names; n != nil && n.of == c.namedBy() {
		return n.list.Vendor, n.list.Product, true
	}
	v, okV := c.Vendor.Literal()
	p, okP := c.Product.Literal()
	if !okV || !okP {
		return "", "", false
	}
	return productid.Norm(v), productid.Norm(p), true
}

// listName is c's normalised names with their loose forms; nil where normNames gives none.
func (c CPE) listName() *productid.ListedName {
	if n := c.names; n != nil && n.of == c.namedBy() {
		return &n.list
	}
	v, p, ok := c.normNames()
	if !ok {
		return nil
	}
	l := productid.ListedNameOf(v, p)
	l.Addon = c.addon()
	return &l
}

func (c *CPE) fields() [11]*Attr {
	return [11]*Attr{&c.Part, &c.Vendor, &c.Product, &c.Version, &c.Update, &c.Edition,
		&c.Language, &c.SWEdition, &c.TargetSW, &c.TargetHW, &c.Other}
}

func isAlnum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// ParseCPE parses a CPE 2.3 formatted string such as
// "cpe:2.3:a:apache:http_server:2.4.57:*:*:*:*:*:*:*".
// Only printable ASCII is accepted. Wildcards inside a value are allowed only as
// leading or trailing runs, as NVD uses them.
func ParseCPE(s string) (CPE, error) {
	var c CPE
	if len(s) > maxCPELen {
		return c, fmt.Errorf("findings: parsing CPE: %w: longer than %d bytes", ErrInvalidCPE, maxCPELen)
	}
	parts, err := splitCPE(s)
	if err != nil {
		return c, fmt.Errorf("findings: parsing CPE: %w: %w", ErrInvalidCPE, err)
	}
	if len(parts) != 13 || parts[0] != "cpe" || parts[1] != "2.3" {
		return c, fmt.Errorf("findings: parsing CPE: %w: want cpe:2.3 and 11 attributes", ErrInvalidCPE)
	}
	for i, f := range c.fields() {
		a, err := parseAttr(parts[i+2])
		if err != nil {
			return CPE{}, fmt.Errorf("findings: parsing CPE: %w: attribute %d: %w", ErrInvalidCPE, i+1, err)
		}
		*f = a
	}
	if c.Part.Kind == Value && c.Part.Value != "a" && c.Part.Value != "o" && c.Part.Value != "h" {
		return CPE{}, fmt.Errorf("findings: parsing CPE: %w: part must be a, o or h", ErrInvalidCPE)
	}
	return c, nil
}

// splitCPE splits on unescaped ':' and rejects anything but printable ASCII.
func splitCPE(s string) ([]string, error) {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		b := s[i]
		switch {
		case b < 0x21 || b > 0x7e:
			return nil, errors.New("character outside printable ASCII")
		case b == '\\':
			if i+1 >= len(s) {
				return nil, errors.New("trailing backslash")
			}
			i++
			if s[i] < 0x21 || s[i] > 0x7e {
				return nil, errors.New("character outside printable ASCII")
			}
		case b == ':':
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:]), nil
}

type item struct {
	b    byte
	wild bool
}

func parseAttr(raw string) (Attr, error) {
	switch raw {
	case "":
		return Attr{}, errors.New("empty attribute")
	case "*":
		return Attr{Kind: Any}, nil
	case "-":
		return Attr{Kind: NA}, nil
	}
	items := make([]item, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		switch {
		case b == '\\':
			i++ // splitCPE guarantees a printable byte follows
			n := raw[i]
			if isAlnum(n) || n == '_' {
				return Attr{}, errors.New("backslash before an unreserved character")
			}
			items = append(items, item{b: n})
		case b == '*' || b == '?':
			items = append(items, item{b: b, wild: true})
		case isAlnum(b) || b == '_' || b == '.' || b == '-':
			items = append(items, item{b: b})
		default:
			return Attr{}, fmt.Errorf("unquoted special character %q", b)
		}
	}
	if !wildcardsAtEnds(items) {
		return Attr{}, errors.New("wildcard inside a value")
	}
	var sb strings.Builder
	for _, it := range items {
		if it.wild {
			sb.WriteByte(it.b)
			continue
		}
		b := it.b
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if isAlnum(b) || b == '_' || b == '.' || b == '-' {
			sb.WriteByte(b)
		} else {
			sb.WriteByte('\\')
			sb.WriteByte(b)
		}
	}
	v := sb.String()
	if v == "-" { // a literal hyphen alone must stay distinct from NA
		v = `\-`
	}
	return Attr{Kind: Value, Value: v}, nil
}

// wildcardsAtEnds reports whether all wildcards sit in a leading or trailing run.
func wildcardsAtEnds(items []item) bool {
	i := 0
	for i < len(items) && items[i].wild {
		i++
	}
	j := len(items)
	for j > i && items[j-1].wild {
		j--
	}
	for _, it := range items[i:j] {
		if it.wild {
			return false
		}
	}
	return true
}

// String returns the canonical formatted string. ParseCPE(c.String()) == c.
func (c CPE) String() string {
	var sb strings.Builder
	sb.WriteString(cpePrefix)
	for i, f := range c.fields() {
		if i > 0 {
			sb.WriteByte(':')
		}
		switch f.Kind {
		case Any:
			sb.WriteByte('*')
		case NA:
			sb.WriteByte('-')
		default:
			sb.WriteString(f.Value)
		}
	}
	return sb.String()
}

// Literal returns the unquoted text of a Value attribute. ok is false for ANY,
// NA and values that contain wildcards.
func (a Attr) Literal() (string, bool) {
	if a.Kind != Value {
		return "", false
	}
	var sb strings.Builder
	for i := 0; i < len(a.Value); i++ {
		switch b := a.Value[i]; b {
		case '\\':
			if i++; i >= len(a.Value) {
				return "", false // malformed hand-built value: dangling backslash
			}
			sb.WriteByte(a.Value[i])
		case '*', '?':
			return "", false
		default:
			sb.WriteByte(b)
		}
	}
	return sb.String(), true
}

// attrMatch reports whether the configuration attribute c covers the target
// attribute t (NISTIR 7696 "superset or equal"): ANY covers everything, NA covers
// only NA, a value covers equal values (case-insensitive, with wildcards in c).
// A target that is broader than the configuration (ANY, NA, or a pattern that is
// not identical) never matches.
func attrMatch(c, t Attr) bool {
	switch c.Kind {
	case Any:
		return true
	case NA:
		return t.Kind == NA
	}
	if t.Kind != Value {
		return false
	}
	if c.Value == t.Value {
		return true
	}
	if hasWildcard(t.Value) {
		return false
	}
	return wildMatch(c.Value, t.Value)
}

// naCovers reports whether a configuration attribute c of NA ("not applicable", written "-") covers the software's attribute t
// after the version: NA or unstated (ANY), never a value (#901). This is a product rule, not NISTIR 7696's name matching: there
// NA against ANY is SUBSET, not a match, and attrMatch keeps that. It is used only where "-" cannot mean "the plain edition
// beside a named one": the Windows release rows (winUnpinned: "windows_server_2025:*:*:*:*:-:*:x64:*" is every install of the
// release) and the update attribute (evalUpdate: "9.8:-" is the release without an update, read from the version
// string). Elsewhere NVD's "-" often means "not ESR" or "not LTS", which inventory cannot tell (reviews H1 of #906 r1 and r2),
// so pinnedAttrs keeps NA pinned. Do not widen it to application rows.
func naCovers(c, t Attr) bool { return c.Kind == NA && t.Kind != Value }

// Matches reports whether configuration cpe c covers every attribute of the
// target cpe t. The target is normally a CPE of installed software.
func (c CPE) Matches(t CPE) bool {
	cf, tf := c.fields(), t.fields()
	for i := range cf {
		if !attrMatch(*cf[i], *tf[i]) {
			return false
		}
	}
	return true
}

// SameProduct reports whether c covers t on part, vendor and product only,
// ignoring version and the remaining attributes.
func (c CPE) SameProduct(t CPE) bool {
	return attrMatch(c.Part, t.Part) && attrMatch(c.Vendor, t.Vendor) && attrMatch(c.Product, t.Product)
}

// wildMatch matches a canonical pattern (wildcards unquoted) against a canonical
// literal. '*' matches any run, '?' any single character.
func wildMatch(pattern, text string) bool {
	type tok struct {
		b    byte
		kind byte // 0 literal, '*', '?'
	}
	var p []tok
	for i := 0; i < len(pattern); i++ {
		switch b := pattern[i]; b {
		case '\\':
			if i+1 < len(pattern) { // a dangling backslash (hand-built value) stays literal
				i++
			}
			p = append(p, tok{b: pattern[i]})
		case '*', '?':
			p = append(p, tok{kind: b})
		default:
			p = append(p, tok{b: b})
		}
	}
	var t []byte
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) {
			i++
		}
		t = append(t, text[i])
	}
	// dp[j]: p[:i] matches t[:j]
	dp := make([]bool, len(t)+1)
	dp[0] = true
	for _, pt := range p {
		next := make([]bool, len(t)+1)
		if pt.kind == '*' {
			next[0] = dp[0]
		}
		for j := 1; j <= len(t); j++ {
			switch pt.kind {
			case '*':
				next[j] = next[j-1] || dp[j]
			case '?':
				next[j] = dp[j-1]
			default:
				next[j] = dp[j-1] && t[j-1] == pt.b
			}
		}
		dp = next
	}
	return dp[len(t)]
}

// hasWildcard reports whether a canonical value contains an unquoted wildcard.
func hasWildcard(v string) bool {
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			i++
		case '*', '?':
			return true
		}
	}
	return false
}
