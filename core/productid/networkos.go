package productid

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	catalogdata "github.com/knt048/vedette/content/catalog"
	"github.com/knt048/vedette/content/oui"
)

// The operating systems network gear states about itself (content/catalog/network-os.json: Junos, FortiOS, Cisco IOS XE, IOS XR and
// IOS, RouterOS, Arista EOS): each is a product of the catalogue, so the OS a device states is a software line like any other, with
// the product's exploited-list keys and its NVD name.

// netOS is one row of network-os.json.
type netOS struct {
	Display   string   `json:"display"`
	Vendor    string   `json:"vendor"`
	Product   string   `json:"product"`
	CPE       string   `json:"cpe"`
	Statement string   `json:"statement"`
	CardOUIs  []string `json:"card_ouis"`
	// RuledOutBy is a pattern of another OS of the same maker that a device may announce and that this row's statement must not be
	// taken for (Junos OS Evolved: "JUNOS 22.2R3-S1.3-EVO"): while the device announces one, no announcement of it rules other systems
	// out (inventory StatedOSDisputed); it removes nothing.
	RuledOutBy string   `json:"ruled_out_by"`
	Scheme     string   `json:"scheme"`
	KevKeys    []string `json:"kev_keys"`
	re         *regexp.Regexp
	ruledOut   *regexp.Regexp
	key        string
}

var netOSRows = mustNetOS(catalogdata.NetworkOS)

func mustNetOS(data []byte) []netOS {
	rows, err := loadNetOS(cat, data)
	if err != nil {
		panic("productid: network-os.json: " + err.Error()) // embedded data; TestStatedOS_Loads names the fault
	}
	return rows
}

// loadNetOS reads the rows and makes each one's product known to c by its key: a product the catalogue lists takes the row's
// exploited-list keys and NVD name; any other becomes a product of its own.
func loadNetOS(c *catalogue, data []byte) ([]netOS, error) {
	var f struct {
		OS []netOS `json:"os"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	for i := range f.OS {
		r := &f.OS[i]
		re, err := regexp.Compile(r.Statement)
		if err != nil || re.NumSubexp() < 1 {
			return nil, fmt.Errorf("%q: the statement must compile with the version as group 1", r.Display)
		}
		if !cpeRE.MatchString(r.CPE) || r.Display == "" || r.Vendor == "" || r.Product == "" || len(r.KevKeys) == 0 {
			return nil, fmt.Errorf("%q: display, vendor, product, cpe and kev_keys are required", r.Display)
		}
		r.re, r.key = re, Key(r.Vendor, r.Product)
		if r.RuledOutBy != "" {
			if r.ruledOut, err = regexp.Compile(r.RuledOutBy); err != nil {
				return nil, fmt.Errorf("%q: ruled_out_by: %w", r.Display, err)
			}
		}
		f3 := strings.SplitN(r.CPE, ":", 3)
		e, ok := c.byKey[r.key]
		if !ok {
			e = &entry{p: Product{ID: "network-os-" + strings.Trim(slugRE.ReplaceAllString(strings.ToLower(r.Display), "-"), "-"), Display: r.Display,
				Vendor: r.Vendor, Product: r.Product, Key: r.key, KEV: []string{r.key}}}
			c.byKey[r.key] = e
		}
		for _, k := range r.KevKeys {
			if k = NormalizeKey(k); !slices.Contains(e.p.KEV, k) {
				e.p.KEV = append(e.p.KEV, k)
			}
			e.name(k)
		}
		e.name(r.key)
		if n := (CPEName{Part: f3[0], Vendor: f3[1], Product: f3[2]}); !slices.Contains(e.p.CPEs, n) {
			e.p.CPEs = append(e.p.CPEs, n)
		}
	}
	return f.OS, nil
}

// Statement is an OS a network device states about itself, as one row of network-os.json reads it.
type Statement struct {
	Product Product // the catalogue's product, with the row's display
	Version string  // the version the statement gives ("15.1R7.9", "7.25.2")
	// CardOUIs are the IEEE organisation names of the card the device's own announcement (LLDP, CDP, MNDP) must come with to count;
	// nil when only its answer to Vedette's SNMP read counts.
	CardOUIs []string
	row      int    // the row's index: two statements order only under one row
	scheme   string // how the row's versions order (Orderable, Compare)
}

// ReadStatement reads the operating system a network device states (its SNMP system description, or its LLDP, CDP or MNDP
// announcement, as the inventory records it: "JUNOS 15.1R7.9", "FortiOS 7.0.1", "RouterOS 7.25.2"). ok is false when no row reads it.
// The first row whose statement matches decides.
func ReadStatement(text string) (s Statement, ok bool) {
	if len(text) > maxName {
		return Statement{}, false
	}
	for i, r := range netOSRows {
		m := r.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		p := cat.byKey[r.key].p
		p.Display = r.Display
		return Statement{Product: p, Version: m[1], CardOUIs: r.CardOUIs, row: i, scheme: r.Scheme}, true
	}
	return Statement{}, false
}

// RuledOutBy says whether text, another announcement of the same device, names an OS this statement must not be taken for (the
// row's ruled_out_by: Junos OS Evolved for Junos OS).
func (s Statement) RuledOutBy(text string) bool {
	re := netOSRows[s.row].ruledOut
	return re != nil && re.MatchString(text)
}

// Group names the statements Compare orders against each other and that are one OS: the row, and for Junos its train ("r", "f",
// "x49"), since two trains of one release do not order. A device's announcements of two groups are two OSes, each a line of its own
// (inventory announcedOS).
func (s Statement) Group() string {
	g := strconv.Itoa(s.row)
	if k, ok := s.order(); ok && k.junos {
		g += "/" + k.train
	}
	return g
}

// StatementOf is the statement of product productKey ("juniper|junos os") at version as a stored software line keeps it, with a
// text the row's statement reads ("Junos OS 15.1R7.9", "Cisco IOS XE 17.3.1"): the line's product name or display and its version.
// false when no row is that product or no such text reads back as that version.
func StatementOf(productKey, version string) (Statement, string, bool) {
	for _, r := range netOSRows {
		if r.key != productKey {
			continue
		}
		for _, text := range []string{r.Display + " " + version, r.Product + " " + version} {
			if st, ok := ReadStatement(text); ok && st.Product.Key == productKey && st.Version == version {
				return st, text, true
			}
		}
		return Statement{}, "", false
	}
	return Statement{}, "", false
}

// GroupOf is the Group of the statement of product productKey ("juniper|junos os") at version, as a stored software line keeps it;
// false when no row is that product.
func GroupOf(productKey, version string) (string, bool) {
	for i, r := range netOSRows {
		if r.key == productKey {
			return Statement{Version: version, row: i, scheme: r.Scheme}.Group(), true
		}
	}
	return "", false
}

// OnCard says whether the device's own announcement of this OS counts on the device whose address a sighting confirmed with card
// mac (inventory ip_mac): the row names the card's maker (CardVouches). A row without card_ouis never lets an announcement count.
func (s Statement) OnCard(mac string) bool { return CardVouches(s.CardOUIs, mac) }

// CardVouches says whether mac ("3c:8a:b0:9c:85:ff") carries an OUI the IEEE table (content/oui) assigns to one of ouis, compared
// without case. No MAC, a MAC that does not parse, a private MAC (no vendor) or an empty list: false. This is the one card check of
// a device's own OS announcement: findings and inventory both read it.
func CardVouches(ouis []string, mac string) bool {
	if len(ouis) == 0 || mac == "" {
		return false
	}
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return false
	}
	v, ok := oui.Lookup([6]byte(hw))
	return ok && slices.ContainsFunc(ouis, func(o string) bool { return strings.EqualFold(o, v) })
}

// The version schemes of network-os.json (findings networkos.go orders them against NVD the same way).
const (
	schemeJunos  = "junos"
	schemeDotted = "dotted"
)

// dottedVer is a version the dotted scheme orders: two to four numbers and an optional letter ("17.3.1a", "4.28.6.1M"), after an
// optional "v"; lower case.
var dottedVer = regexp.MustCompile(`^v?(\d{1,4}(?:\.\d{1,4}){1,3})([a-z])?$`)

// junosVer is a Junos version: release, then R or F with its number and service release, or an X train with its D release; then an
// optional build. Lower case.
var junosVer = regexp.MustCompile(`^(\d{1,2})\.(\d{1,2})(?:([rf])(\d{1,3})(?:-s(\d{1,3}))?|x(\d{1,3})-d(\d{1,4}))(?:\.\d{1,4})?$`)

// Orderable says whether the row's scheme orders the statement's version against NVD's (junos, dotted); a version of scheme none
// ("15.2(4)M3") or one the scheme does not read ("7.14rc1") is not.
func (s Statement) Orderable() bool {
	_, ok := s.order()
	return ok
}

// order is the version as numbers to compare and the train they compare within ("" for dotted; "r", "f" or "x<n>" for Junos, whose
// trains of one release do not order against each other).
func (s Statement) order() (orderKey, bool) {
	v := strings.ToLower(strings.TrimSpace(s.Version))
	num := func(x string) uint64 {
		n, _ := strconv.ParseUint(x, 10, 64) // at most 4 digits, by the patterns
		return n
	}
	switch s.scheme {
	case schemeDotted:
		m := dottedVer.FindStringSubmatch(v)
		if m == nil {
			return orderKey{}, false
		}
		var k orderKey
		for _, p := range strings.Split(m[1], ".") {
			k.nums = append(k.nums, num(p))
		}
		if m[2] != "" {
			k.letter = m[2][0] - 'a' + 1
		}
		return k, true
	case schemeJunos:
		m := junosVer.FindStringSubmatch(v)
		if m == nil {
			return orderKey{}, false
		}
		k := orderKey{release: [2]uint64{num(m[1]), num(m[2])}, junos: true}
		if m[3] != "" {
			k.train, k.nums = m[3], []uint64{num(m[4]), num(m[5])}
		} else {
			k.train, k.nums = "x"+m[6], []uint64{num(m[7])}
		}
		return k, true
	}
	return orderKey{}, false
}

// orderKey is a version as Statement.Compare orders it.
type orderKey struct {
	junos   bool
	release [2]uint64 // Junos: "15.1"
	train   string    // Junos: "r", "f", "x49"
	nums    []uint64  // dotted: its numbers; Junos: the R/F number and service release, or the D release
	letter  byte      // dotted: 0 none, 1 "a" … 26 "z"
}

// Compare orders the statement's version against o's (-1, 0, 1) when both are of one row and its scheme orders both. ok is false
// otherwise: two rows, a version the scheme does not read, or two Junos versions of one release on different trains ("15.1R7" and
// "15.1X49-D200"), which no order compares.
func (s Statement) Compare(o Statement) (c int, ok bool) {
	if s.row != o.row {
		return 0, false
	}
	a, okA := s.order()
	b, okB := o.order()
	if !okA || !okB {
		return 0, false
	}
	if a.junos {
		if c := cmp.Or(cmp.Compare(a.release[0], b.release[0]), cmp.Compare(a.release[1], b.release[1])); c != 0 {
			return c, true
		}
		if a.train != b.train {
			return 0, false
		}
		return slices.Compare(a.nums, b.nums), true
	}
	for i := range max(len(a.nums), len(b.nums)) { // "7.0" is "7.0.0"
		var x, y uint64
		if i < len(a.nums) {
			x = a.nums[i]
		}
		if i < len(b.nums) {
			y = b.nums[i]
		}
		if c := cmp.Compare(x, y); c != 0 {
			return c, true
		}
	}
	return cmp.Compare(a.letter, b.letter), true
}
