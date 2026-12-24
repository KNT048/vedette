package productid

import (
	"net"
	"slices"
	"strings"

	"github.com/knt048/vedette/content/oui"
)

// A maker is spelled differently by every list: the IEEE card name ("Hangzhou Hikvision Digital Technology Co.,Ltd."), the device's own
// text ("Hikvision"), NVD's vendor ("hikvision") and a CVE record's ("Hikvision"). Two spellings are one maker (SameMaker) only when
// they are related as strings after their company words are dropped, or when a short reviewed list says so. A name that two makers
// share is never read as an alias because rows of two products happen to carry it: that merges makers (an assigner such as wpscan or
// vuldb is not a maker), and a short model name under two makers is then a false finding.

// makerClasses are the spellings of one maker that are not related as strings, each normalised (Norm of the name). The first of a
// class is the name MakerBrand gives.
var makerClasses = [][]string{
	{"hp", "hpe", "hewlettpackard", "hewlettpackardenterprise"},
	{"ubiquiti", "ui", "ubnt", "ubiquitinetworks"},
	{"tplink", "tplinktechnologies"},
	{"dlink", "dlinksystems"},
	{"zyxel", "zyxelcommunications"},
	{"netgear"},
	{"mikrotik", "routerboard", "routerboardcom"},
	{"zoom", "zoomvideo", "zoomvideocommunications"},
	{"amd", "advancedmicrodevices"},
}

// notBrand are the words of a maker's legal name that say where it is or what kind of company it is, not which one: "Hangzhou Hikvision
// Digital Technology Co.,Ltd." is Hikvision. A word of this list is never the brand, and so never a spelling of a maker by itself.
var notBrand = map[string]bool{
	"hangzhou": true, "shenzhen": true, "guangzhou": true, "guangdong": true, "beijing": true, "shanghai": true, "zhejiang": true,
	"jiangsu": true, "dongguan": true, "xiamen": true, "tianjin": true, "nanjing": true, "wuhan": true, "chengdu": true,
	"taiwan": true, "china": true, "hong": true, "kong": true, "digital": true, "mobile": true, "telecommunications": true,
	"electronics": true, "electronic": true, "communications": true, "communication": true, "international": true, "group": true,
	"holdings": true, "industries": true, "intelligent": true, "information": true, "semiconductor": true, "the": true,
	"of": true, "and": true,
}

func makerWords(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') })
}

func classOf(norm string) int {
	for i, c := range makerClasses {
		if slices.Contains(c, norm) {
			return i
		}
	}
	return -1
}

// MakerBrand is the name of a maker as a vendor of a product list writes it, from the name a device or a card gives: the words of its
// legal name that name it, without company words, places and the kind of company ("Hangzhou Hikvision Digital Technology Co.,Ltd."
// is "hikvision", "Grandstream Networks, Inc." is "grandstream", "Hewlett Packard" is "hp"). "" for no name.
func MakerBrand(maker string) string {
	return makerBrands.get(maker, func() string { return makerBrand(maker) })
}

func makerBrand(maker string) string {
	n := NormVendor(maker)
	if n == "" {
		return ""
	}
	if i := classOf(n); i >= 0 {
		return makerClasses[i][0]
	}
	var keep []string
	ws := makerWords(maker)
	for len(ws) > 1 && companyWords[ws[len(ws)-1]] {
		ws = ws[:len(ws)-1]
	}
	for _, w := range ws {
		if !notBrand[w] {
			keep = append(keep, w)
		}
	}
	b := n
	if j := strings.Join(keep, ""); j != "" {
		b = j
	}
	b = withoutCompanySuffix(b) // a list that writes the name as one word: "prosofttechnology"
	if i := classOf(b); i >= 0 {
		return makerClasses[i][0]
	}
	return b
}

// withoutCompanySuffix is a normalised name without a company word it ends with ("grandstreamnetworks" is "grandstream"), when four
// characters or more are left.
func withoutCompanySuffix(n string) string {
	for w := range companyWords {
		if len(w) >= 3 && len(n)-len(w) >= 4 && strings.HasSuffix(n, w) {
			return strings.TrimSuffix(n, w)
		}
	}
	return n
}

// SameMaker says whether a device's maker (the name its card or its own text gives) and a vendor of a product list are one maker:
// their brands are equal (MakerBrand) or their comparison keys are (MakerKey), or they share a reviewed class, or the list's vendor is a whole word run of five characters
// or more of the maker's name that is not a place or a kind of company ("hikvision" in "Hangzhou Hikvision Digital Technology").
func SameMaker(maker, listVendor string) bool {
	a, b := MakerBrand(maker), MakerBrand(listVendor)
	if a == "" || b == "" {
		return false
	}
	if a == b || SameMakerName(maker, listVendor) {
		return true
	}
	nb := Norm(listVendor)
	if len(nb) < 5 {
		return false
	}
	ws := makerWords(maker)
	for i := range ws {
		run := ""
		for j := i; j < len(ws); j++ {
			if notBrand[ws[j]] && j == i {
				break
			}
			run += ws[j]
			if run == nb {
				return true
			}
			if len(run) >= len(nb) {
				break
			}
		}
	}
	return false
}

// MakerOfCard is the IEEE organisation that made the card of mac ("3c:8a:b0:9c:85:ff"); "" for no MAC, one that does not parse, or a
// private (randomised) one that has no maker.
func MakerOfCard(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return ""
	}
	v, ok := oui.Lookup([6]byte(hw))
	if !ok {
		return ""
	}
	return v
}

// CardIsMaker says whether the card of mac was made by maker (SameMaker of the card's IEEE organisation): the one check that makes a
// device's own announcement of its firmware count as the maker's (a frame names any MAC, so a card of another maker does not vouch).
func CardIsMaker(mac, maker string) bool {
	c := MakerOfCard(mac)
	return c != "" && SameMaker(c, maker)
}

// MakerSpellings are the spellings of a maker's vendor name a list may use for it, normalised, brand first: a reviewed class's members
// ("hp", "hpe", "hewlettpackard" for Hewlett Packard) or the brand alone.
func MakerSpellings(maker string) []string {
	b := MakerBrand(maker)
	if b == "" {
		return nil
	}
	if i := classOf(b); i >= 0 {
		return slices.Clone(makerClasses[i])
	}
	return []string{b}
}

// moduleCardMakers are the IEEE organisations whose cards sit inside other makers' devices (Wi-Fi and network modules, contract
// manufacturers' network chips) or are virtual (a hypervisor's card): the card of one of them says nothing about who made the
// device. Each entry is a spelling SameMaker finds in the organisation's name ("murata" alone would also be Murata Machinery, which
// makes whole printers). Reviewed, short on purpose: an organisation not listed is a whole-device maker.
var moduleCardMakers = []string{
	"chongqing fugui", "hon hai", "cloud network technology", "espressif", "azurewave", "murata manufacturing", "realtek", "intel",
	"liteon", "lite on", "universal global scientific", "quectel", "vmware", "microsoft", "xensource", "pcs systemtechnik", "parallels",
}

// WholeDeviceCard says whether the card of mac names the maker of the whole device: its IEEE organisation is known and is no module,
// contract or virtual card maker (moduleCardMakers). false for no MAC, one that does not parse, a private one and an unknown block.
func WholeDeviceCard(mac string) bool {
	c := MakerOfCard(mac)
	return c != "" && !slices.ContainsFunc(moduleCardMakers, func(m string) bool { return SameMaker(c, m) })
}

// MakerProductKey is the "brand|product" key of a product as its maker names it (a maker's advisory, not a catalogue entry): the
// maker's brand (MakerBrand), and the product's words without the maker's name in front (its longest run of first words that spells
// the maker: "Hewlett Packard Enterprise"), a part in round brackets ("(iLO 4)": another name of the same product) or the space around
// them, lower case, cut at a word so the key is at most maxLen bytes. "" when either is empty or the maker's name alone is the product.
func MakerProductKey(maker, product string, maxLen int) string {
	brand := MakerBrand(maker)
	words := strings.Fields(strings.ReplaceAll(withoutBrackets(product), "|", " "))
	spellings := append(MakerSpellings(maker), Norm(maker), NormVendor(maker))
	for k := len(words) - 1; k >= 1; k-- {
		if n := Norm(strings.Join(words[:k], " ")); n != "" && slices.Contains(spellings, n) {
			words = words[k:]
			break
		}
	}
	name := strings.ToLower(strings.Join(words, " "))
	if slices.Contains(spellings, Norm(name)) {
		return ""
	}
	for len(brand)+1+len(name) > maxLen { // a long name is cut at a word: a name key of its first words still names the product
		i := strings.LastIndexByte(name, ' ')
		if i <= 0 {
			return ""
		}
		name = name[:i]
	}
	if brand == "" || name == "" {
		return ""
	}
	return brand + "|" + name
}

// withoutBrackets is s without its parts in round brackets.
func withoutBrackets(s string) string {
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '(':
			depth++
		case r == ')' && depth > 0:
			depth--
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return b.String()
}
