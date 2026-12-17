package productid

import (
	"strings"

	"github.com/knt048/vedette/core/versionscheme"
)

// The firmware of a device no row of network-os.json reads. A row exists for the families that need a scheme and exploited-list keys
// (Junos, FortiOS, RouterOS); every other device that announces "<maker> <model> firmware <version>" has a product of its own: its
// maker and model, which the device's own record gives, and the version that text states. The statement counts as every other one
// (ReadStatement): on its maker's card only, the lowest version a day's announcements give, a person's correction replacing it.

// ReadStatementFor reads the statement of a device that states text, whose maker and model its record gives: the row of network-os.json
// that reads text when there is one, else the device's own firmware (DeriveStatement).
func ReadStatementFor(maker, model, text string) (Statement, bool) {
	if s, ok := ReadStatement(text); ok {
		return s, true
	}
	return DeriveStatement(maker, model, text)
}

// DeriveStatement reads the firmware a device states in text as a product of its own: the maker's brand (MakerBrand) and the model with
// "firmware", the version the text gives after that word. ok is false when the device has no maker or no model of four characters or
// more, when the text states no version the generic reader understands (versionscheme.Shape), or when it names neither the maker nor
// the model: a text about something else on the device is no firmware of it.
func DeriveStatement(maker, model, text string) (Statement, bool) {
	brand, tok := MakerBrand(maker), ModelToken(model)
	if brand == "" || tok == "" || len(text) > maxName {
		return Statement{}, false
	}
	ver, ok := ReadFirmware(text)
	if !ok {
		return Statement{}, false
	}
	if _, ok := versionscheme.Shape(ver); !ok {
		return Statement{}, false
	}
	norm := Norm(text)
	if !strings.Contains(norm, tok) && !strings.Contains(norm, brand) && !namesMaker(norm, brand) {
		return Statement{}, false
	}
	model = strings.TrimSpace(model)
	p := Product{Display: makerDisplay(maker) + " " + model + " firmware", Vendor: brand, Product: model + " firmware"}
	p.Key = Key(p.Vendor, p.Product)
	p.KEV = nil
	return Statement{Product: p, Version: ver, derived: true, maker: maker}, true
}

// namesMaker says the text names the maker by another spelling of its reviewed class ("HPE" for the brand "hp").
func namesMaker(norm, brand string) bool {
	i := classOf(brand)
	if i < 0 {
		return false
	}
	for _, n := range makerClasses[i] {
		if len(n) >= 3 && strings.Contains(norm, n) {
			return true
		}
	}
	return false
}

// makerDisplay is a maker's name as a person reads it, without company words, places and kinds of company: "Hikvision" for "Hangzhou
// Hikvision Digital Technology Co.,Ltd.".
func makerDisplay(maker string) string {
	ws := makerWords(maker)
	for len(ws) > 1 && companyWords[ws[len(ws)-1]] {
		ws = ws[:len(ws)-1]
	}
	var out []string
	for _, w := range ws {
		if !notBrand[w] {
			out = append(out, strings.ToUpper(w[:1])+w[1:])
		}
	}
	if len(out) == 0 {
		return strings.TrimSpace(maker)
	}
	return strings.Join(out, " ")
}
