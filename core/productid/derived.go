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
// "firmware", the version the text gives after that word. ok is false when the device has no maker, no model of four characters or
// more or one longer than a model is (maxModelLen), when the text states no version the generic reader understands
// (versionscheme.Shape), when it names neither the maker nor the model as words of its own, or when it names another model: a text
// about something else on the device (its BMC, another model of the maker) is no firmware of it.
func DeriveStatement(maker, model, text string) (Statement, bool) {
	brand, tok := MakerBrand(maker), ModelToken(model)
	if brand == "" || tok == "" || len(model) > maxModelLen || len(text) > maxName {
		return Statement{}, false
	}
	ver, ok := ReadFirmware(text)
	if !ok {
		return Statement{}, false
	}
	if _, ok := versionscheme.Shape(ver); !ok {
		return Statement{}, false
	}
	if named, ok := namesOnlyModel(text, brand, tok); !ok || !named {
		return Statement{}, false
	}
	model = strings.TrimSpace(model)
	p := Product{Display: makerDisplay(maker) + " " + model + " firmware", Vendor: brand, Product: model + " firmware"}
	p.Key = Key(p.Vendor, p.Product)
	p.KEV = nil
	return Statement{Product: p, Version: ver, derived: true, maker: maker}, true
}

// maxModelLen is the longest model a device's firmware is read for: a model is a short name ("DS-2CD2423G0-IW"), and a longer one is
// no model any list writes.
const maxModelLen = 64

const (
	maxHeadWords = 16 // the words before "firmware" a text may have
	maxRunWords  = 4  // the words a maker or a model may be written in
)

// namesOnlyModel reads the words of text before its "firmware <version>": named says they name the maker (a run of words whose brand
// is brand: "HPE" for hp, "TP-Link" for tplink) or the model (a run of words that is tok); ok is false when a word that holds a digit
// is not inside a run that is the model ("GXP1615" on a GXP1610, the "4" of "iLO 4" on a ProLiant server): the text is about another
// product.
func namesOnlyModel(text, brand, tok string) (named, ok bool) {
	loc := firmwareRE.FindStringIndex(text)
	if loc == nil {
		return false, false
	}
	ws := makerWords(text[:loc[0]])
	if len(ws) > maxHeadWords {
		return false, false
	}
	inModel := make([]bool, len(ws))
	for i := range ws {
		run := ""
		for j := i; j < len(ws) && j < i+maxRunWords; j++ {
			run += ws[j]
			if run == tok {
				for k := i; k <= j; k++ {
					inModel[k] = true
				}
				named = true
			}
			if MakerBrand(run) == brand {
				named = true
			}
		}
	}
	for i, w := range ws {
		if !inModel[i] && strings.ContainsAny(w, "0123456789") {
			return named, false
		}
	}
	return named, true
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
