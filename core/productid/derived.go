package productid

import (
	"strings"

	"github.com/knt048/vedette/core/versionscheme"
)

// The firmware of a device no row of network-os.json reads. A row exists for the families that need a scheme and exploited-list keys
// (Junos, FortiOS, RouterOS); every other device that announces "<maker> [<model>] firmware <version>" has a product of its own: its
// maker's firmware ("grandstream firmware"), the version that text states. The statement counts as every other one (ReadStatement):
// on its maker's card only, the lowest version a day's announcements give, a person's correction replacing it.
//
// The model is not part of the product. The model a device's record gives is the winner of its sources (two passive sources of one
// confidence take turns, and a frame may name the device's address with a model of its own), while the firmware the device states is
// the same: a line keyed by the model would leave, and its findings close, when the model changes. The matcher reads which model the
// firmware is of at match time (DeriveStatement), where a model that changes only changes what is compared.

// FirmwareProduct is the product of the firmware a device of maker brand states about itself ("grandstream firmware").
func FirmwareProduct(brand string) string { return brand + " firmware" }

// IsOwnFirmware says vendor and product name the firmware a device states about itself (ReadOwnFirmware): the vendor is a maker's brand
// and the product is that brand's FirmwareProduct.
func IsOwnFirmware(vendor, product string) bool {
	b := MakerBrand(vendor)
	return b != "" && strings.EqualFold(strings.TrimSpace(product), FirmwareProduct(b))
}

// ReadStatementFor reads the statement of a device that states text, whose maker and model its record gives: the row of network-os.json
// that reads text when there is one, else the system of the maker the text names (ReadSystem), else the device's own firmware
// (ReadOwnFirmware) when its record has a model at all. A device with
// no model has no firmware line: no row could be compared with it, and it keeps the question of what it runs.
func ReadStatementFor(maker, model, text string) (Statement, bool) {
	if s, ok := ReadStatement(text); ok {
		return s, true
	}
	if s, ok := ReadSystem(maker, text); ok {
		return s, true
	}
	if strings.TrimSpace(model) == "" {
		return Statement{}, false
	}
	return ReadOwnFirmware(maker, text)
}

// ReadOwnFirmware reads the firmware a device states in text as a product of its maker: vendor the maker's brand (MakerBrand), product
// FirmwareProduct of it, the version the text gives after "firmware". ok is false when the device has no maker, when the text does not
// name the maker as words of its own ("HPE" for hp, "TP-Link" for tplink; "hp" inside another word is no maker), or when it states no
// version the generic reader understands (versionscheme.Shape).
func ReadOwnFirmware(maker, text string) (Statement, bool) {
	brand := MakerBrand(maker)
	if brand == "" || len(text) > maxName {
		return Statement{}, false
	}
	ver, ok := ReadFirmware(text)
	if !ok {
		return Statement{}, false
	}
	if _, ok := versionscheme.Shape(ver); !ok {
		return Statement{}, false
	}
	ws, ok := headWords(text)
	if !ok || !namesMaker(ws, brand) {
		return Statement{}, false
	}
	p := Product{Display: makerDisplay(maker) + " firmware", Vendor: brand, Product: FirmwareProduct(brand)}
	p.Key = Key(p.Vendor, p.Product)
	return Statement{Product: p, Version: ver, derived: true, maker: maker}, true
}

// DeriveStatement reads text as the firmware of a device of model: ReadOwnFirmware, for a model of four characters or more and no longer
// than a model is (maxModelLen), from a text that names no other model (namesOnlyModel: "Grandstream GXP1615 firmware" is no firmware of
// a GXP1610, "HPE iLO 4 firmware" none of the ProLiant server the iLO sits in). The matcher reads the model of a firmware line with it.
func DeriveStatement(maker, model, text string) (Statement, bool) {
	tok := ModelToken(model)
	if tok == "" || len(model) > maxModelLen {
		return Statement{}, false
	}
	st, ok := ReadOwnFirmware(maker, text)
	if !ok {
		return Statement{}, false
	}
	if ws, _ := headWords(text); !namesOnlyModel(ws, tok) {
		return Statement{}, false
	}
	return st, true
}

// maxModelLen is the longest model a device's firmware is read for: a model is a short name ("DS-2CD2423G0-IW"), and a longer one is
// no model any list writes.
const maxModelLen = 64

const (
	maxHeadWords = 16 // the words before "firmware" a text may have
	maxRunWords  = 4  // the words a maker or a model may be written in
)

// headWords are the words of text before its "firmware <version>", lower case; ok is false when it has no such version or too many.
func headWords(text string) ([]string, bool) {
	loc := firmwareRE.FindStringIndex(text)
	if loc == nil {
		return nil, false
	}
	ws := makerWords(text[:loc[0]])
	return ws, len(ws) <= maxHeadWords
}

// namesMaker says a run of the words is the maker of brand (its brand is brand: "hpe", "tp link").
func namesMaker(ws []string, brand string) bool {
	for i := range ws {
		run := ""
		for j := i; j < len(ws) && j < i+maxRunWords; j++ {
			run += ws[j]
			if MakerBrand(run) == brand {
				return true
			}
		}
	}
	return false
}

// namesOnlyModel says every word that holds a digit sits in a run of words that is the model tok: "GXP1615" on a GXP1610, or the "4" of
// "iLO 4" on a ProLiant server, is another product's.
func namesOnlyModel(ws []string, tok string) bool {
	inModel := make([]bool, len(ws))
	for i := range ws {
		run := ""
		for j := i; j < len(ws) && j < i+maxRunWords; j++ {
			run += ws[j]
			if run == tok {
				for k := i; k <= j; k++ {
					inModel[k] = true
				}
			}
		}
	}
	for i, w := range ws {
		if !inModel[i] && strings.ContainsAny(w, "0123456789") {
			return false
		}
	}
	return true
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
