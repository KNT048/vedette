package findings

import (
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/productid"
)

// A program or picked line is also known by a few further stems of its names (productid.LineForms: without the release written after
// them, with or without a last word "server" or "suite"). A list's name is never changed. Such a stem is weaker than the line's own
// names, so it only opens: it is read where the own names say nothing, and it never proves a version outside a range or closes anything
// (readNames, rangeProofs).

// shortMark starts a row key made of a further stem (shortKeys): compared with an entry's loose key only, never for "Multiple Products".
const shortMark = "\x01"

// lineForms are the further stems of line s (read as in): none for anything but a program the agent read or a line a person gave, so
// none for a distribution's package, a device's firmware or an operating system.
func lineForms(s Software, in swInfo) []string {
	program := s.builtBy() == "agent" && !s.Packaged || s.Source == "manual"
	if !program || s.Guess || ownFirmware(s) || firmwareLine(s, in) || in.hasCPE && (partIs(in.cpe.Part, "o") || partIs(in.cpe.Part, "h")) {
		return nil
	}
	return productid.LineForms(s.Vendor, s.Product)
}

// withShort adds the further stems of line s to ids, as loose names (withFold) flagged short.
func withShort(ids []identity, s Software, in swInfo) []identity {
	forms := lineForms(s, in)
	if len(forms) == 0 {
		return ids
	}
	maker := productid.MakerKey(s.Vendor)
	for _, f := range forms {
		if !slices.ContainsFunc(ids, func(i identity) bool { return i.fold && !i.short && i.vendor == maker && i.product == f }) {
			ids = append(ids, identity{vendor: maker, product: f, fold: true, short: true})
		}
	}
	return ids
}

// shortKeys are the row keys of line s's further stems (rowKeys).
func shortKeys(s Software) []string {
	var in swInfo
	if s.CPE != "" {
		if c, err := ParseCPE(s.CPE); err == nil {
			in.cpe, in.hasCPE = c, true
		}
	}
	forms := lineForms(s, in)
	if len(forms) == 0 {
		return nil
	}
	maker := productid.MakerKey(s.Vendor)
	out := make([]string, len(forms))
	for i, f := range forms {
		out[i] = shortMark + maker + "|" + f
	}
	return out
}

func shortKeyed(key string) bool { return strings.HasPrefix(key, shortMark) }

// ownKeys are the row keys without those of the further stems.
func ownKeys(keys []string) []string {
	if !slices.ContainsFunc(keys, shortKeyed) {
		return keys
	}
	return slices.DeleteFunc(slices.Clone(keys), shortKeyed)
}

func (in swInfo) hasShort() bool {
	return slices.ContainsFunc(in.ids, func(i identity) bool { return i.short })
}

// exact is the row's reading without the further stems of its names.
func (in swInfo) exact() swInfo {
	if in.hasShort() {
		in.ids = slices.DeleteFunc(slices.Clone(in.ids), func(i identity) bool { return i.short })
	}
	return in
}

// fixNames is the line read as in, and entry v's key when it reaches the line (keys: rowKeys), as the readers of a fix read them: by the
// line's own names alone where one of them meets the entry, as the match then decides the line (readNames), else by its further stems too.
// So the fix named is one of the product the finding rests on.
func fixNames(in swInfo, keys []string, v Vuln) (swInfo, []identity) {
	ek := keyOf(v)
	if own := ownKeys(keys); in.hasShort() || len(own) != len(keys) {
		exact := in.exact()
		if keyedBy(own, ek) {
			return exact, keyIDs(v)
		}
		if len(fixedPartsOf(exact, v, nil).ents) > 0 {
			return exact, nil
		}
	}
	if keyedBy(keys, ek) {
		return in, keyIDs(v)
	}
	return in, nil
}

// readNames is matchOne of one row by all its names (keys: rowKeys; key: keyIDs of v, or nil). Where the line has further stems, its
// reading without them decides whenever it says anything; the one with them is taken only for a finding or a question the own names do
// not reach. So an exact name's answer never changes and a further stem never says "not affected". in and keyed are those of the reading
// returned.
func readNames(a Asset, s Software, in swInfo, v Vuln, keys []string, ek entryKey, key []identity, named bool, now time.Time) (Match, outcome, swInfo, bool) {
	keyed := keyedBy(keys, ek)
	if keyed && key == nil {
		key = keyIDs(v)
	}
	m, out := matchOne(a, s, in, v, keyed, key, named, now)
	if !in.hasShort() && !slices.ContainsFunc(keys, shortKeyed) {
		return m, out, in, keyed
	}
	exact, exactKeyed := in.exact(), keyedBy(ownKeys(keys), ek)
	m0, out0 := matchOne(a, s, exact, v, exactKeyed, key, named, now)
	if out0 != outNone || out != outMatch && out != outQuestion {
		return m0, out0, exact, exactKeyed
	}
	return m, out, in, keyed
}
