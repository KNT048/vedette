package inventory

// The gate table of the identity applier (CONTRACT INV-67): per applying source and kind of text, what each field of a reading
// becomes. A field is applied only where this table says so and the source's field has not been turned back into a suggestion by
// the answers of people (identityDemoteAt rejections and identitySharePct percent of its values in identityWindowDays). A source and field is switched on here only
// when it passes the bar: its precision on its own corpus and on the labelled real corpus, and no wrong value on the real devices
// it was checked on, however few. Until then every reading stays a suggestion for a person.

// gate is what a field of a reading becomes.
type gate uint8

const (
	gateNever   gate = iota // never applied from this source and kind, whatever its precision (an OS from a passively heard text)
	gateSuggest             // a suggestion for a person; not applied
	gateApply               // applied as an identity Vedette has not confirmed
	gateLine                // the OS only, and only as an allow-listed catalogue line (AppliedValue.Product and Version)
)

// gateTable is keyed by source, then by kind of text ("*": any kind the source has no row of), then by field.
type gateTable map[AppliedSource]map[string]map[string]gate

// suggestOnly is the row of a kind of text whose readings are suggestions, and whose OS never applies (it is heard on the network
// or read from a banner: the announced-OS path with its card, window and floors is the only way such a text names a system).
var suggestOnly = map[string]gate{"vendor": gateSuggest, "model": gateSuggest, "os": gateNever, "kind": gateSuggest}

// appliedGates is the table the box runs with. A field applies when its corpus precision passes and it gave no wrong value on the
// real devices it was checked on (the pull request that switches a field on lists the counts); every other field stays a suggestion. Recog:
//   - sysdescr (the box's own SNMP read of the address): the maker (not a system vendor's on generic PC hardware) and the model (the
//     model gate, recogModelOK); the type had no real device yet; the OS only ever as an allow-listed catalogue line, not yet.
//   - lldp, mdns: maker, model and type; sipua: maker and model (its firmware never: the announced-OS path owns it); sysobjid: the
//     maker its enterprise number names. A text heard on the network applies only with its maker, which the card check reads.
//   - cdp, upnpdesc, webua and the banners: suggestions (no real device, or a wrong value on one).
//
// The AI layer: maker and model from what it read, an OS only when the text it read is an SNMP description, a type
// only from the profile of a device whose type is unknown, and only one that stands next to what else the device may be (profile.go).
var appliedGates = gateTable{
	SourceRecog: {
		"sysdescr":   {"vendor": gateApply, "model": gateApply, "os": gateSuggest, "kind": gateSuggest},
		"sysobjid":   {"vendor": gateApply, "model": gateSuggest, "os": gateNever, "kind": gateSuggest},
		"lldp":       {"vendor": gateApply, "model": gateApply, "os": gateNever, "kind": gateApply},
		"mdns":       {"vendor": gateApply, "model": gateApply, "os": gateNever, "kind": gateApply},
		"sipua":      {"vendor": gateApply, "model": gateApply, "os": gateNever, "kind": gateSuggest},
		"cdp":        suggestOnly,
		"upnpdesc":   suggestOnly,
		"webua":      suggestOnly,
		"httpserver": suggestOnly,
		"rtspserver": suggestOnly,
		"ssdpserver": suggestOnly,
		"httprealm":  suggestOnly,
		"dhcp60":     suggestOnly,
	},
	// The AI layer passed its bar for maker and model (a labelled corpus of 38 device texts and the real devices of a test network: no
	// wrong maker or model after the box's checks); they apply as values Vedette has not confirmed, demoted by people's "Not this". Its
	// OS stays a suggestion until the catalogue-line path takes it. The type passed its own bar on profiles: of 38 fragile, industrial and
	// medical devices none was read as a type that is safe to scan, and no real device of two test networks was.
	SourceAI: {
		"sysdescr":  {"vendor": gateApply, "model": gateApply, "os": gateSuggest, "kind": gateNever},
		saysProfile: {"vendor": gateNever, "model": gateNever, "os": gateNever, "kind": gateApply},
		"*":         {"vendor": gateApply, "model": gateApply, "os": gateNever, "kind": gateNever},
	},
}

// of is what field of a reading of src from a text of kind becomes; gateNever for anything the table does not name.
func (g gateTable) of(src AppliedSource, kind, field string) gate {
	rows := g[src]
	r, ok := rows[kind]
	if !ok {
		r = rows["*"]
	}
	return r[field]
}

// on says whether src applies field from any kind of text.
func (g gateTable) on(src AppliedSource, field string) bool {
	for _, r := range g[src] {
		if r[field] == gateApply || r[field] == gateLine {
			return true
		}
	}
	return false
}

// passes says whether a value of field from a text of kind passes the table: applied, or an OS that is a catalogue line where the
// table allows one.
func (g gateTable) passes(src AppliedSource, kind, field, product, version string) bool {
	switch g.of(src, kind, field) {
	case gateApply:
		return field != "os" || (product != "" && version != "")
	case gateLine:
		return field == "os" && product != "" && version != ""
	}
	return false
}

// The answers of people demote a source's field (CONTRACT INV-67): when, in the last identityWindowDays, people said "Not this" of
// at least identityDemoteAt of the values the source applied of the field and those are at least identitySharePct percent of them,
// the field of that source acts as a suggestion until an admin resets it or an undo brings it under the bar. A small box needs three
// answers (3 of 3); a large one the same share (25 of 500, not 3 of 500).
const (
	identityWindowDays = 30
	identityDemoteAt   = 3
	identitySharePct   = 5
)
