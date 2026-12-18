package inventory

// The gate table of the identity applier (CONTRACT INV-67): per applying source and kind of text, what each field of a reading
// becomes. A field is applied only where this table says so and the source's field has not been turned back into a suggestion by
// the answers of people (identityDemoteAt of the last identityWindow values rejected). A source and field is switched on here only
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

// appliedGates is the table the box runs with. Recog: every kind is a suggestion until it passes the bar; only the SNMP description
// (the box's own read of the address) may ever give an OS, as a catalogue line. The AI layer: maker and model from what it read, an
// OS only when the text it read is an SNMP description, never a type.
var appliedGates = gateTable{
	SourceRecog: {
		"sysdescr":   {"vendor": gateSuggest, "model": gateSuggest, "os": gateSuggest, "kind": gateSuggest},
		"sysobjid":   suggestOnly,
		"lldp":       suggestOnly,
		"cdp":        suggestOnly,
		"mdns":       suggestOnly,
		"sipua":      suggestOnly,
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
	// OS stays a suggestion until the catalogue-line path takes it.
	SourceAI: {
		"sysdescr": {"vendor": gateApply, "model": gateApply, "os": gateSuggest, "kind": gateNever},
		"*":        {"vendor": gateApply, "model": gateApply, "os": gateNever, "kind": gateNever},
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

// The answers of people demote a source's field: when identityDemoteAt of the last identityWindow values the source applied of the
// field were rejected ("Not this"), the field of that source acts as a suggestion until an admin resets the window.
const (
	identityWindow   = 10
	identityDemoteAt = 2
)
