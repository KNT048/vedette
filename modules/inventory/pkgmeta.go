package inventory

import (
	"encoding/json"

	"github.com/knt048/vedette/core/observe"
)

// inv_software_reading.pkg_meta: who built the package an agent's reading is of (observe.PkgMeta, cleaned by checkItem), a JSON object
// of the fields it has, NULL when it has none. It is evidence the reading keeps with its item (itemEvidence): it moves with the reading
// and goes with it. Nothing matches on it yet; it stays on the box.

// pkgMetaDoc is the stored form: one key per field, absent when empty.
type pkgMetaDoc struct {
	Origin  string `json:"origin,omitempty"`
	Archive string `json:"archive,omitempty"`
	Repo    string `json:"repo_host,omitempty"`
	Maint   string `json:"maintainer_domain,omitempty"`
	Vendor  string `json:"vendor,omitempty"`
	Home    string `json:"homepage_host,omitempty"`
}

// maxPkgMeta bounds the stored text (the column is plain, so the bound is kept here): the six bounded fields fit with room to spare.
const maxPkgMeta = 1200

// metaJSON is the stored text of m, "" (NULL) when it holds nothing. m is cleaned again, so no caller stores more than Clean keeps.
func metaJSON(m observe.PkgMeta) string {
	m = m.Clean()
	if m.IsZero() {
		return ""
	}
	b, err := json.Marshal(pkgMetaDoc(m))
	if err != nil || len(b) > maxPkgMeta {
		return ""
	}
	return string(b)
}
