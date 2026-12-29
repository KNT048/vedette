package inventory

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/observe"
)

// inv_software_reading.pkg_meta: who built the package an agent's reading is of (observe.PkgMeta, cleaned by checkItem), a JSON object
// of the fields it has, NULL when it has none. It is evidence the reading keeps with its item (itemEvidence): it moves with the reading
// and goes with it. The matcher reads it (metaOf: MatchSoftware.PkgOrigin and Meta); it stays on the box.

// metaOf is a stored pkg_meta text as the matcher reads it, cleaned again (observe.PkgMeta.Clean); the zero value when it holds
// nothing or is not a document metaJSON writes.
func metaOf(text string) observe.PkgMeta {
	if text == "" || len(text) > maxPkgMeta {
		return observe.PkgMeta{}
	}
	var d pkgMetaDoc
	if err := json.Unmarshal([]byte(text), &d); err != nil {
		return observe.PkgMeta{}
	}
	return observe.PkgMeta(d).Clean()
}

// pkgMetaDoc is the stored form: one key per field, absent when empty. Its fields are observe.PkgMeta's in the same order (the
// conversions between the two fail to compile otherwise).
type pkgMetaDoc struct {
	Origin        string `json:"origin,omitempty"`
	Archive       string `json:"archive,omitempty"`
	Repo          string `json:"repo_host,omitempty"`
	Maint         string `json:"maintainer_domain,omitempty"`
	Vendor        string `json:"vendor,omitempty"`
	Home          string `json:"homepage_host,omitempty"`
	SourcePackage string `json:"source_package,omitempty"` // an rpm's source package (INV-61)
	SourceVersion string `json:"source_version,omitempty"` // a deb's source package version, when it differs from the binary's
	Parts         string `json:"parts,omitempty"`          // the parts of the product installed at the version (.NET: "desktop runtime")
}

// maxPkgMeta bounds the stored text (the column is plain, so the bound is kept here): the nine bounded fields fit with room to spare.
const maxPkgMeta = 1600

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

// lineSourcePackage is the source package of a line's packaged release pkgVersion (INV-61): the name its agent readings of that release
// state, when at least one states one and none states another; "" otherwise. Only osquery's list carries the source rpm, so the name
// stays when the resolver takes another agent's reading of the same release (Wazuh's, when it is newer).
func lineSourcePackage(readings []Reading, pkgVersion string) string {
	name := ""
	for _, r := range readings {
		if !agentSource(r.Source) || !r.Packaged || r.PkgVersion != pkgVersion || r.pkgMeta.SourcePackage == "" {
			continue
		}
		if name != "" && name != r.pkgMeta.SourcePackage {
			return ""
		}
		name = r.pkgMeta.SourcePackage
	}
	return name
}

// lineParts is the parts of the product installed at a line's release version (PkgMeta.Parts): every part one of its agent readings
// of that release names. Each agent sees its own list (one reads the registered frameworks, another the programs alone), so a part
// one of them does not name may still be there.
func lineParts(readings []Reading, version string) string {
	var parts []string
	for _, r := range readings {
		if agentSource(r.Source) && r.Version == version {
			parts = append(parts, strings.Fields(r.pkgMeta.Parts)...)
		}
	}
	slices.Sort(parts)
	return strings.Join(slices.Compact(parts), " ")
}

// lineSourceVersion is the source package version of a line's packaged release pkgVersion of source package pkgSource: the one its
// agent readings of that release state, when at least one states one and none states another; "" otherwise. A reading that does not
// read it (Wazuh's, an older host's) may be the one the resolver takes.
func lineSourceVersion(readings []Reading, pkgVersion, pkgSource string) string {
	version := ""
	for _, r := range readings {
		if !agentSource(r.Source) || !r.Packaged || r.PkgVersion != pkgVersion || r.PkgSource != pkgSource || r.pkgMeta.SourceVersion == "" {
			continue
		}
		if version != "" && version != r.pkgMeta.SourceVersion {
			return ""
		}
		version = r.pkgMeta.SourceVersion
	}
	return version
}
