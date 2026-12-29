package communityfeed

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/productid"
)

// Identities: what one box's AI found a program's name to be (a product the public CVE data names), shared so other boxes match the
// same name without asking their own AI. Its own schemas and files, apart from the research feed: every reader of the research
// formats refuses a field or kind it does not know, so the two never mix.
const (
	IdentitySchema          = "vedette.identity.v1"      // a box's submission to the relay (POST <relay>/v1/submit-identity)
	IdentityFeedSchema      = "vedette.identity.feed.v1" // the signed identity feed the box receives
	IdentityFeedFile        = "identity.json"            // its release asset; the signature is IdentityFeedFile + ".minisig"
	IdentityStatementHeader = "vedette identity feed v1" // first line of the statement the release key signs over it

	// IdentityKeyVersion is the version of the name cleaning that made Publisher and Name (findings' IdentityKey): a box only uses an
	// item made by the cleaning it runs itself, so a lookup never misses or hits by a change of the cleaning.
	IdentityKeyVersion = 1

	MaxIdentities     = 500     // items in one submission
	MaxFeedIdentities = 100_000 // items in the feed

	KindSoftware = "software" // a program's publisher and name (a device's text joins with the device identity layer)

	KeyCPE    = "cpe"    // a CPE's vendor and product, as NVD writes them
	KeyRecord = "record" // a CVE record's product key (no CPE)
	KeyKEV    = "kev"    // an exploited-list entry's own vendor and product (productid.Key's halves)

	maxIdentityText = 200 // characters of Publisher and of Name
)

// IdentityKey is the product an identity names: one of the three kinds of names the public CVE data gives a product. Never a name the
// box's devices give it.
type IdentityKey struct {
	Kind    string `json:"kind"`
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

// Identity is one item as it leaves the box. These fields are everything that may: the program's cleaned publisher and name (no
// version, architecture or language; only words the public product names hold, PublicIdentity), the product, one CVE the public data
// ties to that product (the aggregator checks the product exists by it), the model's family and the day it was made. The installed
// version, the device, its owner, addresses, the box and the model's text have no field here.
type Identity struct {
	Kind       string      `json:"kind"`
	KeyVersion int         `json:"key_version"`
	Publisher  string      `json:"publisher"`
	Name       string      `json:"name"`
	MapsTo     IdentityKey `json:"maps_to"`
	CVE        string      `json:"cve"`
	Model      string      `json:"model"`
	Made       string      `json:"made"`
}

// IdentitySubmission is the body of POST <relay>/v1/submit-identity.
type IdentitySubmission struct {
	Schema      string     `json:"schema"`
	Contributor string     `json:"contributor"`
	BoxVersion  string     `json:"box_version"`
	Items       []Identity `json:"items"`
}

// FeedIdentity is one accepted item of the identity feed: the item, how many distinct contributors sent it, and the day the relay
// first stored it (the aggregator's hold counts from there).
type FeedIdentity struct {
	Identity
	Contributors int    `json:"contributors"`
	First        string `json:"first"`
}

// IdentityFeed is the signed identity feed file (identity.json).
type IdentityFeed struct {
	Schema    string         `json:"schema"`
	Version   string         `json:"version"`
	Published string         `json:"published"`
	Items     []FeedIdentity `json:"items"`
}

var (
	identityWordRE = regexp.MustCompile(`^[a-z0-9+#]{1,64}$`)
	keyPartRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9._~\\-]{0,99}$`)
	kevPartRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9 ._~&+/'()-]{0,99}$`)
)

// genericWords are the words a program's name may hold besides its product's own: what a program is or which edition, never a name.
// Closed: a word not here and not the product's own keeps the item on the box.
var genericWords = map[string]bool{
	"and": true, "for": true, "of": true, "with": true, "by": true,
	"app": true, "application": true, "client": true, "server": true, "desktop": true, "service": true, "services": true,
	"driver": true, "drivers": true, "tool": true, "tools": true, "utility": true, "utilities": true, "plugin": true, "addin": true,
	"extension": true, "runtime": true, "redistributable": true, "sdk": true, "update": true, "updater": true, "helper": true,
	"agent": true, "console": true, "manager": true, "studio": true, "suite": true, "player": true, "viewer": true, "editor": true,
	"edition": true, "professional": true, "pro": true, "enterprise": true, "standard": true, "community": true, "home": true,
	"express": true, "lite": true, "ultimate": true, "free": true, "plus": true, "premium": true, "business": true,
	"software": true, "systems": true, "system": true, "technologies": true, "technology": true, "labs": true, "group": true,
	"international": true, "network": true, "networks": true, "communications": true, "computing": true, "solutions": true,
	"windows": true, "linux": true, "macos": true, "web": true, "online": true, "remote": true, "security": true,
}

// keyWords are the words of a product's vendor and product (split at every character but a-z and 0-9) and the joins of each.
func keyWords(k IdentityKey) (words map[string]bool, joined []string) {
	words = map[string]bool{}
	for _, part := range []string{k.Vendor, k.Product} {
		part = strings.ReplaceAll(part, `\`, "")
		ws := strings.FieldsFunc(part, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') })
		for _, w := range ws {
			words[w] = true
		}
		joined = append(joined, strings.Join(ws, ""))
	}
	return words, joined
}

// PublicIdentity says whether a cleaned publisher and name hold only public words for the product they name: each word is a word of
// the product's own vendor or product, a part of at least 4 letters of their joined form or its first 3, or a generic word
// (genericWords). A person's name, an internal program's name or any other word keeps the item on the box.
func PublicIdentity(publisher, name string, k IdentityKey) bool {
	words, joined := keyWords(k)
	ok := func(w string) bool {
		if words[w] || genericWords[w] {
			return true
		}
		n := productid.Norm(w)
		switch {
		case len(n) >= 4:
			return slices.ContainsFunc(joined, func(j string) bool { return strings.Contains(j, n) })
		case len(n) == 3: // the start of a joined key ("vlc" of vlcmediaplayer, a record key written as one word)
			return slices.ContainsFunc(joined, func(j string) bool { return strings.HasPrefix(j, n) })
		}
		return false
	}
	ns := strings.Fields(name)
	if len(ns) == 0 {
		return false
	}
	for _, w := range append(strings.Fields(publisher), ns...) {
		if !ok(w) {
			return false
		}
	}
	return true
}

// Valid says the key has a known kind and its vendor and product the form the public CVE data writes them in.
func (k IdentityKey) Valid() bool {
	part := keyPartRE
	switch k.Kind {
	case KeyCPE, KeyRecord:
	case KeyKEV:
		part = kevPartRE // the exploited list's own vendor and product, lower-cased (productid.Key's halves)
	default:
		return false
	}
	for _, x := range []string{k.Vendor, k.Product} {
		if !part.MatchString(x) || x != strings.Join(strings.Fields(x), " ") {
			return false
		}
	}
	return true
}

// Validate checks an item's shape and that its words are public (PublicIdentity).
func (it Identity) Validate() error {
	if it.Kind != KindSoftware {
		return invalid("identity kind")
	}
	if it.KeyVersion != IdentityKeyVersion {
		return invalid("identity key version")
	}
	for _, s := range []string{it.Publisher, it.Name} {
		if len(s) > maxIdentityText || s != strings.Join(strings.Fields(s), " ") {
			return invalid("identity text")
		}
		for _, w := range strings.Fields(s) {
			if !identityWordRE.MatchString(w) {
				return invalid("identity word")
			}
		}
	}
	if !it.MapsTo.Valid() {
		return invalid("identity key")
	}
	if !cveRE.MatchString(it.CVE) {
		return invalid("identity cve")
	}
	if !modelRE.MatchString(it.Model) || !isDay(it.Made) {
		return invalid("identity model or day")
	}
	if !PublicIdentity(it.Publisher, it.Name, it.MapsTo) {
		return invalid("identity words")
	}
	return nil
}

// IdentityLookup is the key a receiving box looks an item up by: the cleaning's version, publisher and name.
func IdentityLookup(keyVersion int, publisher, name string) string {
	return strconv.Itoa(keyVersion) + "\x00" + publisher + "\x00" + name
}

// identityItemKey is an item's identity for dedup: its name and the product it names.
func identityItemKey(it Identity) string {
	return IdentityLookup(it.KeyVersion, it.Publisher, it.Name) + "\x00" + it.MapsTo.Kind + "\x00" + it.MapsTo.Vendor + "\x00" + it.MapsTo.Product
}

// EncodeIdentities builds the body of one identity submission from items in the caller's order: the valid ones (the others are
// dropped and counted), each name and product once, at most MaxIdentities, fewer while the body is over MaxBody; sorted in the body.
// It returns the body and the valid items it covers in the caller's order (a repeat counts as covered with its first). Nothing to
// send: no body.
func EncodeIdentities(contributor, boxVersion string, items []Identity) (body []byte, covered []Identity, dropped int, err error) {
	if !ValidContributor(contributor) {
		return nil, nil, 0, invalid("contributor")
	}
	if !boxVersionRE.MatchString(boxVersion) {
		boxVersion = "dev"
	}
	seen := map[string]bool{}
	ok := make([]Identity, 0, len(items)) // the valid items in the caller's order, a repeat counted as covered with its first
	for _, it := range items {
		if it.Validate() != nil {
			dropped++
			continue
		}
		k := identityItemKey(it)
		if !seen[k] && len(seen) == MaxIdentities {
			break // the rest go the next time
		}
		seen[k] = true
		ok = append(ok, it)
	}
	for len(ok) > 0 {
		var out []Identity
		once := map[string]bool{}
		for _, it := range ok {
			if k := identityItemKey(it); !once[k] {
				once[k] = true
				out = append(out, it)
			}
		}
		slices.SortStableFunc(out, func(a, b Identity) int { return strings.Compare(identityItemKey(a), identityItemKey(b)) })
		b, err := json.Marshal(IdentitySubmission{Schema: IdentitySchema, Contributor: contributor, BoxVersion: boxVersion, Items: out})
		if err != nil {
			return nil, nil, dropped, err
		}
		if len(b) <= MaxBody {
			return b, ok, dropped, nil
		}
		ok = ok[:min(len(ok)*MaxBody/len(b)*9/10, len(ok)-1)] // shrink in proportion, with a margin
	}
	return nil, nil, dropped, nil
}

// IdentityStatement is the text the release key signs for one identity feed file (FeedStatement's form with its own header).
func IdentityStatement(version string, data []byte) ([]byte, error) {
	if !feedVersionRE.MatchString(version) {
		return nil, invalid("feed version")
	}
	sum := sha256.Sum256(data)
	return []byte(IdentityStatementHeader + "\nversion " + version + "\n" + hex.EncodeToString(sum[:]) + " " + IdentityFeedFile + "\n"), nil
}

// ParseIdentityFeed reads an identity feed file (fail closed on its shape: size, schema, version, unknown fields at the top). An
// item that fails Validate, has no contributor or no first day is dropped and counted.
func ParseIdentityFeed(data []byte) (f IdentityFeed, dropped int, err error) {
	if len(data) > MaxFeedBytes {
		return IdentityFeed{}, 0, invalid("feed larger than %d bytes", MaxFeedBytes)
	}
	var raw struct {
		Schema    string            `json:"schema"`
		Version   string            `json:"version"`
		Published string            `json:"published"`
		Items     []json.RawMessage `json:"items"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return IdentityFeed{}, 0, invalid("feed: %v", err)
	}
	if dec.More() {
		return IdentityFeed{}, 0, invalid("feed: trailing data")
	}
	if raw.Schema != IdentityFeedSchema {
		return IdentityFeed{}, 0, invalid("feed schema %q", Clip(raw.Schema, 40))
	}
	if !feedVersionRE.MatchString(raw.Version) {
		return IdentityFeed{}, 0, invalid("feed version")
	}
	if len(raw.Items) > MaxFeedIdentities {
		return IdentityFeed{}, 0, invalid("feed: more than %d items", MaxFeedIdentities)
	}
	f = IdentityFeed{Schema: raw.Schema, Version: raw.Version, Published: Clip(raw.Published, 40), Items: make([]FeedIdentity, 0, len(raw.Items))}
	for _, m := range raw.Items {
		var it FeedIdentity
		d := json.NewDecoder(bytes.NewReader(m))
		d.DisallowUnknownFields()
		if d.Decode(&it) != nil || it.Validate() != nil || it.Contributors < 1 || !isDay(it.First) {
			dropped++
			continue
		}
		f.Items = append(f.Items, it)
	}
	return f, dropped, nil
}
