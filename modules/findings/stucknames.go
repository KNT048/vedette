package findings

import (
	"context"
	"maps"
	"net/mail"
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/productid"
)

// The program names this box cannot place, for the project's feed run (communityfeed.StuckName; core seals and sends them). Only two
// kinds, both of programs an agent lists: a name nothing ties to a product (not the box's own naming, the placed names, the shared
// identifications nor the box's own AI) though the catalogue has products like it, and a known product whose installed version cannot
// be compared. A name that may say who runs it is never offered: one the scrubber would change (a device's or account's name, an
// email address, a user's folder), one with an address, a path, a long number or an id, one holding a word of an account's or a
// device's name, or the word of the organisation's own mail or network domain, one at the version browsers give installed web sites.

// stuckVersion is what a line's pair says of a version that cannot be compared: one CVE and the version's form, never the version,
// and the public name of the CVE's product. The product is known, so the program's own name has no reason to leave: raw holds it as
// read, for the leak check only.
type stuckVersion struct {
	cve, shape      string
	vendor, product string // the public CVE data's words of the product
	raw             [3]string
}

var (
	reNamePath = regexp.MustCompile(`[\\]|(?:^|\s)/|[A-Za-z]:/|://`)
	reNameAddr = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-`)
)

// publicDomains are the parts of a mail or host name that name nobody: suffixes, and the common mail and local network names.
var publicDomains = map[string]bool{"com": true, "net": true, "org": true, "edu": true, "gov": true, "local": true, "lan": true,
	"home": true, "internal": true, "corp": true, "localdomain": true, "arpa": true, "gmail": true, "outlook": true, "hotmail": true,
	"yahoo": true, "icloud": true, "proton": true, "protonmail": true, "example": true}

// ownWords are the words that may name who runs the box: the parts of the accounts' and devices' names, and of their mail and
// network domains, but those a product of the catalogue also holds and the public domains.
func ownWords(private []string, common map[string]bool) map[string]bool {
	out := map[string]bool{}
	add := func(s string) {
		for _, w := range nameWords(s) {
			if len([]rune(w)) >= 3 && !publicDomains[w] && !identityStopwords[w] && !commonName(w, common) {
				out[w] = true
			}
		}
	}
	for _, n := range private {
		if a, err := mail.ParseAddress(n); err == nil {
			local, domain, _ := strings.Cut(a.Address, "@")
			add(local)
			add(domain)
			continue
		}
		add(n)
	}
	return out
}

// namesLeak says a program's names as read (raw) or cleaned may say who runs the box.
func namesLeak(scrub scrubber, own map[string]bool, key nameKey, raw ...string) bool {
	for _, s := range raw {
		if scrub.clean(s) != s || reEmail.MatchString(s) || reNamePath.MatchString(s) || reNameAddr.MatchString(s) {
			return true
		}
	}
	if scrub.clean(key.publisher) != key.publisher || scrub.clean(key.name) != key.name {
		return true
	}
	words := append(strings.Fields(key.publisher), strings.Fields(key.name)...)
	return slices.ContainsFunc(words, func(w string) bool { return own[w] })
}

// StuckNames are what this box's devices cannot place (the program's name) or cannot compare (the known product's public name), as
// it may leave the box (no version, device or person), sorted. Core sends each once, days after it was first seen. None without an
// Identifier. ready is false while the box cannot say yet (the placed names are not loaded, so a name already answered could be
// sent, or no pass since the start has counted every device): the empty list then says nothing about what is stuck.
func (s *Service) StuckNames(ctx context.Context) (names []communityfeed.StuckName, ready bool, err error) {
	id := s.cfg.Identifier
	if id == nil {
		return nil, true, nil
	}
	if _, matched := s.covers.get(); !matched || !s.sharedIDs.current().listedLoaded {
		return nil, false, nil
	}
	asks, _ := s.covers.unlinked()
	versions := s.covers.stuckVersions()
	if len(asks) == 0 && len(versions) == 0 {
		return nil, true, nil
	}
	ids, err := s.identities(ctx)
	if err != nil {
		return nil, false, err
	}
	products, err := id.Products(ctx)
	if err != nil {
		return nil, false, err
	}
	private, err := id.PrivateNames(ctx)
	if err != nil {
		return nil, false, err
	}
	common := commonProductWords(products)
	scrub, own := newScrubber(private, common), ownWords(private, common)
	ix := newProductIndex(mergeCatalogue(products))
	var out []communityfeed.StuckName
	add := func(k nameKey, it communityfeed.StuckName, raw ...string) {
		it.Publisher, it.Name = k.publisher, k.name
		if !namesLeak(scrub, own, k, raw...) && it.Validate() == nil {
			out = append(out, it)
		}
	}
	for _, a := range asks {
		if !a.agent || productid.SiteVersion(a.version) {
			continue // at that version it may be a web site installed as an app: the title and the host of a page, maybe one only this network has
		}
		if r, ok := ids.ai[a.key]; ok && r.Choice == ChoiceProduct {
			continue // this box's AI placed it: it is shared as an identification
		}
		if _, ok := ids.listedOf(nil, a.key); ok || ids.linked(a) {
			continue
		}
		if _, ok := ids.shared[a.key]; ok {
			continue
		}
		if len(ix.identityCandidates(strings.Fields(a.key.publisher), strings.Fields(a.key.name), nil)) == 0 {
			continue // no product is like it: nobody could place it
		}
		add(a.key, communityfeed.StuckName{Why: communityfeed.StuckNoProduct}, a.vendor, a.product, a.display)
	}
	for _, k := range slices.SortedFunc(maps.Keys(versions), func(a, b nameKey) int { return strings.Compare(a.String(), b.String()) }) {
		v := versions[k]
		it := communityfeed.StuckName{Publisher: v.vendor, Name: v.product, Why: communityfeed.StuckVersion, CVE: v.cve, Shape: v.shape}
		// a program whose own name may say who runs the box sends nothing, though only the product's name would leave
		if !namesLeak(scrub, own, k, v.raw[:]...) && !namesLeak(scrub, own, nameKey{it.Publisher, it.Name}) && it.Validate() == nil {
			out = append(out, it)
		}
	}
	slices.SortStableFunc(out, func(a, b communityfeed.StuckName) int {
		return strings.Compare(a.Publisher+"\x00"+a.Name+"\x00"+a.Why, b.Publisher+"\x00"+b.Name+"\x00"+b.Why)
	})
	// several programs of one product send its name once
	out = slices.CompactFunc(out, func(a, b communityfeed.StuckName) bool {
		return a.Publisher == b.Publisher && a.Name == b.Name && a.Why == b.Why
	})
	return out, true, nil
}

// stuckProduct is the public name of v's product that the program called name is: of the products v names, the first that shares a
// word with it, else the first. Words only, as the public data writes them.
func stuckProduct(v Vuln, name string) (vendor, product string) {
	words := func(s string) string {
		return strings.Join(slices.DeleteFunc(reWordSep.Split(strings.ReplaceAll(strings.ToLower(s), `\`, ""), -1),
			func(w string) bool { return w == "" }), " ")
	}
	var named [][2]string
	for _, a := range v.Affected {
		if vn, p, ok := cpeVendorProduct(a.CPE); ok {
			named = append(named, [2]string{vn, p})
		}
	}
	if v.Product != "" {
		named = append(named, [2]string{v.Vendor, v.Product})
	}
	if len(named) == 0 {
		return "", ""
	}
	i := max(0, slices.IndexFunc(named, func(n [2]string) bool { return NameShares(words(n[1]), name) }))
	return words(named[i][0]), words(named[i][1])
}

// stuckVersions are the names of the agent's programs of the last match whose version could not be compared.
func (c *covers) stuckVersions() map[nameKey]stuckVersion {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[nameKey]stuckVersion{}
	for _, id := range slices.Sorted(maps.Keys(c.m)) {
		maps.Copy(out, c.m[id].stuck)
	}
	return out
}

// stuckOf are the agent's programs of device dm, of a product the box knows, with a pair left undecided because the version cannot be
// compared (state: the pass's pair states), each by name with the highest such CVE.
func stuckOf(dm *devMatch, state map[string]pairState) map[nameKey]stuckVersion {
	cves := map[string]string{} // stored line id -> a CVE it is stuck on
	for key, st := range state {
		if st.by != "" && st.affected {
			continue
		}
		if st.gateCause != string(CauseSchemeMismatch) && st.gateCause != string(CauseVersionUnreadable) {
			continue
		}
		if cve, line, ok := strings.Cut(key, "\x1f"); ok && cve > cves[line] {
			cves[line] = cve
		}
	}
	if len(cves) == 0 {
		return nil
	}
	out := map[nameKey]stuckVersion{}
	for i, s := range dm.sws {
		cve := cves[s.ID]
		if cve == "" || s.Source != "agent" || s.Packaged || s.AIProduct != nil || !dm.infos[i].given {
			continue
		}
		pub, name, ok := IdentityKey(s)
		at := slices.IndexFunc(dm.vulns, func(v Vuln) bool { return v.CVE == cve })
		if !ok || at < 0 {
			continue
		}
		v := stuckVersion{cve: cve, shape: communityfeed.VersionShape(dm.infos[i].ver), raw: [3]string{s.Vendor, s.Product, s.Display}}
		v.vendor, v.product = stuckProduct(dm.vulns[at], name)
		out[nameKey{pub, name}] = v
	}
	return out
}
