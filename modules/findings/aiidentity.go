package findings

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/namemap"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// The customer's AI identifies what code cannot. A software line no standard data names (no CPE, no distribution package, no catalogue
// alias, no CVE record that writes its names) has no CVE product, so nothing can ever be decided for it. After a match pass, the box
// generates up to 20 candidates for each such line from its own catalogue (identitycand.go) and asks the AI, the way a person would
// read the list, which one the software is: a candidate's id, none or unsure, whether it is that product itself or only a part of its
// family (an agent, a client), with a short reason, by schema. The box keeps a product only when it is one it offered and its name
// shares a word that may tell the product with the line's name. The answer is stored per cleaned publisher and name (fnd_identity), so
// one answer serves every device, and is asked once for the same input (identityPrint, the ai module's ledger).
//
// What it may do: the chosen product's ranges only open, and only for the program itself (a family match opens nothing yet; it is
// counted as identity ai_family). A version inside them is a finding labelled "Identified by AI as <title>"
// with a one-click "Not this product"; what they say otherwise decides nothing (devMatch.aiGuard). A person's "Not this product" is
// stored for the name, applies to every device at once, is audited and wins: that product is never offered for the name again. A line
// the AI cannot place, and every such line while no AI runs, stays unlinked and is counted as identity none in the coverage, unless the
// signed identity feed gives its name a product another box's AI chose (community_identity.go): used only while this box's AI has no
// answer for the name, and a person's "Not this product" wins over it as over the box's own.
//
// What leaves the box: the publisher, the display name (with the names of the box's own devices and accounts, email addresses and
// user folders replaced) and the version of the line, and the candidates' names and CVE counts, to the customer's own AI profile for
// explaining findings, within the daily number of automatic AI reads it shares with the reading of vendor advisories.

// The identity methods of a line whose product the customer's AI chose (Software.AIProduct): the program itself (IdentityAI), or only a
// part of the product's family (IdentityAIFamily: an agent, a client of it), which opens nothing.
const (
	IdentityAI       = "ai"
	IdentityAIFamily = "ai_family"
)

// The limits of the automatic identification.
const (
	identityAutoMax    = 100              // the most names one run asks about
	identityBatch      = 5                // the names of one AI call
	identityRunTimeout = 45 * time.Minute // up to 20 calls one after another; a reasoning model may take two minutes on one
	identityReasonMax  = 200
)

// The matches of fnd_identity.fit: the program is the chosen product itself, or only a part of its family (an agent, a client, a
// plugin, a driver of it). Only an exact match opens findings.
const (
	MatchExact  = "exact"
	MatchFamily = "family"
)

// The choices of fnd_identity.choice.
const (
	ChoiceProduct = "product"
	ChoiceNone    = "none"
	ChoiceUnsure  = "unsure"
)

// AIProduct is the catalogue product the customer's AI chose for a line (Software.AIProduct): the candidate's names as the catalogue
// stores them, and the name it is stored under.
type AIProduct struct {
	Vendor, Product string
	Record          bool   // a CVE record's product key without a CPE
	Kev             string // the exploited-list entry's own "vendor|product" when the product is one, else ""
	Title           string
	Publisher, Name string // IdentityKey of the line
	// Family: the AI said the program is only a part of the product's family (MatchFamily): stored and counted, it opens nothing.
	Family bool `json:",omitempty"`
	// Method is IdentityMetadata when the line's package metadata gave the product (metaidentity.go: Publisher is then the CNA,
	// metaPublisher, and Name the package's name), "" for the AI's choice. Both are weak alike: they only open.
	Method string `json:",omitempty"`
	// CPE is a CPE 2.3 name the product is also known by (the index's, metaidentity.go), "" when none.
	CPE string `json:",omitempty"`
	// Basis says which of the package's fields pointed at the vendor (an identity from metadata), "" otherwise.
	Basis string `json:",omitempty"`
	// Confirmed: a person confirmed the product for this line (an identity from metadata whose package reads as when they did,
	// confirmidentity.go); its names are then the line's own, not weak. nil otherwise.
	Confirmed *IdentityConfirmation `json:",omitempty"`
	// Shared: the product is the signed identity feed's (another Vedette box's AI chose it, community_identity.go), used because this
	// box's own AI has not answered for the name. Method stays IdentityAI: it is weak and only opens alike.
	Shared bool `json:",omitempty"`
	// Linked: the product is the NVD name a first-match check kept for the line's product (firstmatch.go): the line's own names reached
	// no CVE and the AI named this one, which NVD's CPE dictionary has. Method stays IdentityAI: it is weak and only opens alike.
	Linked bool `json:",omitempty"`
	// meta is the hash of what an identity from metadata rests on (metaHash), "" for the AI's.
	meta string
}

// method is the identity method of the choice: IdentityConfirmed, IdentityMetadata, IdentityAIFamily or IdentityAI.
func (p *AIProduct) method() string {
	switch {
	case p.Confirmed != nil:
		return IdentityConfirmed
	case p.Method == IdentityMetadata:
		return IdentityMetadata
	case p.Family:
		return IdentityAIFamily
	}
	return IdentityAI
}

// ids are the identities the matcher reads the chosen product by (marked weak, unless a person confirmed it for the line): its names
// as a CPE's (unless it is a record key) and as a CVE record's product key, and the names of its CPE when it has one.
func (p *AIProduct) ids() []identity {
	if p == nil || p.Family {
		return nil
	}
	v, pr := productid.Norm(p.Vendor), productid.Norm(p.Product)
	if v == "" || pr == "" {
		return nil
	}
	weak := p.Confirmed == nil
	out := []identity{{vendor: v, product: pr, record: true, weak: weak}}
	if !p.Record {
		out = append(out, identity{vendor: v, product: pr, weak: weak})
	}
	if cv, cp, ok := cpeVendorProduct(p.CPE); ok {
		if id := (identity{vendor: productid.Norm(cv), product: productid.Norm(cp), weak: weak}); id.ok() && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// note is the identity a finding opened through the product rests on (Evidence.Identity).
func (p *AIProduct) note() *IdentityNote {
	n := &IdentityNote{Method: cmpNonEmpty(p.Method, IdentityAI), Vendor: p.Vendor, Product: p.Product, Title: p.Title, Publisher: p.Publisher,
		Name: p.Name, Basis: p.Basis, Shared: p.Shared}
	if c := p.Confirmed; c != nil {
		n.ConfirmedBy, n.ConfirmedAt = c.By, c.At
	}
	return n
}

// Identifier is what the identification needs from outside findings (the binary's adapter over feeds and the ai module). nil: no
// identification (the AI module is off); the Checker's Ready and Budget say whether the AI can run and the automatic run is on.
type Identifier interface {
	// Products is every product the catalogue names, with its CVE counts: the only products a line may be given.
	Products(ctx context.Context) ([]CatalogueName, error)
	// Identify asks the AI to choose each item's product among its candidates (one call, the explain-finding job's profile and budget;
	// actor SystemUser is the automatic run, held to the daily number of automatic AI reads).
	Identify(ctx context.Context, actor string, req IdentifyRequest) (IdentifyAnswer, error)
	// PrivateNames are the names of the box's own devices and accounts: never sent inside a software name.
	PrivateNames(ctx context.Context) ([]string, error)
	// ReportPending says how many identification calls are still due (0: none), so the other automatic AI jobs leave that many of
	// today's reads to it, within its share.
	ReportPending(calls int)
	// ExampleCVE is one CVE the catalogue ties to a product key of a shared identification (kind communityfeed.KeyCPE, KeyRecord or
	// KeyKEV), the same for the same catalogue: the aggregator checks the key exists by it. "" when the catalogue ties none.
	ExampleCVE(ctx context.Context, kind, vendor, product string) (string, error)
}

// IdentifyRequest is the lines of one identification call.
type IdentifyRequest struct{ Items []IdentifyItem }

// IdentifyItem is one line asked about: its publisher, display name and version as read (names scrubbed), and its candidates.
type IdentifyItem struct {
	Index                    int
	Publisher, Name, Version string
	Candidates               []IdentifyCandidate
	// Ask is the name's question in the ai module's ledger (identityItem, identityPrint).
	Ask *AskQuery
}

// IdentifyCandidate is one product offered: its id in the request, its readable name, its catalogue names and CVE count.
type IdentifyCandidate struct {
	ID, Title, Product string // Product: "vendor:product" as the catalogue writes it
	CVEs               int
}

// IdentifyAnswer is the AI's answer: one choice per item (a candidate's id, none or unsure) with its reason.
type IdentifyAnswer struct {
	Choices    []IdentifyChoice
	Model      string
	ActivityID string
}

// IdentifyChoice is the AI's choice for one item: a candidate id, none or unsure; whether the program is the product itself or a part
// of its family (MatchExact, MatchFamily); and why.
type IdentifyChoice struct {
	Index                 int
	Choice, Match, Reason string
}

// SetIdentifier sets the door the identification goes through (the binary sets it once while wiring, before serving).
func (s *Service) SetIdentifier(id Identifier) { s.cfg.Identifier = id }

// identityRow is one row of fnd_identity.
type identityRow struct {
	Publisher, Name, Kind, Choice string
	Fit                           string // MatchExact or MatchFamily for a product, "" otherwise
	Vendor, Product               string
	Record                        bool
	Kev, Title, Reason            string
	Candidates, Model, ActivityID string
	By                            string
	At                            time.Time
}

func (r identityRow) product() CatalogueProduct {
	return CatalogueProduct{Vendor: r.Vendor, Product: r.Product, Record: r.Record, Kev: r.Kev, Title: r.Title}
}

// nameKey is a cleaned publisher and name (IdentityKey).
type nameKey struct{ publisher, name string }

// identities is fnd_identity as the match reads it: the AI's row per name, and the products a person rejected per name; and the
// identity feed's product per name (community_identity.go), read where the box's AI has no row.
type identities struct {
	ai         map[nameKey]identityRow
	shared     map[nameKey]communityfeed.IdentityKey
	sharedOK   bool                          // the identity feed was loaded when these were read (sharedSnapshot.loaded)
	listed     map[string]namemap.Entry      // the placed program names by hash (namemap.go)
	rejected   map[nameKey]map[string]bool   // CatalogueProduct.key
	rejectedBy map[nameKey]map[string]string // CatalogueProduct.key -> the person who rejected it
	confirmed  map[string]confirmedRow       // a person's confirmation of a line's metadata identity, by line (confirmidentity.go)
	links      map[string]firstRow           // the NVD name a first-match check kept, by product key (firstmatch.go)
}

// identityCache keeps fnd_identity in memory between its writes (every write goes through this service and drops it).
type identityCache struct {
	mu   sync.Mutex
	have *identities
	// dropped is told after every drop whose software the write may name otherwise (softwareNames; nil: any): what rests on what the
	// identities said of it is of an older state (watchParts)
	dropped func(names map[string]bool)
}

// drop forgets the kept identities after a write that may concern any software.
func (c *identityCache) drop() { c.dropNames(nil) }

// dropNames is drop after a write that concerns the software of these names alone (softwareNames).
func (c *identityCache) dropNames(names map[string]bool) {
	c.mu.Lock()
	c.have = nil
	c.mu.Unlock()
	if c.dropped != nil {
		c.dropped(names)
	}
}

// softwareNames are the names the identities of line s are found by: its cleaned publisher and name (aiProductOf) and its product (linkOf).
func softwareNames(s Software) []string {
	if pub, name, ok := IdentityKey(s); ok {
		return []string{nameKey{pub, name}.String(), productKey(s)}
	}
	return []string{productKey(s)}
}

func (k nameKey) String() string { return k.publisher + "\x1f" + k.name }

// identities reads fnd_identity, from memory when no write happened since the last read.
func (s *Service) identities(ctx context.Context) (*identities, error) {
	s.idCache.mu.Lock()
	defer s.idCache.mu.Unlock()
	if s.idCache.have != nil {
		return s.idCache.have, nil
	}
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT publisher, name, kind, choice, fit, vendor, product, record, kev, title, reason, candidates, model,
		ifnull(activity_id, ''), by, at FROM fnd_identity`)
	if err != nil {
		return nil, fmt.Errorf("findings: reading identities: %w", err)
	}
	defer func() { _ = rows.Close() }()
	snap := s.sharedIDs.current()
	out := &identities{ai: map[nameKey]identityRow{}, shared: snap.by, sharedOK: snap.loaded, listed: snap.listed, rejected: map[nameKey]map[string]bool{}, rejectedBy: map[nameKey]map[string]string{}}
	for rows.Next() {
		var r identityRow
		var at string
		if err := rows.Scan(&r.Publisher, &r.Name, &r.Kind, &r.Choice, &r.Fit, &r.Vendor, &r.Product, &r.Record, &r.Kev, &r.Title, &r.Reason, &r.Candidates,
			&r.Model, &r.ActivityID, &r.By, &at); err != nil {
			return nil, fmt.Errorf("findings: reading identities: %w", err)
		}
		if r.At, err = parseTS(at); err != nil {
			return nil, fmt.Errorf("findings: reading identities: %w", err)
		}
		k := nameKey{r.Publisher, r.Name}
		if r.Kind == "rejected" {
			if out.rejected[k] == nil {
				out.rejected[k], out.rejectedBy[k] = map[string]bool{}, map[string]string{}
			}
			out.rejected[k][r.product().key()], out.rejectedBy[k][r.product().key()] = true, r.By
			continue
		}
		out.ai[k] = r
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("findings: reading identities: %w", err)
	}
	if out.confirmed, err = readConfirmed(ctx, s.cfg.DB.Reader()); err != nil {
		return nil, err
	}
	if out.links, err = readFirstLinks(ctx, s.cfg.DB.Reader()); err != nil {
		return nil, err
	}
	s.idCache.have = out
	return out, nil
}

// aiProductOf is the product the AI chose for line sw of a device of operating system osName (Family set when it is only a part of
// that product's family), nil when it chose none, a person rejected it, or the line has names of its own that standard data reads (a
// CPE, a distribution's own package, a catalogue alias). A package is the AI's only when it is a vendor's (aiPackage). When this box's
// AI has no answer for the name, the identity feed's product for it (Shared), unless a person said the name is not that product: the
// box's own answer, a product, none or unsure, always wins over the feed's.
func (ids *identities) aiProductOf(sw Software, osName string) *AIProduct {
	if len(ids.ai) == 0 && len(ids.shared) == 0 && len(ids.listed) == 0 || sw.CPE != "" || sw.Guess ||
		len(aliasesOf(sw.Vendor, sw.Product)) > 0 {
		return nil
	}
	if !aiPackage(sw) || sw.Packaged && newSWInfo(sw, osName).pkgBuilt() {
		return nil
	}
	pub, name, ok := IdentityKey(sw)
	if !ok {
		return nil
	}
	k := nameKey{pub, name}
	r, ok := ids.ai[k]
	if !ok || r.Choice != ChoiceProduct { // the placed names, after the box's own product and before anything else
		if p, listed := ids.listedOf(&sw, k); listed {
			return p
		}
	}
	if !ok {
		if sh, ok := ids.shared[k]; ok && !ids.rejected[k][productid.NormKey(sh.Vendor, sh.Product)] {
			return sharedProduct(sh, pub, name)
		}
		return nil
	}
	if r.Choice != ChoiceProduct || ids.rejected[k][r.product().key()] {
		return nil
	}
	return &AIProduct{Vendor: r.Vendor, Product: r.Product, Record: r.Record, Kev: r.Kev, Title: cmpNonEmpty(r.Title, titleOf(r.product())),
		Publisher: pub, Name: name, Family: r.Fit == MatchFamily}
}

// withAIProducts gives each line of a the product chosen for it (Software.AIProduct): the one its package metadata names
// (metaidentity.go), else the one the AI chose. The rows are copied before any is changed: the inventory's answer may be shared.
func (s *Service) withAIProducts(ctx context.Context, a *Asset) error {
	ids, err := s.identities(ctx)
	if err != nil {
		return err
	}
	if len(ids.rejectedBy) > 0 {
		a.rejectedBy = ids.rejectedBy
	}
	// core hands over the placed names before the identity feed, so once the feed is loaded both are
	a.sharedGone = sharedGone{loaded: ids.sharedOK, own: ids.ai}
	if s.cfg.Makers == nil && len(ids.ai) == 0 && len(ids.shared) == 0 && len(ids.listed) == 0 && len(ids.links) == 0 {
		return nil
	}
	sws := slices.Clone(a.Software)
	changed, err := s.withMetaProducts(ctx, sws, a.OS, ids)
	if err != nil {
		return err
	}
	for i := range sws {
		if p := sws[i].AIProduct; p != nil {
			if c, ok := ids.confirmed[sws[i].ID]; ok && p.meta != "" && c.meta == p.meta { // confirmed, and the package reads as then
				p.Confirmed = &IdentityConfirmation{By: c.by, At: c.at}
			}
			continue // its metadata names its product: the AI is not asked about it
		}
		p := ids.aiProductOf(sws[i], a.OS)
		if l := ids.linkOf(sws[i]); l != nil && (p == nil || ids.linkFirst(sws[i], p)) { // the NVD name a first-match check kept
			p = l
		}
		if p != nil {
			sws[i].AIProduct, changed = p, true
		}
	}
	if changed {
		a.Software = sws
	}
	return nil
}

// linkFirst says the first-match link of line s's product answered before p, the product the identification chose for s's name (or the
// identity feed's: another box's AI, which this box's own answer always wins over): the older answer is the line's, so a later answer of
// the other job, reached through another line of the same name, never takes the line's product away, and a box that stored both keeps
// the first (one answer per line, whichever job answered first).
func (ids *identities) linkFirst(s Software, p *AIProduct) bool {
	if p.Shared {
		return true
	}
	r, ok := ids.ai[nameKey{p.Publisher, p.Name}]
	l := ids.links[productKey(s)]
	return !ok || !r.At.Before(l.at)
}

// identityRejectedBy is the person who said the software of f is not the product the AI chose for it ("Not this product"), "" when f
// does not rest on the AI's choice or nobody rejected that product.
func identityRejectedBy(a Asset, f Finding) string {
	if f.Evidence == nil || f.Evidence.Identity == nil || !weakMethod(f.Evidence.Identity.Method) {
		return ""
	}
	n := f.Evidence.Identity
	return a.rejectedBy[nameKey{n.Publisher, n.Name}][productid.NormKey(n.Vendor, n.Product)]
}

// aiInventory is the inventory as every match of this service reads it: MatchInput's lines carry the product the AI chose for them,
// so the match pass, a single device's match and every list that matches again agree. A failed read of the choices fails the read of
// the device: a match without them would close what they opened.
type aiInventory struct {
	Inventory
	s *Service
}

func (i aiInventory) MatchInput(ctx context.Context, assetID string) (Asset, bool, error) {
	a, ok, err := i.Inventory.MatchInput(ctx, assetID)
	readsRows(ctx, a.Software)
	if err != nil || !ok {
		return a, ok, err
	}
	if err := i.s.withAIProducts(ctx, &a); err != nil {
		return Asset{}, false, err
	}
	return a, true, nil
}

// identityAsk is one unidentified line as the identification asks about it: its name key, and its names and version as read; and, when
// its package metadata points at vendors without naming one product (metaTie), those vendors as the AI is told who published it
// (maker) and their products, offered first (index). link is the product key a first-match link of the line would be stored under
// (identities.linkOf), "" for a line no link applies to.
type identityAsk struct {
	key                               nameKey
	vendor, product, display, version string
	maker                             string
	index                             []CatalogueProduct
	link                              string
	agent                             bool // an agent listed the program (not a name a person typed or a device said of itself)
}

// unlinkedOf is line s of a match as the identification asks about it, when s has no identity of its own (none, or only the AI's) and
// its version is the device's or a person's word (only such a version may open a finding on no exploited list): ok false otherwise. A
// line the AI identified is asked again only when its product leaves the candidates (identify). A line a first-match check linked is
// not asked: the link is the AI's answer for the line (firstmatch.go), one answer per line whichever job asked first.
func unlinkedOf(s Software, in swInfo, method string) (identityAsk, bool) {
	if method != IdentityNone && method != IdentityAI && method != IdentityAIFamily || s.Guess || !in.given || !trustedReading(s) || !aiPackage(s) {
		return identityAsk{}, false
	}
	if p := s.AIProduct; p != nil && p.Linked {
		return identityAsk{}, false
	}
	pub, name, ok := IdentityKey(s)
	if !ok {
		return identityAsk{}, false
	}
	ask := identityAsk{key: nameKey{pub, name}, vendor: s.Vendor, product: s.Product, display: s.Display, version: s.Version, agent: s.builtBy() == "agent"}
	if !s.Packaged && s.Source != "agent" { // the lines linkOf gives a link to
		ask.link = productKey(s)
	}
	if t := s.metaTie; t != nil {
		ask.maker, ask.index = t.maker, t.cands
	}
	return ask, true
}

// aiPackage says the AI may identify line s as far as its packaging goes: a program that is no package, or a package another party
// than the distribution built as its package manager tells (PkgOrigin vendor) or whose metadata points at vendors (metaTie). A
// distribution's package, even one whose release has no distribution revision (a native package such as a metapackage), is not:
// the distribution's data speaks for it, and an AI's product for it (the distribution itself) would only repeat the device's own OS.
func aiPackage(s Software) bool {
	return !s.Packaged || s.PkgOrigin == observe.OriginVendor || s.metaTie != nil
}

// aiLines is the names (IdentityKey) of the lines an automatic AI job asks about now. The identification of software and the
// first-match check start side by side after a match pass and may hold the same line: each takes a line's name before its call and
// leaves a name the other holds; the other's answer, stored before it lets the name go, is then read instead of asked (one AI answer
// per line, whichever job asks first).
type aiLines struct {
	mu sync.Mutex
	by map[nameKey]string
}

// take marks for job each name of keys no other job holds, and says which it took. A line with no name (the zero key) is always
// taken: only the first-match check asks about such a line.
func (l *aiLines) take(job string, keys []nameKey) []bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]bool, len(keys))
	for i, k := range keys {
		if k == (nameKey{}) {
			out[i] = true
			continue
		}
		if j, ok := l.by[k]; ok && j != job {
			continue
		}
		if l.by == nil {
			l.by = map[nameKey]string{}
		}
		l.by[k], out[i] = job, true
	}
	return out
}

// leave lets go of the names of keys job holds.
func (l *aiLines) leave(job string, keys []nameKey) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		if l.by[k] == job {
			delete(l.by, k)
		}
	}
}

// identityState is the one identification run at a time.
type identityState struct {
	mu      sync.Mutex
	running bool
}

// passedOver are the devices whose match went on while the products chosen for their lines moved (sameReading). A run that chooses products
// matches the devices it knew when it began again; each one left here is matched again too, whatever chose the product.
type passedOver struct {
	mu  sync.Mutex
	ids map[string]bool
}

// passOver notes whether the match of device just written stands for older products of its lines (named). The runs under way match it
// again when they end (matchPassedOver); with none, the match pass does now: the device reads otherwise than its stamp says.
func (s *Service) passOver(device string, named bool) {
	s.passed.mu.Lock()
	if named {
		if s.passed.ids == nil {
			s.passed.ids = map[string]bool{}
		}
		s.passed.ids[device] = true
	} else {
		delete(s.passed.ids, device)
	}
	s.passed.mu.Unlock()
	if named && !s.choosing() {
		s.NoteNews()
	}
}

// choosing says whether a run that chooses products for software is under way: the identification or the first-match check.
func (s *Service) choosing() bool {
	s.ident.mu.Lock()
	ident := s.ident.running
	s.ident.mu.Unlock()
	s.first.mu.Lock()
	defer s.first.mu.Unlock()
	return ident || s.first.running
}

// matchPassedOver matches the devices passed over again, at the end of a run; while another run is under way, its end does.
func (s *Service) matchPassedOver(ctx context.Context) {
	if s.choosing() {
		return
	}
	s.passed.mu.Lock()
	ids := slices.Sorted(maps.Keys(s.passed.ids))
	s.passed.ids = nil
	s.passed.mu.Unlock()
	s.rematch(ctx, ids, "its software was identified while it was matched")
}

// AutoIdentify starts the identification of the lines the last match pass left without an identity, in the background: when the AI can
// run, the automatic run is on and today's automatic reads for it are not used up. It returns whether a run started; nothing happens
// while another runs. Held by the budget, it leaves the last report of pending calls as it was (identify makes them).
func (s *Service) AutoIdentify(ctx context.Context) bool {
	if s.cfg.Identifier == nil || s.cfg.Checker == nil || s.cfg.Checker.Ready(ctx) != nil {
		return false
	}
	if b := s.cfg.Checker.Budget(ctx); !b.Auto || b.IdentifyReached {
		return false
	}
	asks, devices := s.covers.unlinked()
	if len(asks) == 0 {
		s.cfg.Identifier.ReportPending(0) // no line waits for a name: nothing to hold reads for
		return false
	}
	s.ident.mu.Lock()
	if s.ident.running {
		s.ident.mu.Unlock()
		return false
	}
	s.ident.running = true
	s.ident.mu.Unlock()
	go func() {
		bg, cancel := context.WithTimeout(store.Detach(ctx), identityRunTimeout)
		defer cancel()
		func() {
			defer func() {
				s.ident.mu.Lock()
				s.ident.running = false
				s.ident.mu.Unlock()
			}()
			if _, err := s.identify(bg, asks, devices); err != nil {
				s.cfg.Log.WarnContext(bg, "findings: the identification of software failed", "error", err)
			}
		}()
		s.matchPassedOver(bg)
	}()
	return true
}

// identityDue is one name to ask about, with its candidates and its question; alone: a call of its own (a batch it was in failed in
// a way one name may cause).
type identityDue struct {
	ask   identityAsk
	cands []identityCandidate
	q     AskQuery
	alone bool
}

// identityItem is the question key of a name: what one identification answers.
func identityItem(k nameKey) string { return k.publisher + "\x1f" + k.name }

// identityPrint is the fingerprint of what an identification of a name reads beyond the name: the products a person said it is not,
// and, for an answer that named a product, whether the catalogue still offers it. The candidates coming and going with the catalogue
// (CVE counts, new products of the same words) and the age of the answer ask nothing (the measure of the candidate list's monthly churn
// is in the change that made this rule).
func identityPrint(rejected map[string]bool, r identityRow, stored bool, cands []identityCandidate) string {
	parts := []string{"if1"}
	parts = append(parts, slices.Sorted(maps.Keys(rejected))...)
	if stored && r.Choice == ChoiceProduct && !slices.ContainsFunc(cands, func(c identityCandidate) bool { return c.Product.key() == r.product().key() }) {
		parts = append(parts, "gone:"+r.product().key())
	}
	return hashHex(strings.Join(parts, "\x1f"))
}

// identityTag is how a stored answer names the print it was made for (fnd_identity.candidates): another print's answer is not this
// one's.
func identityTag(input string) string { return "p1:" + input[:32] }

// identify asks the AI about the names of asks that are due (identityAsks), the names whose candidates include an exploited-list product
// first, then the most CVEs; stores what the box verified, and matches again the devices (devices: by name) whose lines got a product.
// It returns how many names got one that opens. A budget or a missing profile stops it; what was stored stays. A call that fails after
// it was sent leaves its names to the ledger's wait and the run goes on with the next names; aiFailStreak such calls in a row
// (a hook's refusal of a call's text aside) stop it. It reports the calls the names due need (Identifier.ReportPending, at most one
// run's) before it asks, and again when it ends, the calls of the names no call took: pending after today's reads ran out, none after
// a stop of an AI that cannot run, so a lasting failure holds no read of the other jobs.
func (s *Service) identify(ctx context.Context, asks []identityAsk, devices map[nameKey][]string) (int, error) {
	names, err := s.cfg.Identifier.Products(ctx)
	if err != nil {
		return 0, err
	}
	ix := newProductIndex(mergeCatalogue(names))
	ids, err := s.identities(ctx)
	if err != nil {
		return 0, err
	}
	now := s.now()
	var due []identityDue
	for _, a := range asks {
		if ids.linked(a) {
			continue // a first-match check linked the line since the pass: its link is the AI's answer
		}
		if _, listed := ids.listedOf(nil, a.key); listed {
			continue // the project's feed run placed this name: nobody pays to have it read again
		}
		cands := withIndex(a.index, ix.identityCandidates(strings.Fields(a.key.publisher), strings.Fields(a.key.name), ids.rejected[a.key]),
			ids.rejected[a.key])
		if len(cands) == 0 {
			continue // no catalogue product shares a word with it and its metadata names none: it stays none, and nothing is asked
		}
		r, stored := ids.ai[a.key]
		pr := identityPrint(ids.rejected[a.key], r, stored, cands)
		due = append(due, identityDue{ask: a, cands: cands, q: AskQuery{Item: identityItem(a.key), Print: pr, Have: stored && r.Candidates == identityTag(pr)}})
	}
	due, err = s.identityAsks(ctx, due, ids)
	if err != nil {
		return 0, err
	}
	_ = now
	slices.SortStableFunc(due, func(a, b identityDue) int {
		_, sa := ids.shared[a.ask.key] // a name the identity feed covers goes last: it is asked when the budget allows, and the answer wins
		_, sb := ids.shared[b.ask.key]
		if sa != sb {
			if sb {
				return -1
			}
			return 1
		}
		ea, eb := exploitedCand(a.cands), exploitedCand(b.cands)
		if ea != eb {
			if ea {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(mostCVEs(b.cands), mostCVEs(a.cands)); c != 0 {
			return c
		}
		return cmp.Or(strings.Compare(a.ask.key.publisher, b.ask.key.publisher), strings.Compare(a.ask.key.name, b.ask.key.name))
	})
	if len(due) == 0 {
		s.cfg.Identifier.ReportPending(0)
		return 0, nil
	}
	pending := len(due) // the names due that no call has taken yet, the ones past this run's cap too
	s.cfg.Identifier.ReportPending(identityCalls(pending))
	defer func() { s.cfg.Identifier.ReportPending(identityCalls(pending)) }()
	if len(due) > identityAutoMax {
		due = due[:identityAutoMax]
	}
	private, err := s.cfg.Identifier.PrivateNames(ctx)
	if err != nil {
		return 0, err
	}
	scrub := newScrubber(private, commonProductWords(names))
	linked := 0
	touched := map[string]bool{}
	streak := 0 // calls in a row that failed with no answer between (aiFailStreak, as the reading of advisories)
	for _, batch := range identityBatches(due) {
		batch, keys, left, err := s.identityTake(ctx, batch)
		if err != nil {
			return linked, err
		}
		pending -= left
		if len(batch) == 0 {
			continue
		}
		req := IdentifyRequest{}
		for k, d := range batch {
			it := IdentifyItem{Index: k + 1, Publisher: scrub.clean(cmpNonEmpty(d.ask.maker, d.ask.vendor)), Name: scrub.clean(cmpNonEmpty(d.ask.display, d.ask.product)),
				Version: scrub.clean(d.ask.version), Ask: &d.q}
			for _, c := range d.cands {
				it.Candidates = append(it.Candidates, IdentifyCandidate{ID: c.ID, Title: c.Title, Product: c.Product.Vendor + ":" + c.Product.Product, CVEs: c.Product.CVEs})
			}
			req.Items = append(req.Items, it)
		}
		ans, err := s.cfg.Identifier.Identify(ctx, SystemUser, req)
		if err != nil {
			s.aiLines.leave(AskKindSoftware, keys)
			if stop := (*CheckStop)(nil); errors.As(err, &stop) {
				if !stop.DailyReads { // the AI cannot run now: nothing is held for it, the next run reports again
					pending = 0
				}
				break // no profile, or a budget: what was stored stays, the rest waits for the next pass
			}
			pending -= len(batch) // a call that reached the provider and failed: the ledger keeps when its names may be asked again
			s.cfg.Log.WarnContext(ctx, "findings: an identification call failed; the AI module keeps when its software is asked again", "names", len(batch), "error", err)
			if refused := (*ItemRefused)(nil); !errors.As(err, &refused) || refused.Systemic {
				streak++
			}
			if streak >= aiFailStreak { // the AI answers nothing at all: the names left wait for the next pass
				s.cfg.Log.WarnContext(ctx, "findings: the identification stopped after failed calls in a row", "calls", streak)
				break
			}
			continue
		}
		streak = 0
		pending -= len(batch)
		rows := verifyChoices(batch, ans, now)
		err = s.storeIdentities(ctx, rows)
		s.aiLines.leave(AskKindSoftware, keys) // after the store: the first-match check reads the answer from here on
		if err != nil {
			return linked, err
		}
		if l := s.ledger(); l != nil {
			qs := make([]AskQuery, len(batch))
			for k, d := range batch {
				qs[k] = d.q
			}
			if err := l.AskDone(ctx, AskKindSoftware, qs); err != nil {
				s.cfg.Log.WarnContext(ctx, "findings: recording kept identifications failed", "error", err)
			}
		}
		for _, r := range rows {
			k := nameKey{r.Publisher, r.Name}
			opens := r.Choice == ChoiceProduct && r.Fit == MatchExact
			if opens {
				linked++
			}
			if _, shared := ids.shared[k]; opens || shared { // the box's own answer replaces the feed's product for the name, whatever it is
				for _, d := range devices[k] {
					touched[d] = true
				}
			}
		}
	}
	s.rematch(ctx, slices.Sorted(maps.Keys(touched)), "its software was identified") // the new answers apply now, through the match (the one detection writer)
	return linked, nil
}

// identityTake is the names of batch the identification asks about now: it takes each name (aiLines) and leaves one the first-match
// check holds or linked since the run began (read after the take, so a link stored before the other job let the name go is seen),
// with the names it took and how many it left.
func (s *Service) identityTake(ctx context.Context, batch []identityDue) ([]identityDue, []nameKey, int, error) {
	keys := make([]nameKey, len(batch))
	for i, d := range batch {
		keys[i] = d.ask.key
	}
	took := s.aiLines.take(AskKindSoftware, keys)
	ids, err := s.identities(ctx)
	if err != nil {
		s.aiLines.leave(AskKindSoftware, keys)
		return nil, nil, 0, err
	}
	var out []identityDue
	var held, free []nameKey
	for i, d := range batch {
		switch {
		case !took[i]:
		case ids.linked(d.ask):
			free = append(free, d.ask.key)
		default:
			out, held = append(out, d), append(held, d.ask.key)
		}
	}
	s.aiLines.leave(AskKindSoftware, free)
	return out, held, len(batch) - len(out), nil
}

// linked says a first-match check linked the product of line a (identityAsk.link) and no person said a's name is not that product,
// while no product the identification chose for the name answered before it (linkFirst): the line has the AI's answer.
func (ids *identities) linked(a identityAsk) bool {
	l, ok := ids.links[a.link]
	if !ok || a.link == "" || ids.rejected[a.key][productid.NormKey(l.vendor, l.name)] {
		return false
	}
	r, ok := ids.ai[a.key]
	return !ok || r.Choice != ChoiceProduct || ids.rejected[a.key][r.product().key()] || !r.At.Before(l.at)
}

// identityCalls is the calls n names due need, identityBatch a call, at most one run's (identityAutoMax): a larger backlog is reported
// again by every run, so the reads held for it never exceed what the next run can use.
func identityCalls(n int) int {
	return min((n+identityBatch-1)/identityBatch, identityAutoMax/identityBatch)
}

// identityAsks is the names of due the ai module's ledger lets the automatic identification ask: a name asked before for the same
// print is not asked again (none and unsure stay until a person rejects a product or the name's answer names a product the catalogue
// no longer offers); a failed one waits as the ledger says. A name answered before the ledger keeps its answer (adopted, not asked).
// Without a ledger, a name is asked when the box holds no answer made for its print.
func (s *Service) identityAsks(ctx context.Context, due []identityDue, ids *identities) ([]identityDue, error) {
	l := s.ledger()
	if l == nil {
		return slices.DeleteFunc(due, func(d identityDue) bool { return d.q.Have }), nil
	}
	qs := make([]AskQuery, len(due))
	for i, d := range due {
		qs[i] = d.q
	}
	states, err := l.AskStates(ctx, AskKindSoftware, qs)
	if err != nil {
		return nil, err
	}
	var adopt []AskQuery
	var tagged []identityRow
	out := due[:0]
	for _, d := range due {
		st := states[d.q.Item]
		r, stored := ids.ai[d.ask.key]
		switch {
		case !st.Known && stored && !strings.HasPrefix(r.Candidates, "p1:") &&
			!(r.Choice == ChoiceProduct && !slices.ContainsFunc(d.cands, func(c identityCandidate) bool { return c.Product.key() == r.product().key() })):
			// an answer from before the ledger: it stands for this input, and is tagged with it so the next pass holds it as such
			adopt = append(adopt, d.q)
			r.Candidates = identityTag(d.q.Print)
			tagged = append(tagged, r)
		case st.Due:
			d.alone = st.Alone
			out = append(out, d)
		}
	}
	if err := l.AskAdopt(ctx, AskKindSoftware, adopt); err != nil {
		return nil, err
	}
	if err := s.tagIdentities(ctx, tagged); err != nil {
		return nil, err
	}
	return out, nil
}

// tagIdentities writes, on each stored answer, the print it now stands for (fnd_identity.candidates; identityTag).
func (s *Service) tagIdentities(ctx context.Context, rows []identityRow) error {
	if len(rows) == 0 {
		return nil
	}
	err := s.write(ctx, func(tx *sql.Tx, _ time.Time, _ func(string, any)) error {
		for _, r := range rows {
			if _, err := tx.ExecContext(ctx, `UPDATE fnd_identity SET candidates = ? WHERE publisher = ? AND name = ? AND kind = 'ai'`, r.Candidates, r.Publisher,
				r.Name); err != nil {
				return fmt.Errorf("findings: tagging an identity: %w", err)
			}
		}
		return nil
	})
	s.idCache.dropNames(map[string]bool{}) // the answers say what they said
	return err
}

// identityBatches cuts due into calls of identityBatch names, a name to be asked alone in a call of its own.
func identityBatches(due []identityDue) [][]identityDue {
	var out [][]identityDue
	var cur []identityDue
	for _, d := range due {
		if d.alone {
			out = append(out, []identityDue{d})
			continue
		}
		if cur = append(cur, d); len(cur) == identityBatch {
			out, cur = append(out, cur), nil
		}
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

func exploitedCand(cs []identityCandidate) bool {
	return slices.ContainsFunc(cs, func(c identityCandidate) bool { return c.Product.Exploited > 0 })
}

func mostCVEs(cs []identityCandidate) int {
	n := 0
	for _, c := range cs {
		n = max(n, c.Product.CVEs)
	}
	return n
}

// verifyChoices is the rows the box keeps of the AI's answer for a batch: a product only when its id is one the item was offered and
// its name shares a word that may tell the product with the line's name; none and unsure as they are; a choice that is neither (an id
// not offered, a product that fails the check, no answer for the item) is kept as unsure with the box's own reason, so the same
// candidates are not asked again for the same input (the ledger). A product the AI did not say is the program itself is a family match.
func verifyChoices(batch []identityDue, ans IdentifyAnswer, now time.Time) []identityRow {
	by := map[int]IdentifyChoice{}
	for _, c := range ans.Choices {
		if _, ok := by[c.Index]; !ok {
			by[c.Index] = c
		}
	}
	out := make([]identityRow, 0, len(batch))
	for k, d := range batch {
		r := identityRow{Publisher: d.ask.key.publisher, Name: d.ask.key.name, Kind: "ai", Choice: ChoiceUnsure, Candidates: identityTag(d.q.Print),
			Model: clipRunes(ans.Model, 80), ActivityID: ans.ActivityID, By: SystemUser, At: now}
		c, ok := by[k+1]
		switch {
		case !ok:
			r.Reason = "The AI gave no answer for this software."
		case c.Choice == ChoiceNone || c.Choice == ChoiceUnsure:
			r.Choice, r.Reason = c.Choice, oneLine(c.Reason, identityReasonMax)
		default:
			r.Reason = "The AI chose a product it was not offered."
			for _, cand := range d.cands {
				if cand.ID != c.Choice {
					continue
				}
				if !sharesNameWord(cand.Product.Product, strings.Fields(d.ask.key.name)) && (!cand.index || !sharesNameWord(cand.Title, strings.Fields(d.ask.key.name))) {
					r.Reason = "The AI chose a product whose name shares no word with the software's."
					break
				}
				p := cand.Product
				r.Choice, r.Fit, r.Reason = ChoiceProduct, MatchExact, oneLine(c.Reason, identityReasonMax)
				if c.Match != MatchExact { // only the program itself opens: a part of the family, or no word on it, opens nothing
					r.Fit = MatchFamily
				}
				r.Vendor, r.Product, r.Record, r.Kev, r.Title = clipRunes(p.Vendor, 200), clipRunes(p.Product, 200), p.Record, clipRunes(p.Kev, 400), clipRunes(cand.Title, 200)
			}
		}
		out = append(out, r)
	}
	return out
}

// storeIdentities writes the AI's rows (one per name: a new answer replaces the last) and drops the kept copy.
func (s *Service) storeIdentities(ctx context.Context, rows []identityRow) error {
	if len(rows) == 0 {
		return nil
	}
	err := s.write(ctx, func(tx *sql.Tx, _ time.Time, _ func(string, any)) error {
		for _, r := range rows {
			if _, err := tx.ExecContext(ctx, `DELETE FROM fnd_identity WHERE publisher = ? AND name = ? AND kind = 'ai'`, r.Publisher, r.Name); err != nil {
				return fmt.Errorf("findings: storing an identity: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO fnd_identity (publisher, name, kind, choice, fit, vendor, product, record, kev, title, reason, candidates,
				model, activity_id, by, at) VALUES (?, ?, 'ai', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULLIF(?, ''), ?, ?)`, r.Publisher, r.Name, r.Choice, r.Fit, r.Vendor,
				r.Product, r.Record, r.Kev, r.Title, r.Reason, r.Candidates, r.Model, clipRunes(r.ActivityID, 96), r.By, store.FormatTS(r.At)); err != nil {
				return fmt.Errorf("findings: storing an identity: %w", err)
			}
		}
		return nil
	})
	names := map[string]bool{}
	for _, r := range rows {
		names[nameKey{r.Publisher, r.Name}.String()] = true
	}
	s.idCache.dropNames(names)
	return err
}

// weakMethod says an identity method is a chosen product's (the AI's or the package metadata's): only such an identity opens a
// finding a person can undo with "Not this product".
func weakMethod(m string) bool { return m == IdentityAI || m == IdentityMetadata }

// ErrNoIdentity says the finding does not rest on the AI's identification of its software.
var ErrNoIdentity = &APIError{"not_found", 404, "This finding does not rest on the AI's identification of its software."}

// RejectIdentity is a person's "Not this product" on a finding opened through the AI's identification of its software: the product is
// stored as not this software's for its name (every device, audited), the AI's choice is dropped, and the finding's device and every
// device whose last match had a line of that name are matched again at once (the findings close as a correction of
// the box's data; any other device follows at its next match, whose input the rejection changed). The AI may be asked again; that product
// is never offered for the name again. On a finding its package metadata opened (IdentityMetadata) it is the same, per package name and
// CNA: the metadata never gives that package the product again (it goes to the AI with the vendor's other products).
func (s *Service) RejectIdentity(ctx context.Context, findingID, user string) error {
	if err := ValidUser(user); err != nil {
		return err
	}
	f, err := loadFinding(ctx, s.cfg.DB.Reader(), findingID)
	if err != nil {
		return err
	}
	if f.Evidence == nil || f.Evidence.Identity == nil || !weakMethod(f.Evidence.Identity.Method) {
		return ErrNoIdentity
	}
	n := *f.Evidence.Identity
	action, as := "findings.ai_identity_rejected", "as the AI chose"
	switch {
	case n.Method == IdentityMetadata:
		action, as = "findings.metadata_identity_rejected", "as its package metadata pointed at"
	case n.Basis == basisListed:
		as = "as the Vedette project's daily AI reading of program names placed it"
	case n.Shared:
		as = "as another Vedette box's AI chose (a shared identification)"
	}
	var devices []string
	err = s.write(ctx, func(tx *sql.Tx, now time.Time, _ func(string, any)) error {
		var r identityRow
		err := tx.QueryRowContext(ctx, `SELECT record, kev, title FROM fnd_identity WHERE publisher = ? AND name = ? AND kind = 'ai' AND vendor = ? AND product = ?`,
			n.Publisher, n.Name, n.Vendor, n.Product).Scan(&r.Record, &r.Kev, &r.Title)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("findings: reading an identity: %w", err)
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO fnd_identity (publisher, name, kind, choice, vendor, product, record, kev, title, by, at)
			VALUES (?, ?, 'rejected', 'product', ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, n.Publisher, n.Name, n.Vendor, n.Product, r.Record, r.Kev,
			clipRunes(cmpNonEmpty(r.Title, n.Title), 200), user, store.FormatTS(now))
		if err != nil {
			return fmt.Errorf("findings: storing a rejected identity: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM fnd_identity_confirmed WHERE publisher = ? AND name = ? AND vendor = ? AND product = ?`,
			n.Publisher, n.Name, n.Vendor, n.Product); err != nil { // the person's latest word wins over a confirmation
			return fmt.Errorf("findings: dropping a confirmed identity: %w", err)
		}
		if added, _ := res.RowsAffected(); added == 0 {
			return nil // rejected before: nothing changes
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM fnd_identity WHERE publisher = ? AND name = ? AND kind = 'ai' AND vendor = ? AND product = ?`,
			n.Publisher, n.Name, n.Vendor, n.Product); err != nil {
			return fmt.Errorf("findings: dropping an identity: %w", err)
		}
		devices = slices.Compact(slices.Sorted(slices.Values(append(s.covers.withName(nameKey{n.Publisher, n.Name}), f.AssetID))))
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: action, Target: f.ID,
			Detail: clipBytes(fmt.Sprintf("%s: the software %q is not %s (%s:%s), %s; applies to every device with it", f.CVE, n.Name,
				cmpNonEmpty(n.Title, n.Product), n.Vendor, n.Product, as), 500)})
	})
	s.idCache.drop()
	if err != nil {
		return err
	}
	s.rematch(ctx, devices, "a rejected identity")
	return nil
}

// identityReason is the AI's reason and model for the choice a finding rests on, "" when it is no longer stored.
func identityReason(ctx context.Context, q querier, n IdentityNote) (reason, model string, err error) {
	err = q.QueryRowContext(ctx, `SELECT reason, model FROM fnd_identity WHERE publisher = ? AND name = ? AND kind = 'ai' AND vendor = ? AND product = ?`,
		n.Publisher, n.Name, n.Vendor, n.Product).Scan(&reason, &model)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return reason, model, err
}

// scrubber replaces, in a software name sent to the AI, what could name the customer: the box's own device and account names (whole
// words, case-insensitive, at least three characters), email addresses and a user's folder in a path.
type scrubber struct{ names *regexp.Regexp }

var (
	reEmail    = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	reUserPath = regexp.MustCompile(`(?i)(\\users\\|/users/|/home/|\\documents and settings\\)[^\\/)"]+`) // a folder name may have spaces
)

func newScrubber(private []string, common map[string]bool) scrubber {
	var parts []string
	seen := map[string]bool{}
	add := func(n string) {
		if len([]rune(n)) < 3 || seen[strings.ToLower(n)] || commonName(n, common) {
			return
		}
		seen[strings.ToLower(n)] = true
		parts = append(parts, regexp.QuoteMeta(n))
	}
	for _, n := range private {
		n = strings.TrimSpace(n)
		add(n)
		if host, _, ok := strings.Cut(n, "."); ok && !strings.ContainsAny(n, "@ \t") {
			add(host) // a hostname's own name, as a software name writes it, without its domain
		}
	}
	if len(parts) == 0 {
		return scrubber{}
	}
	slices.SortFunc(parts, func(a, b string) int { return cmp.Compare(len(b), len(a)) }) // the longest first
	// a name may be written with the network's domain after it ("pc-7.branch.example"): the domain names the customer too
	return scrubber{names: regexp.MustCompile(`(?i)(^|[^\pL\pN])(` + strings.Join(parts, "|") + `)(?:\.[\pL\pN][\pL\pN-]*)*([^\pL\pN]|$)`)}
}

// commonProductMin is how many catalogue products must share a word for it to be a common product word (commonProductWords): "linux"
// names over a hundred, "server" hundreds, while a person's name names none or one.
const commonProductMin = 10

// commonWordMin is the shortest common product word: initials and short given names ("j", "max") never are.
const commonWordMin = 4

// commonProductWords are the words of at least commonWordMin letters that at least commonProductMin distinct catalogue products (by
// normalised vendor and product: a product named by a range, a record and the exploited list counts once) share in their names.
func commonProductWords(names []CatalogueName) map[string]bool {
	n := map[string]int{}
	products := map[string]bool{}
	for _, c := range names {
		k := productid.NormKey(c.Vendor, c.Product)
		if products[k] {
			continue
		}
		products[k] = true
		seen := map[string]bool{}
		for _, w := range strings.FieldsFunc(strings.ToLower(c.Vendor+" "+c.Product), notLetterOrDigit) {
			if len([]rune(w)) >= commonWordMin && !seen[w] {
				seen[w] = true
				n[w]++
			}
		}
	}
	out := map[string]bool{}
	for w, k := range n {
		if k >= commonProductMin {
			out[w] = true
		}
	}
	return out
}

// commonName says a private name is one common product word ("linux", "server"): it names products, not the customer, so a program's
// name keeps it. A name of more words ("Gold Shop" may name a business), with initials or a number, or a word few products share is
// not common.
func commonName(name string, common map[string]bool) bool {
	ws := strings.FieldsFunc(strings.ToLower(name), notLetterOrDigit)
	return len(ws) == 1 && common[ws[0]]
}

func notLetterOrDigit(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }

// clean is s as it may be sent.
func (sc scrubber) clean(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	s = reEmail.ReplaceAllString(s, "[email]")
	s = reUserPath.ReplaceAllString(s, "${1}[user]")
	if sc.names != nil {
		// a match takes the character after the name, so a name right after it is found by the next pass; the mark is no letter or
		// digit until the end, so no pass finds a name in it, and every pass that changes s shortens it
		for prev := ""; prev != s; {
			prev, s = s, sc.names.ReplaceAllString(s, "${1}\x00${3}")
		}
		s = strings.ReplaceAll(s, "\x00", "[name]")
	}
	return clipRunes(s, 200)
}
