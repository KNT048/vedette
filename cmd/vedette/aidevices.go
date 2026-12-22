package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/inventory"
)

// deviceReader is the inventory's DeviceReader (appliedai.go): the AI's reading of a device's texts and the readings it keeps from
// the ai module, the candidates from the feeds catalogue (the inventory imports neither). The ai module off, or its automatic reading
// off: the AI's values are not held.
type deviceReader struct {
	feeds *feeds.Store
	ai    *ai.Service
	reg   *modreg.Registry
	cands *deviceCandidates
}

var (
	_ inventory.DeviceReader = deviceReader{}
	_ inventory.AskLedger    = deviceReader{}
)

func (c deviceReader) State(ctx context.Context) (hold, ask bool) {
	if c.ai == nil || c.reg != nil && !c.reg.Enabled("ai") {
		return false, false
	}
	st := c.ai.AutoReadState(ctx)
	if !st.Auto {
		return false, false
	}
	if c.ai.Ready(ai.JobExplainFinding) != nil { // no profile for the job: the kept readings stay, nothing is asked
		return true, false
	}
	return true, st.Left > 0 && st.IdentifyLeft > 0 && !st.Paused
}

// ReportPending tells the ai module how many calls the reading of device texts still needs (AutoRead.Reserved).
func (c deviceReader) ReportPending(calls int) {
	if c.ai != nil {
		c.ai.ReportIdentifyPending(ai.IdentifyDevices, calls)
	}
}

func (c deviceReader) Read(ctx context.Context, items []inventory.TextAsk) ([]inventory.TextReading, error) {
	xs := make([]ai.DeviceTextItem, len(items))
	for i, it := range items {
		x := ai.DeviceTextItem{Index: it.Index, Kind: it.Kind, Text: it.Text}
		if it.Ask != nil {
			x.Ask = &ai.AskQuery{Asked: ai.Asked{Kind: ai.AskDeviceText, Item: it.Ask.Item, Print: it.Ask.Print}, Have: it.Ask.Have}
		}
		for _, cand := range it.Candidates {
			x.Candidates = append(x.Candidates, ai.DeviceCandidate{ID: cand.ID, Title: cand.Title, Product: cand.Product})
		}
		xs[i] = x
	}
	ans, err := c.ai.IdentifyDevices(ctx, "system", xs)
	if errors.Is(err, ai.ErrDailyReads) {
		return nil, fmt.Errorf("%w: %w", inventory.ErrReadsUsedUp, err) // its texts stay pending
	}
	if err != nil {
		return nil, err
	}
	out := make([]inventory.TextReading, len(ans.Readings))
	for i, r := range ans.Readings {
		out[i] = inventory.TextReading{Index: r.Index, CannotTell: r.CannotTell, Maker: r.Maker, Model: r.Model, Version: r.Version, Product: r.Product,
			Type: r.Type, CouldBe: r.CouldBe, Confidence: r.Confidence}
	}
	return out, nil
}

func (c deviceReader) Kept(ctx context.Context, hashes []string) (map[string]inventory.KeptReading, error) {
	got, err := c.ai.DeviceReadings(ctx, hashes)
	if err != nil {
		return nil, err
	}
	out := make(map[string]inventory.KeptReading, len(got))
	for h, r := range got {
		out[h] = inventory.KeptReading{Hash: r.Hash, Set: r.Set, At: r.At, CannotTell: r.CannotTell, Maker: r.Maker, Model: r.Model, Version: r.Version,
			Product: r.Product, Type: r.Type, CouldBe: r.CouldBe, Confidence: r.Confidence}
	}
	return out, nil
}

func (c deviceReader) Keep(ctx context.Context, rs []inventory.KeptReading) error {
	out := make([]ai.KeptDeviceReading, len(rs))
	for i, r := range rs {
		out[i] = ai.KeptDeviceReading{Hash: r.Hash, Set: r.Set, At: r.At, CannotTell: r.CannotTell, Maker: r.Maker, Model: r.Model, Version: r.Version,
			Product: r.Product, Type: r.Type, CouldBe: r.CouldBe, Confidence: r.Confidence}
	}
	return c.ai.KeepDeviceReadings(ctx, out)
}

// The ledger of the texts' questions (inventory.AskLedger over the ai module's).

func deviceAsked(qs []inventory.AskQuery) []ai.AskQuery {
	out := make([]ai.AskQuery, len(qs))
	for i, q := range qs {
		out[i] = ai.AskQuery{Asked: ai.Asked{Kind: ai.AskDeviceText, Item: q.Item, Print: q.Print}, Have: q.Have}
	}
	return out
}

func (c deviceReader) AskStates(ctx context.Context, qs []inventory.AskQuery) (map[string]inventory.AskState, error) {
	got, err := c.ai.AskStates(ctx, deviceAsked(qs))
	if err != nil {
		return nil, err
	}
	out := make(map[string]inventory.AskState, len(got))
	for a, st := range got {
		out[a.Item] = inventory.AskState{Known: st.Known, Due: st.Due, Alone: st.Alone}
	}
	return out, nil
}

func (c deviceReader) AskAdopt(ctx context.Context, qs []inventory.AskQuery) error {
	as := deviceAsked(qs)
	out := make([]ai.Asked, len(as))
	for i, a := range as {
		out[i] = a.Asked
	}
	return c.ai.AskAdopt(ctx, out)
}

func (c deviceReader) AskDone(ctx context.Context, qs []inventory.AskQuery) error {
	as := deviceAsked(qs)
	out := make([]ai.Asked, len(as))
	for i, a := range as {
		out[i] = a.Asked
	}
	return c.ai.AskDone(ctx, out)
}

func (c deviceReader) Forget(ctx context.Context, keep []string) error {
	_, err := c.ai.ForgetDeviceReadings(ctx, keep)
	return err
}

// Candidates are, for each text, the catalogue products whose vendor the text names as whole words, the products whose own words the
// text holds first, then those on an exploited list, then the most CVEs; at most 20, with ids c1 ... c20. The catalogue is read only
// when a text is new or the feeds' stamps moved.
func (c deviceReader) Candidates(ctx context.Context, texts []string) ([][]inventory.TextCandidate, error) {
	stamp, err := feedsStamps(ctx, c.feeds)
	if err != nil {
		return nil, err
	}
	c.cands.mu.Lock()
	defer c.cands.mu.Unlock()
	if c.cands.stamp != stamp {
		c.cands.stamp, c.cands.byText = stamp, nil
	}
	var ix *vendorIndex
	out := make([][]inventory.TextCandidate, len(texts))
	fresh := make(map[string][]inventory.TextCandidate, len(texts)) // only the texts of this pass stay kept
	for i, t := range texts {
		cs, ok := c.cands.byText[t]
		if !ok {
			if ix == nil {
				ps, err := c.feeds.CatalogueProducts(ctx)
				if err != nil {
					return nil, err
				}
				ix = newVendorIndex(ps)
			}
			cs = ix.candidates(t)
		}
		out[i], fresh[t] = cs, cs
	}
	c.cands.byText = fresh
	return out, nil
}

// deviceCandidates keeps the candidates of the last pass's texts while the feeds' stamps stay.
type deviceCandidates struct {
	mu     sync.Mutex
	stamp  string
	byText map[string][]inventory.TextCandidate
}

// deviceCandidateMax is the most candidates of one text.
const deviceCandidateMax = 20

// vendorIndex is the catalogue's products by the words of their vendor's name.
type vendorIndex struct {
	byFirst map[string][]*vendorProducts // the vendor's first word -> the vendors that start with it
}

type vendorProducts struct {
	words    []string
	products []feeds.CatalogueProduct
}

// nameWords is s in lower-case words of letters and digits ("TP-Link_Archer" is tp, link, archer).
func nameWords(s string) []string {
	return strings.FieldsFunc(strings.ToLower(strings.ReplaceAll(s, `\`, "")), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// newVendorIndex keeps one product per normalised vendor and product, by vendor: a CPE's names before a CVE record's product key, both
// before an exploited-list entry's own names, with the highest counts of them.
func newVendorIndex(ps []feeds.CatalogueProduct) *vendorIndex {
	rank := func(p feeds.CatalogueProduct) int {
		switch {
		case p.Kev:
			return 2
		case p.Record:
			return 1
		}
		return 0
	}
	merged := map[string]feeds.CatalogueProduct{}
	for _, p := range ps {
		k := productid.NormKey(p.Vendor, p.Product)
		q, ok := merged[k]
		if ok {
			if rank(p) >= rank(q) {
				p.Vendor, p.Product, p.Record, p.Kev = q.Vendor, q.Product, q.Record, q.Kev
			}
			p.CVEs, p.Exploited = max(p.CVEs, q.CVEs), max(p.Exploited, q.Exploited)
		}
		merged[k] = p
	}
	ix := &vendorIndex{byFirst: map[string][]*vendorProducts{}}
	vendors := map[string]*vendorProducts{}
	for _, k := range slices.Sorted(maps.Keys(merged)) {
		p := merged[k]
		ws := nameWords(p.Vendor)
		if len(ws) == 0 || len(strings.Join(ws, "")) < 2 {
			continue
		}
		v := strings.Join(ws, " ")
		vp := vendors[v]
		if vp == nil {
			vp = &vendorProducts{words: ws}
			vendors[v] = vp
			ix.byFirst[ws[0]] = append(ix.byFirst[ws[0]], vp)
		}
		vp.products = append(vp.products, p)
	}
	return ix
}

// candidates are the products of the vendors text names, ranked (Candidates).
func (ix *vendorIndex) candidates(text string) []inventory.TextCandidate {
	tw := nameWords(text)
	held := map[string]bool{}
	for _, w := range tw {
		held[w] = true
	}
	var named []*vendorProducts
	for i, w := range tw {
		for _, vp := range ix.byFirst[w] {
			if i+len(vp.words) <= len(tw) && slices.Equal(tw[i:i+len(vp.words)], vp.words) && !slices.Contains(named, vp) {
				named = append(named, vp)
			}
		}
	}
	type scored struct {
		p     feeds.CatalogueProduct
		words int
	}
	var all []scored
	for _, vp := range named {
		for _, p := range vp.products {
			n := 0
			for _, w := range nameWords(p.Product) {
				if held[w] && !slices.Contains(vp.words, w) {
					n++
				}
			}
			all = append(all, scored{p, n})
		}
	}
	slices.SortStableFunc(all, func(a, b scored) int {
		return cmp.Or(cmp.Compare(b.words, a.words), cmp.Compare(min(b.p.Exploited, 1), min(a.p.Exploited, 1)), cmp.Compare(b.p.CVEs, a.p.CVEs),
			strings.Compare(a.p.Vendor+":"+a.p.Product, b.p.Vendor+":"+b.p.Product))
	})
	if len(all) > deviceCandidateMax {
		all = all[:deviceCandidateMax]
	}
	out := make([]inventory.TextCandidate, len(all))
	for i, s := range all {
		out[i] = inventory.TextCandidate{ID: fmt.Sprintf("c%d", i+1), Title: candidateTitle(s.p.Vendor, s.p.Product), Product: s.p.Vendor + ":" + s.p.Product}
	}
	return out
}

// candidateTitle is a product's readable name: its vendor's and its own words, the vendor left out when the product starts with it.
func candidateTitle(vendor, product string) string {
	v, p := strings.Join(nameWords(vendor), " "), strings.Join(nameWords(product), " ")
	if v == "" || strings.HasPrefix(p, v) {
		return clipTitle(p)
	}
	return clipTitle(v + " " + p)
}

func clipTitle(s string) string {
	if r := []rune(s); len(r) > 120 {
		return string(r[:120])
	}
	return s
}
