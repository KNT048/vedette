package ai

import (
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/knt048/vedette/core/pagetext"
)

// What a research's sources state about the product for every release train, beyond the installed line (ResearchVerdict.ProductClaims
// and the page's default): asked only while the box shares its research (ResearchRequest.ProductClaims), as the facts the shared research
// feed is made of. They never change the verdict of the installed line. Each claim's quote is looked up only in what this research
// already read (the text its tools returned, the digest, the reference pages the box read): no page is fetched for them.

// The statuses of a product claim and of a page's default (ResearchVerdict.DefaultStatus).
const (
	ClaimAffected   = "affected"
	ClaimUnaffected = "unaffected"
	ClaimUnknown    = "unknown" // the default when no source says what happens to the versions it does not list
)

// MaxProductClaims is the most product claims one answer keeps (the first ones; the rest are dropped).
const MaxProductClaims = 16

// ProductClaim is one version range a source states for the product: affected, or not affected where the source says so; its bounds
// exactly as the source writes them ("" when it states none; Fixed is the first fixed release, LastAffected the last affected one), and
// the page (URL, "" for the digest) and the one sentence or table row of it that states the range. QuoteCheck is the box's: where it
// found the quote among what the research read (QuoteTool, QuoteDigest, QuoteNotFound or QuoteNone; never a live fetch).
type ProductClaim struct {
	Status       string `json:"status"`
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
	URL          string `json:"url"`
	Quote        string `json:"quote"`
	QuoteCheck   string `json:"-"`
}

// researchClaimsTask is added to the task while the box shares its research: the product's ranges for every train, and the default.
const researchClaimsTask = `
Besides the verdict, list in "product_claims" every version range the sources you read state for THIS product (this vendor and product,
never another product or edition), for EVERY release train they name, not only the installed line; at most 16 entries, the most specific
source first. One entry per train: "fixed in 2.50.2, 2.51.2 and 2.52.1" is three entries, "6u113, 7u99, and 8u77 are affected" is three
entries with "last_affected" each. Each entry: "status" "affected", or "unaffected" ONLY where the source says those versions are not
affected (a fix is "affected" with "fixed", never "unaffected"); "introduced" (first affected release), "fixed" (first fixed release) and
"last_affected" (last affected release), each exactly as the source writes it or "" when it does not state it, never both "fixed" and
"last_affected"; "url" the page ("" for the digest) and "quote" one exact sentence or table row of that page that states this range
itself, at most 300 characters, never reworded. "product_claims" is [] when the sources state nothing beyond the installed line. Leave
out a range that only repeats a row of the CVE record.
"default_status" is "unknown" unless a source says what happens to the versions it does not list ("all other versions are not
affected"): then "affected" or "unaffected", with that exact sentence in "default_quote" and its page in "default_url"; else both "".
These entries never change the verdict.`

// researchClaimsHint is the JSON hint's part for the claims (researchJSONHint), for a profile the schema cannot force.
const researchClaimsHint = ` Also include "product_claims": [{"status": "affected" | "unaffected", "introduced": "...", "fixed": "...", "last_affected": "...",
"url": "...", "quote": "..."}], "default_status": "affected" | "unaffected" | "unknown", "default_url": "...", "default_quote": "...".`

// researchClaimsProps are the schema's properties of the claims (researchSchemaClaims).
const researchClaimsProps = `"product_claims":{"type":"array","items":{"type":"object","additionalProperties":false,
"required":["status","introduced","fixed","last_affected","url","quote"],"properties":{"status":{"type":"string","enum":["affected","unaffected"]},
"introduced":{"type":"string"},"fixed":{"type":"string"},"last_affected":{"type":"string"},"url":{"type":"string"},"quote":{"type":"string"}}}},
"default_status":{"type":"string","enum":["affected","unaffected","unknown"]},"default_url":{"type":"string"},"default_quote":{"type":"string"}`

// researchClaimsMaxTokens is the answer's room when it carries the claims: up to 16 quotes of 300 characters on top of the verdict.
const researchClaimsMaxTokens = 12000

// tidyClaims reads the answer's claims (checkResearchVerdict) from the fields as the model wrote them, one entry at a time: only an
// entry that decodes strictly (the six keys, strings), with a known status and fields within twice what the task asks for, at most
// MaxProductClaims; a default that is not a plain string of affected or unaffected, or whose page or sentence is no plain string, is
// unknown. A wrong entry drops alone: the verdict stands.
func tidyClaims(v *ResearchVerdict) {
	v.ProductClaims, v.DefaultCheck = nil, ""
	var entries []json.RawMessage
	if len(v.RawClaims) > 0 && json.Unmarshal(v.RawClaims, &entries) != nil {
		entries = nil // not a list: no claims
	}
	for _, e := range entries {
		if len(v.ProductClaims) == MaxProductClaims {
			break
		}
		c, err := decodeAnswer[ProductClaim](string(e), nil)
		if err != nil || c.Status != ClaimAffected && c.Status != ClaimUnaffected || utf8.RuneCountInString(c.Quote) > 800 || len(c.URL) > 2000 ||
			len(c.Introduced) > 200 || len(c.Fixed) > 200 || len(c.LastAffected) > 200 {
			continue
		}
		v.ProductClaims = append(v.ProductClaims, c)
	}
	str := func(raw json.RawMessage) (string, bool) {
		var s string
		if len(raw) == 0 {
			return "", true
		}
		return s, json.Unmarshal(raw, &s) == nil
	}
	status, okS := str(v.RawDefault)
	u, okU := str(v.RawDefaultURL)
	quote, okQ := str(v.RawDefaultQuote)
	v.DefaultStatus, v.DefaultURL, v.DefaultQuote = status, u, quote
	if !okS || !okU || !okQ || status != ClaimAffected && status != ClaimUnaffected || utf8.RuneCountInString(quote) > 800 || len(u) > 2000 {
		v.DefaultStatus, v.DefaultURL, v.DefaultQuote = ClaimUnknown, "", ""
	}
	v.RawClaims, v.RawDefault, v.RawDefaultURL, v.RawDefaultQuote = nil, nil, nil, nil
}

// checkClaims cleans the answer's claims and looks each quote up in what this research read (claimQuoteCheck). A claim on a page the
// research did not read, or whose quote the box does not find, is dropped; a default without a quote found is unknown. The research
// was not asked for claims: none are kept.
func (r *researchRun) checkClaims(req ResearchRequest, v *ResearchVerdict) {
	if !req.ProductClaims {
		v.ProductClaims, v.DefaultStatus, v.DefaultURL, v.DefaultQuote, v.DefaultCheck = nil, "", "", "", ""
		return
	}
	kept := make([]ProductClaim, 0, len(v.ProductClaims))
	for _, c := range v.ProductClaims {
		c.Introduced, c.Fixed, c.LastAffected = cleanLine(c.Introduced, 100), cleanLine(c.Fixed, 100), cleanLine(c.LastAffected, 100)
		c.Quote, c.URL = cleanLine(pagetext.DropLabels(c.Quote), 400), clipRunes(strings.TrimSpace(c.URL), 2000)
		if !researchRead(req, r.pages, c.URL) {
			continue // a page the research did not read: never cited
		}
		if c.QuoteCheck = r.claimQuoteCheck(req, c.Quote, c.URL); !QuoteChecked(c.QuoteCheck) {
			continue
		}
		kept = append(kept, c)
	}
	v.ProductClaims = kept
	v.DefaultQuote, v.DefaultURL = cleanLine(pagetext.DropLabels(v.DefaultQuote), 400), clipRunes(strings.TrimSpace(v.DefaultURL), 2000)
	if v.DefaultStatus == ClaimUnknown || !researchRead(req, r.pages, v.DefaultURL) {
		v.DefaultStatus, v.DefaultURL, v.DefaultQuote = ClaimUnknown, "", ""
	}
	if v.DefaultCheck = r.claimQuoteCheck(req, v.DefaultQuote, v.DefaultURL); v.DefaultStatus != ClaimUnknown && !QuoteChecked(v.DefaultCheck) {
		v.DefaultStatus, v.DefaultURL, v.DefaultQuote = ClaimUnknown, "", "" // a default the box cannot find stated stays unknown
	}
	if v.DefaultStatus == ClaimUnknown {
		v.DefaultCheck = QuoteNone
	}
}

// claimQuoteCheck is where the box finds a claim's quote among what this research already read, never on a new fetch, and only in the
// cited page's own text: a quote of the digest (url "") in the CVE record's digest alone, by line; a quote of a page in the text the
// box read of that very address (a reference page it fetched with status ok, by line; the page its fetch tool read) or the provider's
// own fetch of it (a fetched document of that address). A search result's snippet or another page's text never counts: a claim names
// its page as the place that states it.
func (r *researchRun) claimQuoteCheck(req ResearchRequest, quote, url string) string {
	q, ok := foldedQuote(quote)
	if !ok {
		return QuoteNone
	}
	if url == "" {
		if _, ok := quoteIn(q, []string{req.Digest}, true); ok {
			return QuoteDigest
		}
		return QuoteNotFound
	}
	var boxCopies, fetched []string
	for _, p := range req.Pages {
		if p.URL == url && p.Status == "ok" {
			boxCopies = append(boxCopies, p.Text)
		}
	}
	if t, ok := r.byURL[url]; ok {
		fetched = append(fetched, t)
	}
	for _, p := range r.read {
		if p.URL == url && p.Status == "ok" {
			fetched = append(fetched, p.Text)
		}
	}
	if _, ok := quoteIn(q, boxCopies, true); ok {
		return QuoteTool
	}
	if _, ok := quoteIn(q, fetched, false); ok {
		return QuoteTool
	}
	return QuoteNotFound
}
