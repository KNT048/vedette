// Package communityfeed is the wire format of the shared research feed: boxes send the results of their own CVE research (facts
// about products, never about the box) to a relay, and receive the reviewed and signed feed of every box's results back.
//
// The package is pure: the schema of a submission (vedette.research.v1) and of the feed (vedette.research.feed.v1), the strict
// validation both sides apply, the contributor id, the model family, the public-address rule of a cited page and the statement the
// release key signs over the feed. It holds no I/O and reads no database. What may leave the box is decided by the Item type itself:
// a payload is built only from these fields, so nothing else can be serialised into it.
package communityfeed

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The schemas.
const (
	Schema     = "vedette.research.v1"      // a box's submission to the relay
	FeedSchema = "vedette.research.feed.v1" // the signed feed the box receives
)

// LineRule is the version of the box's release-line rule (the product's version scheme reads a line from a version, findings'
// releaseLine): an item's line is compared only with a line read by the same rule. Raise it when that rule changes meaning.
const LineRule = 1

// Limits of the wire format.
const (
	MaxItems      = 500       // items in one submission
	MaxQuestions  = 500       // questions in one submission
	MaxBody       = 256 << 10 // bytes of one submission
	MaxFeedBytes  = 16 << 20  // bytes of the feed file
	MaxFeedItems  = 100_000   // items in the feed
	MaxRanges     = 8         // ranges of one item
	maxURL        = 2000      // bytes of a cited page's address
	maxQuote      = 300       // characters of a quote
	maxNote       = 200       // characters of a scope note
	maxLine       = 64        // characters of a release line
	maxVersion    = 64        // characters of a version bound
	maxReasonText = 64        // characters of a rejection reason the relay gives
)

// The verdicts, bases, quote checks, applicability and reasons an item may carry.
const (
	VerdictAffected    = "affected"
	VerdictNotAffected = "not_affected"
	VerdictFixed       = "fixed"

	BasisStated   = "stated"
	BasisInferred = "inferred"

	QuoteTool   = "tool"   // in text the research's tools returned (a public page)
	QuoteDigest = "digest" // in the box's digest of the public CVE record
	QuoteLive   = "live"   // on the box's own fetch of the cited page
	// QuotePerson: the feed's maintainer read the quote on the page by eye (a page no program can read). Never sent by a box: the
	// relay refuses it, and the aggregator accepts it only from the maintainer's own submissions.
	QuotePerson = "person"

	// SchemeDotted is the generic scheme: bounds as dotted numbers in their canonical form.
	SchemeDotted = "dotted/1"

	AppliesRanges = "ranges" // the verdict follows from Ranges for any version: a receiver compares its own version
	AppliesLine   = "line"   // the verdict holds for the whole release line Line

	ReasonStatedRange      = "stated_range"
	ReasonStatedUnaffected = "stated_unaffected"
	ReasonReleasedAfterFix = "released_after_fix"
	ReasonVendorListOmits  = "vendor_list_omits_later_line"
	ReasonOther            = "other"
	// The causes a box shares with a question: why it could not settle a (CVE, product, line). Each is a fact about the product's public
	// evidence, never about the box (its budget, its AI set-up, a person's choice or a version only the device states are never sent).
	CauseVendorSilent       = "vendor_silent"   // no vendor page states more than the CVE record
	CausePageUnreadable     = "page_unreadable" // the vendor's page cannot be read by a program (a script-rendered portal, a refusal)
	CauseAIUnsure           = "ai_unsure"       // the research read the pages and could not tell
	CausePendingNVD         = "pending_nvd"     // NVD has not listed the affected versions yet
	recordModifiedLayout    = "2006-01-02T15:04:05Z"
	dayLayout               = "2006-01-02"
	contributorPrefix       = "c-"
	contributorRandomLength = 22
)

// Product is the product's standard identity: a CPE 2.3 vendor:product (no version) and/or a package URL without version or
// qualifiers. Never the box's free-text name of it.
type Product struct {
	CPE  string `json:"cpe,omitempty"`
	Purl string `json:"purl,omitempty"`
}

// Scope is the version scope the research stated, with a note the box writes from a fixed set (Note), never free text.
type Scope struct {
	FixedIn      string `json:"fixed_in"`
	Introduced   string `json:"introduced"`
	LastAffected string `json:"last_affected"`
	Note         string `json:"note"`
}

// Range is one OSV-style range the quoted evidence states: affected from Introduced ("0" for every release before the end) up to Fixed
// (excluded) or LastAffected (included).
type Range struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// Item is one researched (CVE, product, release line) as it leaves the box. These fields are everything that may: the installed
// version, device data, names, addresses, prompts and the model's free text have no field here.
type Item struct {
	CVE            string  `json:"cve"`
	Product        Product `json:"product"`
	Line           string  `json:"line"`
	Verdict        string  `json:"verdict"`
	Scope          Scope   `json:"scope"`
	Basis          string  `json:"basis"`
	URL            string  `json:"url"`
	Quote          string  `json:"quote"`
	QuoteCheck     string  `json:"quote_check"`
	Model          string  `json:"model"`
	ResearchedAt   string  `json:"researched_at"`
	Ranges         []Range `json:"ranges"`
	AppliesTo      string  `json:"applies_to"`
	Reason         string  `json:"reason"`
	RecordModified string  `json:"record_modified"`
	PageFetched    string  `json:"page_fetched"`
	LineRule       int     `json:"line_rule"`
	// Scheme names how the version bounds (scope and ranges) are written, "<name>/<rule>": "dotted/1" for the generic dotted form,
	// or the product's version scheme ("vmware-esxi/1"; Schemes lists them). Bounds are written in that scheme's canonical form
	// (CanonicalVersion), so two boxes that read the same page write the same bounds and a receiver compares them with its own
	// version; Validate refuses a scheme this package does not read and a bound not in its canonical form, so a receiver skips them.
	Scheme string `json:"scheme"`
}

// Question is one (CVE, product, release line) a box could not settle from public evidence, and why: the feed's maintainer
// researches the questions many boxes share. Like an item, it says nothing about the box: no installed version, no device, no name.
type Question struct {
	CVE            string  `json:"cve"`
	Product        Product `json:"product"`
	Line           string  `json:"line"` // the release line by LineRule; "" when the product's scheme reads no lines
	LineRule       int     `json:"line_rule"`
	Cause          string  `json:"cause"`
	RecordModified string  `json:"record_modified"` // the CVE record's dateUpdated the box read
	AskedAt        string  `json:"asked_at"`        // the day the box last tried to settle it
}

// Submission is the body of POST <relay>/v1/submit.
type Submission struct {
	Schema      string     `json:"schema"`
	Contributor string     `json:"contributor"`
	BoxVersion  string     `json:"box_version"`
	Items       []Item     `json:"items"`
	Questions   []Question `json:"questions"`
}

// FeedItem is one accepted item of the feed: the item and how many distinct contributors sent it.
type FeedItem struct {
	Item
	Contributors int `json:"contributors"`
}

// Feed is the signed feed file (research.json).
type Feed struct {
	Schema    string     `json:"schema"`
	Version   string     `json:"version"`
	Published string     `json:"published"`
	Items     []FeedItem `json:"items"`
}

var (
	schemeRE      = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,23}/[0-9]{1,4}$`)
	cveRE         = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
	cpeRE         = regexp.MustCompile(`^cpe:2\.3:[aoh]:[a-z0-9][a-z0-9._~-]{0,99}:[a-z0-9][a-z0-9._~-]{0,99}$`)
	purlRE        = regexp.MustCompile(`^pkg:[a-z][a-z0-9.+-]{0,31}/[a-z0-9][a-z0-9._~%/-]{0,199}$`)
	versionRE     = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+~:-]{0,63}$`)
	lineRE        = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+~: -]{0,63}$`)
	modelRE       = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,39}$`)
	contributorRE = regexp.MustCompile(`^c-[a-z2-7]{22}$`)
	boxVersionRE  = regexp.MustCompile(`^[0-9A-Za-z.+_-]{1,32}$`)
	feedVersionRE = regexp.MustCompile(`^[0-9A-Za-z.+_-]{1,64}$`)
	// secretQuery are query keys that may carry a credential: an address with one is never sent.
	secretQuery = regexp.MustCompile(`(?i)token|key|sig|auth|session|sid|pass|secret|code|access|credential|jwt`)
)

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("communityfeed: invalid")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Validate checks every field of an item against the schema and its caps. Both the sender and the receiver apply it: an item that
// fails is never sent and never applied.
func (it Item) Validate() error {
	if !cveRE.MatchString(it.CVE) {
		return invalid("cve")
	}
	if it.Product.CPE == "" && it.Product.Purl == "" {
		return invalid("product: no standard id")
	}
	if it.Product.CPE != "" && !cpeRE.MatchString(it.Product.CPE) {
		return invalid("product.cpe")
	}
	if it.Product.Purl != "" && !purlRE.MatchString(it.Product.Purl) {
		return invalid("product.purl")
	}
	if it.Line != "" && !lineRE.MatchString(it.Line) {
		return invalid("line")
	}
	switch it.Verdict {
	case VerdictAffected, VerdictNotAffected, VerdictFixed:
	default:
		return invalid("verdict")
	}
	for _, v := range []string{it.Scope.FixedIn, it.Scope.Introduced, it.Scope.LastAffected} {
		if v != "" && !versionRE.MatchString(v) {
			return invalid("scope version")
		}
	}
	if !plainText(it.Scope.Note, maxNote) {
		return invalid("scope.note")
	}
	if it.Basis != BasisStated && it.Basis != BasisInferred {
		return invalid("basis")
	}
	if u, ok := PublicURL(it.URL); !ok || u != it.URL {
		return invalid("url")
	}
	if it.Quote == "" || !plainText(it.Quote, maxQuote) {
		return invalid("quote")
	}
	switch it.QuoteCheck {
	case QuoteTool, QuoteDigest, QuoteLive, QuotePerson:
	default:
		return invalid("quote_check")
	}
	if !modelRE.MatchString(it.Model) {
		return invalid("model")
	}
	if !isDay(it.ResearchedAt) || !isDay(it.PageFetched) {
		return invalid("dates")
	}
	if _, err := time.Parse(recordModifiedLayout, it.RecordModified); err != nil {
		return invalid("record_modified")
	}
	if len(it.Ranges) > MaxRanges {
		return invalid("ranges: more than %d", MaxRanges)
	}
	for _, r := range it.Ranges {
		if !versionRE.MatchString(r.Introduced) || r.Fixed != "" && !versionRE.MatchString(r.Fixed) ||
			r.LastAffected != "" && !versionRE.MatchString(r.LastAffected) || r.Fixed != "" && r.LastAffected != "" {
			return invalid("range")
		}
	}
	switch it.AppliesTo {
	case AppliesRanges:
		if len(it.Ranges) == 0 || slices.ContainsFunc(it.Ranges, func(r Range) bool { return r.Fixed == "" && r.LastAffected == "" }) {
			return invalid("applies_to ranges needs ranges with an end")
		}
	case AppliesLine:
		if it.Line == "" {
			return invalid("applies_to line needs a line")
		}
	default:
		return invalid("applies_to")
	}
	switch it.Reason {
	case ReasonStatedRange, ReasonStatedUnaffected, ReasonReleasedAfterFix, ReasonVendorListOmits, ReasonOther:
	default:
		return invalid("reason")
	}
	if it.LineRule < 1 || it.LineRule > 1000 {
		return invalid("line_rule")
	}
	if !schemeRE.MatchString(it.Scheme) {
		return invalid("scheme")
	}
	if !KnownScheme(it.Scheme) {
		return invalid("scheme: not known")
	}
	canonical := func(v string) bool {
		c, ok := CanonicalVersion(it.Scheme, v)
		return v == "" || ok && c == v
	}
	if !canonical(it.Scope.FixedIn) || !canonical(it.Scope.Introduced) || !canonical(it.Scope.LastAffected) {
		return invalid("scope version: not canonical")
	}
	for _, r := range it.Ranges {
		if !canonical(r.Introduced) || !canonical(r.Fixed) || !canonical(r.LastAffected) {
			return invalid("range: not canonical")
		}
	}
	return nil
}

// Validate checks every field of a question against the schema and its caps, as Item.Validate does.
func (q Question) Validate() error {
	if !cveRE.MatchString(q.CVE) {
		return invalid("cve")
	}
	if q.Product.CPE == "" && q.Product.Purl == "" {
		return invalid("product: no standard id")
	}
	if q.Product.CPE != "" && !cpeRE.MatchString(q.Product.CPE) {
		return invalid("product.cpe")
	}
	if q.Product.Purl != "" && !purlRE.MatchString(q.Product.Purl) {
		return invalid("product.purl")
	}
	if q.Line != "" && !lineRE.MatchString(q.Line) {
		return invalid("line")
	}
	if q.LineRule < 1 || q.LineRule > 1000 {
		return invalid("line_rule")
	}
	switch q.Cause {
	case CauseVendorSilent, CausePageUnreadable, CauseAIUnsure, CausePendingNVD:
	default:
		return invalid("cause")
	}
	if _, err := time.Parse(recordModifiedLayout, q.RecordModified); err != nil {
		return invalid("record_modified")
	}
	if !isDay(q.AskedAt) {
		return invalid("asked_at")
	}
	return nil
}

func isDay(s string) bool {
	_, err := time.Parse(dayLayout, s)
	return err == nil
}

// plainText: valid UTF-8, at most n characters, no control or format characters (a hidden direction mark changes what a person reads).
func plainText(s string, n int) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > n {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// ValidCPE says whether s is a CPE 2.3 vendor:product as an item names a product.
func ValidCPE(s string) bool { return cpeRE.MatchString(s) }

// Day is t's UTC calendar day as an item writes it.
func Day(t time.Time) string { return t.UTC().Format(dayLayout) }

// RecordTime is t as an item's record_modified writes it (UTC, seconds).
func RecordTime(t time.Time) string { return t.UTC().Format(recordModifiedLayout) }

// ParseRecordTime reads an item's record_modified.
func ParseRecordTime(s string) (time.Time, bool) {
	t, err := time.Parse(recordModifiedLayout, s)
	return t, err == nil
}

// Clip cuts s to at most n characters on a character boundary, trimmed: a cut verbatim quote is still verbatim.
func Clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:n]))
}

// ClipQuote cuts a quote to the wire's cap.
func ClipQuote(s string) string { return Clip(strings.Join(strings.Fields(s), " "), maxQuote) }

// PublicURL is the address of a public page as an item may cite it, ok false when it may not: https (an http address is sent as its
// https form), a DNS name with a dot (never an IP literal, a single label, or a local suffix), port 443, no user name, no fragment,
// and no query key that may carry a credential. At most 2000 bytes.
func PublicURL(raw string) (string, bool) {
	if raw == "" || len(raw) > maxURL {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" {
		return "", false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		u.Scheme = "https"
	default:
		return "", false
	}
	if p := u.Port(); p != "" && p != "443" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if !publicName(host) {
		return "", false
	}
	for k := range u.Query() {
		if secretQuery.MatchString(k) {
			return "", false
		}
	}
	u.Scheme, u.Host, u.Fragment, u.RawFragment = "https", host, "", ""
	out := u.String()
	if len(out) > maxURL || !utf8.ValidString(out) {
		return "", false
	}
	return out, true
}

// specialPrefixes are the non-public ranges netip's helpers do not flag (IsGlobalUnicast and IsPrivate pass them): shared address space
// (CGNAT), IETF protocol assignments, benchmarking, documentation, "this network", reserved (and broadcast), NAT64 and 6to4.
var specialPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("100::/64"),
}

// PublicAddr says a is a public Internet address: global unicast, not private, loopback, link-local, multicast or unspecified, and in
// none of the special ranges netip does not flag (specialPrefixes). The relay's dialer and the cited-page rule use it.
func PublicAddr(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range specialPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// localSuffixes are names that never resolve on the public Internet.
var localSuffixes = []string{".local", ".lan", ".internal", ".intranet", ".home", ".corp", ".localdomain", ".localhost", ".home.arpa", ".private"}

func publicName(host string) bool {
	if host == "" || len(host) > 253 || !strings.Contains(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return false
	}
	for _, s := range localSuffixes {
		if strings.HasSuffix(host, s) {
			return false
		}
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// RecordURL is the CVE Program's page of a CVE: the cited page of a quote the box found in the record itself.
func RecordURL(cve string) string { return "https://www.cve.org/CVERecord?id=" + cve }

// families are the model families an item may name, by the words of a model's id; anything else is "other" (a custom or local
// model's name could name the customer).
var families = []struct{ words []string }{
	{[]string{"claude", "opus"}}, {[]string{"claude", "sonnet"}}, {[]string{"claude", "haiku"}},
	{[]string{"gemini", "pro"}}, {[]string{"gemini", "flash"}},
}

// vendorFamilies are the hosted families whose tiers are renamed between generations (gemini-4-hydrogen has no "pro" or "flash"):
// a model of the vendor that names no known tier is the vendor's family, never "other".
var vendorFamilies = []string{"claude", "gemini"}

// gptRE is OpenAI's model ids: gpt-<generation>, an o-series reasoning model.
var gptRE = regexp.MustCompile(`(?:^|[/:])(gpt-[0-9](?:\.[0-9])?o?|o[1-9])(?:$|[-.])`)

// openFamilies are open-weight families named by one word.
var openFamilies = []string{"llama", "qwen", "mistral", "mixtral", "deepseek", "gemma", "phi"}

// ModelFamily is the family of a model id as an item names it ("claude-haiku" of "claude-haiku-4-5-20251001"), "other" when the id
// is not one of a known family. Never the id itself.
func ModelFamily(model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	for _, f := range families {
		if strings.Contains(m, f.words[0]) && strings.Contains(m, f.words[1]) {
			return f.words[0] + "-" + f.words[1]
		}
	}
	for _, f := range vendorFamilies {
		if strings.Contains(m, f) {
			return f
		}
	}
	if g := gptRE.FindStringSubmatch(m); g != nil {
		return g[1]
	}
	for _, f := range openFamilies {
		if strings.Contains(m, f) {
			return f
		}
	}
	return "other"
}

// ItemKey is the identity of what an item claims: the CVE, the product, the line and the rule it is read by, the verdict, the scheme,
// what it applies to, its ranges and scope bounds, the basis and reason, the cited page and quote, and the record it was read from. A
// later feed that corrects any of them (or drops the item) no longer carries the key, so a box can tell the claim it applied is gone.
// The dates of the research and of the page, the model, the quote check, the scope's note and the count of contributors are left
// out: they change nothing the item says about the product.
func ItemKey(it Item) string {
	claim := struct {
		CVE            string  `json:"cve"`
		Product        Product `json:"product"`
		Line           string  `json:"line"`
		LineRule       int     `json:"line_rule"`
		Verdict        string  `json:"verdict"`
		Scheme         string  `json:"scheme"`
		AppliesTo      string  `json:"applies_to"`
		Ranges         []Range `json:"ranges"`
		FixedIn        string  `json:"fixed_in"`
		Introduced     string  `json:"introduced"`
		LastAffected   string  `json:"last_affected"`
		Basis          string  `json:"basis"`
		Reason         string  `json:"reason"`
		URL            string  `json:"url"`
		Quote          string  `json:"quote"`
		RecordModified string  `json:"record_modified"`
	}{it.CVE, it.Product, it.Line, it.LineRule, it.Verdict, it.Scheme, it.AppliesTo, it.Ranges, it.Scope.FixedIn, it.Scope.Introduced,
		it.Scope.LastAffected, it.Basis, it.Reason, it.URL, it.Quote, it.RecordModified}
	if claim.Ranges == nil {
		claim.Ranges = []Range{} // no ranges and an empty list are the same claim
	}
	b, _ := json.Marshal(claim) // strings, ints and slices of them: never fails
	h := sha256.Sum256(append([]byte("item1\x1f"), b...))
	return hex.EncodeToString(h[:])
}

// ---- contributor ----

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewContributor is a fresh random contributor id: "c-" and 22 base32 characters from r (crypto/rand). Nothing of the box goes in.
func NewContributor(r io.Reader) (string, error) {
	b := make([]byte, 14) // 112 bits: 23 base32 characters, of which 22 are kept
	if _, err := io.ReadFull(r, b); err != nil {
		return "", fmt.Errorf("communityfeed: contributor id: %w", err)
	}
	return contributorPrefix + strings.ToLower(b32.EncodeToString(b))[:contributorRandomLength], nil
}

// ValidContributor says whether id has the contributor id's shape.
func ValidContributor(id string) bool { return contributorRE.MatchString(id) }

// Month is the month a contributor id belongs to ("2026-11"): the id rotates on the first of each month (UTC).
func Month(t time.Time) string { return t.UTC().Format("2006-01") }

// ---- submission ----

// Encode builds the body of one submission: the items and questions that pass Validate (the others are dropped and counted; an item a
// person checked is never sent by a box), at most MaxItems and MaxQuestions, and fewer while the body is over MaxBody (items keep their
// room first; both in the order given; the ones at the end are cut first, and the caller sends them the next time). It returns the body, the items and questions in it and the number
// dropped as invalid. Nothing to send: no body.
func Encode(contributor, boxVersion string, items []Item, questions []Question) (body []byte, sent []Item, asked []Question, dropped int, err error) {
	if !ValidContributor(contributor) {
		return nil, nil, nil, 0, invalid("contributor")
	}
	if !boxVersionRE.MatchString(boxVersion) {
		boxVersion = "dev"
	}
	ok := make([]Item, 0, min(len(items), MaxItems))
	for _, it := range items {
		if it.Validate() != nil || it.QuoteCheck == QuotePerson {
			dropped++
			continue
		}
		if len(ok) < MaxItems {
			ok = append(ok, it)
		}
	}
	qs := make([]Question, 0, min(len(questions), MaxQuestions))
	for _, q := range questions {
		if q.Validate() != nil {
			dropped++
			continue
		}
		if len(qs) < MaxQuestions {
			qs = append(qs, q)
		}
	}
	for len(ok) > 0 || len(qs) > 0 {
		b, err := json.Marshal(Submission{Schema: Schema, Contributor: contributor, BoxVersion: boxVersion, Items: ok, Questions: qs})
		if err != nil {
			return nil, nil, nil, dropped, err
		}
		if len(b) <= MaxBody {
			return b, ok, qs, dropped, nil
		}
		// shrink in proportion, with a margin: the questions first, then the items
		if len(qs) > 0 {
			qs = qs[:min(len(qs)*MaxBody/len(b)*9/10, len(qs)-1)]
			continue
		}
		ok = ok[:min(len(ok)*MaxBody/len(b)*9/10, len(ok)-1)]
	}
	return nil, nil, nil, dropped, nil
}

// Response is the relay's answer to a submission (202).
type Response struct {
	Accepted int `json:"accepted"`
	Rejected []struct {
		Index  int    `json:"index"`
		Reason string `json:"reason"`
	} `json:"rejected"`
}

// ParseResponse reads the relay's 202 answer (at most 64 KiB), with its numbers clamped to the submission's n items.
func ParseResponse(body []byte, n int) (Response, error) {
	var r Response
	if len(body) > 64<<10 {
		return r, invalid("response too large")
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return r, invalid("response: %v", err)
	}
	r.Accepted = max(0, min(r.Accepted, n))
	if len(r.Rejected) > n {
		r.Rejected = r.Rejected[:n]
	}
	for i := range r.Rejected {
		r.Rejected[i].Reason = Clip(strings.Map(func(c rune) rune {
			if unicode.IsPrint(c) {
				return c
			}
			return -1
		}, r.Rejected[i].Reason), maxReasonText)
	}
	return r, nil
}

// ---- feed ----

// FeedFile is the name of the feed's release asset; its signature is FeedFile + ".minisig".
const FeedFile = "research.json"

// FeedStatementHeader is the first line of the statement the release key signs over the feed: no other document the key signs
// (the index, the manifest, the mitigation packs) begins with it.
const FeedStatementHeader = "vedette research feed v1"

// FeedStatement is the text the release key signs for one feed file: the header, the feed's version, then the SHA-256 of the file's
// bytes and its name (the format of the mitigation packs' statement, with its own header).
func FeedStatement(version string, data []byte) ([]byte, error) {
	if !feedVersionRE.MatchString(version) {
		return nil, invalid("feed version")
	}
	sum := sha256.Sum256(data)
	return []byte(FeedStatementHeader + "\nversion " + version + "\n" + hex.EncodeToString(sum[:]) + " " + FeedFile + "\n"), nil
}

// ParseFeed reads a feed file (fail closed on its shape: size, schema, version, unknown fields at the top). An item that fails
// Validate, or that has no contributor, is dropped and counted; the rest are returned in the file's order.
func ParseFeed(data []byte) (f Feed, dropped int, err error) {
	if len(data) > MaxFeedBytes {
		return Feed{}, 0, invalid("feed larger than %d bytes", MaxFeedBytes)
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
		return Feed{}, 0, invalid("feed: %v", err)
	}
	if dec.More() {
		return Feed{}, 0, invalid("feed: trailing data")
	}
	if raw.Schema != FeedSchema {
		return Feed{}, 0, invalid("feed schema %q", Clip(raw.Schema, 40))
	}
	if !feedVersionRE.MatchString(raw.Version) {
		return Feed{}, 0, invalid("feed version")
	}
	if len(raw.Items) > MaxFeedItems {
		return Feed{}, 0, invalid("feed: more than %d items", MaxFeedItems)
	}
	f = Feed{Schema: raw.Schema, Version: raw.Version, Published: Clip(raw.Published, 40), Items: make([]FeedItem, 0, len(raw.Items))}
	for _, m := range raw.Items {
		var it FeedItem
		d := json.NewDecoder(bytes.NewReader(m))
		d.DisallowUnknownFields()
		if d.Decode(&it) != nil || it.Validate() != nil || it.Contributors < 1 {
			dropped++
			continue
		}
		f.Items = append(f.Items, it)
	}
	return f, dropped, nil
}

// NewerVersion says whether feed version a is newer than b: versions are compared as dotted numbers where both parts are numbers,
// else as text ("2026.11.30.1" after "2026.11.29.4"; "" is older than any).
func NewerVersion(a, b string) bool {
	if b == "" {
		return a != ""
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(pa), len(pb)); i++ {
		if i >= len(pa) {
			return false
		}
		if i >= len(pb) {
			return true
		}
		x, y := pa[i], pb[i]
		if digits(x) && digits(y) {
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(x) != len(y) {
				return len(x) > len(y)
			}
		}
		if x != y {
			return x > y
		}
	}
	return false
}

func digits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}
