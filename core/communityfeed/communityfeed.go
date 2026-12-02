// Package communityfeed is the wire format of the shared research feed: boxes send what the public pages their own CVE research read
// state about products (never about the box) to a relay, and receive the reviewed and signed feed of every box's claims back.
//
// The package is pure: the schema of a submission (vedette.research.v2), of the feed (vedette.research.feed.v2) and of a withdrawal
// (vedette.research.withdrawal.v2), the strict validation every side applies, the rule that every version bound is named by its quote
// (NamesBound), the contributor id, the model family, the public-address rule of a cited page and the statement the release key signs
// over the feed. It holds no I/O and reads no database. What may leave the box is decided by the Claim type itself: a payload is built
// only from its fields, so nothing else can be serialised into it.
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
	Schema           = "vedette.research.v2"            // a box's submission to the relay
	FeedSchema       = "vedette.research.feed.v2"       // the signed feed the box receives
	WithdrawalSchema = "vedette.research.withdrawal.v2" // a file of the feed maintainer's that takes published facts out of the feed
)

// Limits of the wire format.
const (
	MaxClaims      = 500       // claims in one submission
	MaxBody        = 256 << 10 // bytes of one submission
	MaxFeedBytes   = 16 << 20  // bytes of the feed file
	MaxFeedClaims  = 100_000   // claims in the feed
	maxURL         = 2000      // bytes of a cited page's address
	minQuote       = 12        // characters of a quote
	maxQuote       = 300       // characters of a quote
	maxReasonText  = 64        // characters of a rejection reason the relay gives
	recordModified = "2006-01-02T15:04:05Z"
	dayLayout      = "2006-01-02"
)

// The statuses, scopes and quote checks a claim may carry.
const (
	StatusAffected   = "affected"   // the versions of the claim are affected
	StatusUnaffected = "unaffected" // the versions of the claim are not affected ("unknown" is never sent: it is the absence of a claim)

	ScopeRange   = "range"   // the versions from Introduced up to the end (Fixed excluded, LastAffected included, or no end)
	ScopeDefault = "default" // every version of the product the cited page lists no range for (CVE JSON 5 defaultStatus); no bounds

	QuoteTool   = "tool"   // in text the research's tools returned (a public page)
	QuoteDigest = "digest" // in the box's digest of the public CVE record
	QuoteLive   = "live"   // on the box's own fetch of the cited page

	// SchemeDotted is the generic scheme: bounds as dotted numbers in their canonical form.
	SchemeDotted = "dotted/1"

	contributorPrefix       = "c-"
	contributorRandomLength = 22
)

// Product is the product's standard identity: a CPE 2.3 vendor:product (no version) and/or a package URL without version or
// qualifiers. Never the box's free-text name of it.
type Product struct {
	CPE  string `json:"cpe,omitempty"`
	Purl string `json:"purl,omitempty"`
}

// Fact is what a claim states, without its evidence: for one CVE and product, in one scheme, that a range of versions (or every
// version the cited page lists no range for: the default) is affected or not affected. Two boxes that read the same page state the
// same fact (GroupKey); a withdrawal names a fact.
type Fact struct {
	CVE     string  `json:"cve"`
	Product Product `json:"product"`
	// Scheme names how the bounds are written, "<name>/<rule>": "dotted/1" for the generic dotted form, or the product's version
	// scheme ("vmware-esxi/1"; Schemes lists them). Bounds are written in that scheme's canonical form (CanonicalVersion), so two boxes
	// that read the same page write the same bounds and a receiver compares them with its own version.
	Scheme string `json:"scheme"`
	Status string `json:"status"`
	Scope  string `json:"scope"`
	// A range: from Introduced ("0": every release before the end) up to Fixed (excluded) or LastAffected (included), at most one end;
	// no end is an open range ("Introduced and later"). One release: Introduced and LastAffected the same. A default: all three "".
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
}

// Claim is one fact as it leaves the box, with its evidence: the public page and the quote on it that states the fact. These fields
// are everything that may: the installed version, the release line, the box's verdict, device data, names, addresses, prompts and the
// model's free text have no field here.
type Claim struct {
	Fact
	URL            string `json:"url"`
	Quote          string `json:"quote"`
	QuoteCheck     string `json:"quote_check"`
	Model          string `json:"model"`
	ResearchedAt   string `json:"researched_at"`
	RecordModified string `json:"record_modified"`
}

// Submission is the body of POST <relay>/v1/submit: the claims a box's research states, nothing else.
type Submission struct {
	Schema      string  `json:"schema"`
	Contributor string  `json:"contributor"`
	BoxVersion  string  `json:"box_version"`
	Claims      []Claim `json:"claims"`
}

// FeedClaim is one accepted claim of the feed: the claim and how many distinct contributors sent its fact.
type FeedClaim struct {
	Claim
	Contributors int `json:"contributors"`
}

// Feed is the signed feed file (research.json).
type Feed struct {
	Schema    string      `json:"schema"`
	Version   string      `json:"version"`
	Published string      `json:"published"`
	Claims    []FeedClaim `json:"claims"`
}

var (
	schemeRE      = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,23}/[0-9]{1,4}$`)
	cveRE         = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
	cpeRE         = regexp.MustCompile(`^cpe:2\.3:[aoh]:[a-z0-9][a-z0-9._~-]{0,99}:[a-z0-9][a-z0-9._~-]{0,99}$`)
	purlRE        = regexp.MustCompile(`^pkg:[a-z][a-z0-9.+-]{0,31}/[a-z0-9][a-z0-9._~%/-]{0,199}$`)
	versionRE     = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+~:-]{0,63}$`)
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

// Validate checks a fact on its own (a withdrawal names one): its shape (validShape), then that this package reads its scheme and its
// bounds are in their canonical form (validKnown).
func (f Fact) Validate() error {
	if err := f.validShape(); err != nil {
		return err
	}
	return f.validKnown()
}

// validShape is the part of a fact's validation the relay applies too: the ids, the scheme's shape, the status and scope, the bounds'
// characters and how they go together. Each failure names the first field that fails.
func (f Fact) validShape() error {
	if !cveRE.MatchString(f.CVE) {
		return invalid("cve")
	}
	if f.Product.CPE == "" && f.Product.Purl == "" {
		return invalid("product: no standard id")
	}
	if f.Product.CPE != "" && !cpeRE.MatchString(f.Product.CPE) {
		return invalid("product.cpe")
	}
	if f.Product.Purl != "" && !purlRE.MatchString(f.Product.Purl) {
		return invalid("product.purl")
	}
	if !schemeRE.MatchString(f.Scheme) {
		return invalid("scheme")
	}
	if f.Status != StatusAffected && f.Status != StatusUnaffected {
		return invalid("status")
	}
	if f.Scope != ScopeRange && f.Scope != ScopeDefault {
		return invalid("scope")
	}
	for _, b := range []struct{ name, v string }{{"introduced", f.Introduced}, {"fixed", f.Fixed}, {"last_affected", f.LastAffected}} {
		if b.v != "" && !versionRE.MatchString(b.v) {
			return invalid("%s", b.name)
		}
	}
	switch {
	case f.Scope == ScopeDefault && (f.Introduced != "" || f.Fixed != "" || f.LastAffected != ""):
		return invalid("default: no bounds")
	case f.Scope == ScopeDefault:
	case f.Introduced == "":
		return invalid("range: no introduced")
	case f.Fixed != "" && f.LastAffected != "":
		return invalid("range: two ends")
	case f.Fixed == "0" || f.LastAffected == "0":
		return invalid("range: an end of 0")
	case f.Fixed != "" && f.Fixed == f.Introduced:
		return invalid("range: empty")
	case f.Status == StatusUnaffected && f.Introduced == "0" && f.Fixed == "" && f.LastAffected == "":
		return invalid("range: unaffected from 0 with no end is a default")
	}
	return nil
}

// validKnown is the part of a fact's validation only this package can apply (the relay does not): the scheme is one it reads, and
// every bound is in that scheme's canonical form.
func (f Fact) validKnown() error {
	if !KnownScheme(f.Scheme) {
		return invalid("scheme: not known")
	}
	for _, v := range []string{f.Introduced, f.Fixed, f.LastAffected} {
		if c, ok := CanonicalVersion(f.Scheme, v); v != "" && (!ok || c != v) {
			return invalid("bounds: not canonical")
		}
	}
	end := f.Fixed
	if end == "" {
		end = f.LastAffected
	}
	if f.Scope == ScopeRange && end != "" && f.Introduced != "0" && !startsBefore(f.Scheme, f.Introduced, end, f.Fixed != "") {
		return invalid("bounds: introduced not before the end")
	}
	return nil
}

// Validate checks every field of a claim against the schema and its caps. The sender, the aggregator and the receiver apply it: a
// claim that fails is never sent and never applied. The relay applies the same rules but for validKnown, which comes last.
func (c Claim) Validate() error {
	if err := c.validShape(); err != nil {
		return err
	}
	if u, ok := PublicURL(c.URL); !ok || u != c.URL {
		return invalid("url")
	}
	if !plainText(c.Quote, maxQuote) || utf8.RuneCountInString(c.Quote) < minQuote {
		return invalid("quote")
	}
	switch c.QuoteCheck {
	case QuoteTool, QuoteDigest, QuoteLive:
	default:
		return invalid("quote_check")
	}
	if !modelRE.MatchString(c.Model) {
		return invalid("model")
	}
	if !isDay(c.ResearchedAt) {
		return invalid("researched_at")
	}
	if _, err := time.Parse(recordModified, c.RecordModified); err != nil {
		return invalid("record_modified")
	}
	return c.validKnown()
}

// Sendable says a box may send the claim: it validates and its quote names every bound (NamesBound). Encode sends only these.
func Sendable(c Claim) bool { return c.Validate() == nil && NamesBound(c) }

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

// ValidCPE says whether s is a CPE 2.3 vendor:product as a claim names a product.
func ValidCPE(s string) bool { return cpeRE.MatchString(s) }

// Day is t's UTC calendar day as a claim writes it.
func Day(t time.Time) string { return t.UTC().Format(dayLayout) }

// RecordTime is t as a claim's record_modified writes it (UTC, seconds).
func RecordTime(t time.Time) string { return t.UTC().Format(recordModified) }

// ParseRecordTime reads a claim's record_modified.
func ParseRecordTime(s string) (time.Time, bool) {
	t, err := time.Parse(recordModified, s)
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

// PublicURL is the address of a public page as a claim may cite it, ok false when it may not: https (an http address is sent as its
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

// families are the model families a claim may name, by the words of a model's id; anything else is "other" (a custom or local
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

// ModelFamily is the family of a model id as a claim names it ("claude-haiku" of "claude-haiku-4-5-20251001"), "other" when the id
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

// GroupKey is the fact a claim states, as the aggregator groups and counts claims and a withdrawal names them: the CVE, the product,
// the scheme, the scope, the status and the bounds (canonical in their scheme, so they compare as written). The page, the quote, the
// model and the dates describe the evidence, not the fact.
func GroupKey(f Fact) string {
	return strings.Join([]string{f.CVE, f.Product.CPE, f.Product.Purl, f.Scheme, f.Scope, f.Status, f.Introduced, f.Fixed, f.LastAffected}, "\x1f")
}

// ClaimKey is the identity of a claim as a receiving box applies it: its fact (GroupKey) and its evidence, the cited page, the quote and
// the record it was read from. A later feed that corrects any of them (or drops the claim) no longer carries the key, so a box can tell
// the claim it applied is gone. The dates of the research, the model, the quote check and the count of contributors are left out:
// they change nothing the claim says.
func ClaimKey(c Claim) string {
	h := sha256.Sum256([]byte("claim2\x1f" + GroupKey(c.Fact) + "\x1f" + c.URL + "\x1f" + c.Quote + "\x1f" + c.RecordModified))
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

// Encode builds the body of one submission from claims in the order the caller looks at them: the sendable ones (Sendable; the
// others are dropped and counted), each fact once (the first claim of a fact stands for the later ones), at most MaxClaims facts, and
// fewer while the body is over MaxBody (the ones at the end of the order are cut first, and the caller sends them the next time). In
// the body the claims are sorted by their fact (GroupKey), so no claim stands out by its place. It returns the body, the sendable
// claims it covers in the caller's order (a repeated fact counts as covered with its first) and the number dropped. Nothing to send:
// no body.
func Encode(contributor, boxVersion string, claims []Claim) (body []byte, covered []Claim, dropped int, err error) {
	if !ValidContributor(contributor) {
		return nil, nil, 0, invalid("contributor")
	}
	if !boxVersionRE.MatchString(boxVersion) {
		boxVersion = "dev"
	}
	ok := make([]Claim, 0, len(claims))
	facts := map[string]bool{}
	for _, c := range claims {
		if !Sendable(c) {
			dropped++
			continue
		}
		k := GroupKey(c.Fact)
		if !facts[k] && len(facts) == MaxClaims {
			break // the rest go the next time
		}
		facts[k] = true
		ok = append(ok, c)
	}
	for len(ok) > 0 {
		out := uniqueSorted(ok)
		b, err := json.Marshal(Submission{Schema: Schema, Contributor: contributor, BoxVersion: boxVersion, Claims: out})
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

// uniqueSorted is each fact of claims once (its first claim), sorted by GroupKey.
func uniqueSorted(claims []Claim) []Claim {
	seen := map[string]bool{}
	out := make([]Claim, 0, len(claims))
	for _, c := range claims {
		if k := GroupKey(c.Fact); !seen[k] {
			seen[k] = true
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(a, b Claim) int { return strings.Compare(GroupKey(a.Fact), GroupKey(b.Fact)) })
	return out
}

// Response is the relay's answer to a submission (202).
type Response struct {
	Accepted int `json:"accepted"`
	Rejected []struct {
		Index  int    `json:"index"`
		Reason string `json:"reason"`
	} `json:"rejected"`
}

// ParseResponse reads the relay's 202 answer (at most 64 KiB), with its numbers clamped to the submission's n claims.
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
const FeedStatementHeader = "vedette research feed v2"

// FeedStatement is the text the release key signs for one feed file: the header, the feed's version, then the SHA-256 of the file's
// bytes and its name (the format of the mitigation packs' statement, with its own header).
func FeedStatement(version string, data []byte) ([]byte, error) {
	if !feedVersionRE.MatchString(version) {
		return nil, invalid("feed version")
	}
	sum := sha256.Sum256(data)
	return []byte(FeedStatementHeader + "\nversion " + version + "\n" + hex.EncodeToString(sum[:]) + " " + FeedFile + "\n"), nil
}

// ParseFeed reads a feed file (fail closed on its shape: size, schema, version, unknown fields at the top). A claim that fails Validate
// or NamesBound, or that has no contributor, is dropped and counted; the rest are returned in the file's order.
func ParseFeed(data []byte) (f Feed, dropped int, err error) {
	if len(data) > MaxFeedBytes {
		return Feed{}, 0, invalid("feed larger than %d bytes", MaxFeedBytes)
	}
	var raw struct {
		Schema    string            `json:"schema"`
		Version   string            `json:"version"`
		Published string            `json:"published"`
		Claims    []json.RawMessage `json:"claims"`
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
	if len(raw.Claims) > MaxFeedClaims {
		return Feed{}, 0, invalid("feed: more than %d claims", MaxFeedClaims)
	}
	f = Feed{Schema: raw.Schema, Version: raw.Version, Published: Clip(raw.Published, 40), Claims: make([]FeedClaim, 0, len(raw.Claims))}
	for _, m := range raw.Claims {
		var c FeedClaim
		d := json.NewDecoder(bytes.NewReader(m))
		d.DisallowUnknownFields()
		if d.Decode(&c) != nil || !Sendable(c.Claim) || c.Contributors < 1 {
			dropped++
			continue
		}
		f.Claims = append(f.Claims, c)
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
