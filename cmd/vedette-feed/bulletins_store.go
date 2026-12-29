package main

// The vendor bulletins' sources and saved pages, shared by bulletins-fetch, bulletins-read and the aggregate step (--bulletins-dir).
//
// A source (content/catalog/bulletin-sources.json) names where a vendor lists its bulletins and the products it speaks for. Its
// pages are saved under <dir>/<source id>/: <id>.txt is a page's text (core/pagetext), the text the reader reads and the aggregator
// checks every fact on; <id>.meta.json is where it came from ({url, date, fetched_at, sha256 of the text}); <id>.reading.json
// is the reader's answer for that text (bulletins-read). A page counts once its .meta.json is written, which is always after its
// text.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	catalogdata "github.com/knt048/vedette/content/catalog"
	"github.com/knt048/vedette/core/bulletinfacts"
	"github.com/knt048/vedette/core/productid"
)

// Caps of the sources file and of the saved files of one page.
const (
	bsMaxSourcesBytes = 1 << 20
	bsMaxSources      = 64
	bsMaxProducts     = 16
	bsMaxNames        = 32
	bsMaxTextBytes    = 128 << 10 // the text of one page: a longer one is cut (meta clipped) so a reading stays bounded
	bsMaxMetaBytes    = 8 << 10
	bsMaxReadingBytes = 1 << 20
	bsMaxPagesInDir   = 5000 // saved pages of one source
)

// The kinds of a source's index.
const (
	kindRSSFull   = "rss-full"
	kindChangelog = "release-changelog"
	// kindChannels is a page of security updates of a product with update channels (bulletins_channels.go).
	kindChannels = "channel-builds"
)

type bulletinSources struct {
	About   string           `json:"_about"`
	Sources []bulletinSource `json:"sources"`
}

type bulletinSource struct {
	ID       string            `json:"id"`
	Vendor   string            `json:"vendor"`
	Index    bulletinIndex     `json:"index"`
	Products []bulletinProduct `json:"products"`
	TermsURL string            `json:"terms_url"`
	Notice   string            `json:"notice"`
}

type bulletinIndex struct {
	Kind       string   `json:"kind"`
	URL        string   `json:"url"`
	LinkPrefix string   `json:"link_prefix,omitempty"`
	Since      string   `json:"since,omitempty"`
	Channels   []string `json:"channels,omitempty"`
	Header     string   `json:"header,omitempty"`
	LinesSince []string `json:"lines_since,omitempty"`
	// VersionPrefix is what a device's version has before the build a channel-builds page states ("16.0.").
	VersionPrefix string `json:"version_prefix,omitempty"`
}

type bulletinProduct struct {
	Key    string   `json:"key"`
	Names  []string `json:"names"`
	Majors []string `json:"majors"`
	// PageNames are the names one of which a notice must hold as a token for a statement about the product to count (an rss-full
	// source's pages speak of many products): the product's own name, never a release label such as "v7".
	PageNames []string `json:"page_names,omitempty"`
	// Records are the names a channel-builds source's maker writes the product under in its CVE records (bulletinfacts Records).
	Records []string `json:"records,omitempty"`
	Apart   []string `json:"apart,omitempty"`
}

var (
	bsPageIDRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,79}$`)
	bsLineRE    = regexp.MustCompile(`^([0-9]{1,4})\.([0-9]{1,4})$`)
	bsMajorRE   = regexp.MustCompile(`^[0-9]{1,4}$`)
	bsVersionOK = regexp.MustCompile(`^v?[0-9][0-9a-z.x-]*$`) // a version after a product name ("RouterOS 7", "RouterOS v7", "RouterOS 7.x")
	bsSpaceRE   = regexp.MustCompile(`\s+`)
	bsPrefixRE  = regexp.MustCompile(`^(?:[0-9]{1,4}\.){1,2}$`)
)

// loadBulletinSources reads the sources file whole or not at all: known fields only, every source checked.
// path "" reads the copy built into the tool (content/catalog), so a run of a pinned commit reads that commit's sources.
func loadBulletinSources(path string) ([]bulletinSource, error) {
	data := catalogdata.BulletinSources
	if path != "" {
		var err error
		if data, err = ojReadFile(path, bsMaxSourcesBytes); err != nil {
			return nil, fmt.Errorf("the bulletin sources: %w", err)
		}
	}
	var f bulletinSources
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("the bulletin sources do not read: %w", err)
	}
	if dec.More() {
		return nil, errors.New("the bulletin sources do not read: trailing data")
	}
	if len(f.Sources) == 0 || len(f.Sources) > bsMaxSources {
		return nil, fmt.Errorf("the bulletin sources: %d sources", len(f.Sources))
	}
	seen := map[string]bool{}
	for _, s := range f.Sources {
		if err := s.check(); err != nil {
			return nil, fmt.Errorf("the bulletin source %q: %w", clipText(s.ID, 40), err)
		}
		if seen[s.ID] {
			return nil, fmt.Errorf("the bulletin source %q is listed twice", s.ID)
		}
		seen[s.ID] = true
	}
	return f.Sources, nil
}

func httpsURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == "" && !strings.ContainsAny(s, " \t\r\n")
}

func (s bulletinSource) check() error {
	ix := s.Index
	switch {
	case !bulletinfacts.SourceRE.MatchString(s.ID):
		return errors.New("an id of lower-case letters, digits and dashes")
	case strings.TrimSpace(s.Vendor) == "" || len(s.Vendor) > 60:
		return errors.New("a vendor")
	case !httpsURL(s.TermsURL) || strings.TrimSpace(s.Notice) == "":
		return errors.New("terms_url and notice")
	case len(s.Products) == 0 || len(s.Products) > bsMaxProducts:
		return errors.New("products")
	}
	if ix.VersionPrefix != "" && ix.Kind != kindChannels {
		return errors.New("version_prefix is a channel-builds page's")
	}
	switch ix.Kind {
	case kindRSSFull:
		if !httpsURL(ix.URL) || !httpsURL(ix.LinkPrefix) || ix.Channels != nil || ix.Header != "" || ix.LinesSince != nil {
			return errors.New("an RSS index: url and link_prefix (https), no channels, header or lines_since")
		}
		if ix.Since != "" && !validDay(ix.Since) {
			return errors.New("since: a day YYYY-MM-DD")
		}
	case kindChangelog:
		if strings.Count(ix.URL, "{version}") != 1 || !httpsURL(strings.Replace(ix.URL, "{version}", "1.0", 1)) || ix.LinkPrefix != "" || ix.Since != "" {
			return errors.New("a changelog index: an https url with {version} once, no link_prefix or since")
		}
		if len(ix.Channels) == 0 || len(ix.Channels) > 8 {
			return errors.New("a changelog index: 1 to 8 channels")
		}
		for _, c := range ix.Channels {
			if !httpsURL(c) {
				return fmt.Errorf("the channel %q is not an https address", clipText(c, 80))
			}
		}
		if _, err := changelogHeader(ix.Header, "1.0"); err != nil {
			return err
		}
		for _, l := range ix.LinesSince {
			if !bsLineRE.MatchString(l) {
				return fmt.Errorf("lines_since %q is not major.minor", clipText(l, 20))
			}
		}
	case kindChannels:
		if !httpsURL(ix.URL) || !bsPrefixRE.MatchString(ix.VersionPrefix) || ix.LinkPrefix != "" || ix.Since != "" || ix.Channels != nil ||
			ix.Header != "" || ix.LinesSince != nil || len(s.Products) != 1 || s.Products[0].PageNames != nil || len(s.Products[0].Records) > bsMaxNames || len(s.Products[0].Apart) > bsMaxNames {
			return errors.New("a channel-builds page: url (https), version_prefix and one product without page_names, nothing else")
		}
	default:
		return fmt.Errorf("the index kind %q", clipText(ix.Kind, 30))
	}
	keys := map[string]bool{}
	for _, p := range s.Products {
		if (p.Records != nil || p.Apart != nil) && ix.Kind != kindChannels {
			return fmt.Errorf("the product %q: records and apart are a channel-builds page's", clipText(p.Key, 60))
		}
		if _, ok := productid.ByKey(p.Key); !ok || p.Key != productid.NormalizeKey(p.Key) {
			return fmt.Errorf("the product %q is not a catalogue key", clipText(p.Key, 60))
		}
		if keys[p.Key] {
			return fmt.Errorf("the product %q twice", p.Key)
		}
		keys[p.Key] = true
		if len(p.Names) == 0 || len(p.Names) > bsMaxNames || len(p.Majors) == 0 {
			return fmt.Errorf("the product %q: names and majors", p.Key)
		}
		for _, n := range p.Names {
			if normName(n) == "" || len(n) > 60 {
				return fmt.Errorf("the product %q: a name %q", p.Key, clipText(n, 60))
			}
		}
		for _, m := range p.Majors {
			if !bsMajorRE.MatchString(m) {
				return fmt.Errorf("the product %q: a major %q", p.Key, clipText(m, 10))
			}
		}
		if ix.Kind == kindRSSFull && len(p.PageNames) == 0 || ix.Kind == kindChangelog && len(p.PageNames) > 0 {
			return fmt.Errorf("the product %q: page_names for a notices source, none for a changelog", p.Key)
		}
		for _, n := range p.PageNames {
			if normName(n) == "" || len(n) > 60 || bsVersionOK.MatchString(normName(n)) {
				return fmt.Errorf("the product %q: a page name %q", p.Key, clipText(n, 60))
			}
		}
	}
	// one name may name one product only, or the product of a written name would depend on the order
	for i, p := range s.Products {
		for _, q := range s.Products[i+1:] {
			for _, n := range p.Names {
				if slices.ContainsFunc(q.Names, func(m string) bool { return normName(m) == normName(n) }) {
					return fmt.Errorf("the name %q names two products", n)
				}
			}
		}
	}
	return nil
}

// changelogHeader is the header pattern of a changelog of version: {version} filled in, exactly one group (the day).
func changelogHeader(pattern, version string) (*regexp.Regexp, error) {
	if strings.Count(pattern, "{version}") != 1 {
		return nil, errors.New("a changelog index: a header with {version} once")
	}
	re, err := regexp.Compile(strings.Replace(pattern, "{version}", regexp.QuoteMeta(version), 1))
	if err != nil || re.NumSubexp() != 1 {
		return nil, errors.New("a changelog index: a header that compiles, with one group (the day)")
	}
	return re, nil
}

func normName(s string) string {
	return strings.ToLower(strings.TrimSpace(bsSpaceRE.ReplaceAllString(s, " ")))
}

// productOf is the product of the source a reading names, written as the page writes it: one of the product's names, whole or
// followed by a version ("RouterOS 7", "RouterOS v7"), letter case and spaces aside.
func (s bulletinSource) productOf(written string) (bulletinProduct, bool) {
	w := normName(written)
	for _, p := range s.Products {
		for _, n := range p.Names {
			n = normName(n)
			if w == n {
				return p, true
			}
			if rest, ok := strings.CutPrefix(w, n+" "); ok && bsVersionOK.MatchString(rest) {
				return p, true
			}
		}
	}
	return bulletinProduct{}, false
}

// ---- saved pages ----

type pageMeta struct {
	URL       string `json:"url"`
	Date      string `json:"date"`       // the page's day as its index gives it
	FetchedAt string `json:"fetched_at"` // RFC 3339
	SHA256    string `json:"sha256"`     // of the text (<id>.txt)
	Clipped   bool   `json:"clipped,omitempty"`
}

// savedPage is one page of a source's directory, its text checked against its meta.
type savedPage struct {
	source, id string
	meta       pageMeta
	text       string
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func (m pageMeta) check() error {
	switch {
	case !httpsURL(m.URL) || len(m.URL) > bulletinfacts.MaxURL:
		return errors.New("its url")
	case !validDay(m.Date):
		return errors.New("its date")
	case len(m.SHA256) != 64:
		return errors.New("its sha256")
	}
	if _, err := time.Parse(time.RFC3339, m.FetchedAt); err != nil {
		return errors.New("its fetched_at")
	}
	return nil
}

func decodeWhole(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// readMeta reads one page's .meta.json; a missing file is fs.ErrNotExist.
func readMeta(path string) (pageMeta, error) {
	data, err := ojReadFile(path, bsMaxMetaBytes)
	if err != nil {
		return pageMeta{}, err
	}
	var m pageMeta
	if err := decodeWhole(data, &m); err != nil {
		return pageMeta{}, fmt.Errorf("does not read: %w", err)
	}
	if err := m.check(); err != nil {
		return pageMeta{}, fmt.Errorf("does not read: %w", err)
	}
	return m, nil
}

// savedPages is every page of one source's directory whose meta is written (ascending by id), each text checked against its meta's
// SHA-256. A page that does not check is an error of its own in errs; the others are read.
func savedPages(dir, source string) (pages []savedPage, errs []string) {
	sdir := filepath.Join(dir, source)
	entries, err := os.ReadDir(sdir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []string{source + ": " + err.Error()}
	}
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".meta.json")
		if !ok || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		fail := func(err error) { errs = append(errs, source+"/"+e.Name()+": "+err.Error()) }
		if !bsPageIDRE.MatchString(id) || !e.Type().IsRegular() {
			fail(errors.New("not a page's meta"))
			continue
		}
		if len(pages) >= bsMaxPagesInDir {
			errs = append(errs, fmt.Sprintf("%s: more than %d pages", source, bsMaxPagesInDir))
			break
		}
		m, err := readMeta(filepath.Join(sdir, e.Name()))
		if err != nil {
			fail(err)
			continue
		}
		text, err := ojReadFile(filepath.Join(sdir, id+".txt"), bsMaxTextBytes)
		if err != nil {
			fail(fmt.Errorf("its text: %w", err))
			continue
		}
		if sha256Hex(text) != m.SHA256 {
			fail(errors.New("its text is not the one its meta records (edited or damaged): fetch it again"))
			continue
		}
		pages = append(pages, savedPage{source: source, id: id, meta: m, text: string(text)})
	}
	slices.SortFunc(pages, func(a, b savedPage) int { return strings.Compare(a.id, b.id) })
	return pages, errs
}

// savePage writes a page's text, then its meta (the page counts from then on).
func savePage(dir, source, id, text string, m pageMeta) error {
	sdir := filepath.Join(dir, source)
	if err := os.MkdirAll(sdir, 0o755); err != nil { //nolint:gosec // G301: the saved pages are public text
		return err
	}
	m.SHA256 = sha256Hex([]byte(text))
	if err := writeFile(filepath.Join(sdir, id+".txt"), []byte(text)); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(sdir, id+".meta.json"), append(b, '\n'))
}

// readAllLimit reads r whole, at most limit bytes: more is an error.
func readAllLimit(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return data, nil
}

// ---- token-bounded text ----

// isWordByte is a byte that continues a version or an id: a token found inside a longer one ("7.25.3" in "7.25.31", "CVE-2026-1234"
// in "CVE-2026-12345") does not count.
func isWordByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_' || b == '-'
}

// tokenAt says the match text[i:j] stands alone: before it a start, a byte that is no part of a word, or a lone "v" ("v7.25.3");
// after it an end, or a byte that is no part of a word. A dot ends it only when no digit, letter or "*" follows ("7.25." at the end
// of a sentence): "7.25" is not on a page that says "7.25.1", "7.25.x" or "6.49.*".
func tokenAt(text string, i, j int) bool {
	before := i == 0 || !isWordByte(text[i-1]) && text[i-1] != '.' ||
		(text[i-1] == 'v' || text[i-1] == 'V') && (i == 1 || !isWordByte(text[i-2]) && text[i-2] != '.')
	after := j == len(text) || !isWordByte(text[j]) && (text[j] != '.' || j+1 == len(text) || !isWordByte(text[j+1]) && text[j+1] != '*')
	return before && after
}

// lineHasToken says whether line holds tok as a token of its own, letter case aside.
func lineHasToken(line, tok string) bool {
	if tok == "" {
		return false
	}
	l, t := strings.ToLower(line), strings.ToLower(tok)
	for from := 0; from <= len(l)-len(t); {
		k := strings.Index(l[from:], t)
		if k < 0 {
			return false
		}
		i := from + k
		if tokenAt(l, i, i+len(t)) {
			return true
		}
		from = i + 1
	}
	return false
}

// textHasToken says whether some line of text holds tok as a token of its own.
func textHasToken(text, tok string) bool {
	for line := range strings.SplitSeq(text, "\n") {
		if lineHasToken(line, tok) {
			return true
		}
	}
	return false
}
