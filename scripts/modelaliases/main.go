// Command modelaliases builds content/catalog/model-aliases.json: the short names NVD's CPE dictionary gives a device's firmware in
// its title ("HP Integrated Lights-Out 4 (iLO 4) Firmware"), so a device that states its model as "iLO 4" meets the rows NVD writes as
// integrated_lights-out_4. It reads the dictionary's bulk file (public domain, NVD), keeps the names of device firmware and hardware
// (part h, or part o whose product ends in _firmware: never an operating system), and takes from each English title a parenthesised
// token that is a model: four or more letters and digits, two or more letters, one or more digits, not a version, and the initials of a
// run of the product's own words, a number word whole ("ilo4": integrated lights out 4). A firmware code or a part number in a title
// ("(ABQX10)", "(JL818A)") is not such a token. A token that names two products of one maker (any spelling of it: hp and hpe; two
// stems once a trailing firmware, hardware or software word is dropped, the part ignored) is dropped. Run it with `make model-aliases`; the result is committed and
// reviewed, the product never downloads the dictionary. Network, for a maintainer only: nvd.nist.gov, 10 minutes limit.
//
// The same run writes content/cpenames/products.tsv.gz: every product name of the dictionary (vendor:product as a CPE writes them, any
// part, deprecated names left out), one per line and sorted, which the box reads to accept a product name only when NVD's dictionary
// has it (content/cpenames).
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/productid"
)

const (
	dictURL  = "https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz"
	maxBody  = 512 << 20 // the archive is about 90 MB
	maxEntry = 256 << 20 // one chunk of it is about 50 MB
)

func main() {
	in := flag.String("in", "", "read this local nvdcpe-2.0.tar.gz instead of downloading it")
	out := flag.String("out", "content/catalog/model-aliases.json", "file to write")
	namesOut := flag.String("names-out", "content/cpenames/products.tsv.gz", "product name list to write (empty: none)")
	devicesOut := flag.String("devices-out", "content/catalog/device-products.json", "picker rows of the products the aliases name (empty: none)")
	flag.Parse()
	if err := run(*in, *out, *namesOut, *devicesOut); err != nil {
		fmt.Fprintln(os.Stderr, "modelaliases:", err)
		os.Exit(1)
	}
}

func run(in, out, namesOut, devicesOut string) error {
	var raw []byte
	var err error
	source := dictURL
	if in != "" {
		raw, err = os.ReadFile(in) //nolint:gosec // a developer tool: the path is the operator's argument
		source = "local copy of " + dictURL
	} else {
		raw, err = fetch(dictURL)
	}
	if err != nil {
		return err
	}
	names, products, stamp, err := readArchive(raw)
	if err != nil {
		return err
	}
	if len(names) < 50000 || len(products) < 100000 {
		return fmt.Errorf("only %d device names and %d product names: the source looks broken, refusing to replace the files", len(names), len(products))
	}
	aliases, dropped := build(names)
	sum := sha256.Sum256(raw)
	f := file{
		About: "Model aliases of device firmware read from NVD's CPE dictionary titles (scripts/modelaliases, `make model-aliases`): " +
			"maker|token -> the product's stem (normalised, without a trailing firmware, hardware or software word). Read by " +
			"core/productid (MatchModelOf). NVD data is public domain; this product uses NVD data but is not endorsed or certified by the NVD.",
		Source: source, SourceSHA256: hex.EncodeToString(sum[:]), SourceTimestamp: stamp, Dropped: dropped, Aliases: aliases,
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		return err
	}
	if err := os.WriteFile(out, b.Bytes(), 0o644); err != nil { //nolint:gosec // a committed data file, read by everyone
		return err
	}
	if devicesOut != "" {
		if err := writeDeviceProducts(devicesOut, deviceProducts(names, aliases), source, hex.EncodeToString(sum[:]), stamp); err != nil {
			return err
		}
	}
	if namesOut == "" {
		return nil
	}
	return writeProducts(namesOut, products, source, hex.EncodeToString(sum[:]), stamp)
}

// writeProducts writes the sorted product names, gzip with no name or time in its header (the same input gives the same bytes), and
// beside it a .source file that says where they come from.
func writeProducts(out string, products []string, source, sha, stamp string) error {
	var b bytes.Buffer
	zw, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		return err
	}
	for _, p := range products {
		if _, err := io.WriteString(zw, p+"\n"); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(out, b.Bytes(), 0o644); err != nil { //nolint:gosec // a committed data file, read by everyone
		return err
	}
	meta := fmt.Sprintf("source: %s\nsource_sha256: %s\nsource_timestamp: %s\nproducts: %d\n", source, sha, stamp, len(products))
	return os.WriteFile(strings.TrimSuffix(out, ".tsv.gz")+".source", []byte(meta), 0o644) //nolint:gosec // as above
}

// file is model-aliases.json.
type file struct {
	About           string            `json:"_about"`
	Source          string            `json:"source"`
	SourceSHA256    string            `json:"source_sha256"`
	SourceTimestamp string            `json:"source_timestamp"`
	Dropped         int               `json:"dropped"`
	Aliases         map[string]string `json:"aliases"`
}

// name is one device name of the dictionary: its part, vendor, product and English titles.
type name struct {
	part, vendor, product string
	titles                []string
}

func fetch(u string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 10 * time.Minute} // the bulk file is large; never wait without end
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", u, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBody))
}

// readArchive reads every chunk of the dictionary's archive: the device names (not deprecated), every product name (vendor:product, not
// deprecated, sorted, each once) and the newest timestamp of the chunks.
func readArchive(raw []byte) ([]name, []string, string, error) {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, "", err
	}
	tr := tar.NewReader(zr)
	var out []name
	products := map[string]bool{}
	stamp := ""
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, "", err
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, ".json") {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxEntry))
		if err != nil {
			return nil, nil, "", err
		}
		names, ts, err := readChunk(b, products)
		if err != nil {
			return nil, nil, "", fmt.Errorf("%s: %w", h.Name, err)
		}
		out = append(out, names...)
		stamp = max(stamp, ts)
	}
	return out, slices.Sorted(maps.Keys(products)), stamp, nil
}

// readChunk reads one chunk of the dictionary (NVD_CPE 2.0): its device names, deprecated ones left out; every product name it has
// (vendor:product, lower case) is added to products.
func readChunk(b []byte, products map[string]bool) ([]name, string, error) {
	var c struct {
		Timestamp string `json:"timestamp"`
		Products  []struct {
			CPE struct {
				Deprecated bool   `json:"deprecated"`
				Name       string `json:"cpeName"`
				Titles     []struct {
					Title string `json:"title"`
					Lang  string `json:"lang"`
				} `json:"titles"`
			} `json:"cpe"`
		} `json:"products"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, "", err
	}
	var out []name
	for _, p := range c.Products {
		f := splitCPE(p.CPE.Name)
		if p.CPE.Deprecated || len(f) < 6 {
			continue
		}
		if f[3] != "" && f[4] != "" && f[3] != "*" && f[4] != "*" {
			products[strings.ToLower(f[3]+":"+f[4])] = true
		}
		if !device(f[2], f[4]) {
			continue
		}
		n := name{part: f[2], vendor: f[3], product: f[4]}
		for _, t := range p.CPE.Titles {
			if t.Lang == "en" {
				n.titles = append(n.titles, t.Title)
			}
		}
		out = append(out, n)
	}
	return out, c.Timestamp, nil
}

// splitCPE splits a CPE 2.3 name at its colons, an escaped one ("\\:") kept inside its field.
func splitCPE(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case ':':
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// device says a name is a device's: hardware, or the firmware of a device (an operating system's name is not).
func device(part, product string) bool {
	return part == "h" || part == "o" && strings.HasSuffix(product, "_firmware")
}

var (
	parenRE     = regexp.MustCompile(`\(([^()]{1,40})\)`)
	versionRE   = regexp.MustCompile(`(?i)^(v|ver|version|rev|revision|build|fw|r)?\s*[0-9][0-9a-z.\-_ ]*$`)
	firmwareEnd = regexp.MustCompile(`[ _-]*firmware$`)
	wordsRE     = regexp.MustCompile(`[^a-z0-9]+`)
	// trailingVersionRE is a release a title ends with ("Firmware 1.75", "5.1.12"): the picker names the product, not one release of it.
	trailingVersionRE = regexp.MustCompile(`(?i)(\s+(firmware|software))?\s+v?[0-9][0-9a-z._-]*$`)
)

// build is the aliases of names, "vendor|token" -> the product's stem, and how many tokens were dropped for naming two stems.
func build(names []name) (map[string]string, int) {
	stems := map[string][]string{}
	for _, n := range names {
		base := firmwareEnd.ReplaceAllString(strings.ToLower(strings.ReplaceAll(n.product, `\`, "")), "")
		words := wordsRE.Split(base, -1)
		for _, tok := range tokens(n.titles) {
			if tok == productid.Norm(base) || tok == productid.Norm(n.product) || !abbreviates(tok, words) {
				continue
			}
			k, stem := productid.ModelAliasMaker(n.vendor)+"|"+tok, productid.WithoutKind(productid.Norm(n.product)) // one maker, whatever its spelling
			if !slices.Contains(stems[k], stem) {
				stems[k] = append(stems[k], stem)
			}
		}
	}
	out, dropped := map[string]string{}, 0
	for k, s := range stems {
		if len(s) != 1 {
			dropped++
			continue
		}
		out[k] = s[0]
	}
	return out, dropped
}

// tokens are the model tokens of a name's titles: each parenthesised text that is no version, normalised, of four or more characters
// with two or more letters and one or more digits.
func tokens(titles []string) []string {
	var out []string
	for _, t := range titles {
		for _, m := range parenRE.FindAllStringSubmatch(t, -1) {
			tok := strings.TrimSpace(m[1])
			if versionRE.MatchString(tok) {
				continue
			}
			n := productid.Norm(tok)
			letters := len(n) - len(strings.Map(func(r rune) rune {
				if r >= 'a' && r <= 'z' {
					return -1
				}
				return r
			}, n))
			if len(n) < 4 || letters < 2 || !strings.ContainsAny(n, "0123456789") || slices.Contains(out, n) {
				continue
			}
			out = append(out, n)
		}
	}
	return out
}

// abbreviates says alias is the initials of a run of the product's words, a number word whole ("ilo4" of integrated lights out 4).
func abbreviates(alias string, words []string) bool {
	for i := range words {
		acc := ""
		for _, w := range words[i:] {
			if w == "" {
				continue
			}
			if strings.Trim(w, "0123456789") == "" {
				acc += w
			} else {
				acc += w[:1]
			}
			if acc == alias {
				return true
			}
			if !strings.HasPrefix(alias, acc) {
				break
			}
		}
	}
	return false
}

// deviceRow is one row of device-products.json, in the shape of content/catalog/curated.json (read by the same code on both sides of the
// product picker): the product a short model name stands for, so a person who types "iLO 4" finds it though no exploited list names it.
type deviceRow struct {
	Display     string `json:"display"`
	Category    string `json:"category"`
	Kind        string `json:"kind"`
	Maker       string `json:"maker"` // the maker as its title writes it ("HP", "Ubiquiti"): what the picker shows; Vendor is NVD's key
	Vendor      string `json:"vendor"`
	Product     string `json:"product"`
	Aliases     string `json:"aliases"`
	VersionHint string `json:"version_hint"`
}

// deviceProductsFile is device-products.json.
type deviceProductsFile struct {
	About           string      `json:"_about"`
	Source          string      `json:"source"`
	SourceSHA256    string      `json:"source_sha256"`
	SourceTimestamp string      `json:"source_timestamp"`
	Rows            []deviceRow `json:"rows"`
}

// kindWords say what a device is from the words of its title; the first row that matches wins. A wrong guess is fixed on the device page.
var kindWords = []struct {
	re   *regexp.Regexp
	kind string
}{
	{regexp.MustCompile(`(?i)lights-out|remote access controller|\bbmc\b|\bipmi\b|management (card|controller)`), "bmc"},
	{regexp.MustCompile(`(?i)firewall`), "firewall"},
	{regexp.MustCompile(`(?i)secure access|\bvpn\b`), "vpn_gateway"},
	{regexp.MustCompile(`(?i)router|route switch|dream machine`), "router"},
	{regexp.MustCompile(`(?i)\bswitch`), "switch"},
	{regexp.MustCompile(`(?i)access point|wireless`), "ap"},
}

// deviceProducts is one row for each product an alias names ("hp|ilo4" -> HP's Integrated Lights-Out 4): the dictionary name of that
// stem that is firmware (part o) before hardware, the one with the shortest title when several (the plain name before its versioned
// ones), and the alias as its title writes it ("iLO 4"). Sorted by display, so the same input gives the same file.
func deviceProducts(names []name, aliases map[string]string) []deviceRow {
	var rows []deviceRow
	for _, key := range slices.Sorted(maps.Keys(aliases)) {
		maker, tok, _ := strings.Cut(key, "|")
		var best *name
		bestTitle := ""
		for i := range names {
			n := &names[i]
			if productid.ModelAliasMaker(n.vendor) != maker || productid.WithoutKind(productid.Norm(n.product)) != aliases[key] {
				continue
			}
			title := ""
			for _, t := range n.titles {
				t = trailingVersionRE.ReplaceAllString(strings.TrimSpace(t), "")
				if !strings.Contains(productid.Norm(t), aliases[key]) { // a title that names another product (a typo of the dictionary) is no name of this one
					continue
				}
				for _, m := range parenRE.FindAllStringSubmatch(t, -1) {
					if productid.Norm(m[1]) == tok && (title == "" || len(t) < len(title)) {
						title = t
					}
				}
			}
			if title == "" {
				continue
			}
			if best == nil || n.part == "o" && best.part != "o" || n.part == best.part && len(title) < len(bestTitle) ||
				n.part == best.part && len(title) == len(bestTitle) && n.product < best.product {
				best, bestTitle = n, title
			}
		}
		if best == nil {
			continue
		}
		raw := ""
		for _, m := range parenRE.FindAllStringSubmatch(bestTitle, -1) {
			if productid.Norm(m[1]) == tok {
				raw = strings.TrimSpace(m[1])
			}
		}
		maker, display := makerTitle(strings.Fields(bestTitle), best.vendor)
		kind, category := "network", "Network device"
		for _, k := range kindWords {
			if k.re.MatchString(display) {
				kind = k.kind
				break
			}
		}
		if kind == "bmc" {
			category = "Server management"
		}
		rows = append(rows, deviceRow{Display: display, Category: category, Kind: kind, Maker: maker, Vendor: best.vendor, Product: strings.ReplaceAll(best.product, `\`, ""),
			Aliases: raw + ", " + tok, VersionHint: "The firmware version shown on the device's own web page or its About screen."})
	}
	slices.SortFunc(rows, func(a, b deviceRow) int { return strings.Compare(a.Display+"|"+a.Product, b.Display+"|"+b.Product) })
	return rows
}

// makerMaxWords is the most words a maker's name at the head of a title has ("Palo Alto Networks").
const makerMaxWords = 3

// makerTitle is, from the words of a dictionary title and the product's NVD vendor, the maker's name as the title writes it ("HP",
// "Ubiquiti" for vendor ui) and the title a person reads: the title as it is, or, when the maker's name heads it and is said again
// inside it ("Dell Integrated Dell Remote Access Controller 9"), the title without that head ("Integrated Dell Remote Access
// Controller 9"), so the picker never repeats the maker. A title that does not start with a spelling of the vendor keeps its words and
// the vendor stands for the maker.
func makerTitle(words []string, vendor string) (maker, title string) {
	title = strings.Join(words, " ")
	for k := min(makerMaxWords, len(words)-1); k >= 1; k-- {
		head := strings.Join(words[:k], " ")
		if !productid.SameMakerName(head, vendor) {
			continue
		}
		for _, w := range words[k:] {
			if productid.SameMakerName(w, vendor) {
				return head, strings.Join(words[k:], " ")
			}
		}
		return head, title
	}
	return vendor, title
}

// writeDeviceProducts writes device-products.json.
func writeDeviceProducts(out string, rows []deviceRow, source, sha, stamp string) error {
	f := deviceProductsFile{
		About: "The products the short model names of model-aliases.json stand for, in the shape of curated.json, so the product picker finds a device " +
			"by the name it states (\"iLO 4\") whether or not an exploited list names it (scripts/modelaliases, `make model-aliases`). NVD data is " +
			"public domain; this product uses NVD data but is not endorsed or certified by the NVD.",
		Source: source, SourceSHA256: sha, SourceTimestamp: stamp, Rows: rows,
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		return err
	}
	return os.WriteFile(out, b.Bytes(), 0o644) //nolint:gosec // a committed data file, read by everyone
}
