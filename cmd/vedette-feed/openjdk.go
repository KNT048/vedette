package main

// The OpenJDK step (--openjdk-dir): the facts of the OpenJDK Vulnerability Group's advisories, read from pages a person saved by hand
// into one directory (the project never fetches them by itself, and this step reads that directory only: no network). Each page is
// untrusted HTML, read with an HTML tokenizer under caps and checked strictly; one page that does not read stops the step: no new
// facts file is written (the current one stays), every page's error is printed and the command exits with exitOpenJDK. The facts
// combine every advisory (a CVE listed twice states nothing), so a facts file without one page could state "not affected" where the
// missing page states "affected".

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"

	"github.com/knt048/vedette/core/openjdkfacts"
)

// Caps of the saved directory and of one page: a page past one of them is an error, never read in part.
const (
	ojMaxPages     = 200      // advisory pages in the directory
	ojMaxPageBytes = 2 << 20  // bytes of one page (the index too)
	ojMaxMetaBytes = 4 << 10  // bytes of one .meta file
	ojMaxTokens    = 200_000  // HTML tokens of one page
	ojMaxText      = 64 << 10 // bytes of the text of one heading, paragraph or cell
	ojMaxTables    = 8        // tables of one page
	ojMaxRows      = 1000     // rows of one table
	ojMaxCells     = 32       // cells of one row
	ojMaxColspan   = 64       // a cell's colspan
	ojMaxOut       = openjdkfacts.MaxBytes
)

var (
	ojPageRE  = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2})\.html$`)
	ojMetaRE  = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2})\.meta$`)
	ojTitleRE = regexp.MustCompile(`^OpenJDK Vulnerability Advisory: ([0-9]{4})/([0-9]{1,2})/([0-9]{1,2})$`)
	// the sentence that gives the newest affected release of every train: "The affected versions are 12, 11.0.2, 8u202, 7u211, and
	// earlier."
	ojAffectedRE = regexp.MustCompile(`The affected versions are ([^.]*(?:\.[0-9][^.]*)*?),? and earlier\.`)
	ojCVSSRE     = regexp.MustCompile(`^CVSSv3(?:\.[0-9])? Vector$`)
	// an advisory link of the index: relative ("2026-11-17"), from the site's root or absolute
	ojIndexLinkRE = regexp.MustCompile(`^(?:(?:https://openjdk\.org)?/groups/vulnerability/advisories/)?([0-9]{4}-[0-9]{2}-[0-9]{2})/?$`)
	ojSpaceRE     = regexp.MustCompile(`[\s\x{00a0}]+`)
)

// errOpenJDK is the error of an OpenJDK step that wrote no facts file: main exits with exitOpenJDK, after the research feed's files
// are written.
var errOpenJDK = errors.New("the OpenJDK advisories were not read: no facts file was written")

// exitOpenJDK is the exit status of a run whose OpenJDK step failed (the research step, when asked, succeeded).
const exitOpenJDK = 3

// ojPage is what one advisory page states: its trains with their newest affected release, and the rows of its OpenJDK risk matrix.
type ojPage struct {
	date   string
	trains map[string]string // train -> release as the page writes it: the trains both the sentence and the matrix name
	// unsure are the trains only one of the two names (a column with no release, or a release with no column): they state nothing
	unsure []string
	rows   []ojRow
}

// ojRow is one row of the OpenJDK risk matrix: the CVE and the trains of ojPage.trains it marks (ascending). other says the row marks
// only trains of ojPage.unsure: it states nothing.
type ojRow struct {
	cve      string
	affected []string
	other    bool
}

// ---- reading one page ----

type ojCell struct {
	text    string
	header  bool
	colspan int
}

type ojTable struct {
	heading string
	rows    [][]ojCell
}

// ojDoc is a page as blocks: its h1 texts, its paragraphs, and its tables with the heading each one is under.
type ojDoc struct {
	titles []string
	paras  []string
	tables []ojTable
}

func ojClean(s string) string { return strings.TrimSpace(ojSpaceRE.ReplaceAllString(s, " ")) }

// ojTokens reads a page into blocks with the HTML tokenizer: headings (h1 to h6), paragraphs and tables (rows of cells with their
// colspan). Text inside head, script, style and the like is skipped. A nested table, a cell outside a row, a row outside a table, or
// any cap passed is an error.
func ojTokens(data []byte) (ojDoc, error) {
	var (
		doc     ojDoc
		skip    int    // depth inside elements whose text is not read
		capture string // the element whose text is being read: "h1".."h6", "p"; "" for none
		buf     strings.Builder
		heading string // the latest heading (h2 to h6): the heading of a table that follows
		table   *ojTable
		row     []ojCell
		inRow   bool
		cell    *ojCell
		cellBuf strings.Builder
	)
	add := func(b *strings.Builder, s string) error {
		if b.Len()+len(s) > ojMaxText {
			return fmt.Errorf("a text longer than %d bytes", ojMaxText)
		}
		b.WriteString(s)
		return nil
	}
	closeCell := func() {
		if cell != nil {
			cell.text = ojClean(cellBuf.String())
			row = append(row, *cell)
			cell = nil
			cellBuf.Reset()
		}
	}
	closeRow := func() error {
		closeCell()
		if inRow {
			if len(table.rows) >= ojMaxRows {
				return fmt.Errorf("a table with more than %d rows", ojMaxRows)
			}
			table.rows = append(table.rows, row)
			row, inRow = nil, false
		}
		return nil
	}
	finish := func() {
		t := ojClean(buf.String())
		buf.Reset()
		switch capture {
		case "h1":
			doc.titles = append(doc.titles, t)
		case "p":
			doc.paras = append(doc.paras, t)
		default:
			heading = t
		}
		capture = ""
	}
	z := html.NewTokenizer(bytes.NewReader(data))
	z.SetMaxBuf(ojMaxText)
	for n := 0; ; n++ {
		if n >= ojMaxTokens {
			return ojDoc{}, fmt.Errorf("more than %d HTML tokens", ojMaxTokens)
		}
		tt := z.Next()
		if tt == html.ErrorToken {
			if errors.Is(z.Err(), io.EOF) {
				break
			}
			return ojDoc{}, fmt.Errorf("the HTML does not read: %w", z.Err())
		}
		switch tt {
		case html.TextToken:
			if skip > 0 {
				continue
			}
			text := string(z.Text())
			var err error
			switch {
			case cell != nil:
				err = add(&cellBuf, text)
			case capture != "":
				err = add(&buf, text)
			}
			if err != nil {
				return ojDoc{}, err
			}
		case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			end := tt == html.EndTagToken
			switch tag {
			case "head", "script", "style", "noscript", "template", "svg", "title", "iframe", "object":
				if tt == html.StartTagToken {
					skip++
				} else if end && skip > 0 {
					skip--
				}
				continue
			}
			if skip > 0 {
				continue
			}
			switch tag {
			case "br":
				switch {
				case cell != nil:
					cellBuf.WriteByte(' ')
				case capture != "":
					buf.WriteByte(' ')
				}
			case "h1", "h2", "h3", "h4", "h5", "h6", "p":
				if table != nil {
					if !end && tt != html.SelfClosingTagToken && cell == nil {
						return ojDoc{}, fmt.Errorf("a %s inside a table but outside its cells", tag)
					}
					continue // inside a cell: its text is the cell's
				}
				switch {
				case end && capture == tag:
					finish()
				case !end && tt != html.SelfClosingTagToken:
					if capture != "" {
						finish() // an element left open: what was read so far is its text
					}
					capture = tag
				}
			case "table":
				if end {
					if table == nil {
						return ojDoc{}, errors.New("a table closed that was not open")
					}
					if err := closeRow(); err != nil {
						return ojDoc{}, err
					}
					doc.tables = append(doc.tables, *table)
					table = nil
					continue
				}
				if table != nil {
					return ojDoc{}, errors.New("a table inside a table")
				}
				if capture != "" {
					finish()
				}
				if len(doc.tables) >= ojMaxTables {
					return ojDoc{}, fmt.Errorf("more than %d tables", ojMaxTables)
				}
				table = &ojTable{heading: heading}
			case "tr":
				if table == nil {
					return ojDoc{}, errors.New("a table row outside a table")
				}
				if err := closeRow(); err != nil {
					return ojDoc{}, err
				}
				if !end {
					inRow = true
				}
			case "td", "th":
				if end {
					closeCell()
					continue
				}
				if table == nil || !inRow {
					return ojDoc{}, errors.New("a table cell outside a table row")
				}
				closeCell()
				if len(row) >= ojMaxCells {
					return ojDoc{}, fmt.Errorf("a row with more than %d cells", ojMaxCells)
				}
				span := 1
				for hasAttr {
					var k, v []byte
					k, v, hasAttr = z.TagAttr()
					if string(k) != "colspan" {
						continue
					}
					s, err := strconv.Atoi(strings.TrimSpace(string(v)))
					if err != nil || s < 1 || s > ojMaxColspan {
						return ojDoc{}, fmt.Errorf("a cell's colspan %q", clipText(string(v), 20))
					}
					span = s
				}
				cell = &ojCell{header: tag == "th", colspan: span}
			}
		}
	}
	if table != nil {
		return ojDoc{}, errors.New("a table that is never closed")
	}
	if capture != "" {
		finish()
	}
	return doc, nil
}

// parseAdvisoryPage reads one saved advisory page of day date (YYYY-MM-DD): the title must name that day; exactly one sentence "The
// affected versions are …, and earlier." gives the newest affected release of every train (each a release openjdkfacts reads, one per
// train); exactly one table is the OpenJDK risk matrix (under the heading "OpenJDK Risk matrix", or "Risk matrix" on a page without an
// OpenJFX matrix: the pages before April 2020), whose header names trains and whose rows are a CVE id, two cells not read (component,
// score) and one cell per train that is a bullet or empty. The OpenJFX matrix is not read; a table under any other heading is an
// error. A train only the sentence or only the matrix names states nothing (the advisory of 2021-10-19 gives 16.0.2 and has a column
// of 17): its marks are not read; a page whose sentence and matrix share no train is an error.
func parseAdvisoryPage(data []byte, date string) (ojPage, error) {
	if len(data) > ojMaxPageBytes {
		return ojPage{}, fmt.Errorf("larger than %d bytes", ojMaxPageBytes)
	}
	doc, err := ojTokens(data)
	if err != nil {
		return ojPage{}, err
	}
	if err := ojCheckTitle(doc.titles, date); err != nil {
		return ojPage{}, err
	}
	trains, err := ojAffectedVersions(doc.paras)
	if err != nil {
		return ojPage{}, err
	}
	var jdk, plain, jfx []ojTable
	for _, t := range doc.tables {
		switch t.heading {
		case "OpenJDK Risk matrix":
			jdk = append(jdk, t)
		case "Risk matrix":
			plain = append(plain, t)
		case "OpenJFX Risk matrix":
			jfx = append(jfx, t)
		default:
			return ojPage{}, fmt.Errorf("a table under the heading %q, which is not a risk matrix this reader knows", clipText(t.heading, 60))
		}
	}
	var matrix ojTable
	switch {
	case len(jfx) > 1:
		return ojPage{}, errors.New("more than one OpenJFX risk matrix")
	case len(jdk) == 1 && len(plain) == 0:
		matrix = jdk[0]
	case len(jdk) == 0 && len(plain) == 1 && len(jfx) == 0:
		matrix = plain[0]
	default:
		return ojPage{}, fmt.Errorf("not exactly one OpenJDK risk matrix (%d \"OpenJDK Risk matrix\", %d \"Risk matrix\", %d OpenJFX)", len(jdk), len(plain), len(jfx))
	}
	rows, unsure, err := ojMatrix(matrix, trains)
	if err != nil {
		return ojPage{}, err
	}
	for _, t := range unsure {
		delete(trains, t)
	}
	return ojPage{date: date, trains: trains, unsure: unsure, rows: rows}, nil
}

func ojCheckTitle(titles []string, date string) error {
	if len(titles) != 1 {
		return fmt.Errorf("%d page titles (h1), not one", len(titles))
	}
	m := ojTitleRE.FindStringSubmatch(titles[0])
	if m == nil {
		return fmt.Errorf("the title %q is not an advisory's", clipText(titles[0], 80))
	}
	y, _ := strconv.Atoi(m[1])
	mo, _ := strconv.Atoi(m[2])
	d, _ := strconv.Atoi(m[3])
	if got := fmt.Sprintf("%04d-%02d-%02d", y, mo, d); got != date {
		return fmt.Errorf("the title names the advisory of %s, not of %s", got, date)
	}
	return nil
}

// ojAffectedVersions reads the one sentence of the page's paragraphs that gives every train's newest affected release.
func ojAffectedVersions(paras []string) (map[string]string, error) {
	var list string
	found := 0
	for _, p := range paras {
		for _, m := range ojAffectedRE.FindAllStringSubmatch(p, -1) {
			list = m[1]
			found++
		}
	}
	if found != 1 {
		return nil, fmt.Errorf("%d sentences \"The affected versions are …, and earlier.\", not one", found)
	}
	trains := map[string]string{}
	for item := range strings.SplitSeq(list, ",") {
		rel := strings.TrimSpace(item)
		if rel == "" {
			continue
		}
		t := openjdkfacts.TrainOf(rel)
		if t == "" {
			return nil, fmt.Errorf("the affected version %q is not a release this reader knows", clipText(rel, 40))
		}
		if _, dup := trains[t]; dup {
			return nil, fmt.Errorf("train %s has two affected versions", t)
		}
		trains[t] = rel
	}
	if len(trains) == 0 || len(trains) > openjdkfacts.MaxTrains {
		return nil, fmt.Errorf("%d trains in the affected versions", len(trains))
	}
	return trains, nil
}

// ojMatrix checks the OpenJDK risk matrix and reads its rows, each with the trains it marks of those the sentence gives a release of
// (trains); unsure is the trains only one of the two names, ascending.
func ojMatrix(t ojTable, trains map[string]string) (rows []ojRow, unsure []string, err error) {
	if len(t.rows) < 2 {
		return nil, nil, errors.New("the risk matrix has no header")
	}
	head := t.rows[1]
	if len(head) < 4 || !allHeaders(head) || head[0].text != "CVE ID" || head[1].text != "Component" || !ojCVSSRE.MatchString(head[2].text) {
		return nil, nil, errors.New("the risk matrix's header is not \"CVE ID | Component | CVSS vector | trains…\"")
	}
	cols := make([]string, 0, len(head)-3)
	for _, c := range head[3:] {
		if c.colspan != 1 || openjdkfacts.TrainOf(c.text) != c.text || strings.ContainsAny(c.text, ".u") {
			return nil, nil, fmt.Errorf("the risk matrix's column %q is not a train", clipText(c.text, 20))
		}
		if slices.Contains(cols, c.text) {
			return nil, nil, fmt.Errorf("the risk matrix names train %s twice", c.text)
		}
		cols = append(cols, c.text)
	}
	// the first row's colspan is not read: the pages of 2022-04-19 to 2023-01-17 span six of their seven train columns
	top := t.rows[0]
	if len(top) != 4 || !allHeaders(top) || top[0].text != "" || top[1].text != "" || top[2].text != "" || !strings.HasPrefix(top[3].text, "Affects") {
		return nil, nil, errors.New("the risk matrix's first row is not three empty cells and \"Affects …\"")
	}
	for _, c := range cols {
		if _, ok := trains[c]; !ok {
			unsure = append(unsure, c)
		}
	}
	for tr := range trains {
		if !slices.Contains(cols, tr) {
			unsure = append(unsure, tr)
		}
	}
	slices.SortFunc(unsure, openjdkfacts.CompareTrain)
	if len(unsure) == len(cols)+len(trains) {
		return nil, nil, fmt.Errorf("the risk matrix's trains %v share none with the affected versions' %v", cols, slices.Sorted(maps.Keys(trains)))
	}
	seen := map[string]bool{}
	for i, r := range t.rows[2:] {
		if len(r) != len(head) {
			return nil, nil, fmt.Errorf("row %d has %d cells, not %d", i+1, len(r), len(head))
		}
		for _, c := range r {
			if c.header || c.colspan != 1 {
				return nil, nil, fmt.Errorf("row %d has a header cell or a cell over several columns", i+1)
			}
		}
		cve := r[0].text
		if !openjdkfacts.CVERE.MatchString(cve) {
			return nil, nil, fmt.Errorf("row %d does not start with a CVE id", i+1)
		}
		if seen[cve] {
			return nil, nil, fmt.Errorf("%s is in the risk matrix twice", cve)
		}
		seen[cve] = true
		row := ojRow{cve: cve}
		for j, c := range r[3:] {
			switch c.text {
			case "•":
				if slices.Contains(unsure, cols[j]) {
					row.other = true
				} else {
					row.affected = append(row.affected, cols[j])
				}
			case "":
			default:
				return nil, nil, fmt.Errorf("%s: the cell of train %s is %q, not a bullet or empty", cve, cols[j], clipText(c.text, 20))
			}
		}
		row.other = row.other && len(row.affected) == 0
		slices.SortFunc(row.affected, openjdkfacts.CompareTrain)
		rows = append(rows, row)
	}
	return rows, unsure, nil
}

func allHeaders(cells []ojCell) bool {
	return !slices.ContainsFunc(cells, func(c ojCell) bool { return !c.header })
}

func clipText(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// ---- the saved directory ----

// ojReport is what the step read and decided, for the person who runs the release.
type ojReport struct {
	pages      int
	rows       int
	cves       int      // distinct CVEs of the OpenJDK matrices
	unmarked   []string // "CVE (date)": rows that mark no train: they state nothing
	other      []string // "CVE (date)": rows that mark only trains the page gives no release of, or no column of: they state nothing
	unsure     []string // "date: trains": trains only the sentence or only the matrix of a page names: they state nothing
	repeated   []string // "CVE (date, date)": CVEs listed by more than one advisory: they state nothing
	written    int      // CVEs in the facts file
	ignored    []string // files in the directory that are neither pages, .meta files nor the index
	errs       []string // "file: error": one per page (or file) that does not read
	version    string   // the facts file's version after the step
	unchanged  bool     // the facts did not change: the file was not rewritten
	oldVersion string
}

// ojFile is one saved page (or the index) with its .meta, read from the directory.
type ojFile struct {
	data []byte
	meta map[string]string // nil: no .meta
}

// readOpenJDKDir reads the saved directory: every advisory page (YYYY-MM-DD.html) with its optional .meta, and the index
// (index.html), which must link every saved advisory and only those, so a page that failed to save cannot go unseen. Hidden files (a
// save in progress) are skipped, other files listed as ignored. A link, file or directory under a page's name is an error: only
// regular files of the directory itself are read.
func readOpenJDKDir(dir string, rep *ojReport) (map[string]ojFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", dir, err)
	}
	pages := map[string]ojFile{}
	metas := map[string]map[string]string{}
	var index ojFile
	var indexMeta map[string]string
	haveIndex := false
	fail := func(name string, err error) { rep.errs = append(rep.errs, name+": "+err.Error()) }
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		page, meta := ojPageRE.FindStringSubmatch(name), ojMetaRE.FindStringSubmatch(name)
		isIndex := name == "index.html" || name == "index.meta"
		if page == nil && meta == nil && !isIndex {
			rep.ignored = append(rep.ignored, name)
			continue
		}
		if !e.Type().IsRegular() {
			fail(name, errors.New("not a regular file"))
			continue
		}
		limit := int64(ojMaxPageBytes)
		if meta != nil || name == "index.meta" {
			limit = ojMaxMetaBytes
		}
		data, err := ojReadFile(filepath.Join(dir, name), limit)
		if err != nil {
			fail(name, err)
			continue
		}
		switch {
		case page != nil:
			if !validDay(page[1]) {
				fail(name, errors.New("not a date"))
				continue
			}
			if len(pages) >= ojMaxPages {
				return nil, fmt.Errorf("more than %d advisory pages in %s", ojMaxPages, dir)
			}
			pages[page[1]] = ojFile{data: data}
		case meta != nil, name == "index.meta":
			m, err := parseMeta(data)
			if err != nil {
				fail(name, err)
				continue
			}
			if meta != nil {
				metas[meta[1]] = m
			} else {
				indexMeta = m
			}
		default:
			index, haveIndex = ojFile{data: data}, true
		}
	}
	for day, m := range metas {
		p, ok := pages[day]
		if !ok {
			fail(day+".meta", errors.New("no page saved with it"))
			continue
		}
		if err := checkMeta(m, p.data, openjdkfacts.Ref(day)); err != nil {
			fail(day+".meta", err)
			continue
		}
		p.meta = m
		pages[day] = p
	}
	if !haveIndex {
		fail("index.html", errors.New("missing: without it the saved advisories cannot be checked complete"))
		return pages, nil
	}
	if indexMeta != nil {
		if err := checkMeta(indexMeta, index.data, openjdkfacts.AdvisoryBase); err != nil {
			fail("index.meta", err)
		}
	}
	linked, err := indexLinks(index.data)
	if err != nil {
		fail("index.html", err)
		return pages, nil
	}
	for _, day := range slices.Sorted(maps.Keys(linked)) {
		if _, ok := pages[day]; !ok {
			fail(day+".html", errors.New("the index links this advisory but it is not saved"))
		}
	}
	for _, day := range slices.Sorted(maps.Keys(pages)) {
		if !linked[day] {
			fail(day+".html", errors.New("saved, but the index does not link it (withdrawn or renamed?)"))
		}
	}
	return pages, nil
}

func ojReadFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a file of the directory the command was given
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return data, nil
}

func validDay(s string) bool {
	d, err := time.Parse(time.DateOnly, s)
	return err == nil && d.Format(time.DateOnly) == s
}

// parseMeta reads a .meta file: lines key=value of the keys link, saved and sha256, each at most once; link is required.
func parseMeta(data []byte) (map[string]string, error) {
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		switch {
		case !ok:
			return nil, fmt.Errorf("the line %q is not key=value", clipText(line, 40))
		case k != "link" && k != "saved" && k != "sha256":
			return nil, fmt.Errorf("unknown key %q", clipText(k, 20))
		case m[k] != "":
			return nil, fmt.Errorf("key %s twice", k)
		}
		m[k] = v
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if m["link"] == "" {
		return nil, errors.New("no link")
	}
	return m, nil
}

// checkMeta says a page's .meta is about that page: its link is the advisory's own address (with or without a final slash), and its
// SHA-256, when given, is the page's.
func checkMeta(m map[string]string, page []byte, want string) error {
	if l := m["link"]; l != want && l != strings.TrimSuffix(want, "/") && l != want+"/" {
		return fmt.Errorf("the link %q is not %s", clipText(l, 100), want)
	}
	if s := m["sha256"]; s != "" {
		sum := sha256.Sum256(page)
		if !strings.EqualFold(s, hex.EncodeToString(sum[:])) {
			return errors.New("the page's SHA-256 is not the one recorded when it was saved")
		}
	}
	return nil
}

// indexLinks is the advisories the index links (days), read from its links' addresses with the HTML tokenizer.
func indexLinks(data []byte) (map[string]bool, error) {
	out := map[string]bool{}
	z := html.NewTokenizer(bytes.NewReader(data))
	z.SetMaxBuf(ojMaxText)
	for n := 0; ; n++ {
		if n >= ojMaxTokens {
			return nil, fmt.Errorf("more than %d HTML tokens", ojMaxTokens)
		}
		tt := z.Next()
		if tt == html.ErrorToken {
			if errors.Is(z.Err(), io.EOF) {
				break
			}
			return nil, fmt.Errorf("the HTML does not read: %w", z.Err())
		}
		if tt != html.StartTagToken {
			continue
		}
		name, hasAttr := z.TagName()
		if string(name) != "a" {
			continue
		}
		for hasAttr {
			var k, v []byte
			k, v, hasAttr = z.TagAttr()
			if string(k) != "href" {
				continue
			}
			if m := ojIndexLinkRE.FindStringSubmatch(strings.TrimSpace(string(v))); m != nil && validDay(m[1]) {
				out[m[1]] = true
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the index links no advisory")
	}
	if len(out) > ojMaxPages {
		return nil, fmt.Errorf("the index links more than %d advisories", ojMaxPages)
	}
	return out, nil
}

// openjdkFacts reads the saved directory and makes the facts: every page must read (else no facts and every error in rep.errs). A row
// that marks no train states nothing; a CVE listed by more than one advisory states nothing (the advisories disagree, or one corrects
// another); any other CVE affects the trains its row marks, up to the train's release in the page's affected versions, and not the
// trains the page names that its row leaves empty.
func openjdkFacts(dir string, rep *ojReport) ([]openjdkfacts.Advisory, bool) {
	files, err := readOpenJDKDir(dir, rep)
	if err != nil {
		rep.errs = append(rep.errs, err.Error())
		return nil, false
	}
	var pages []ojPage
	for _, day := range slices.Sorted(maps.Keys(files)) {
		p, err := parseAdvisoryPage(files[day].data, day)
		if err != nil {
			rep.errs = append(rep.errs, day+".html: "+err.Error())
			continue
		}
		pages = append(pages, p)
	}
	rep.pages = len(pages)
	if len(rep.errs) > 0 {
		return nil, false
	}
	where := map[string][]string{}
	for _, p := range pages {
		if len(p.unsure) > 0 {
			rep.unsure = append(rep.unsure, p.date+": "+strings.Join(p.unsure, ", "))
		}
		rep.rows += len(p.rows)
		for _, r := range p.rows {
			where[r.cve] = append(where[r.cve], p.date)
			switch {
			case r.other:
				rep.other = append(rep.other, r.cve+" ("+p.date+")")
			case len(r.affected) == 0:
				rep.unmarked = append(rep.unmarked, r.cve+" ("+p.date+")")
			}
		}
	}
	rep.cves = len(where)
	for _, cve := range slices.SortedFunc(maps.Keys(where), openjdkfacts.CompareCVE) {
		if d := where[cve]; len(d) > 1 {
			rep.repeated = append(rep.repeated, cve+" ("+strings.Join(d, ", ")+")")
		}
	}
	out := make([]openjdkfacts.Advisory, 0, len(pages))
	for _, p := range pages {
		a := openjdkfacts.Advisory{Date: p.date, Trains: p.trains, CVEs: []openjdkfacts.CVE{}}
		for _, r := range p.rows {
			if len(r.affected) == 0 || len(where[r.cve]) > 1 {
				continue
			}
			a.CVEs = append(a.CVEs, openjdkfacts.CVE{CVE: r.cve, Affected: r.affected})
		}
		slices.SortFunc(a.CVEs, func(x, y openjdkfacts.CVE) int { return openjdkfacts.CompareCVE(x.CVE, y.CVE) })
		rep.written += len(a.CVEs)
		out = append(out, a)
	}
	return out, true
}

// runOpenJDK is the step: the facts of dir, written to out when they differ from the facts file there (a newer version, counted on
// from that file's), never when a page does not read or the current file cannot be read whole.
func runOpenJDK(dir, out string, now time.Time, stdout, stderr io.Writer) error {
	var rep ojReport
	advisories, ok := openjdkFacts(dir, &rep)
	var old openjdkfacts.Facts
	if ok {
		data, err := ojReadFile(out, ojMaxOut)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			rep.errs = append(rep.errs, "the current facts file: "+err.Error())
		default:
			if old, err = openjdkfacts.Parse(data); err != nil {
				rep.errs = append(rep.errs, "the current facts file does not read: "+err.Error())
			}
		}
	}
	if len(rep.errs) > 0 {
		for _, e := range rep.errs {
			_, _ = fmt.Fprintln(stderr, "vedette-feed: openjdk:", e)
		}
		return errOpenJDK
	}
	rep.oldVersion = old.Version
	same := len(old.Advisories) == len(advisories)
	if same {
		a, errA := openjdkfacts.Encode(openjdkfacts.Facts{Schema: openjdkfacts.Schema, Version: cmp.Or(old.Version, "0000.00.00.0"), Advisories: advisories})
		b, errB := openjdkfacts.Encode(openjdkfacts.Facts{Schema: openjdkfacts.Schema, Version: cmp.Or(old.Version, "0000.00.00.0"), Advisories: old.Advisories})
		same = errA == nil && errB == nil && bytes.Equal(a, b)
	}
	if same && old.Version != "" {
		rep.version, rep.unchanged = old.Version, true
	} else {
		v, err := nextVersion(old.Version, now)
		if err != nil {
			return err
		}
		data, err := openjdkfacts.Encode(openjdkfacts.Facts{Schema: openjdkfacts.Schema, Version: v, Advisories: advisories})
		if err != nil {
			return err
		}
		if err := writeFile(out, data); err != nil {
			return err
		}
		rep.version = v
	}
	printOpenJDK(stdout, rep)
	return nil
}

func printOpenJDK(w io.Writer, rep ojReport) {
	state := "written"
	if rep.unchanged {
		state = "unchanged"
	}
	_, _ = fmt.Fprintf(w, "vedette-feed: openjdk: %d advisories, %d rows, %d CVEs; %d in more than one advisory, %d rows with no train marked and %d rows that mark only unsure trains state nothing; %d CVEs in the facts; version %s (%s)\n",
		rep.pages, rep.rows, rep.cves, len(rep.repeated), len(rep.unmarked), len(rep.other), rep.written, rep.version, state)
	for _, s := range rep.repeated {
		_, _ = fmt.Fprintln(w, "vedette-feed: openjdk: in more than one advisory, left out:", s)
	}
	for _, s := range rep.unmarked {
		_, _ = fmt.Fprintln(w, "vedette-feed: openjdk: a row with no train marked:", s)
	}
	for _, s := range rep.unsure {
		_, _ = fmt.Fprintln(w, "vedette-feed: openjdk: trains only the affected versions or only the risk matrix name, not read:", s)
	}
	for _, s := range rep.other {
		_, _ = fmt.Fprintln(w, "vedette-feed: openjdk: a row that marks only such trains:", s)
	}
	for _, s := range rep.ignored {
		_, _ = fmt.Fprintln(w, "vedette-feed: openjdk: not an advisory file, not read:", s)
	}
}
