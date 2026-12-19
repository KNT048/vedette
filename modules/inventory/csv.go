package inventory

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/knt048/vedette/content/devicetypes"
	"github.com/knt048/vedette/core/localnet"
	"github.com/knt048/vedette/core/productid"
)

// ImportError is one rejected row, by row number (INV-13).
type ImportError struct {
	Line    int    `json:"line"`
	Message string `json:"message"`
}

// ImportResult is POST /inventory/import.
type ImportResult struct {
	Created int `json:"created"`
	// IDs are the created devices, in the order of their rows in the file (the page starts the first checks of the first ones).
	IDs []string `json:"ids"`
	// Included counts the created devices whose network scan the import turned on; IncludedOutside those of them outside every
	// network.
	Included        int           `json:"included"`
	IncludedOutside int           `json:"included_outside"`
	Skipped         int           `json:"skipped"`
	Errors          []ImportError `json:"errors"`
	// Notes are rows that were added but need a word: a public IP, an IP outside the saved network ranges, or a device added by hand
	// that an older export lists without its product.
	Notes []ImportError `json:"notes"`
}

const bom = "\uFEFF"

// csvCell quotes a value for CSV; a leading = + - @ tab or CR gets a quote in front so a spreadsheet never
// runs it as a formula.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		s = "'" + s
	}
	if strings.ContainsAny(s, "\",\n\r") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

// detectDelimiter guesses ; or tab from the header line (Excel in some locales writes those), else a comma.
func detectDelimiter(text string) byte {
	first := ""
	for _, l := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if strings.TrimSpace(l) != "" {
			first = l
			break
		}
	}
	best := byte(',')
	for _, d := range []byte{';', '\t'} {
		if strings.Count(first, string(d)) > strings.Count(first, string(best)) {
			best = d
		}
	}
	return best
}

// parseCSV reads CSV text (RFC 4180 quoting, any of CRLF, LF, CR as a line end) into rows of cells. It never
// fails: it is fed by people and by Excel (SYS-6). Memory stays proportional to the input. A quote that is not at
// the start of a cell, text after a closing quote, or a quote still open at the end of the file does not stop the
// parse: the row is listed in the returned map (row index -> reason) so the import can report that line instead
// of guessing what the person meant.
func parseCSV(text string) ([][]string, map[int]string) {
	delim := detectDelimiter(text)
	var rows [][]string
	var row []string
	var cell strings.Builder
	problems := map[int]string{}
	quoted, atStart, closed := false, true, false
	openRow := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case quoted:
			if c == '"' {
				if i+1 < len(text) && text[i+1] == '"' {
					cell.WriteByte('"')
					i++
				} else {
					quoted, closed = false, true
				}
			} else {
				cell.WriteByte(c)
			}
		case c == '"' && atStart:
			quoted, atStart, openRow = true, false, len(rows)
		case c == delim:
			row = append(row, cell.String())
			cell.Reset()
			atStart, closed = true, false
		case c == '\n' || c == '\r':
			if c == '\r' && i+1 < len(text) && text[i+1] == '\n' {
				i++
			}
			row = append(row, cell.String())
			rows = append(rows, row)
			row, cell = nil, strings.Builder{}
			atStart, closed = true, false
		default:
			if c == '"' || closed {
				problems[len(rows)] = "A double quote is in the wrong place in this row. Put a whole cell in quotes, or remove the stray quote."
			}
			atStart = false
			cell.WriteByte(c)
		}
	}
	if quoted {
		problems[openRow] = "A double quote was opened and never closed, so this row runs into the rows below it. Close the quote or remove it."
	}
	if cell.Len() > 0 || len(row) > 0 {
		row = append(row, cell.String())
		rows = append(rows, row)
	}
	return rows, problems
}

// foldKey lower-cases, strips accents and turns every other character into "_": "IP Address" -> ip_address.
func foldKey(s string) string { return strings.ReplaceAll(fold(s), " ", "_") }

var headerAlias = map[string]string{
	"device": "name", "device_name": "name", "hostname": "name", "host_name": "name", "software": "product", "application": "product",
	"ip_address": "ip", "address": "ip", "product_name": "product", "ver": "version", "type": "kind", "device_type": "kind",
}

// exportOnly are columns only Vedette's own export writes (ExportCSV): a header with all of them is an export. Its software column
// lists what the sources read (hundreds of packages on an agent's machine, read again when the sources read the device), never the
// product a person declared (its product and version columns, declaredSep between several); and a row of it with only an IP is a
// device the network found and no one named.
var exportOnly = []string{"origin", "last_seen"}

// declaredSep separates the products a person declared on a device in the export's product and version columns.
const declaredSep = "; "

// maxDeclared caps the declared products read from one row of an export (each costs a catalog search), maxDeclaredFile those added
// from one file (each is a write in the single write transaction, SYS-6: twice the devices a file may hold).
const (
	maxDeclared     = 20
	maxDeclaredFile = 2 * MaxImportRows
)

// exportProducts reads the product and version columns of an export row: the first product the catalog finds is the device's (main,
// for prepareRow), the others are added beside it (also). A product the catalog does not find, or a version that is not one, is
// left out with a note: the device is still added, as the export holds it.
func exportProducts(cat *Catalog, productCell, versionCell string) (main, mainVersion string, also []alsoEntry, notes []string) {
	// split at ";" (a cell's trailing spaces are trimmed, so the last separator of "7.2.5; " is ";")
	products, versions := strings.Split(productCell, ";"), strings.Split(versionCell, ";")
	if len(products) > maxDeclared {
		notes = append(notes, fmt.Sprintf("Added with its first %d products only. Add the others on the device page.", maxDeclared))
		products = products[:maxDeclared]
	}
	type key struct {
		e *catEntry
		v string
	}
	seen := map[key]bool{} // a product twice is two of its releases (PHP 8.2 and 7.4): only the same release twice is one
	for i, p := range products {
		p = strings.TrimSpace(p)
		v := ""
		if i < len(versions) {
			v = strings.TrimSpace(versions[i])
		}
		if p == "" {
			continue
		}
		var e *catEntry
		if utf8.RuneCountInString(p) <= maxLabel {
			e = cat.find(p)
		}
		switch {
		case e == nil:
			notes = append(notes, fmt.Sprintf(`Added without "%s": it is not in the product list. Add it on the device page.`, clip(p, 40)))
		case v != "" && !versionRE.MatchString(v):
			notes = append(notes, fmt.Sprintf(`Added without "%s": its version "%s" is not a version. Add it on the device page.`, clip(p, 40), clip(v, 20)))
		case seen[key{e, v}]:
		case main == "":
			main, mainVersion, seen[key{e, v}] = p, v, true
		default:
			also, seen[key{e, v}] = append(also, alsoEntry{entry: e, version: v}), true
		}
	}
	return main, mainVersion, also, notes
}

// parseKind reads a type the way a person writes it: its id, the label the interface shows ("Wi-Fi (AP)", "IP phone") or one of its
// aliases ("camera_recorder", "notebook"), without case or accents. "" when it is none.
func parseKind(text string) string {
	if k := foldKey(text); validKind(k) {
		return k
	}
	k, _ := devicetypes.Lookup(text)
	return k
}

// Import adds devices from CSV text (S-INV-2, INV-13): at most 200 KB and 500 rows; the header needs a name or
// product column; a bad row is reported by its number and the valid rows are still added.
//
// scan includes every created device with a local IPv4 address in the automatic scans (an administrator's choice, checked by the
// handler), as AddInput.Scan. A Vedette export's network_scan "off" and regular_scan "never" are kept over it; its network_scan "on"
// is never taken (only scan, by an administrator, turns a network scan on).
func (s *Service) Import(ctx context.Context, actor, filename, text string, scan bool) (ImportResult, error) {
	if strings.TrimSpace(text) == "" {
		return ImportResult{}, badRequest("empty_file", "The file is empty. Download the template, fill in your devices and choose it again.")
	}
	if len(text) > MaxImportBytes {
		return ImportResult{}, badRequest("too_large", fmt.Sprintf("The file is too large (max %d KB). Split it into smaller files.", MaxImportBytes/1000))
	}
	text = strings.TrimPrefix(text, bom)
	delim := detectDelimiter(text)
	table, problems := parseCSV(text)
	hi := 0
	for hi < len(table) && !anyText(table[hi]) {
		hi++
	}
	if hi == len(table) {
		return ImportResult{}, badRequest("bad_header", "The first row must be column headers with at least a name or product column. Download the template to see the format.")
	}
	if msg := problems[hi]; msg != "" {
		return ImportResult{}, badRequest("bad_header", msg)
	}
	header := make([]string, len(table[hi]))
	hasName, hasProduct := false, false
	export := true
	for _, k := range exportOnly {
		export = export && slices.ContainsFunc(table[hi], func(h string) bool { return foldKey(h) == k })
	}
	for i, h := range table[hi] {
		k := foldKey(h)
		if a, ok := headerAlias[k]; ok && (!export || k != "software") {
			k = a
		}
		header[i] = k
		hasName = hasName || k == "name" || k == "name_in_vedette"
		hasProduct = hasProduct || k == "product"
	}
	if !hasName && !hasProduct {
		return ImportResult{}, badRequest("bad_header", "The first row must be column headers with at least a name or product column. Download the template to see the format.")
	}
	data := table[hi+1:]
	if len(problems) == 0 && !slices.ContainsFunc(data, anyText) {
		return ImportResult{}, badRequest("no_rows", "No device rows were found below the column headers. Add at least one row and choose the file again.")
	}
	if len(data) > MaxImportRows {
		return ImportResult{}, badRequest("too_many_rows", fmt.Sprintf("At most %d rows per import. This file has %d rows.", MaxImportRows, len(data)))
	}
	cat, err := s.Catalog(ctx)
	if err != nil {
		return ImportResult{}, err
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return ImportResult{}, err
	}

	// Everything that costs CPU (parsing, the catalog search) happens here, before the write transaction: the
	// single writer must never wait on a hostile file (SYS-6).
	type row struct {
		line  int
		err   string // "" = the row passed the checks that need no database
		a     addChecked
		kind  string
		notes []string // words on a row that is added
		// netScan and regular are a Vedette export's network_scan and regular_scan (lower case, "" when the file has none)
		netScan, regular string
	}
	rows := make([]row, 0, len(data))
	declared := 0 // the declared products of an export added beside a device's first, across the file (maxDeclaredFile)
	for i, cells := range data {
		if problems[hi+1+i] == "" && !anyText(cells) {
			continue
		}
		r := row{line: hi + i + 2}
		if msg := problems[hi+1+i]; msg != "" {
			r.err = msg
			rows = append(rows, r)
			continue
		}
		if msg := rowShapeProblem(cells, len(header), delim); msg != "" {
			r.err = msg
			rows = append(rows, r)
			continue
		}
		get := func(k string) string {
			for j, h := range header {
				if h == k && j < len(cells) {
					v := strings.TrimSpace(cells[j])
					// Excel switches formulas off with a leading quote (csvCell does the same on export): drop it again.
					if len(v) > 1 && v[0] == '\'' && strings.ContainsRune("=+-@", rune(v[1])) {
						v = v[1:]
					}
					return v
				}
			}
			return ""
		}
		var also []alsoEntry
		if export && hasProduct {
			main, mainVersion, more, notes := exportProducts(cat, get("product"), get("version"))
			if room := maxDeclaredFile - declared; len(more) > room {
				more = more[:max(room, 0)]
				notes = append(notes, "Added with only some of its products: the file declares too many. Add the others on the device page.")
			}
			declared += len(more)
			also, r.notes = more, notes
			if main == "" && len(notes) > 0 && get("name") == "" && get("name_in_vedette") == "" && get("ip") == "" {
				// a device that is only a product the list does not have: there is nothing to add, and the note says why
				r.err = strings.Replace(notes[0], "Added without", "Not added:", 1)
				rows = append(rows, r)
				continue
			}
			cell := get
			get = func(k string) string {
				switch k {
				case "product":
					return main
				case "version":
					return mainVersion
				}
				return cell(k)
			}
		}
		if export && !hasProduct && get("origin") == "manual" && get("software") != "" {
			// an export made before it had a product column: the product a person declared is only in the software column, among
			// what the sources read
			r.notes = append(r.notes, "Added without its product: this export has no product column. Add the product on the device page.")
		}
		r.err, r.a, r.kind = prepareRow(cat, get, export)
		r.a.also = also
		r.netScan, r.regular = strings.ToLower(get("network_scan")), strings.ToLower(get("regular_scan"))
		rows = append(rows, r)
	}

	res := ImportResult{IDs: []string{}, Errors: []ImportError{}, Notes: []ImportError{}}
	err = s.write(ctx, func(tx *sql.Tx, o *outbox) error {
		res = ImportResult{IDs: []string{}, Errors: []ImportError{}, Notes: []ImportError{}} // the transaction body must be safe to start from scratch
		noIP, err := devicesWithoutIP(ctx, tx)
		if err != nil {
			return err
		}
		seenIPs, seenNoIP := map[string]bool{}, map[string]bool{}
		for _, r := range rows {
			rowErr := func(msg string) {
				res.Errors = append(res.Errors, ImportError{Line: r.line, Message: msg})
				res.Skipped++
			}
			if r.err != "" {
				rowErr(r.err)
				continue
			}
			a := r.a
			if a.ip != "" {
				if seenIPs[a.ip] {
					rowErr(fmt.Sprintf("IP %s appears twice in the file.", a.ip))
					continue
				}
				seenIPs[a.ip] = true
				if owner, err := ipOwner(ctx, tx, a.ip); err != nil {
					return err
				} else if owner != "" {
					rowErr(fmt.Sprintf("IP %s is already in the list (%s). Open that device instead of adding a new one.", a.ip, owner))
					continue
				}
			} else if key, what := noIPKey(a); key != "" {
				// Importing a file just exported: a device without an IP must not be doubled (by its host name, else the name a person
				// gave it, else its product when it is only a product).
				if noIP[key] || seenNoIP[key] {
					rowErr(fmt.Sprintf(`A device %s (no IP yet) is already in the list. Add an IP to this row if it is a different device.`, what))
					continue
				}
				seenNoIP[key] = true
			}
			id, err := s.createManual(ctx, tx, o, actor, a, r.kind)
			if err != nil {
				return err
			}
			res.Created++
			res.IDs = append(res.IDs, id)
			// what an export says the person chose is kept, but only what holds the box back: never scan, network scan off
			if r.regular == "never" {
				if _, err := tx.ExecContext(ctx, `UPDATE inv_asset SET regular_scan = 'never' WHERE id = ?`, id); err != nil {
					return fmt.Errorf("inventory: set regular scan: %w", err)
				}
				if err := s.auditTx(ctx, tx, actor, "inventory.set_regular_scan", deviceName(ctx, tx, id), "never"); err != nil {
					return err
				}
			}
			included := false
			switch {
			case r.netScan == SourceOff:
				if _, err := tx.ExecContext(ctx, `UPDATE inv_asset SET scan_source = ? WHERE id = ?`, SourceOff, id); err != nil {
					return fmt.Errorf("inventory: set network scan: %w", err)
				}
				if err := s.auditTx(ctx, tx, actor, "inventory.set_source", deviceName(ctx, tx, id), "network scan: "+SourceOff); err != nil {
					return err
				}
			case scan:
				if included, err = s.includeTx(ctx, tx, actor, id, a.ip); err != nil {
					return err
				}
			}
			if included {
				res.Included++
				if addr, ok := ipv4(a.ip); ok && st.network(addr) == "" {
					res.IncludedOutside++
				}
			}
			for _, n := range r.notes {
				res.Notes = append(res.Notes, ImportError{Line: r.line, Message: n})
			}
			if note := ipNote(st, a.ip, included); note != "" {
				res.Notes = append(res.Notes, ImportError{Line: r.line, Message: note})
			}
		}
		name := "csv"
		if filename != "" {
			name = clip(filename, 80)
		}
		return s.auditTx(ctx, tx, actor, "inventory.import", name, fmt.Sprintf("%d devices, %d errors", res.Created, len(res.Errors)))
	})
	if err != nil {
		return ImportResult{}, err
	}
	return res, nil
}

// prepareRow runs the checks of one CSV row that need no database. It returns the message of the first problem,
// or the declaration to create. A product cell longer than a label (64 characters) is refused before the
// catalog is searched (INV-4 limit; the search costs time in proportion to the words).
func prepareRow(cat *Catalog, get func(string) string, export bool) (msg string, a addChecked, kind string) {
	productText := get("product")
	var entry *catEntry
	if productText != "" {
		if utf8.RuneCountInString(productText) > maxLabel {
			return fmt.Sprintf(`Product "%s…" is too long (at most %d characters). Use a name from the product list of "Add device", for example FortiGate, Synology, WordPress.`, clip(productText, 40), maxLabel), a, ""
		}
		if entry = cat.find(productText); entry == nil {
			if os := cat.operatingSystems(productText); len(os) > 0 {
				return fmt.Sprintf(`Product "%s" could be %s or %s. Name the distribution, for example %s.`, clip(productText, 40),
					strings.Join(os[:len(os)-1], ", "), os[len(os)-1], os[0]), a, ""
			}
			return fmt.Sprintf(`Product "%s" not recognised. Use a name from the product list of "Add device", for example FortiGate, Synology, WordPress.`, clip(productText, 40)), a, ""
		}
	}
	if productText == "" && get("name") == "" && get("name_in_vedette") == "" && (!export || get("ip") == "") {
		if export && get("mac") != "" {
			// a device the network found whose address moved on: an import cannot add a device by its card alone (that would let a
			// file decide which card sightings join); the network adds it again when it sees it with an address
			return onlyMAC, a, ""
		}
		return "This row has neither name nor product. At least one is needed.", a, ""
	}
	if kindText := get("kind"); kindText != "" {
		if kind = parseKind(kindText); kind == "" {
			return fmt.Sprintf(`Type "%s" is not a device type. Use a type the device page lists, for example router, switch, server, laptop, printer, camera, ip_phone or unknown.`, clip(kindText, 20)), a, ""
		}
	}
	// name is the host name (typed, a manual hostname observation); name_in_vedette is the name a person gave the device (
	// user_name), never a host name: an export of a renamed device imports back as the same two names.
	a, aerr := checkAdd(cat, AddInput{Version: get("version"), Name: get("name"), IP: get("ip"), UserName: get("name_in_vedette")}, false)
	if aerr != nil {
		return aerr.Message, a, ""
	}
	a.entry = entry
	if export && entry == nil {
		a.maker = exportedMaker(get)
	}
	return "", a, kind
}

// exportedMaker is the maker a row of a Vedette export carries for a device a person added by its maker alone (INV-4, INV-13): a
// device added by hand (origin manual) with no product, whose vendor cell is not a value no one confirmed. It is added back as that
// person's maker, so the device is not imported nameless of what made it. A discovered device's vendor is what a source read: the
// network reads it again, an import never makes it a person's.
func exportedMaker(get func(string) string) string {
	maker := get("vendor")
	if get("origin") != "manual" || maker == "" || !label(maker) {
		return ""
	}
	for _, v := range strings.Split(get("not_confirmed"), ";") {
		if f, _, ok := strings.Cut(strings.TrimSpace(v), ":"); ok && strings.TrimSpace(f) == "vendor" {
			return ""
		}
	}
	return maker
}

// onlyMAC is the answer to a row of an export that names a device by its MAC alone.
const onlyMAC = "This device has only a MAC address (no IP, name or product), which an import cannot add. Vedette adds it again when the network sees it."

// rowShapeProblem catches a row that does not fit the header: more filled cells than columns, or a single cell
// holding what looks like a whole row with another separator (a file whose header says ";" and whose rows say
// ","). Short rows are fine (Excel and people leave empty last columns out) and are read as empty cells.
func rowShapeProblem(cells []string, columns int, delim byte) string {
	n := len(cells)
	for n > 0 && strings.TrimSpace(cells[n-1]) == "" {
		n--
	}
	if n > columns {
		return fmt.Sprintf("This row has %s but the header has %d. Check that every row uses the same separator (comma, semicolon or tab) as the header row.", plural(n, "column"), columns)
	}
	if len(cells) == 1 && columns > 1 {
		for _, d := range []byte{',', ';', '\t'} {
			if d != delim && strings.Count(cells[0], string(d)) >= columns-1 {
				return fmt.Sprintf("This row is one cell but the header has %d columns, and the row looks separated by a different character than the header. Use the same separator (comma, semicolon or tab) in every row.", columns)
			}
		}
	}
	return ""
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// ipNote says what is unusual about an imported IP: a public address, or one outside the saved networks. Declaring such a device by hand
// is allowed; included (its network scan turned on) it is scanned at that address, otherwise not by itself.
func ipNote(st Settings, ip string, included bool) string {
	a, ok := ipv4(ip)
	if !ok {
		return ""
	}
	for _, r := range st.LANRanges {
		if p, err := netip.ParsePrefix(r); err == nil && p.Contains(a) {
			return ""
		}
	}
	if !localnet.Addr(a) && !a.IsLinkLocalUnicast() && !a.IsLoopback() { // a 100.64/10 device is on a local network, not public
		return fmt.Sprintf("IP %s is a public address. The device was added, but Vedette only scans addresses of your own networks.", ip)
	}
	if included {
		return fmt.Sprintf("IP %s is outside your networks. The device was added and included in the automatic scans as a device, at that address.", ip)
	}
	if len(st.LANRanges) > 0 {
		return fmt.Sprintf("IP %s is outside your networks. The device was added; Vedette does not scan it by itself until its network scan is turned on.", ip)
	}
	return ""
}

func anyText(cells []string) bool {
	for _, c := range cells {
		if strings.TrimSpace(c) != "" {
			return true
		}
	}
	return false
}

// noIPKey is what tells a device without an IP apart, as devicesWithoutIP keys it: its host name, else the name a person gave it, else
// its product when it is only a product; and how a message names it. "" when the row has none of them.
func noIPKey(a addChecked) (key, what string) {
	switch {
	case a.name != "":
		return "name:" + strings.ToLower(a.name), fmt.Sprintf(`named "%s"`, clip(a.name, 40))
	case a.userName != "":
		return "user:" + strings.ToLower(a.userName), fmt.Sprintf(`named "%s"`, clip(a.userName, 40))
	case a.entry != nil:
		return "product:" + productid.Key(a.entry.vendor, a.entry.product), fmt.Sprintf(`with only "%s"`, clip(a.entry.display, 40))
	}
	return "", ""
}

// devicesWithoutIP keys the devices without an IP as noIPKey does. SQLite's lower() folds ASCII only ("PHÒNG" stays "phÒng"): the
// values are lowered here, as noIPKey lowers the file's.
func devicesWithoutIP(ctx context.Context, q querier) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT 'name:' || hostname FROM inv_asset WHERE ip IS NULL AND hostname IS NOT NULL
		UNION SELECT 'user:' || user_name FROM inv_asset WHERE ip IS NULL AND hostname IS NULL AND user_name IS NOT NULL
		UNION SELECT 'product:' || s.product_key FROM inv_software s JOIN inv_asset a ON a.id = s.asset_id
			WHERE a.ip IS NULL AND a.hostname IS NULL AND a.user_name IS NULL`)
	if err != nil {
		return nil, fmt.Errorf("inventory: read names: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, fmt.Errorf("inventory: read names: %w", err)
		}
		out[strings.ToLower(n)] = true
	}
	return out, rows.Err()
}

// ipOwner returns the name of the device that has ip (as every page names it), or "".
func ipOwner(ctx context.Context, q querier, ip string) (string, error) {
	id, err := addressHolder(ctx, q, ip) // its main address or one of its others (INV-57)
	if err != nil || id == "" {
		return "", err
	}
	return deviceName(ctx, q, id), nil
}

// ExportCSV writes the devices f keeps (the Devices search, #849; the zero filter: all) as CSV, UTF-8 with a BOM so Excel opens it
// right (INV-13). Values that start like a formula are defused (csvCell).
func (s *Service) ExportCSV(ctx context.Context, actor string, f DeviceFilter) (io.Reader, error) {
	// the CSV has no sources column; its risk column says what the marker says; when the markers cannot be read it is empty, and a
	// risk filter is 503 risk_unavailable (filtered), never every device
	f.withApplied = true
	items, _, err := s.filtered(ctx, s.db.Reader(), f, 0, false, true, false)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString(bom)
	// name is the host name (seen on the network, or typed when the device was added); name_in_vedette the name a person gave it.
	// Import reads both back the same way. product and version are the products a person declared on the device (its lines in use
	// that are a person's, declaredSep between them; a version only where it is the person's): what an import adds again; software
	// is everything read, for people.
	// network_scan is the stored network scan setting (on, off or default: not the value it resolves to) and regular_scan as stored, so
	// a re-import keeps what holds the box back (off, never) and never turns a network scan on by itself.
	// vendor and model are what the row shows, a value an applying source gave too (INV-67); kind stays the device's type, because an
	// import reads it back as a person's; not_confirmed names each value the page shows that no one confirmed ("vendor: Arista; kind: switch").
	b.WriteString("name,ip,mac,kind,vendor,model,os,software,approved,fragile,origin,source,confidence,last_seen,name_in_vedette,risk,product,version,network_scan,regular_scan,not_confirmed\r\n")
	stored, err := storedScanSources(ctx, s.db.Reader())
	if err != nil {
		return nil, err
	}
	for i := range items {
		d := &items[i]
		sum := d.Summary
		var sw, products, versions []string
		anyVersion := false
		for _, x := range d.Software {
			if x.live && !x.NotInstalled { // a person's line in use; its version only when it is the person's (a source may read the release)
				// a typed name may hold ";", which separates the products: it would shift every version after it
				products = append(products, strings.ReplaceAll(strings.TrimSpace(x.Vendor+" "+x.Product), ";", ","))
				v := ""
				if x.Source == sourceManual && x.Version != nil {
					v, anyVersion = *x.Version, true
				}
				versions = append(versions, v)
			}
			t := x.Display
			if x.Version != nil {
				t += " " + *x.Version
			}
			if x.NotInstalled {
				t += NotInstalledMark
			}
			sw = append(sw, t)
		}
		ip := ""
		if d.IP != noIP {
			ip = d.IP
		}
		src, conf := "", ""
		if sum != nil {
			src, conf = sum.Source, strconv.FormatFloat(sum.Confidence, 'f', 2, 64)
		}
		product, version := strings.Join(products, declaredSep), ""
		if anyVersion {
			version = strings.Join(versions, declaredSep)
		}
		netScan := stored[d.ID]
		if netScan == "" {
			netScan = "default"
		}
		vendor, model, osText := obsValue(d.Vendor), obsValue(d.Model), obsValue(d.OS)
		var unconfirmed []string
		if d.ShownApplied != nil {
			for _, fv := range d.ShownApplied.Fields() {
				unconfirmed = append(unconfirmed, fv[0]+": "+fv[1])
			}
			for _, x := range []struct {
				v   *AppliedShown
				out *string
			}{{d.ShownApplied.Vendor, &vendor}, {d.ShownApplied.Model, &model}, {d.ShownApplied.OS, &osText}} {
				if x.v != nil {
					*x.out = x.v.Value
				}
			}
		}
		cells := []string{deref(d.Hostname), ip, deref(d.MAC), d.Kind, vendor, model, osText, strings.Join(sw, "; "), yesNo(d.Approved), yesNo(d.Fragile), d.Origin, src, conf, d.LastSeen, deref(d.UserName), riskWords(d.Risk), product, version, netScan, d.RegularScan, strings.Join(unconfirmed, "; ")}
		for j, c := range cells {
			if j > 0 {
				b.WriteByte(',')
			}
			b.WriteString(csvCell(c))
		}
		b.WriteString("\r\n")
	}
	if err := s.write(ctx, func(tx *sql.Tx, _ *outbox) error {
		return s.auditTx(ctx, tx, actor, "inventory.export", "devices.csv", fmt.Sprintf("%d rows", len(items)))
	}); err != nil {
		return nil, err
	}
	return strings.NewReader(b.String()), nil
}

// ImportTemplate is the sample file offered next to the import button.
func ImportTemplate() io.Reader {
	return strings.NewReader(bom + "name,ip,product,version,kind\r\nBranch firewall,192.168.30.1,FortiGate,7.2.5,firewall\r\nCompany website,,WordPress,6.5.2,web\r\n")
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func obsValue(o *Observed) string {
	if o == nil {
		return ""
	}
	return o.Value
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// storedScanSources is the stored network scan setting of every device (on, off, or "" for the default), for the export.
func storedScanSources(ctx context.Context, q querier) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, coalesce(scan_source, '') FROM inv_asset`)
	if err != nil {
		return nil, fmt.Errorf("inventory: read the network scan settings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var id, v string
		if err := rows.Scan(&id, &v); err != nil {
			return nil, fmt.Errorf("inventory: read the network scan settings: %w", err)
		}
		out[id] = v
	}
	return out, rows.Err()
}
