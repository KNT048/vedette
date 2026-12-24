package core

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/coredb"
	hostapi "github.com/knt048/vedette/host/api"
)

// Error codes of the general settings and the audit filters. The audit ones are invalid_from and invalid_to
// (not bad_from and bad_to): API_CONVENTIONS 3.2 rule 5 gives one meaning to a code, and bad_from/bad_to
// already mean "the sender/recipient email is not valid" in notify.
const (
	CodeInvalidTimezone = "invalid_timezone"
	CodeInvalidFrom     = "invalid_from"
	CodeInvalidTo       = "invalid_to"
)

const (
	auditPageRows    = 200  // GET /core/audit returns at most this many rows
	auditExportPage  = 1000 // rows the export reads per query
	auditMaxNeedle   = 200  // longest text filter (q, user, group), in bytes
	auditMaxActions  = 400  // most action codes a search names (the screen has about 330 labels)
	auditMaxDetail   = 1000 // longest detail of the audit row of an export
	tsLayout         = "2006-01-02T15:04:05.000Z"
	dateLayout       = "2006-01-02"
	auditExportBOM   = "\ufeff"
	auditExportTitle = "time,user,action,target,detail,ip,via,session"
)

// cutAtRune shortens s to at most n bytes without splitting a UTF-8 character: audit.Append refuses invalid UTF-8.
func cutAtRune(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

var dateOnlyRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// auditFilter is the SQL form of the query of GET /core/audit and /core/audit/export: nil or a string each.
type auditFilter struct {
	from, to, who, grp, needle, people any
	ip, act                            any
	actions                            any    // with needle: ",code,code," of the actions whose label holds it, or nil
	text                               string // the filters as typed, for the audit row of an export
}

// orgLocation is the time zone of the organization (a date in a filter is a day there).
func (h *APIHandlers) orgLocation(ctx context.Context) (*time.Location, error) {
	org, err := coredb.New(h.db.Reader()).GetOrg(ctx)
	if isNoRows(err) {
		return time.UTC, nil
	}
	if err != nil {
		return nil, fmt.Errorf("core: read org: %w", err)
	}
	loc, err := time.LoadLocation(orgtime.CanonicalZone(org.Timezone))
	if err != nil {
		return time.UTC, nil // a zone stored by an older build that this one does not know
	}
	return loc, nil
}

// parseAuditBound reads one end of the date range: a day (YYYY-MM-DD, in the organization's zone; the
// start of the day for from, the last millisecond of it for to) or a timestamp in UTC written with a Z.
// An offset (+07:00) is refused: the stored timestamps are UTC and a client that means another zone should
// say a day or convert.
func parseAuditBound(s string, loc *time.Location, end bool) (string, bool) {
	if dateOnlyRE.MatchString(s) {
		t, err := time.ParseInLocation(dateLayout, s, loc)
		if err != nil {
			return "", false
		}
		if end {
			t = t.AddDate(0, 0, 1).Add(-time.Millisecond)
		}
		return store.FormatTS(t), true
	}
	if !strings.HasSuffix(s, "Z") {
		return "", false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return "", false
	}
	return store.FormatTS(t), true
}

// auditActionRE is one action code: a group and what was done, lower case (core.general, findings.question_answered).
var auditActionRE = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+$`)

// auditActions reads the actions of a search: the codes whose label on the screen holds the search text, comma-separated. It
// returns ",a,b," for the query, or nil when there are none.
func auditActions(v oas.OptString) (any, error) {
	s := strings.TrimSpace(v.Or(""))
	if s == "" {
		return nil, nil
	}
	codes := strings.Split(s, ",")
	if len(codes) > auditMaxActions {
		return nil, apierr.Invalid(fmt.Sprintf("The search names too many actions (at most %d).", auditMaxActions))
	}
	for _, c := range codes {
		if len(c) > 100 || !auditActionRE.MatchString(c) {
			return nil, apierr.Invalid("The search names an action that is not an action code, like core.general.")
		}
	}
	return "," + s + ",", nil
}

func (h *APIHandlers) auditFilter(ctx context.Context, q, actions, user, ip, action, group, from, to oas.OptString, people bool) (auditFilter, error) {
	var f auditFilter
	var parts []string
	if people { // Leave out the automatic lines (user "system" or "system:<part>")
		f.people = "1"
		parts = append(parts, "actor=people")
	}
	set := func(name string, v oas.OptString) string {
		s := strings.TrimSpace(v.Or(""))
		if s != "" {
			parts = append(parts, name+"="+s)
		}
		return s
	}
	if s := set("q", q); s != "" {
		if len(s) > auditMaxNeedle {
			return f, apierr.Invalid("The search text is too long (at most 200 characters).")
		}
		f.needle = strings.ToLower(s)
		a, err := auditActions(actions)
		if err != nil {
			return f, err
		}
		f.actions = a
	}
	if s := set("user", user); s != "" {
		if len(s) > auditMaxNeedle {
			return f, apierr.Invalid("The user filter is too long (at most 200 characters).")
		}
		f.who = s
	}
	if s := set("ip", ip); s != "" {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return f, apierr.Invalid("The address filter is not an IP address.")
		}
		f.ip = a.Unmap().WithZone("").String()
	}
	if s := set("action", action); s != "" {
		if len(s) > 100 || !auditActionRE.MatchString(s) {
			return f, apierr.Invalid("The action filter is not an action code, like core.general.")
		}
		f.act = s
	}
	if s := set("group", group); s != "" {
		if len(s) > auditMaxNeedle {
			return f, apierr.Invalid("The group filter is too long (at most 200 characters).")
		}
		f.grp = s
	}
	fromS, toS := set("from", from), set("to", to)
	if fromS != "" || toS != "" {
		loc, err := h.orgLocation(ctx)
		if err != nil {
			return f, err
		}
		if fromS != "" {
			v, ok := parseAuditBound(fromS, loc, false)
			if !ok {
				return f, apierr.New(400, CodeInvalidFrom, "The start of the range must be a date like 2026-11-09 or a UTC time ending in Z, like 2026-11-09T00:00:00Z.")
			}
			f.from = v
		}
		if toS != "" {
			v, ok := parseAuditBound(toS, loc, true)
			if !ok {
				return f, apierr.New(400, CodeInvalidTo, "The end of the range must be a date like 2026-11-09 or a UTC time ending in Z, like 2026-11-09T23:59:59Z.")
			}
			f.to = v
		}
	}
	f.text = strings.Join(parts, " ")
	return f, nil
}

func (f auditFilter) list(ctx context.Context, q *coredb.Queries, before, skip, limit int64) ([]coredb.ListAuditFilteredRow, error) {
	return q.ListAuditFiltered(ctx, coredb.ListAuditFilteredParams{BeforeSeq: before, FromTs: f.from, ToTs: f.to, Who: f.who, Ip: f.ip, Act: f.act, Grp: f.grp, People: f.people, Needle: f.needle, Actions: f.actions, SkipRows: skip, MaxRows: limit})
}

// auditPage reads offset and limit of GET /core/audit (the contract allows digits only): the rows to skip and the rows of the page,
// at most auditPageRows (0 or more is auditPageRows).
func auditPage(offset, limit oas.OptString) (skip, rows int64) {
	rows = auditPageRows
	if n, err := strconv.ParseInt(limit.Or(""), 10, 64); err == nil && n > 0 && n < auditPageRows {
		rows = n
	}
	if n, err := strconv.ParseInt(offset.Or(""), 10, 64); err == nil && n > 0 {
		skip = n
	}
	return skip, rows
}

// CoreGetCoreAudit implements GET /core/audit (admin): one page of the rows that match, newest first, at most 200 (offset and
// limit), with the total number of matches and the users and groups present in the log (for the filter lists).
func (h *APIHandlers) CoreGetCoreAudit(ctx context.Context, params oas.CoreGetCoreAuditParams) (*oas.CoreGetCoreAuditOK, error) {
	f, err := h.auditFilter(ctx, params.Q, params.Actions, params.User, params.IP, params.Action, params.Group, params.From, params.To, params.Actor.Set && params.Actor.Value == oas.CoreGetCoreAuditActorPeople)
	if err != nil {
		return nil, err
	}
	// One read transaction so the rows, the total and the lists describe the same moment.
	tx, err := h.db.Reader().BeginTx(ctx, nil) // the reader pool is query_only already
	if err != nil {
		return nil, fmt.Errorf("core: begin read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	q := coredb.New(tx)
	top, err := q.MaxAuditSeq(ctx)
	if err != nil {
		return nil, fmt.Errorf("core: audit head: %w", err)
	}
	skip, limit := auditPage(params.Offset, params.Limit)
	rows, err := f.list(ctx, q, top+1, skip, limit)
	if err != nil {
		return nil, fmt.Errorf("core: list audit: %w", err)
	}
	total, err := q.CountAuditFiltered(ctx, coredb.CountAuditFilteredParams{UptoSeq: top, FromTs: f.from, ToTs: f.to, Who: f.who, Ip: f.ip, Act: f.act, Grp: f.grp, People: f.people, Needle: f.needle, Actions: f.actions})
	if err != nil {
		return nil, fmt.Errorf("core: count audit: %w", err)
	}
	users, err := q.ListAuditUsers(ctx)
	if err != nil {
		return nil, fmt.Errorf("core: audit users: %w", err)
	}
	groups, err := q.ListAuditGroups(ctx)
	if err != nil {
		return nil, fmt.Errorf("core: audit groups: %w", err)
	}
	ips, err := q.ListAuditIPs(ctx)
	if err != nil {
		return nil, fmt.Errorf("core: audit addresses: %w", err)
	}
	actions, err := q.ListAuditActions(ctx)
	if err != nil {
		return nil, fmt.Errorf("core: audit actions: %w", err)
	}
	fresh, err := newAddressLines(ctx, q, rows)
	if err != nil {
		return nil, err
	}
	out := &oas.CoreGetCoreAuditOK{Items: make([]oas.CoreGetCoreAuditOKItemsItem, 0, len(rows)), Total: float64(total), Users: users, Groups: groups,
		Ips: ips, Actions: actions, Names: h.auditNames(ctx, rows)}
	for _, r := range rows {
		ts, perr := time.Parse(tsLayout, r.Ts)
		if perr != nil {
			return nil, fmt.Errorf("core: audit row %s has a bad timestamp: %w", r.ID, perr)
		}
		it := oas.CoreGetCoreAuditOKItemsItem{ID: r.ID, Ts: ts, User: r.User, Action: r.Action, Target: r.Target}
		if r.Detail != nil {
			it.Detail = oas.NewOptString(*r.Detail)
		}
		if r.Via != nil {
			it.Via = oas.NewOptString(*r.Via)
		}
		if r.Ip != nil {
			it.IP = oas.NewOptString(*r.Ip)
			if a, err := netip.ParseAddr(*r.Ip); err == nil && audit.ContainerGateway(a) {
				it.ViaGateway = oas.NewOptBool(true)
			}
		}
		if fresh[r.Seq] {
			it.NewAddress = oas.NewOptBool(true)
		}
		out.Items = append(out.Items, it)
	}
	return out, nil
}

// CoreGetCoreAuditExport implements GET /core/audit/export (admin): the matching rows as CSV, newest first,
// no 200-row limit. The download is itself a row of core_audit (INV-2), written before the file is
// read, so the file is a snapshot that ends at that row. The rows are read page by page while the response
// is written, so a large log is never held in memory.
func (h *APIHandlers) CoreGetCoreAuditExport(ctx context.Context, params oas.CoreGetCoreAuditExportParams) (oas.CoreGetCoreAuditExportOK, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return oas.CoreGetCoreAuditExportOK{}, err
	}
	f, err := h.auditFilter(ctx, params.Q, params.Actions, params.User, params.IP, params.Action, params.Group, params.From, params.To, params.Actor.Set && params.Actor.Value == oas.CoreGetCoreAuditExportActorPeople)
	if err != nil {
		return oas.CoreGetCoreAuditExportOK{}, err
	}
	detail := "csv"
	if f.text != "" {
		detail += "; filters " + f.text
	}
	detail = cutAtRune(detail, auditMaxDetail)
	err = h.db.Write(ctx, func(tx *sql.Tx) error {
		if err := h.auth.CheckAdmin(ctx, tx, c.ID, c.SessionID); err != nil {
			return err
		}
		return h.audit.Append(ctx, tx, audit.Entry{User: c.Email, Action: "audit.export", Target: "core_audit", Detail: detail})
	})
	if err != nil {
		return oas.CoreGetCoreAuditExportOK{}, err
	}
	top, err := coredb.New(h.db.Reader()).MaxAuditSeq(ctx)
	if err != nil {
		return oas.CoreGetCoreAuditExportOK{}, fmt.Errorf("core: audit head: %w", err)
	}
	if x, ok := server.ExchangeFrom(ctx); ok {
		x.W.Header().Set("Content-Disposition", `attachment; filename="vedette-audit.csv"`)
		x.W.Header().Set("Cache-Control", "no-store")
		x.SetContentType("text/csv; charset=utf-8") // the generated file encoder says octet-stream (API_CONVENTIONS §11)
	}
	return oas.CoreGetCoreAuditExportOK{Data: &auditCSV{ctx: ctx, q: coredb.New(h.db.Reader()), f: f, next: top + 1, buf: *bytes.NewBufferString(auditExportBOM + auditExportTitle + "\r\n")}}, nil
}

// auditCSV is an io.Reader over the matching audit rows: each time its buffer runs dry it reads the next
// page below the last seq it has seen.
type auditCSV struct {
	ctx  context.Context
	q    *coredb.Queries
	f    auditFilter
	next int64 // the next page holds rows with seq below this
	done bool
	buf  bytes.Buffer
}

func (a *auditCSV) Read(p []byte) (int, error) {
	for a.buf.Len() == 0 {
		if a.done {
			return 0, io.EOF
		}
		rows, err := a.f.list(a.ctx, a.q, a.next, 0, auditExportPage)
		if err != nil {
			return 0, fmt.Errorf("core: read audit page: %w", err)
		}
		for _, r := range rows {
			a.buf.WriteString(strings.Join([]string{csvCell(r.Ts), csvCell(r.User), csvCell(r.Action), csvCell(r.Target), csvCell(str(r.Detail)),
				csvCell(str(r.Ip)), csvCell(str(r.Via)), csvCell(str(r.Session))}, ","))
			a.buf.WriteString("\r\n")
			a.next = r.Seq
		}
		if len(rows) < auditExportPage {
			a.done = true
		}
	}
	return a.buf.Read(p)
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// newAddressLines returns the seq of the rows that are a person's first from their address, when the log already had that person
// coming from another one.
func newAddressLines(ctx context.Context, q *coredb.Queries, rows []coredb.ListAuditFilteredRow) (map[int64]bool, error) {
	var users []string
	for _, r := range rows {
		if r.Ip != nil && r.User != "unknown" && !slices.Contains(users, r.User) {
			users = append(users, r.User)
		}
	}
	if len(users) == 0 {
		return nil, nil
	}
	seen, err := q.ListAuditFirstSeen(ctx, users)
	if err != nil {
		return nil, fmt.Errorf("core: audit first seen: %w", err)
	}
	earliest := map[string]int64{}
	for _, s := range seen {
		if e, ok := earliest[s.User]; !ok || s.FirstSeq < e {
			earliest[s.User] = s.FirstSeq
		}
	}
	out := map[int64]bool{}
	for _, s := range seen {
		if s.FirstSeq > earliest[s.User] {
			out[s.FirstSeq] = true
		}
	}
	return out, nil
}

// csvCell quotes a CSV field and defuses spreadsheet formulas: a cell that starts with = + - @ tab or CR is
// read as a formula by Excel and friends, so it gets a leading apostrophe and stays text.
func csvCell(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		v = "'" + v
	}
	if strings.ContainsAny(v, ",\"\r\n") {
		return `"` + strings.ReplaceAll(v, `"`, `""`) + `"`
	}
	return v
}

// generalView is the body of GET and PUT /core/general.
type generalView struct {
	Name       string     `json:"name"`
	Timezone   string     `json:"timezone"`
	OsTimeZone osZoneSync `json:"os_time_zone"`
}

// osZoneState is the operating system side of the zone for General (INV-43).
func (h *APIHandlers) osZoneState(ctx context.Context) osZoneSync {
	if h.osZone == nil {
		return zoneSyncOf(osZoneNotManaged, "", "This install has no system helper, so the operating system keeps its own time zone. Vedette writes every time in the zone above.")
	}
	return h.osZone.zoneSync(ctx)
}

// CoreGetCoreGeneral implements GET /core/general (viewer): the name, the box's zone under its current name, and whether the
// operating system uses it too.
func (h *APIHandlers) CoreGetCoreGeneral(ctx context.Context) (*oas.CoreGetCoreGeneralOK, error) {
	org, err := coredb.New(h.db.Reader()).GetOrg(ctx)
	if isNoRows(err) {
		return encode[oas.CoreGetCoreGeneralOK](generalView{Timezone: defaultTimezone, OsTimeZone: h.osZoneState(ctx)})
	}
	if err != nil {
		return nil, fmt.Errorf("core: read org: %w", err)
	}
	return encode[oas.CoreGetCoreGeneralOK](generalView{Name: org.Name, Timezone: orgtime.CanonicalZone(org.Timezone), OsTimeZone: h.osZoneState(ctx)})
}

// OrgTimeZone returns the IANA name of the organization time zone, the box's one zone (core_org.timezone, under its current name:
// a zone an older version stored as Asia/Saigon reads as Asia/Ho_Chi_Minh; the column default before first-run setup has made the
// row). It is the neutral read other modules reach through cmd/vedette (notify quiet hours, the scan window of sensor-active);
// nobody else reads core_org.
func (h *APIHandlers) OrgTimeZone(ctx context.Context) (string, error) {
	org, err := coredb.New(h.db.Reader()).GetOrg(ctx)
	if isNoRows(err) {
		return defaultTimezone, nil
	}
	if err != nil {
		return "", fmt.Errorf("core: read org: %w", err)
	}
	return orgtime.CanonicalZone(org.Timezone), nil
}

// OrgName returns the organization name of the general settings ("" before first-run setup). The reports module offers it as the
// default of the assessment form.
func (h *APIHandlers) OrgName(ctx context.Context) (string, error) {
	org, err := coredb.New(h.db.Reader()).GetOrg(ctx)
	if isNoRows(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("core: read org: %w", err)
	}
	return org.Name, nil
}

// validTimezone accepts an IANA zone name this box knows (the compiled-in list of time/tzdata) that has the shape the system helper
// takes (hostapi.ValidZoneName: no path, no posix/ or right/ tree).
func validTimezone(s string) bool {
	if !hostapi.ValidZoneName(s) || s == "Local" {
		return false
	}
	_, err := time.LoadLocation(s)
	return err == nil
}

// CorePutCoreGeneral implements PUT /core/general (admin): organization name and time zone.
func (h *APIHandlers) CorePutCoreGeneral(ctx context.Context, req *oas.CorePutCoreGeneralReq) (*oas.CorePutCoreGeneralOK, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.Name)
	if !validOrgName(name) {
		return nil, apierr.New(400, CodeInvalidOrg, "The organization name is 2 to 80 characters.")
	}
	if !validTimezone(req.Timezone) {
		return nil, apierr.New(400, CodeInvalidTimezone, "The time zone is not a known name, for example Asia/Ho_Chi_Minh or UTC.")
	}
	tz := orgtime.CanonicalZone(req.Timezone) // one zone, one name: an old alias is kept under its current name
	err = h.db.Write(ctx, func(tx *sql.Tx) error {
		if err := h.auth.CheckAdmin(ctx, tx, c.ID, c.SessionID); err != nil {
			return err
		}
		n, err := coredb.New(tx).UpdateOrgGeneral(ctx, coredb.UpdateOrgGeneralParams{Name: name, Timezone: tz})
		if err != nil {
			return fmt.Errorf("core: update org: %w", err)
		}
		if n == 0 {
			return apierr.NotFound() // setup has not run: nothing to change
		}
		if _, err := schedule.Recompute(ctx, tx); err != nil { // every schedule is read in the box's zone and moves with it
			return err
		}
		return h.audit.Append(ctx, tx, audit.Entry{User: c.Email, Action: "core.general", Target: name, Detail: "time zone " + tz})
	})
	if err != nil {
		return nil, err
	}
	// The operating system follows (INV-43). The save stands whatever the helper answers; os_time_zone says how it went.
	osz := h.osZoneState(ctx)
	if h.osZone != nil {
		osz = h.osZone.zoneSaved(ctx, c.Email)
	}
	return encode[oas.CorePutCoreGeneralOK](generalView{Name: name, Timezone: tz, OsTimeZone: osz})
}

// AuditNamer names the devices and findings that audit rows refer to by id: a device by its host name, else its IP, else what
// the box knows of it; a finding as "<CVE> on <device>". Ids it does not know are left out. cmd/vedette implements it over inventory and
// findings, so core imports neither module.
type AuditNamer interface {
	AuditNames(ctx context.Context, ids []string) (map[string]string, error)
}

// auditIDRE finds device (a-…) and finding (f-…) ids in a target or detail: store.NewID's lowercase base32 after the prefix.
var auditIDRE = regexp.MustCompile(`\b[af]-[a-z0-9]{1,64}\b`)

// auditNames returns the names of the ids in these rows' targets and details. The names are a help to read the page: when the namer is
// missing or fails, the page still answers, with ids only (the failure is logged).
func (h *APIHandlers) auditNames(ctx context.Context, rows []coredb.ListAuditFilteredRow) oas.CoreGetCoreAuditOKNames {
	out := oas.CoreGetCoreAuditOKNames{}
	if h.names == nil {
		return out
	}
	seen := map[string]bool{}
	var ids []string
	for _, r := range rows {
		text := r.Target
		if r.Detail != nil {
			text += " " + *r.Detail
		}
		for _, id := range auditIDRE.FindAllString(text, -1) {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		return out
	}
	names, err := h.names.AuditNames(ctx, ids)
	if err != nil {
		h.log.WarnContext(ctx, "audit: names of devices and findings", "err", err)
		return out
	}
	for id, n := range names {
		if seen[id] && n != "" {
			out[id] = n
		}
	}
	return out
}
