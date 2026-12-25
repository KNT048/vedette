package logs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// The diary (GET /logs/activity): the stored events, newest first, each with the one sentence of story.StepText.

// activityWindows are how far back the page looks.
var activityWindows = map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

const maxActivityPage = 200

// ActivityQuery is what GET /logs/activity asks for.
type ActivityQuery struct {
	Window, Type, Source, Story, Q string
	Offset, Limit                  int
}

// ActivityItem is one row of the diary (ActivityItem of contract.ts).
type ActivityItem struct {
	ID         string        `json:"id"`
	At         time.Time     `json:"at"`
	FirstAt    time.Time     `json:"first_at"`
	Type       string        `json:"type"`
	OK         *bool         `json:"ok"`
	Text       string        `json:"text"`
	Detail     *string       `json:"detail"`
	Account    *string       `json:"account"`
	Address    *string       `json:"address"`
	Device     *ActivityHost `json:"device"`
	SourceID   string        `json:"source_id"`
	SourceName string        `json:"source_name"`
	Count      int           `json:"count"`
	Line       *string       `json:"line"`
	Story      *string       `json:"story"`
	Weighty    bool          `json:"weighty"`
	Reported   bool          `json:"reported"`
}

// ActivityHost is the one inventory device with an address.
type ActivityHost struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ActivityView is the answer of GET /logs/activity.
type ActivityView struct {
	Items []ActivityItem `json:"items"`
	Total int            `json:"total"`
	// Held are the medium stories of today that no incident tells of, because more than mediumPerDay came.
	Held int `json:"held_today"`
}

// boxRows are the rows that are not something a person or a device did.
const boxRows = `'` + story.RowReport + `', '` + story.RowAnswer + `', '` + story.RowLearned + `'`

// activityNames gives story.StepText the names it uses.
type activityNames struct {
	devices map[netip.Addr]ActivityHost
	sources map[string]string
}

func (n activityNames) Name(a netip.Addr) string {
	if d, ok := n.devices[a]; ok {
		return d.Name
	}
	return a.String()
}

func (n activityNames) Source(id string) story.SourceInfo {
	return story.SourceInfo{Name: orID(n.sources[id], id)}
}

func orID(name, id string) string {
	if name == "" {
		return id // a source deleted before the box kept the names of deleted sources
	}
	return name
}

// namedDevices names the addresses that one inventory device has (the inventory lists IPv4 addresses of the office).
func (s *Service) namedDevices(ctx context.Context, addrs []netip.Addr) (map[netip.Addr]ActivityHost, error) {
	out := map[netip.Addr]ActivityHost{}
	var ips []string
	for _, a := range addrs {
		if a.Is4() && !internetAddr(a) {
			ips = append(ips, a.String())
		}
	}
	if s.cfg.Inventory == nil || len(ips) == 0 {
		return out, nil
	}
	slices.Sort(ips)
	ips = slices.Compact(ips)
	found, err := s.cfg.Inventory.DevicesAt(ctx, ips)
	if err != nil {
		return nil, fmt.Errorf("logs: reading devices: %w", err)
	}
	for ip, d := range found {
		if a, err := netip.ParseAddr(ip); err == nil && len(d) == 1 { // two devices have it: neither is named
			out[a] = ActivityHost{ID: d[0].ID, Name: d[0].Name}
		}
	}
	return out, nil
}

// Activity lists what people and devices did (GET /logs/activity).
func (s *Service) Activity(ctx context.Context, q ActivityQuery) (ActivityView, error) {
	span, ok := activityWindows[q.Window]
	if !ok {
		return ActivityView{}, apierr.New(400, "bad_window", "The time range must be 24h, 7d or 30d.")
	}
	where, args := []string{"type NOT IN (" + boxRows + ")"}, []any(nil)
	in := func(list []string) string {
		for _, v := range list {
			args = append(args, v)
		}
		return "type IN (?" + strings.Repeat(", ?", len(list)-1) + ")"
	}
	switch q.Type {
	case "signins":
		where = append(where, "("+in([]string{signature.EventSignin, signature.EventSignout, signature.EventSession})+")", "NOT (type = 'signin' AND ok = 0)")
	case "refused":
		where = append(where, "type = 'signin' AND ok = 0")
	case "changes":
		where = append(where, in(changeTypes))
	case "connections":
		where = append(where, in([]string{story.RowScan, story.RowListed}))
	}
	if q.Story != "" { // the steps of one story, however old
		where, args = append(where, "story = ? AND story <> ''"), append(args, q.Story)
	} else {
		where, args = append(where, "at >= ?"), append(args, store.FormatTS(s.now().Add(-span)))
	}
	if q.Source != "" {
		where, args = append(where, "source_id = ?"), append(args, q.Source)
	}
	vol := s.cfg.Volume.Reader()
	if needle := asciiLower(strings.TrimSpace(clip(q.Q, 200))); needle != "" {
		match := []string{"instr(lower(account), ?) > 0", "instr(lower(from_ip), ?) > 0", "instr(lower(object), ?) > 0"}
		matchArgs := []any{needle, needle, needle}
		ips, err := s.addressesNamed(ctx, needle, strings.Join(where, " AND "), args)
		if err != nil {
			return ActivityView{}, err
		}
		if len(ips) > 0 {
			match = append(match, "from_ip IN (?"+strings.Repeat(", ?", len(ips)-1)+")")
			matchArgs = append(matchArgs, ips...)
		}
		where, args = append(where, "("+strings.Join(match, " OR ")+")"), append(args, matchArgs...)
	}
	cond := strings.Join(where, " AND ")
	out := ActivityView{Items: []ActivityItem{}}
	if err := vol.QueryRowContext(ctx, `SELECT count(*) FROM logs_sec_events WHERE `+cond, args...).Scan(&out.Total); err != nil { //nolint:gosec // cond is built from constants and ? placeholders only
		return ActivityView{}, fmt.Errorf("logs: counting events: %w", err)
	}
	if err := vol.QueryRowContext(ctx, `SELECT max(0, medium_count - ?) FROM logs_sec_state WHERE id = 1 AND medium_day = ?`, s.mediumCap, s.ts().Format("2006-01-02")).Scan(&out.Held); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ActivityView{}, fmt.Errorf("logs: counting the stories held back: %w", err)
	}
	limit := q.Limit
	if limit <= 0 || limit > maxActivityPage {
		limit = 50
	}
	page := ` FROM logs_sec_events WHERE ` + cond + ` ORDER BY at DESC, id DESC LIMIT ` + strconv.Itoa(limit) + ` OFFSET ` + strconv.Itoa(max(q.Offset, 0))
	rows, err := secRows(ctx, vol, `SELECT `+secColumns+page, args...)
	if err != nil {
		return ActivityView{}, err
	}
	// What the rules and people made of each row: a story that was told, so there is an incident (a story the box no longer holds
	// was one: the purge takes the marks of the others with them), and "this was not us".
	marks, err := vol.QueryContext(ctx, `SELECT id,
		CASE WHEN story <> '' AND NOT EXISTS (SELECT 1 FROM logs_story s WHERE s.id = e.story AND json_extract(s.state, '$.told') IS NOT 1) THEN story ELSE '' END,
		EXISTS (SELECT 1 FROM logs_sec_events r WHERE r.source_id = e.source_id AND r.type = 'report' AND json_extract(r.detail, '$.report') = e.id)
		FROM (SELECT *`+page+`) e`, args...) //nolint:gosec // as above
	if err != nil {
		return ActivityView{}, fmt.Errorf("logs: reading events: %w", err)
	}
	defer func() { _ = marks.Close() }()
	type mark struct {
		story    string
		reported bool
	}
	marked := map[int64]mark{}
	for marks.Next() {
		var id int64
		var m mark
		if err := marks.Scan(&id, &m.story, &m.reported); err != nil {
			return ActivityView{}, fmt.Errorf("logs: reading events: %w", err)
		}
		marked[id] = m
	}
	if err := marks.Err(); err != nil {
		return ActivityView{}, fmt.Errorf("logs: reading events: %w", err)
	}
	var addrs []netip.Addr
	for _, r := range rows {
		addrs = append(addrs, r.From, r.Assigned)
	}
	names := activityNames{}
	if names.devices, err = s.namedDevices(ctx, addrs); err != nil {
		return ActivityView{}, err
	}
	if names.sources, _, err = s.sourceNames(ctx); err != nil {
		return ActivityView{}, err
	}
	for _, r := range rows {
		it := ActivityItem{ID: strconv.FormatInt(r.ID, 10), At: r.At, FirstAt: r.FirstAt, Type: r.Type, Text: story.StepText(r, names), SourceID: r.SourceID,
			Count: r.Count, Weighty: signature.Weighty(r.Type), Reported: marked[r.ID].reported}
		if r.SourceID != "" {
			it.SourceName = names.Source(r.SourceID).Name
		}
		if r.Type == signature.EventSignin {
			ok := r.OK
			it.OK = &ok
		}
		if d := story.StepDetail(r); d != "" {
			it.Detail = &d
		}
		if r.Account != "" {
			it.Account = &r.Account
		}
		if r.From.IsValid() {
			a := r.From.String()
			it.Address = &a
			if d, ok := names.devices[r.From]; ok {
				it.Device = &d
			}
		}
		if ref := lineRef(r.LineLast, r.SourceID, r.LineAt); ref != "" {
			it.Line = &ref
		}
		if id := marked[r.ID].story; id != "" {
			it.Story = &id
		}
		out.Items = append(out.Items, it)
	}
	return out, nil
}

// addressesNamed returns the addresses among the rows of cond whose device name has needle in it.
func (s *Service) addressesNamed(ctx context.Context, needle, cond string, args []any) ([]any, error) {
	rows, err := s.cfg.Volume.Reader().QueryContext(ctx, `SELECT DISTINCT from_ip FROM logs_sec_events WHERE from_ip <> '' AND `+cond, args...) //nolint:gosec // cond is built from constants and ? placeholders only
	if err != nil {
		return nil, fmt.Errorf("logs: reading events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var addrs []netip.Addr
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, fmt.Errorf("logs: reading events: %w", err)
		}
		if a, err := netip.ParseAddr(ip); err == nil {
			addrs = append(addrs, a)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("logs: reading events: %w", err)
	}
	devices, err := s.namedDevices(ctx, addrs)
	if err != nil {
		return nil, err
	}
	var out []any
	for a, d := range devices {
		if strings.Contains(asciiLower(d.Name), needle) {
			out = append(out, a.String())
		}
	}
	return out, nil
}

// NotUs records that a person says an activity row was not them or their company (POST /logs/activity/{id}/not-us): a row of type
// report with the fields of that row, which the rules read like any event. Once per row.
func (s *Service) NotUs(ctx context.Context, user, id string) error {
	gone := apierr.New(404, "not_found", "No such activity.")
	done := apierr.New(409, "already_reported", "This was already reported.")
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return gone
	}
	find := func(db interface {
		querier
		QueryRowContext(context.Context, string, ...any) *sql.Row
	}) (story.Row, error) {
		rows, err := secRows(ctx, db, `SELECT `+secColumns+` FROM logs_sec_events WHERE id = ? AND type NOT IN (`+boxRows+`)`, n)
		if err != nil {
			return story.Row{}, err
		}
		if len(rows) == 0 {
			return story.Row{}, gone
		}
		var one int
		err = db.QueryRowContext(ctx, `SELECT 1 FROM logs_sec_events WHERE source_id = ? AND type = 'report' AND json_extract(detail, '$.report') = ?`, rows[0].SourceID, n).Scan(&one)
		switch {
		case err == nil:
			return story.Row{}, done
		case !errors.Is(err, sql.ErrNoRows):
			return story.Row{}, fmt.Errorf("logs: reading events: %w", err)
		}
		return rows[0], nil
	}
	row, err := find(s.cfg.Volume.Reader())
	if err != nil {
		return err
	}
	names, _, err := s.sourceNames(ctx)
	if err != nil {
		return err
	}
	// The two databases cannot share a transaction: the trace is written first, and nothing is reported without it (SYS-3).
	if err := s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: "logs.activity_not_us", Target: orID(names[row.SourceID], row.SourceID),
			Detail: fmt.Sprintf("activity %d (%s), account %q, address %s", row.ID, row.Type, row.Account, addrText(row.From))})
	}); err != nil {
		return err
	}
	if err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		r, err := find(tx)
		if err != nil {
			return err
		}
		r.Type, r.Report, r.Count = story.RowReport, r.ID, 1
		r.FirstAt, r.At = s.ts(), s.ts()
		_, _, err = insertSecRow(ctx, tx, r)
		return err
	}); err != nil {
		return err
	}
	s.wakeStories()
	return nil
}
