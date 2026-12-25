package health

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Filter selects episodes for the system log. Zero fields select everything.
type Filter struct {
	State  string // "open", "ended" or "" for both
	Level  Level
	Area   Area
	Object string // text in the object's name or the detail, case folded for ASCII
	// NoAccounts leaves out the accounts area, which names people and addresses: for a reader who is not an administrator.
	NoAccounts bool
	// From and To keep the episodes that were open at some time in the range.
	From, To time.Time
}

// Episode is one opened episode as a reader sees it.
type Episode struct {
	ID         string
	Entry      Entry
	Level      Level
	ObjectID   string
	Object     string
	Detail     string
	Link       string
	Devices    []Device
	Since      time.Time // first seen
	Opened     time.Time
	Ended      time.Time // zero while open
	EndReason  EndReason
	IncidentID string
	SendState  SendState // "" when no alert was made
	Closed     bool      // a person closed the incident
}

func decodeDevices(s string) []Device {
	var out []Device
	_ = json.Unmarshal([]byte(s), &out) // the column holds what fill wrote
	return out
}

func (f Filter) args() []any {
	codes := ""
	if f.Area != "" || f.NoAccounts {
		codes = ",-," // a selection with no condition matches nothing
		for _, e := range catalogue {
			if (f.Area == "" || e.Area == f.Area) && (!f.NoAccounts || e.Area != AreaAccounts) {
				codes += string(e.Code) + ","
			}
		}
	}
	return []any{
		sql.Named("state", f.State), sql.Named("level", string(f.Level)), sql.Named("codes", codes),
		sql.Named("needle", strings.ToLower(f.Object)), sql.Named("from", nullTime(f.From)), sql.Named("to", nullTime(f.To)),
	}
}

const episodeWhere = ` FROM core_health_episode WHERE opened_at IS NOT NULL
	AND (:state = '' OR (:state = 'open' AND ended_at IS NULL) OR (:state = 'ended' AND ended_at IS NOT NULL))
	AND (:level = '' OR level = :level)
	AND (:codes = '' OR instr(:codes, ',' || code || ',') > 0)
	AND (:needle = '' OR instr(lower(object || ' ' || detail), :needle) > 0)
	AND (:from IS NULL OR ended_at IS NULL OR ended_at >= :from)
	AND (:to IS NULL OR opened_at <= :to)`

// List returns a page of the episodes that match and how many match: the open ones first, the most serious at the top, then
// the ended ones, newest first.
func List(ctx context.Context, db *store.DB, f Filter, offset, limit int) ([]Episode, int, error) {
	var total int
	if err := db.Reader().QueryRowContext(ctx, `SELECT COUNT(*)`+episodeWhere, f.args()...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("health: count: %w", err)
	}
	rows, err := queryEpisodes(ctx, db.Reader(), `SELECT `+episodeColumns+episodeWhere+`
		ORDER BY ended_at IS NOT NULL,
			CASE WHEN ended_at IS NULL THEN CASE level WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END END,
			opened_at DESC, id DESC
		LIMIT :limit OFFSET :offset`, append(f.args(), sql.Named("limit", limit), sql.Named("offset", offset))...)
	if err != nil {
		return nil, 0, err
	}
	out := make([]Episode, 0, len(rows))
	for _, r := range rows {
		entry, ok := Lookup(r.code)
		if !ok { // written by a newer build
			entry = Entry{Code: r.code, Title: string(r.code), Levels: []Step{{Level: r.level}}}
		}
		out = append(out, Episode{ID: r.id, Entry: entry, Level: r.level, ObjectID: r.objectID, Object: r.object, Detail: r.detail,
			Link: r.link, Devices: decodeDevices(r.devices), Since: r.firstSeen, Opened: r.opened, Ended: r.ended, EndReason: r.reason,
			IncidentID: r.incident, SendState: r.send, Closed: !r.closed.IsZero()})
	}
	return out, total, nil
}

// OpenCounts returns how many open alert conditions there are at each level: what needs a person now. Notes for the log
// alone are left out. noAccounts is Filter.NoAccounts.
func OpenCounts(ctx context.Context, db *store.DB, noAccounts bool) (map[Level]int, error) {
	rows, err := db.Reader().QueryContext(ctx, `SELECT code, level FROM core_health_episode WHERE opened_at IS NOT NULL AND ended_at IS NULL`)
	if err != nil {
		return nil, fmt.Errorf("health: count open: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[Level]int{}
	for rows.Next() {
		var code, level string
		if err := rows.Scan(&code, &level); err != nil {
			return nil, fmt.Errorf("health: count open: %w", err)
		}
		if e, ok := Lookup(Code(code)); !ok || e.Alert && (!noAccounts || e.Area != AreaAccounts) {
			out[Level(level)]++
		}
	}
	return out, rows.Err()
}

// ChecksRanAt is the stored time of a recent pass, up to a few minutes old; zero when none ran.
func ChecksRanAt(ctx context.Context, db *store.DB) (time.Time, error) {
	st, err := loadState(ctx, db.Reader())
	if err != nil {
		return time.Time{}, err
	}
	return parseTime(st[keyLastPass]), nil
}

// Line is a folded technical warning or error.
type Line struct {
	ID, Module, Level, Message, Error string
	Count                             int
	FirstAt, LastAt                   time.Time
}

// LineFilter selects technical lines. Zero fields select everything.
type LineFilter struct {
	Module, Level, Text string
}

// Lines returns a page of the technical lines that match, the latest first, and how many match.
func Lines(ctx context.Context, db *store.DB, f LineFilter, offset, limit int) ([]Line, int, error) {
	const where = ` FROM core_health_line WHERE (:module = '' OR module = :module) AND (:level = '' OR level = :level)
		AND (:needle = '' OR instr(lower(message || ' ' || error), :needle) > 0)`
	args := []any{sql.Named("module", f.Module), sql.Named("level", f.Level), sql.Named("needle", strings.ToLower(f.Text))}
	var total int
	if err := db.Reader().QueryRowContext(ctx, `SELECT COUNT(*)`+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("health: count lines: %w", err)
	}
	rows, err := db.Reader().QueryContext(ctx, `SELECT id, module, level, message, error, count, first_at, last_at`+where+`
		ORDER BY last_at DESC, id LIMIT :limit OFFSET :offset`, append(args, sql.Named("limit", limit), sql.Named("offset", offset))...)
	if err != nil {
		return nil, 0, fmt.Errorf("health: list lines: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Line{}
	for rows.Next() {
		var l Line
		var first, last string
		if err := rows.Scan(&l.ID, &l.Module, &l.Level, &l.Message, &l.Error, &l.Count, &first, &last); err != nil {
			return nil, 0, fmt.Errorf("health: list lines: %w", err)
		}
		l.FirstAt, l.LastAt = parseTime(first), parseTime(last)
		out = append(out, l)
	}
	return out, total, rows.Err()
}
