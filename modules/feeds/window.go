package feeds

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/coredb"
)

// The reporting window (INV-34). The box reports, and its catalogue keeps, the CVEs published in the last windowDays days, and an older
// CVE only while there is evidence that it is exploited in the wild: an exploited-list entry (the CISA list, VulnCheck KEV, a custom
// list) or an exploited signal (a vendor or a research team says it is exploited), of any age. Old flaws on those lists are what
// attackers use most, so they never age out. A public exploit keeps an older CVE only while it appeared inside the window: a new exploit
// of an old flaw renews its risk, an old one does not. Only a date that means the exploit appeared counts: Exploit-DB's publication day
// and a proof of concept's repository date (datedSignalSources, first_seen). Metasploit's index dates a module by its last change
// (mod_time), never by its arrival, and the scan template index gives no date at all (first_seen is the day this box first read it):
// for those, the day this box first stored the entry (stored_at) counts, and only once the box has held entries of that source since
// before the window. Before that, every entry is "new" to the box (a new box reads every index the same day). An administrator may
// report CVEs of every age instead (core_setting windowSettingKey): the catalogue then keeps every CVE NVD and the CVE Program publish.

// windowSettingKey is the core_setting row of the reporting window.
const windowSettingKey = "feeds.cve_window"

// datedSignalSources are the public-exploit sources whose first_seen is the day the exploit appeared: Exploit-DB's date_published, a
// proof of concept's repository creation (or the day it began to qualify). Any other source's first_seen is a change date (Metasploit's
// mod_time) or this box's first read (the scan templates), never the exploit's arrival.
var datedSignalSources = []string{exploitDBFeedID, pocGitHubFeedID}

// windowSetting is the stored value of windowSettingKey.
type windowSetting struct {
	EveryAge  bool      `json:"every_age"`
	ChangedAt time.Time `json:"changed_at"`
	ChangedBy string    `json:"changed_by"`
}

// Window is the reporting window at a time.
type Window struct {
	Cutoff   time.Time // a CVE published since is inside
	EveryAge bool      // an administrator reports CVEs of every age: every CVE is inside
	// Since is when the setting was last changed (zero: never): a read of NVD's whole set or of the CVE Program's whole list that
	// started before an every-age switch did not store the older CVEs.
	Since time.Time
	By    string // who changed it last ("" never)
}

// windowOf reads the reporting window at now.
func windowOf(ctx context.Context, q coredb.DBTX, now time.Time) (Window, error) {
	w := Window{Cutoff: now.AddDate(0, 0, -windowDays)}
	raw, err := coredb.New(q).GetSetting(ctx, windowSettingKey)
	if errors.Is(err, sql.ErrNoRows) {
		return w, nil
	}
	if err != nil {
		return w, fmt.Errorf("feeds: read the reporting window: %w", err)
	}
	var v windowSetting
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return w, nil // an unreadable row: the default window (the next save writes a good one)
	}
	w.EveryAge, w.Since, w.By = v.EveryAge, v.ChangedAt, v.ChangedBy
	return w, nil
}

// saveWindow stores the every-age setting.
func saveWindow(ctx context.Context, tx *sql.Tx, everyAge bool, by string, now time.Time) error {
	b, err := json.Marshal(windowSetting{EveryAge: everyAge, ChangedAt: now.UTC(), ChangedBy: by})
	if err != nil {
		return fmt.Errorf("feeds: save the reporting window: %w", err)
	}
	if err := coredb.New(tx).UpsertSetting(ctx, coredb.UpsertSettingParams{Key: windowSettingKey, Value: string(b), UpdatedAt: store.FormatTS(now), UpdatedBy: by}); err != nil {
		return fmt.Errorf("feeds: save the reporting window: %w", err)
	}
	return nil
}

// since is the window's start as an SQL literal: store.FormatTS writes digits and the separators "-:.TZ" only.
func (w Window) since() string { return "'" + store.FormatTS(w.Cutoff) + "'" }

// keptSignalsSQL is the CVEs of the feeds_signal rows that keep their CVE whatever its age: a qualifying exploited signal; an intrusion
// alert of this network that named it in the window (SignalAttackedHere, by its latest alert); a qualifying
// public exploit of a dated source whose first_seen is inside the window; a qualifying signal of another source that this box first
// stored inside the window (stored_at) while it has held entries of that source since before it (the source's oldest stored_at). Every
// qualifying signal while every age is reported. sources, when not empty, limits the rows to those sources (constants of this package).
func (w Window) keptSignalsSQL(sources []string) string {
	only := ""
	if len(sources) > 0 {
		only = ` AND s.source IN ('` + strings.Join(sources, `', '`) + `')`
	}
	if w.EveryAge {
		return `SELECT s.cve FROM feeds_signal s WHERE s.qualifies = 1` + only
	}
	c, dated := w.since(), `('`+strings.Join(datedSignalSources, `', '`)+`')`
	return `SELECT s.cve FROM feeds_signal s JOIN (SELECT source, min(stored_at) AS watched FROM feeds_signal GROUP BY source) b ON b.source = s.source
WHERE s.qualifies = 1` + only + ` AND (s.kind = '` + SignalExploited + `'
 OR s.kind = '` + SignalAttackedHere + `' AND s.last_seen >= ` + c + `
 OR s.kind = '` + SignalPublicExploit + `' AND s.source IN ` + dated + ` AND s.first_seen >= ` + c + `
 OR s.kind = '` + SignalPublicExploit + `' AND s.source NOT IN ` + dated + ` AND s.stored_at >= ` + c + ` AND b.watched < ` + c + `)`
}

// keptSQL is the CVEs the window keeps whatever their publication day: an exploited-list entry, a CVE the signed advisory facts name
// (listedFactsSQL), an exploited signal, a public exploit that appeared inside the window (keptSignalsSQL). Pinned CVEs are added by the caller.
func (w Window) keptSQL() string {
	return `SELECT cve FROM feeds_kev UNION ` + listedFactsSQL() + ` UNION ` + w.keptSignalsSQL(nil)
}

// listedFactsSQL is the CVEs a signed facts file of a line source that keeps its CVEs names (keepingSources: the makers' advisories),
// while that feed is on: kept like an exploited list's, whatever their age, and asked for by ID (publicListedSQL).
func listedFactsSQL() string {
	return `SELECT l.cve FROM feeds_line_cve l JOIN feeds_source fs ON fs.id = l.source_id AND fs.enabled = 1 WHERE l.source_id IN (` + keepingSourcesSQL() + `)`
}

// notListedFactSQL is the condition that CVE column col is named by no such facts file (listedFactsSQL), read per CVE.
func notListedFactSQL(col string) string {
	return `NOT EXISTS (SELECT 1 FROM feeds_line_cve l JOIN feeds_source fs ON fs.id = l.source_id AND fs.enabled = 1 WHERE l.cve = ` + col +
		` AND l.source_id IN (` + keepingSourcesSQL() + `))`
}

// unkeptWith is a WITH clause whose last table, unkept(cve), is the CVEs of asked (a query of one column, cve, that may name a CVE
// twice) that keptSQL does not hold, read per CVE through the primary keys of feeds_kev and feeds_signal instead of building the whole
// kept set: a reader asks for a device's CVEs at every match. First the CVEs no exploited-list entry and no signal keeps by itself (an
// exploited signal, an alert here inside the window, a dated public exploit inside it): bare. Their public exploits of another source
// that the box first stored inside the window (renewed) keep them only while the box has held that source's entries since before the
// window (watched): one probe per source those rows name, never a group over every signal. While every age is reported, any qualifying
// signal keeps. The caller adds the SELECT that reads asked and unkept.
func (w Window) unkeptWith(asked string) string {
	if w.EveryAge {
		return `WITH asked(cve) AS MATERIALIZED (` + asked + `),
unkept(cve) AS (SELECT a.cve FROM asked a WHERE NOT EXISTS (SELECT 1 FROM feeds_kev k WHERE k.cve = a.cve) AND ` + notListedFactSQL("a.cve") + `
 AND NOT EXISTS (SELECT 1 FROM feeds_signal s WHERE s.cve = a.cve AND s.qualifies = 1))
`
	}
	c, dated := w.since(), `('`+strings.Join(datedSignalSources, `', '`)+`')`
	return `WITH asked(cve) AS MATERIALIZED (` + asked + `),
bare(cve) AS MATERIALIZED (SELECT a.cve FROM asked a WHERE NOT EXISTS (SELECT 1 FROM feeds_kev k WHERE k.cve = a.cve) AND ` + notListedFactSQL("a.cve") + `
 AND NOT EXISTS (SELECT 1 FROM feeds_signal s WHERE s.cve = a.cve AND s.qualifies = 1 AND (s.kind = '` + SignalExploited + `'
 OR s.kind = '` + SignalAttackedHere + `' AND s.last_seen >= ` + c + `
 OR s.kind = '` + SignalPublicExploit + `' AND s.source IN ` + dated + ` AND s.first_seen >= ` + c + `))),
renewed(cve, source) AS MATERIALIZED (SELECT s.cve, s.source FROM bare b CROSS JOIN feeds_signal s ON s.cve = b.cve
 WHERE s.qualifies = 1 AND s.kind = '` + SignalPublicExploit + `' AND s.source NOT IN ` + dated + ` AND s.stored_at >= ` + c + `),
watched(source) AS MATERIALIZED (SELECT d.source FROM (SELECT DISTINCT source FROM renewed) d
 WHERE EXISTS (SELECT 1 FROM feeds_signal o WHERE o.source = d.source AND o.stored_at < ` + c + `)),
unkept(cve) AS (SELECT cve FROM bare WHERE cve NOT IN (SELECT r.cve FROM renewed r JOIN watched ws ON ws.source = r.source))
`
}

// publicListedSQL is the kept CVEs a public source names: the CISA list, VulnCheck KEV, the CVEs of the project's signed advisory facts
// (listedFactsSQL: one file for every box, whatever its devices) and the kept signals of publicSignalSources (the sources are
// constants of this package). They are the only CVEs Vedette ever asks a source for by ID (an NVD record, a CVE record):
// the same request goes from every box that loads the same public list, so it says nothing about the customer. A custom list's CVE, a
// signal a box builds from what it sees, or a finding's CVE is never asked for by ID. A CVE the window does not keep is not asked for:
// it would be dropped again at once.
func (w Window) publicListedSQL() string {
	return missingKEVSQL + ` UNION ` + listedFactsSQL() + ` UNION ` + w.keptSignalsSQL(publicSignalSources)
}

// Window is the reporting window now.
func (s *Store) Window(ctx context.Context, now time.Time) (Window, error) {
	return windowOf(ctx, s.db.Reader(), now)
}

// outsideSQL is OutsideWindow's query; its one parameter is the asked CVEs as a JSON array. The older CVEs are read from two indexes
// only, the catalogue's key for the asked CVEs and its publication day for the older ones (a NULL day is never older), never a
// catalogue row; then each of them through unkeptWith. CROSS JOIN and the unary + keep the asked list driving the read whatever
// statistics the planner has.
func (w Window) outsideSQL() string {
	if w.EveryAge { // no CVE is outside while every age is reported
		return `SELECT NULL WHERE 0 AND ? IS NULL`
	}
	return w.unkeptWith(`SELECT c.cve FROM json_each(?) j CROSS JOIN feeds_cve c ON c.cve = j.value
WHERE +c.rowid IN (SELECT rowid FROM feeds_cve WHERE published < `+w.since()+`)`) + `SELECT cve FROM unkept`
}

// OutsideWindow says which of cves are outside the reporting window at now: published before the window (NVD's date; a CVE the
// catalogue has no date of counts as recent) and kept by no exploited-list entry, exploited signal or public exploit dated inside it.
// An open finding's pin keeps a CVE's data in the catalogue, never inside the window. None while every age is reported. Read per CVE
// (outsideSQL): a large device asks for thousands at every match.
func (s *Store) OutsideWindow(ctx context.Context, cves []string, now time.Time) (map[string]bool, error) {
	out := map[string]bool{}
	if len(cves) == 0 {
		return out, nil
	}
	w, err := s.Window(ctx, now)
	if err != nil || w.EveryAge {
		return out, err
	}
	ids, err := json.Marshal(cves)
	if err != nil {
		return nil, fmt.Errorf("feeds: the reporting window: %w", err)
	}
	got, err := stringSet(ctx, s.db.Reader(), w.outsideSQL(), string(ids))
	if err != nil {
		return nil, fmt.Errorf("feeds: the reporting window: %w", err)
	}
	return got, nil
}

// keptAmongSQL is Kept's query; its one parameter is the asked CVEs as a JSON array: those unkeptWith does not set aside, each as the
// array names it.
func (w Window) keptAmongSQL() string {
	return w.unkeptWith(`SELECT value FROM json_each(?)`) + `SELECT cve FROM asked WHERE cve NOT IN (SELECT cve FROM unkept)`
}

// Kept says which of cves the reporting window keeps whatever their publication day (keptSQL): an exploited-list entry, a qualifying
// exploited signal, an intrusion alert of this network inside the window, a public exploit dated inside it; while every age is reported,
// any qualifying signal. The one reading of "an exploitation signal keeps it" for a reader outside feeds (findings' older-build group).
// Read per CVE (keptAmongSQL).
func (s *Store) Kept(ctx context.Context, cves []string, now time.Time) (map[string]bool, error) {
	out := map[string]bool{}
	if len(cves) == 0 {
		return out, nil
	}
	w, err := s.Window(ctx, now)
	if err != nil {
		return nil, err
	}
	ids, err := json.Marshal(cves)
	if err != nil {
		return nil, fmt.Errorf("feeds: the reporting window: %w", err)
	}
	got, err := stringSet(ctx, s.db.Reader(), w.keptAmongSQL(), string(ids))
	if err != nil {
		return nil, fmt.Errorf("feeds: the reporting window: %w", err)
	}
	return got, nil
}

// EvidenceAt is, of each of cves that has one, the latest date of its evidence of exploitation that the evidence itself states: the
// day an exploited list added it (date_added, any list), the first_seen of a qualifying exploited signal (the day the vendor or
// research team said so) or of a qualifying public exploit of a dated source (datedSignalSources: the day the exploit appeared), and the
// latest intrusion alert of this network that named it (SignalAttackedHere, last_seen: the alert's own time). Never another signal's
// last_seen (the day this box last read its feed) nor an undated source's dates. A CVE with no such date has no entry. findings stops
// comparing an exploited CVE whose latest evidence is older than ten years (findings INV-14z); the 12-month window for every other CVE
// is the window above (INV-34). Three primary-key reads per CVE.
func (s *Store) EvidenceAt(ctx context.Context, cves []string) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	if len(cves) == 0 {
		return out, nil
	}
	ids, err := json.Marshal(cves)
	if err != nil {
		return nil, fmt.Errorf("feeds: evidence dates: %w", err)
	}
	dated := `('` + strings.Join(datedSignalSources, `', '`) + `')`
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT j.value,
 (SELECT max(k.date_added) FROM feeds_kev k WHERE k.cve = j.value),
 (SELECT max(g.first_seen) FROM feeds_signal g WHERE g.cve = j.value AND g.qualifies = 1 AND (g.kind = '`+SignalExploited+`'
   OR g.kind = '`+SignalPublicExploit+`' AND g.source IN `+dated+`)),
 (SELECT max(g.last_seen) FROM feeds_signal g WHERE g.cve = j.value AND g.qualifies = 1 AND g.kind = '`+SignalAttackedHere+`')
FROM json_each(?) j`, string(ids))
	if err != nil {
		return nil, fmt.Errorf("feeds: evidence dates: %w", err)
	}
	for rows.Next() {
		var cve string
		var added, first, alert sql.NullString
		if err := rows.Scan(&cve, &added, &first, &alert); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("feeds: evidence dates: %w", err)
		}
		var latest time.Time
		if added.Valid {
			if t, err := time.Parse(time.DateOnly, added.String); err == nil && t.After(latest) {
				latest = t
			}
		}
		for _, x := range []sql.NullString{first, alert} {
			if !x.Valid {
				continue
			}
			if t, err := parseTS(x.String); err == nil && t.After(latest) {
				latest = t
			}
		}
		if !latest.IsZero() {
			out[cve] = latest
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("feeds: evidence dates: %w", err)
	}
	return out, nil
}

// fixRefTags are the reference tags, in the CVE record's words (nvdTag), that point at a fix the vendor shipped: its patch, its own
// advisory, its release notes.
var fixRefTags = []string{"patch", "vendor-advisory", "release-notes"}

// FixRef is how strongly a CVE record's own CNA states that a fix was shipped through the tags of its references (FixReferenced).
type FixRef uint8

const (
	// FixRefAdvisory means a reference is tagged vendor advisory, none patch or release notes. An advisory may give a workaround only, so
	// alone it does not say a fix exists (findings reads it only beside a release of the version's own line the version is past).
	FixRefAdvisory FixRef = 1
	// FixRefShipped means a reference is tagged patch or release notes, the fix itself or the release that carries it.
	FixRefShipped FixRef = 2
)

// cnaFixLevel is what the published record r's own CNA states with the tags of its references (fixRefTags, read as FixReferenced reads
// a stored tag: "Vendor Advisory" is vendor-advisory): FixRefShipped, FixRefAdvisory, or 0. An ADP's references are not the vendor's
// word. The record reader stores it (feeds_cve.cna_fix_ref) whatever NVD has: NVD's copies of the references carry its analysts' tags.
func cnaFixLevel(r CVERecord) FixRef {
	if r.State != RecordPublished {
		return 0
	}
	var level FixRef
	for _, ref := range r.Refs {
		if ref.Source != OriginCNA {
			continue
		}
		for _, t := range ref.Tags {
			switch strings.ToLower(strings.ReplaceAll(strings.TrimSpace(t), " ", "-")) {
			case "patch", "release-notes":
				return FixRefShipped
			case "vendor-advisory":
				level = FixRefAdvisory
			}
		}
	}
	return level
}

// FixReferenced says, for each of cves whose CVE record's own CNA tagged a reference with one of fixRefTags, how strongly (FixRef): the
// record reader's mark (feeds_cve.cna_fix_ref, cnaFixLevel, kept whatever NVD has), or FixRefShipped for a stored reference of source
// OriginCNA with any of those tags (kept while NVD lists none for the CVE; a box whose records the current reader has not read yet reads
// so too). NVD's tags are its analysts' reading of any reference, a third party's fork's commit included, so they are not read.
// findings reads it beside the rows of the product's own vendor's record: that vendor states a fix exists (findings fixKnown). One
// primary-key read and one range read per CVE.
func (s *Store) FixReferenced(ctx context.Context, cves []string) (map[string]FixRef, error) {
	out := map[string]FixRef{}
	if len(cves) == 0 {
		return out, nil
	}
	ids, err := json.Marshal(cves)
	if err != nil {
		return nil, fmt.Errorf("feeds: fix references: %w", err)
	}
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT j.value, max(ifnull((SELECT c.cna_fix_ref FROM feeds_cve c WHERE c.cve = j.value), 0),
CASE WHEN EXISTS (SELECT 1 FROM feeds_cve_ref r, json_each(r.tags) t WHERE r.cve = j.value AND r.source = '`+OriginCNA+`'
AND lower(replace(trim(t.value), ' ', '-')) IN ('`+strings.Join(fixRefTags, `', '`)+`')) THEN `+strconv.Itoa(int(FixRefShipped))+` ELSE 0 END)
FROM json_each(?) j`, string(ids))
	if err != nil {
		return nil, fmt.Errorf("feeds: fix references: %w", err)
	}
	for rows.Next() {
		var cve string
		var level int
		if err := rows.Scan(&cve, &level); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("feeds: fix references: %w", err)
		}
		if level >= int(FixRefShipped) {
			out[cve] = FixRefShipped
		} else if level == int(FixRefAdvisory) {
			out[cve] = FixRefAdvisory
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("feeds: fix references: %w", err)
	}
	return out, nil
}

// unsupportedMark is how a CVE record's description carries the CVE Program's unsupported-when-assigned tag: the program has the
// description of a tagged record begin with it.
const unsupportedMark = "** UNSUPPORTED WHEN ASSIGNED **"

// UnsupportedWhenAssigned says which of cves have a record that states the product unsupported by its vendor when the CVE was assigned
// (unsupportedMark in its description, any case). findings groups the other undecided CVEs of a line such a record covers under the
// move to a supported release (findings P-13).
func (s *Store) UnsupportedWhenAssigned(ctx context.Context, cves []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(cves) == 0 {
		return out, nil
	}
	ids, err := json.Marshal(cves)
	if err != nil {
		return nil, fmt.Errorf("feeds: records tagged unsupported: %w", err)
	}
	got, err := stringSet(ctx, s.db.Reader(), `SELECT cve FROM feeds_cve WHERE cve IN (SELECT value FROM json_each(?))
AND instr(upper(description), ?) > 0`, string(ids), unsupportedMark)
	if err != nil {
		return nil, fmt.Errorf("feeds: records tagged unsupported: %w", err)
	}
	return got, nil
}

// ExploitationSignalled says which of cves any exploitation signal names, whatever its age or the reporting window: an exploited-list
// entry, or a signal row that passes its source's quality rule (exploited, a public exploit or scan template, an intrusion alert here).
// findings never groups such a CVE under an update its line needs (findings P-13). Each CVE is one lookup of the two primary keys.
func (s *Store) ExploitationSignalled(ctx context.Context, cves []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(cves) == 0 {
		return out, nil
	}
	ids, err := json.Marshal(cves)
	if err != nil {
		return nil, fmt.Errorf("feeds: exploitation signals: %w", err)
	}
	got, err := stringSet(ctx, s.db.Reader(), `SELECT j.value FROM json_each(?) j
WHERE EXISTS (SELECT 1 FROM feeds_kev k WHERE k.cve = j.value) OR EXISTS (SELECT 1 FROM feeds_signal g WHERE g.cve = j.value AND g.qualifies = 1)`, string(ids))
	if err != nil {
		return nil, fmt.Errorf("feeds: exploitation signals: %w", err)
	}
	return got, nil
}

// SignalAttackedHere is the kind of the signal this box builds from its own intrusion alerts: an alert named the CVE (source
// attackedHereSource). first_seen and last_seen are the first and the latest alert that named it, kept here so the reporting window
// never depends on how long the alerts themselves are kept. It keeps the CVE inside the window until 12 months after last_seen.
const SignalAttackedHere = "attacked_here"

// attackedHereSource is the source of SignalAttackedHere: this box's intrusion alerts. Never a public list: never asked for by ID.
const attackedHereSource = "intrusion-alerts"

// attackedHereName is the name the CVE page gives the source.
const attackedHereName = "This network's intrusion alerts"

// attackNoteSpan is how far back the pull job's maintenance reads the alerts at each check (Deps.Attacked): a box off for a few days
// still notes what came in meanwhile, and a note never moves a date back.
const attackNoteSpan = 30 * 24 * time.Hour

// AttackSeen is a CVE the box's intrusion alerts named, and when the first and the latest of them fired.
type AttackSeen struct {
	CVE         string
	First, Last time.Time
}

// noteAttacks keeps the alerts' CVEs as SignalAttackedHere signals: a new CVE gets its first and latest alert, a known one the earlier
// first and the later latest. A name that is not a CVE ID is skipped.
func noteAttacks(ctx context.Context, tx *sql.Tx, seen []AttackSeen, now time.Time) error {
	stamp := store.FormatTS(now)
	for _, a := range seen {
		if !cveRE.MatchString(a.CVE) || a.First.IsZero() || a.Last.IsZero() {
			continue
		}
		f, l := a.First, a.Last
		if l.After(now) {
			l = now // an alert dated in the future
		}
		if f.After(l) {
			f = l
		}
		first, last := store.FormatTS(f), store.FormatTS(l)
		if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_signal (cve, kind, source, first_seen, stored_at, last_seen, qualifies, url)
VALUES (?, ?, ?, ?, ?, ?, 1, '')
ON CONFLICT(cve, kind, source) DO UPDATE SET first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen)
WHERE excluded.first_seen < first_seen OR excluded.last_seen > last_seen`,
			a.CVE, SignalAttackedHere, attackedHereSource, first, stamp, last); err != nil {
			return fmt.Errorf("feeds: note an attacked CVE: %w", err)
		}
	}
	return nil
}

// noteAlerts reads the CVEs the intrusion alerts named in the last attackNoteSpan (Deps.Attacked) and keeps them (noteAttacks).
func (s *Service) noteAlerts(ctx context.Context, now time.Time) error {
	if s.Attacked == nil {
		return nil
	}
	seen, err := s.Attacked(ctx, now.Add(-attackNoteSpan))
	if err != nil || len(seen) == 0 {
		return err
	}
	return writeDB(ctx, s.DB, func(tx *sql.Tx) error { return noteAttacks(ctx, tx, seen, now) })
}
