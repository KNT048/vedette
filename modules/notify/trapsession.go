package notify

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/textfmt"
)

// A trap session is every hit of one source address, on any trap service or honey token of the box, with no quiet longer than
// trapSession between two hits, for at most trapSessionLife. It is one incident: a person or malware that reaches the decoy scans
// it, tries a login and opens the files, often coming back within the hour, and the owner needs one alert for that, not one per
// touch. An hour of quiet ends it, and so does a day of age (a later visit is told again); a resolved incident ends it too (INV-10:
// a hit after it opens a new incident).
const (
	trapSession       = time.Hour
	trapSessionLife   = 24 * time.Hour
	trapSessionTarget = "session"
	// trapPause is the quiet after which a visit of an acknowledged session is told again: two hit windows of the honeypot (its
	// INV-17), since only then was a whole window empty.
	trapPause = 20 * time.Minute
)

// sessionWordsOf reads, before the write that counts the hit, what the trap session of the hit's source did so far: the hits since
// the open incident of the session began (none open: the hit opens one, and there is nothing to tell). Without the honeypot's hits (no
// port, an error, an empty answer) the words are empty and the incident keeps its own.
func (s *Service) sessionWordsOf(ctx context.Context, in IncidentInput) (title, what string) {
	if s.cfg.Sessions == nil {
		return "", ""
	}
	first, key := mergeKeys(in)
	var firstSeen string
	if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT first_seen FROM notify_incident WHERE dedupe_key IN (?, ?) AND status <> 'resolved' ORDER BY dedupe_key = ? DESC LIMIT 1`,
		first, key, first).Scan(&firstSeen); err != nil {
		return "", ""
	}
	from, _ := time.Parse(time.RFC3339Nano, firstSeen)
	to := s.now()
	if in.At.After(to) { // a hit stamped by a clock ahead of the box's
		to = in.At
	}
	hits, err := s.cfg.Sessions.SourceHits(ctx, in.Source, from, to)
	switch {
	case err != nil:
		s.cfg.Log.WarnContext(ctx, "notify: the hits of a trap session are not available, the incident keeps its words", "error", err)
	case len(hits.Hits) > 1:
		return sessionWords(in.Source, hits, s.loc(ctx))
	}
	return "", ""
}

// tellSession makes the incident a hit joined say what the whole session did, in tx, the write that counted the hit (so a hit handed
// again finds it told): the title sums it up ("192.0.2.7 touched the decoy: opened 3 decoy files, tried the bait account Old admin,
// touched SSH and SMB") and `what` lists the hits in time order (title and what: sessionWordsOf). The hit's device joins the incident.
// Without words the incident keeps its own, or takes the raising hit's. One more alert goes out when the hit raised the incident (a
// touch after a scan), or when a person had acknowledged it and the hit came after a pause of trapPause: the incident is new again.
func (s *Service) tellSession(ctx context.Context, tx *sql.Tx, r opened, in IncidentInput, title, what string) error {
	if title == "" && r.raisedFrom != "" {
		title, what = strings.TrimSpace(in.Title), in.What
	}
	at := in.At
	if at.IsZero() {
		at = s.now()
	}
	last, err := time.Parse(time.RFC3339Nano, r.lastSeen)
	pause := err == nil && at.Sub(last) >= trapPause
	if title == "" && len(in.Devices) == 0 && !pause {
		return nil
	}
	var status, severity, storedTitle, storedWhat string
	switch err := tx.QueryRowContext(ctx, `SELECT status, severity, title, what FROM notify_incident WHERE id = ?`, r.id).Scan(&status, &severity, &storedTitle, &storedWhat); {
	case errors.Is(err, sql.ErrNoRows):
		return nil // removed since (retention)
	case err != nil:
		return fmt.Errorf("notify: read a trap session: %w", err)
	}
	if status == string(StatusResolved) {
		return nil // closed in the meantime: it keeps the words it was closed with
	}
	if title != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET title = ?, what = ? WHERE id = ?`, title, what, r.id); err != nil {
			return fmt.Errorf("notify: tell a trap session: %w", err)
		}
		storedTitle, storedWhat = title, what
	}
	if _, err := addDevices(ctx, tx, r.id, in.Devices); err != nil {
		return err
	}
	n := Notice{Kind: KindIncident, Action: in.Action, IncidentKind: string(IncidentTrap), Link: s.link("/incidents/" + r.id), At: at,
		Title: storedTitle, What: storedWhat}
	var why string
	switch {
	case r.raisedFrom != "":
		n.ID, n.Severity, why = raisedNoticeID(r.id, in.Severity), in.Severity, "raised to "+string(in.Severity)
	case pause && status == string(StatusAcknowledged):
		n.ID, n.Severity, why = moreNoticeID(r.id, s.now(), ""), Severity(severity), "another visit of the decoy"
		n.What = s.hitLine(ctx, at, r.firstSeen, in.Title) + "\n\n" + storedWhat
	default:
		return nil
	}
	if err := s.backToNew(ctx, tx, r.id, storedTitle, why); err != nil {
		return err
	}
	devs, err := incidentDevices(ctx, tx, r.id, false)
	if err != nil {
		return err
	}
	n.Devices, n.DeviceIDs = splitDevices(devs)
	return s.queueIncident(ctx, tx, r.id, n)
}

// hitLine is one hit with its box time, with the date when the session began on another day.
func (s *Service) hitLine(ctx context.Context, at time.Time, firstSeen, words string) string {
	loc := s.loc(ctx)
	clock := orgtime.Clock
	if first, err := time.Parse(time.RFC3339Nano, firstSeen); err == nil && orgtime.ISODay(first, loc) != orgtime.ISODay(at, loc) {
		clock = orgtime.Stamp
	}
	return clock(at, loc) + " " + strings.TrimSpace(words)
}

// sessionWords is the title and the description of a trap session of src: what it did, grouped (files, links, bait accounts, other
// tokens, trap services, a scan), then the hits with their box time: the first ones, and the latest when they do not all fit. Labels
// are the honeypot's ("File token Payroll", "SSH").
func sessionWords(src string, session SessionHits, loc *time.Location) (title, what string) {
	hits := session.Hits
	total, began := max(session.Total, len(hits)), session.First
	if began.IsZero() {
		began = hits[0].At
	}
	ended := hits[len(hits)-1].At
	clock := orgtime.Clock
	if orgtime.ISODay(began, loc) != orgtime.ISODay(ended, loc) {
		clock = orgtime.Stamp
	}
	var files, links, accounts, tokens, services []string
	scanned := false
	add := func(list *[]string, name string) {
		for _, x := range *list {
			if x == name {
				return
			}
		}
		*list = append(*list, name)
	}
	lines := make([]string, 0, len(hits))
	for _, h := range hits {
		label := strings.TrimSpace(h.Label)
		switch {
		case h.Kind == "scan":
			scanned = true
		case h.Kind == "token" && strings.HasPrefix(label, "File token "):
			add(&files, strings.TrimPrefix(label, "File token "))
		case h.Kind == "token" && strings.HasPrefix(label, "URL token "):
			add(&links, strings.TrimPrefix(label, "URL token "))
		case h.Kind == "token" && strings.HasPrefix(label, "Credential token "):
			add(&accounts, strings.TrimPrefix(label, "Credential token "))
		case h.Kind == "token":
			add(&tokens, label)
		default:
			add(&services, label)
		}
		lines = append(lines, clock(h.At, loc)+" "+hitWords(h.Kind, label))
	}
	var parts []string
	some := func(list []string, one, many string) {
		switch len(list) {
		case 0:
		case 1:
			parts = append(parts, one+" "+list[0])
		default:
			parts = append(parts, fmt.Sprintf(many, textfmt.GroupDigits(len(list))))
		}
	}
	some(files, "opened the decoy file", "opened %s decoy files")
	some(links, "opened the decoy link", "opened %s decoy links")
	some(accounts, "tried the bait account", "tried %s bait accounts")
	some(tokens, "used the", "used %s honey tokens")
	if len(services) > 0 {
		parts = append(parts, "touched "+andList(services))
	}
	if scanned {
		parts = append(parts, "scanned the Trap IPs")
	}
	title = clip(src+" touched the decoy: "+strings.Join(parts, ", "), 200)
	head := fmt.Sprintf("%s touched the decoy %s between %s and %s (box time). Nobody has a reason to touch it, so a machine there is infected or someone is exploring the network.",
		src, plural(total, "time", "times"), clock(began, loc), clock(ended, loc))
	if what = head + "\n\n" + strings.Join(lines, "\n"); total == len(lines) && utf8.RuneCountInString(what) <= maxIncidentText {
		return title, what
	}
	latest := lines[len(lines)-1]
	budget := maxIncidentText - utf8.RuneCountInString(fmt.Sprintf("\n… and %s more, the latest:\n%s", textfmt.GroupDigits(total), latest))
	what = head + "\n"
	shown := 0
	for _, l := range lines[:len(lines)-1] {
		if utf8.RuneCountInString(what)+1+utf8.RuneCountInString(l) > budget {
			break
		}
		what, shown = what+"\n"+l, shown+1
	}
	return title, what + fmt.Sprintf("\n… and %s more, the latest:\n%s", textfmt.GroupDigits(total-shown), latest)
}

// hitWords is one hit of a session timeline: "opened the File token Payroll", "touched the SSH trap", "scanned the Trap IPs".
func hitWords(kind, label string) string {
	switch {
	case kind == "scan":
		return "scanned the Trap IPs"
	case kind == "token" && (strings.HasPrefix(label, "URL token ") || strings.HasPrefix(label, "File token ")):
		return "opened the " + label
	case kind == "token":
		return "used the " + label
	}
	return "touched the " + label + " trap"
}

// andList is "a", "a and b", "a, b and c".
func andList(xs []string) string {
	if len(xs) < 2 {
		return strings.Join(xs, "")
	}
	return strings.Join(xs[:len(xs)-1], ", ") + " and " + xs[len(xs)-1]
}
