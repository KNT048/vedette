package logs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// What a person said is theirs (logs_known, main database): it is not asked about again until it runs out (KnownKeep).

// Kinds of logs_known.
const (
	knownSignin = "signin" // an account signs in from an address ("" = from anywhere)
	knownScan   = "scan"   // a computer is meant to look at the others
	// knownNoticed + what the AI noticed: it is expected of this account, else of this address, else of this source.
	knownNoticed = "ai_"
)

// KnownItem is one thing that is not asked about (KnownItem of contract.ts).
type KnownItem struct {
	ID         string        `json:"id"`
	Kind       string        `json:"kind"`
	SourceID   string        `json:"source_id"`
	SourceName string        `json:"source_name"`
	Account    *string       `json:"account"`
	Address    *string       `json:"address"`
	Device     *ActivityHost `json:"device"`
	Until      time.Time     `json:"until"`
	CreatedAt  time.Time     `json:"created_at"`
	CreatedBy  string        `json:"created_by"`
}

// knownAddr is an address as logs_known holds it: an IPv6 address by its /64, "" for any.
func knownAddr(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return signature.ActorAddr(a).String()
}

// remember notes that by said this is theirs: the account at the source from the address (none: from anywhere), or for a scan the
// computer at the address. Said again, it runs for KnownKeep from now.
func (s *Service) remember(ctx context.Context, by, kind, source, account string, address netip.Addr, level story.Level) error {
	account = clip(account, 64)
	who := clip(signature.NormAccount(account), 64)
	if kind == knownScan {
		source, account, who = "", "", ""
	}
	now := s.ts()
	return s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO logs_known (id, kind, source_id, who, account, address, level, until_at, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (kind, source_id, who, address) DO UPDATE SET account = excluded.account, until_at = excluded.until_at, created_at = excluded.created_at, created_by = excluded.created_by,
				level = CASE WHEN until_at > excluded.created_at THEN max(level, excluded.level) ELSE excluded.level END`,
			store.NewID("lk"), kind, source, who, account, knownAddr(address), int(level), store.FormatTS(now.Add(KnownKeep)), store.FormatTS(now), by); err != nil {
			return fmt.Errorf("logs: remembering: %w", err)
		}
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: by, Action: "logs.known_add", Target: kind, Detail: fmt.Sprintf("account %q, address %s", account, knownAddr(address))})
	})
}

// rememberNoticed notes that by expects what the AI noticed of whom the question of a story is about: the account, else the address, else
// the source. Of several people on a source or at an address nothing is remembered: it would cover whoever comes next.
func (s *Service) rememberNoticed(ctx context.Context, by, storyID string, q StoryQuestion, address netip.Addr) error {
	if story.NoticedPhrase(q.What) == "" {
		return nil
	}
	source, account := "", q.Account
	if account == "" {
		if !address.IsValid() {
			source = q.SourceID
		}
		var people bool
		if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_sec_events WHERE story = ? AND type = 'noticed' AND
			json_extract(detail, '$.noticed.what') = ? AND json_array_length(detail, '$.noticed.shows') > 0)`, storyID, q.What).Scan(&people); err != nil {
			return fmt.Errorf("logs: reading events: %w", err)
		}
		if people {
			return nil
		}
	}
	level := story.LevelMedium
	if q.Level == story.LevelHigh.String() || q.Level == story.LevelCritical.String() {
		level = story.LevelHigh
	}
	return s.remember(ctx, by, knownNoticed+q.What, source, account, address, level)
}

// isExpected says whether a person said that what is expected, at this level or a higher one, of the account, else the address, else the
// source; of an account, from this address when both the yes and the finding have one.
func (s *Service) isExpected(ctx context.Context, what string, level story.Level, account string, address netip.Addr, source string) (bool, error) {
	var yes bool
	if err := s.cfg.Config.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_known WHERE until_at > ?1 AND kind = ?2 AND level >= ?6 AND (
		who <> '' AND who = ?3 AND (address = '' OR ?4 = '' OR address = ?4)
		OR who = '' AND ?3 = '' AND address <> '' AND address = ?4
		OR who = '' AND ?3 = '' AND ?4 = '' AND address = '' AND source_id = ?5))`,
		store.FormatTS(s.now()), knownNoticed+what, clip(signature.NormAccount(account), 64), knownAddr(address), source, int(level)).Scan(&yes); err != nil {
		return false, fmt.Errorf("logs: reading what is expected: %w", err)
	}
	return yes, nil
}

// isKnown says whether a person said that this is theirs: a sign-in of who at the source from exactly this address (none: from
// anywhere), or a scan by the address.
func (s *Service) isKnown(ctx context.Context, kind, source, who string, address netip.Addr) (bool, error) {
	q := `SELECT EXISTS (SELECT 1 FROM logs_known WHERE until_at > ? AND kind = 'signin' AND source_id = ? AND who = ? AND address = ?)`
	args := []any{store.FormatTS(s.now()), source, who, knownAddr(address)}
	if kind == knownScan {
		q = `SELECT EXISTS (SELECT 1 FROM logs_known WHERE until_at > ? AND kind = 'scan' AND address = ?)`
		args = []any{store.FormatTS(s.now()), knownAddr(address)}
	}
	var yes bool
	if err := s.cfg.Config.Reader().QueryRowContext(ctx, q, args...).Scan(&yes); err != nil {
		return false, fmt.Errorf("logs: reading what is known: %w", err)
	}
	return yes, nil
}

// Known lists what people said is theirs and still holds, the latest first (GET /logs/known).
func (s *Service) Known(ctx context.Context) ([]KnownItem, error) {
	rows, err := s.cfg.Config.Reader().QueryContext(ctx, `SELECT id, kind, source_id, account, address, until_at, created_at, created_by FROM logs_known WHERE until_at > ? ORDER BY created_at DESC, id`, store.FormatTS(s.now()))
	if err != nil {
		return nil, fmt.Errorf("logs: reading what is known: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []KnownItem{}
	var addrs []netip.Addr
	for rows.Next() {
		var k KnownItem
		var account, address, until, created string
		if err := rows.Scan(&k.ID, &k.Kind, &k.SourceID, &account, &address, &until, &created, &k.CreatedBy); err != nil {
			return nil, fmt.Errorf("logs: reading what is known: %w", err)
		}
		var err1, err2 error
		k.Until, err1 = time.Parse(time.RFC3339Nano, until)
		k.CreatedAt, err2 = time.Parse(time.RFC3339Nano, created)
		if err := errors.Join(err1, err2); err != nil {
			return nil, fmt.Errorf("logs: reading what is known: %w", err)
		}
		if account != "" {
			k.Account = &account
		}
		if address != "" {
			k.Address = &address
			if a, err := netip.ParseAddr(address); err == nil {
				addrs = append(addrs, a)
			}
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("logs: reading what is known: %w", err)
	}
	devices, err := s.namedDevices(ctx, addrs)
	if err != nil {
		return nil, err
	}
	names, _, err := s.sourceNames(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].SourceID != "" {
			out[i].SourceName = orID(names[out[i].SourceID], out[i].SourceID)
		}
		if out[i].Address == nil {
			continue
		}
		if a, err := netip.ParseAddr(*out[i].Address); err == nil {
			if d, ok := devices[a]; ok {
				out[i].Device = &d
			}
		}
	}
	return out, nil
}

// ForgetKnown removes one of them (DELETE /logs/known/{id}): the next time it is asked about again. What was remembered may have become
// usual to the rules meanwhile, so the loop is told that it is not: first, so that a failure between the two databases can be repeated.
func (s *Service) ForgetKnown(ctx context.Context, user, id string) error {
	var kind, source, who, account, address string
	err := s.cfg.Config.Reader().QueryRowContext(ctx, `SELECT kind, source_id, who, account, address FROM logs_known WHERE id = ?`, id).Scan(&kind, &source, &who, &account, &address)
	if errors.Is(err, sql.ErrNoRows) {
		return apierr.New(404, "not_found", "No such entry.")
	}
	if err != nil {
		return fmt.Errorf("logs: forgetting: %w", err)
	}
	// What was said about a finding of the AI taught the rules nothing, so there is nothing to take back from them.
	if !strings.HasPrefix(kind, knownNoticed) {
		if err := s.takeBack(ctx, source, who, account, address); err != nil {
			return err
		}
	}
	return s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM logs_known WHERE id = ?`, id)
		if err != nil {
			return fmt.Errorf("logs: forgetting: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return errors.Join(err, apierr.New(404, "not_found", "No such entry."))
		}
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: "logs.known_delete", Target: kind, Detail: fmt.Sprintf("account %q, address %s", account, address)})
	})
}

// takeBack puts among the events that a "yes" no longer holds: for the address, or without one for all the account signed in from.
func (s *Service) takeBack(ctx context.Context, source, who, account, address string) (err error) {
	var addr netip.Addr
	if address != "" {
		if addr, err = netip.ParseAddr(address); err != nil {
			return fmt.Errorf("logs: forgetting: %w", err)
		}
	}
	now := s.ts()
	r := story.Row{Event: signature.Event{Type: story.RowAnswer, Account: account, From: addr}, SourceID: source, FirstAt: now, At: now, Count: 1, Who: who,
		Answer: &story.Answer{Value: story.AnswerForget}}
	err = s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		_, _, err := insertSecRow(ctx, tx, r)
		return err
	})
	if err == nil {
		s.wakeStories()
	}
	return err
}
