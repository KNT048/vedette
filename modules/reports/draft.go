package reports

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/store"
)

const (
	maxNote   = 1000 // characters of the note to management
	maxHidden = 50
)

// Draft is what a person changed in the next report: the note to management and the decisions left out.
func (s *Service) Draft(ctx context.Context) (Draft, error) {
	d := Draft{Hidden: []string{}}
	var hidden string
	err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT draft_note, draft_hidden, draft_at FROM rep_definition WHERE id = ?`, DefinitionID).Scan(&d.Note, &hidden, &d.at)
	if errors.Is(err, sql.ErrNoRows) {
		return d, nil
	}
	if err != nil {
		return d, fmt.Errorf("reports: reading the draft: %w", err)
	}
	if err := json.Unmarshal([]byte(hidden), &d.Hidden); err != nil {
		return d, fmt.Errorf("reports: reading the draft: %w", err)
	}
	return d, nil
}

// checkDraft validates the body of PUT /reports/draft: a note of plain lines, the keys of decisions without duplicates.
func checkDraft(in Draft) (Draft, *apierr.Error) {
	in.Note = strings.TrimSpace(strings.ReplaceAll(in.Note, "\r\n", "\n"))
	if runes(in.Note) > maxNote {
		return in, bad("invalid_note", "The note holds %d characters at most.", maxNote).With("field", "note")
	}
	if strings.ContainsFunc(in.Note, func(r rune) bool { return r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) }) {
		return in, bad("invalid_note", "The note holds a character that cannot be printed.").With("field", "note")
	}
	out := []string{}
	for _, k := range in.Hidden {
		if k == "" || len(k) > 120 || hasControl(k) || len(in.Hidden) > maxHidden {
			return in, bad("invalid_hidden", "A decision to leave out is not valid.").With("field", "hidden")
		}
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	in.Hidden = out
	return in, nil
}

// SaveDraft is PUT /reports/draft (operator: who may send the report may word it), with its core_audit row in the same write. The note
// itself stays out of the audit log: it is in the document that is sent.
func (s *Service) SaveDraft(ctx context.Context, actor string, in Draft) (Draft, error) {
	in, aerr := checkDraft(in)
	if aerr != nil {
		return Draft{}, aerr
	}
	hidden, _ := json.Marshal(in.Hidden)
	def := defaultDefinition()
	opts, _ := json.Marshal(def.Options)
	err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO rep_definition (id, name, kind, options, recipients, updated_at, updated_by, draft_note, draft_hidden, draft_at) VALUES (?, ?, 'security', ?, '[]', ?, ?, ?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET draft_note = excluded.draft_note, draft_hidden = excluded.draft_hidden,
			draft_at = CASE WHEN draft_note IS excluded.draft_note THEN draft_at ELSE excluded.draft_at END`,
			DefinitionID, def.Name, string(opts), def.UpdatedAt, def.UpdatedBy, in.Note, string(hidden), store.NewID("draft")); err != nil {
			return err
		}
		return s.auditTx(ctx, tx, actor, "report.draft", DefinitionID, fmt.Sprintf("note of %d characters, %d decisions left out", runes(in.Note), len(in.Hidden)))
	})
	if err != nil {
		return Draft{}, fmt.Errorf("reports: saving the draft: %w", err)
	}
	return in, nil
}

// asSent is the document as it goes out and is kept: without the decisions a person left out.
func asSent(d Document) Document {
	if d.Brief != nil {
		b := *d.Brief
		b.Decisions = slices.DeleteFunc(slices.Clone(b.Decisions), func(x Decision) bool { return x.Hidden })
		d.Brief = &b
	}
	return d
}
