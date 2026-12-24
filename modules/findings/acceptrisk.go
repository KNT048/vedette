package findings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
)

// ErrNothingToAccept is an accept of a device or software line that has no open question and no open finding.
var ErrNothingToAccept = &APIError{"not_found", 404, "Nothing is open on this device or software to accept the risk of."}

// ErrMitigateScope is a mitigation of a whole device: one measure blocks the attack path of one service, so a mitigation names a software
// line or a question (a measure for a whole device, such as cutting it off the network, is a mitigation of each of its lines).
var ErrMitigateScope = &APIError{"invalid", 400, "Mark one software line or one CVE mitigated: a measure blocks the way into one service, not a whole device."}

// ErrNothingToMitigate is a mitigation of a software line or question that has no open question and no open finding.
var ErrNothingToMitigate = &APIError{"not_found", 404, "Nothing is open on this device or software to mark mitigated."}

// AcceptResult is what AcceptRiskQuestions and MitigateQuestions did.
type AcceptResult struct {
	Questions int // open questions answered "affected"
	Findings  int // findings handled that way now (new ones recorded from the questions, and open ones already there)
	// Review is, for MitigateQuestions, the review day the findings were given.
	Review time.Time
}

// AcceptRiskQuestions accepts the risk of one device (software "") or of one software line of it until a day, on the person's word, in
// one transaction: every open question there is answered "affected" and the finding of each CVE it asks about is recorded and handled
// as accepted until the day, and so is every open finding of the scope, confirmed or suspected. "Vedette cannot check this device" is not a
// question about a CVE and is left. With questions set the scope is those of them that are still open (the CVE rows a person saw): only
// their CVEs are accepted, no other finding. The acceptance ends by itself after the day (the findings open again); a CVE that matches later
// is a new question. One summary audit row, next to the history row of each finding. The note says why and is required.
func (s *Service) AcceptRiskQuestions(ctx context.Context, device, software string, questions []string, note string, until time.Time, user string) (AcceptResult, error) {
	if err := validUntil(until, s.now()); err != nil {
		return AcceptResult{}, err
	}
	return s.affectedAndHandled(ctx, device, software, questions, ResolutionAccepted, note, until, user)
}

// MitigateQuestions marks one software line of a device or some of its questions (its CVE rows) mitigated (never a whole device:
// ErrMitigateScope), on
// the person's word, in one transaction, the way AcceptRiskQuestions accepts the risk: every open question of the scope is answered
// "affected", the finding of each CVE it asks about is recorded and handled as mitigated, and so is every open finding of a device or
// line scope. The note is the measure that blocks the attack and is required. review is the day to look at the measure again (zero:
// MitigationReviewDays ahead). A mitigation is not a close: the findings stay detected, a network reading that still reaches the flaw
// marks them "mitigation not seen", and the review day reminds; nothing reopens or closes them by itself (M-3). One summary audit row
// (findings.mitigated_in_bulk) next to the history row of each finding.
func (s *Service) MitigateQuestions(ctx context.Context, device, software string, questions []string, note string, review time.Time, user string) (AcceptResult, error) {
	if software == "" && len(questions) == 0 {
		return AcceptResult{}, ErrMitigateScope
	}
	if review.IsZero() {
		review = dayOf(s.now()).AddDate(0, 0, MitigationReviewDays)
	}
	if err := validReview(review, s.now()); err != nil {
		return AcceptResult{}, err
	}
	out, err := s.affectedAndHandled(ctx, device, software, questions, ResolutionMitigated, note, review, user)
	out.Review = dayOf(review)
	return out, err
}

// affectedAndHandled answers every open question of a scope "affected" on the person's word and handles the findings they ask about,
// with the open findings of a device or line scope, as res (accepted until the day, or mitigated with the day as its review day). With
// questions the scope is those of them that are still open there, and no finding beside the ones they ask about.
func (s *Service) affectedAndHandled(ctx context.Context, device, software string, questions []string, res Resolution, note string, day time.Time, user string) (AcceptResult, error) {
	var out AcceptResult
	if err := ValidUser(user); err != nil {
		return out, err
	}
	note, err := personNote(note, true)
	if errors.Is(err, ErrNoteRequired) && res == ResolutionMitigated {
		err = ErrMeasureRequired
	}
	if err != nil {
		return out, err
	}
	var dev Asset // a mitigation's device, for the ports its lines answer on
	devRead := false
	if res == ResolutionMitigated {
		dev, devRead = s.deviceForMark(ctx, device)
	}
	err = s.write(ctx, func(tx *sql.Tx, now time.Time, emit func(string, any)) error {
		out = AcceptResult{}
		if res == ResolutionAccepted {
			if err := validUntil(day, now); err != nil {
				return err
			}
		} else if err := validReview(day, now); err != nil {
			return err
		}
		//nolint:gosec // G202: eqOrAll adds a fixed condition; the values stay bound parameters
		rows, err := tx.QueryContext(ctx, `SELECT `+questionColumns+` FROM fnd_question
			WHERE answer IS NULL AND kind <> ?1 AND asset_id = ?2 AND `+eqOrAll("software_id", "?3", software)+` AND `+oneOfOrAll("id", "?4", questions)+` ORDER BY asked_at, id`,
			string(QuestionNothingToCheck), device, software, idList(questions))
		if err != nil {
			return fmt.Errorf("findings: reading the questions to accept: %w", err)
		}
		var qs []Question
		for rows.Next() {
			q, err := scanQuestion(rows)
			if err != nil {
				_ = rows.Close()
				return fmt.Errorf("findings: reading a question: %w", err)
			}
			qs = append(qs, q)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("findings: reading the questions to accept: %w", err)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("findings: reading the questions to accept: %w", err)
		}
		ids := map[string]bool{}
		for _, x := range qs {
			cves := []string{x.CVE}
			if x.CVE == "" {
				cves = slices.Clone(x.Detail.CVEList)
			}
			for _, c := range cves {
				if c == "" {
					continue
				}
				y := x
				y.CVE = c
				id, err := s.affectedByPerson(ctx, tx, y, note, user, now, emit)
				if err != nil {
					return err
				}
				ids[id] = true
			}
			if _, err := tx.ExecContext(ctx, `UPDATE fnd_question SET answer = ?, answered_by = ?, answered_at = ?, answered_how = ? WHERE id = ?`,
				AnswerAffected, user, store.FormatTS(now), AnsweredAccepted, x.ID); err != nil {
				return fmt.Errorf("findings: answering a question: %w", err)
			}
			out.Questions++
		}
		if len(questions) == 0 { // the open findings of the same scope, confirmed or suspected, get the same acceptance
			where, args := `asset_id = ? AND state = ?`, []any{device, string(StateOpen)}
			if software != "" {
				where, args = where+` AND ifnull(software_id, '') = ?`, append(args, software)
			}
			open, err := queryFindings(ctx, tx, where, args...)
			if err != nil {
				return err
			}
			for _, f := range open {
				ids[f.ID] = true
			}
		}
		if len(ids) == 0 {
			if res == ResolutionMitigated {
				return ErrNothingToMitigate
			}
			return ErrNothingToAccept
		}
		for _, id := range slices.Sorted(maps.Keys(ids)) {
			f, err := loadFinding(ctx, tx, id)
			if err != nil {
				return err
			}
			_, evs, err := s.step(ctx, tx, f, false, markTrigger(Trigger{Kind: TrHandle, At: now, Actor: user, Resolution: res, Note: note, Until: day}, f, dev, devRead), emit)
			if err != nil {
				return err
			}
			if len(evs) > 0 {
				out.Findings++
			}
		}
		what := fmt.Sprintf("risk accepted on %s until %s: %d questions answered affected, %d findings accepted", device, day.Format(time.DateOnly), out.Questions, out.Findings)
		action := "findings.risk_accepted_in_bulk"
		if res == ResolutionMitigated {
			what = fmt.Sprintf("mitigated on %s, review on %s: %d questions answered affected, %d findings mitigated", device, day.Format(time.DateOnly), out.Questions, out.Findings)
			action = "findings.mitigated_in_bulk"
		}
		target := device
		if software != "" {
			what += " (software line " + software + ")"
			target = software
		}
		if len(questions) > 0 {
			what += fmt.Sprintf(" (%d named questions)", len(questions))
		}
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: action, Target: target, Detail: what + ": " + note})
	})
	if err != nil {
		return AcceptResult{}, err
	}
	return out, nil
}
