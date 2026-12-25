package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/store"
)

// A person answers the question of an access incident, or an access incident is closed without an answer; the logs module is told either
// way, in the same write (notify.incident.answered): what is done again after it is news to it.

const notMe = "You said this was not you or your IT provider."

// answerEvent is the data of notify.incident.answered (modules/logs AnswerEvent).
type answerEvent struct {
	Incident string        `json:"incident"`
	Story    string        `json:"story"`
	Answer   string        `json:"answer"`
	Remember string        `json:"remember,omitempty"`
	By       string        `json:"by"`
	At       string        `json:"at"` // an incident that was opened again can be closed again
	Question storyQuestion `json:"question"`
}

func (s *Service) announceAnswer(ctx context.Context, tx *sql.Tx, id, story, question, answer, remember, by string) error {
	e := answerEvent{Incident: id, Story: story, Answer: answer, Remember: remember, By: by, At: store.FormatTS(s.now())}
	if question != "" {
		if err := json.Unmarshal([]byte(question), &e.Question); err != nil {
			return fmt.Errorf("notify: read a question: %w", err)
		}
	}
	return s.announce(ctx, tx, events.Event{Name: EventIncidentAnswered, Data: e})
}

// whatToDoNow is the action of an incident a person said is not theirs.
func whatToDoNow(q storyQuestion) string {
	switch {
	case q.Kind == "scan":
		return "Disconnect the computer " + q.Address + " from the network and have it checked for malware."
	case q.Account != "":
		return "Change the password of " + q.Account + " now, end its sessions, and check what it changed."
	}
	return "Change the passwords of these accounts now, end their sessions, and check what they changed."
}

// Why a yes leaves an incident open (Question.KeepsOpen).
const (
	KeptBySteps    = "steps"    // other steps of medium or higher happened in it
	KeptBySeverity = "severity" // it is serious enough that a person closes it after a look
)

// yesDoes is what a yes to the question of an incident does: it closes a medium incident in which nothing but what it asks about is
// medium or higher (others), and nothing serious is remembered (nor the list of a learned source, which the yes itself settles).
func yesDoes(kind string, sev Severity, others bool) (keeps string, remembers bool) {
	switch {
	case others:
		keeps = KeptBySteps
	case sev != Medium:
		keeps = KeptBySeverity
	}
	return keeps, kind != "learned" && sev.rank() < High.rank()
}

// AnswerIncident records a person's answer (POST /notify/incidents/{id}/answer). seenRev is the state of the story the person saw: when
// more has happened since, nothing is recorded and the incident of now comes back with the 409. yes closes the incident or only ends the
// question, as yesDoes says. no makes it critical and says what to do now. unsure only marks it.
func (s *Service) AnswerIncident(ctx context.Context, actor, id, answer, remember string, seenRev int64) (IncidentDetail, error) {
	if answer != AnswerYes && answer != AnswerNo && answer != AnswerUnsure {
		return IncidentDetail{}, badRequest("bad_answer", "Answer yes, no or unsure.")
	}
	if remember != "" && (remember != "address" && remember != "account" || answer != AnswerYes) {
		return IncidentDetail{}, badRequest("bad_remember", "Only a yes can be remembered, for this address or for this account.")
	}
	var d IncidentDetail
	err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		r, err := readAccess(ctx, tx, `id = ? AND `+visible, id, seesAccounts(ctx))
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return notFound("No such incident.")
		case err != nil:
			return fmt.Errorf("notify: read incident: %w", err)
		case r.status == string(StatusResolved):
			return apierr.New(http.StatusConflict, "already_resolved", "This incident is already resolved.")
		case r.question == "" || answered(r.answer):
			return apierr.New(http.StatusConflict, "no_question", "This incident asks nothing.")
		case seenRev < r.rev:
			now, err := s.incidentDetail(ctx, tx, id)
			if err != nil {
				return err
			}
			return apierr.New(http.StatusConflict, "changed", "More has happened since you opened this incident. Look at it again, then answer.").With("incident", now.Incident)
		}
		var q storyQuestion
		if err := json.Unmarshal([]byte(r.question), &q); err != nil {
			return fmt.Errorf("notify: read a question: %w", err)
		}
		asked, err := scanIncident(tx.QueryRowContext(ctx, `SELECT `+incidentCols+` FROM notify_incident WHERE id = ?`, id))
		if err != nil {
			return fmt.Errorf("notify: read the question of an incident: %w", err)
		}
		now := store.FormatTS(s.now())
		if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET answer = ?, answered_by = ?, answered_at = ?, active_at = ? WHERE id = ?`, answer, actor, now, now, id); err != nil {
			return fmt.Errorf("notify: save an answer: %w", err)
		}
		if err := s.record(ctx, tx, actor, "notify.incident_answer", clip(r.title, 400), answer); err != nil {
			return err
		}
		switch answer {
		case AnswerUnsure:
			err = s.dropQuestion(ctx, tx, id)
		case AnswerYes:
			err = s.answerYes(ctx, tx, actor, r, asked.Question.KeepsOpen == nil)
		case AnswerNo:
			err = s.answerNo(ctx, tx, r, q)
		}
		if err != nil {
			return err
		}
		if answer != AnswerUnsure {
			if !asked.Question.CanRemember {
				remember = ""
			}
			if err := s.announceAnswer(ctx, tx, id, r.story, r.question, answer, remember, actor); err != nil {
				return err
			}
		}
		d, err = s.incidentDetail(ctx, tx, id)
		return err
	})
	if err == nil {
		s.detailConnections(ctx, &d)
	}
	return d, err
}

func (s *Service) answerYes(ctx context.Context, tx *sql.Tx, actor string, r accessRow, closes bool) error {
	if !closes {
		return s.dropQuestion(ctx, tx, r.id)
	}
	now := store.FormatTS(s.now())
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET status = 'resolved', handled_by = ?, handled_at = ?, resolved_reason = NULL WHERE id = ?`, actor, now, r.id); err != nil {
		return fmt.Errorf("notify: close an answered incident: %w", err)
	}
	waiting, err := waitingNotices(ctx, tx, r.id)
	if err != nil {
		return err
	}
	if err := dropWaiting(ctx, tx, waiting); err != nil {
		return err
	}
	return s.record(ctx, tx, actor, "notify.incident_status", clip(r.title, 400), "resolved: answered yes")
}

func (s *Service) answerNo(ctx context.Context, tx *sql.Tx, r accessRow, q storyQuestion) error {
	action := whatToDoNow(q)
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET severity = 'critical', status = 'new', handled_by = NULL, handled_at = NULL, action = ?, first_run = 0, summary_id = NULL WHERE id = ?`,
		action, r.id); err != nil {
		return fmt.Errorf("notify: raise an answered incident: %w", err)
	}
	waiting, err := waitingNotices(ctx, tx, r.id)
	if err != nil {
		return err
	}
	if err := dropWaiting(ctx, tx, waiting); err != nil {
		return err
	}
	return s.tellAccess(ctx, tx, r.id, r.id+"-more-no", false, func(n *Notice) { n.What, n.Asks = notMe, false })
}

// resolved is what follows when an incident is resolved in any way: its waiting later notices go (nothing more is news), a waiting one
// that asks stops asking, and the logs module hears that the incident of a story was closed.
func (s *Service) resolved(ctx context.Context, tx *sql.Tx, id, by string) error {
	waiting, err := waitingNotices(ctx, tx, id)
	if err != nil {
		return err
	}
	if err := dropWaiting(ctx, tx, slices.DeleteFunc(waiting, func(w waitingNotice) bool { return !isLater(w.notice.ID, id) })); err != nil {
		return err
	}
	if err := s.dropQuestion(ctx, tx, id); err != nil {
		return err
	}
	var story, question string
	err = tx.QueryRowContext(ctx, `SELECT story, ifnull(question, '') FROM notify_incident WHERE id = ? AND kind = ? AND ifnull(story, '') <> ''`, id, string(IncidentAccess)).
		Scan(&story, &question)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("notify: read a closed incident: %w", err)
	}
	return s.announceAnswer(ctx, tx, id, story, question, AnswerClosed, "", by)
}
