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

// A person answers the question of an access incident, or closes it without answering; the logs module is told either way, in the same
// write (notify.incident.answered).

const notMe = "You said this was not you or your IT provider."

const notExpected = "You said this is not expected."

// answerEvent is the data of notify.incident.answered (modules/logs AnswerEvent).
type answerEvent struct {
	Incident string        `json:"incident"`
	Story    string        `json:"story"`
	Answer   string        `json:"answer"`
	Remember string        `json:"remember,omitempty"`
	By       string        `json:"by"`
	Question storyQuestion `json:"question"`
}

func (s *Service) announceAnswer(ctx context.Context, tx *sql.Tx, id, story, question, answer, remember, by string) error {
	e := answerEvent{Incident: id, Story: story, Answer: answer, Remember: remember, By: by}
	if err := json.Unmarshal([]byte(question), &e.Question); err != nil {
		return fmt.Errorf("notify: read a question: %w", err)
	}
	return s.announce(ctx, tx, events.Event{Name: EventIncidentAnswered, Data: e})
}

// questionKind is the kind of a stored question; "" for none.
func questionKind(question string) string {
	var q storyQuestion
	if question == "" || json.Unmarshal([]byte(question), &q) != nil {
		return ""
	}
	return q.Kind
}

// whatToDoNow is the action of an incident a person said is not theirs.
func whatToDoNow(q storyQuestion) string {
	switch {
	case q.Kind == askNoticed && q.Account != "":
		return "Change the password of " + q.Account + " now, end its sessions, and check what it did."
	case q.Kind == askNoticed && q.Address != "":
		return "Disconnect the computer " + q.Address + " from the network and have it checked."
	case q.Kind == askNoticed:
		return "Check " + q.Source + " now and ask your IT provider what happened."
	case q.Kind == "scan":
		return "Disconnect the computer " + q.Address + " from the network and have it checked for malware."
	case q.Account != "":
		return "Change the password of " + q.Account + " now, end its sessions, and check what it changed."
	}
	return "Change the passwords of these accounts now, end their sessions, and check what they changed."
}

// AnswerIncident records a person's answer (POST /notify/incidents/{id}/answer). seenRev is the state of the story the person saw: when
// more has happened since, nothing is recorded and the incident of now comes back with the 409. yes closes a medium incident in which
// nothing but what it asks about is medium or higher (for what the AI noticed: an incident of any level in which no rule found anything
// medium or higher); otherwise the question ends and the incident stays open. no makes it critical and says what to do now. unsure only
// marks it.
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
			err = s.answerYes(ctx, tx, actor, r, q)
		case AnswerNo:
			err = s.answerNo(ctx, tx, r, q)
		}
		if err != nil {
			return err
		}
		if answer != AnswerUnsure {
			// what is serious is nobody's to remember
			if r.severity.rank() >= High.rank() {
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

func (s *Service) answerYes(ctx context.Context, tx *sql.Tx, actor string, r accessRow, q storyQuestion) error {
	asked := "signin"
	switch q.Kind {
	case "scan", askNoticed:
		asked = q.Kind
	}
	var more bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM notify_incident_step WHERE incident_id = ? AND level IN ('medium', 'high', 'critical') AND type <> ?)`,
		r.id, asked).Scan(&more); err != nil {
		return fmt.Errorf("notify: read the steps of an incident: %w", err)
	}
	note := keptOpen
	if q.Kind == askNoticed {
		note = keptExpected
	}
	// What only the AI noticed closes at any level: its level is the AI's own, and it is what the person just answered.
	if r.severity != Medium && q.Kind != askNoticed || more {
		if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET what = ? WHERE id = ?`, appendLine(r.what, note), r.id); err != nil {
			return fmt.Errorf("notify: keep an incident open: %w", err)
		}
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
	action, said := whatToDoNow(q), notMe
	if q.Kind == askNoticed {
		said = notExpected
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET severity = 'critical', status = 'new', handled_by = NULL, handled_at = NULL, what = ?, action = ?, first_run = 0, summary_id = NULL WHERE id = ?`,
		appendLine(r.what, said), action, r.id); err != nil {
		return fmt.Errorf("notify: raise an answered incident: %w", err)
	}
	waiting, err := waitingNotices(ctx, tx, r.id)
	if err != nil {
		return err
	}
	if err := dropWaiting(ctx, tx, waiting); err != nil {
		return err
	}
	return s.tellAccess(ctx, tx, r.id, r.id+"-more-no", false, func(n *Notice) { n.What, n.Asks = said, false })
}

// resolved is what follows when an incident is resolved in any way: its waiting later notices go (nothing more is news), a waiting one
// that asks stops asking, and the logs module hears that an open question was closed.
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
	var story, question, answer string
	err = tx.QueryRowContext(ctx, `SELECT ifnull(story, ''), ifnull(question, ''), ifnull(answer, '') FROM notify_incident WHERE id = ? AND kind = ?`, id, string(IncidentAccess)).
		Scan(&story, &question, &answer)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("notify: read a closed incident: %w", err)
	case question == "" || answered(answer):
		return nil
	}
	return s.announceAnswer(ctx, tx, id, story, question, AnswerClosed, "", by)
}
