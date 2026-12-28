package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/store"
)

// A person answers the question of an access incident, or an access incident is closed without an answer; the logs module is told either
// way, in the same write (notify.incident.answered): what is done again after it is news to it.

const notMe = "You said this was not you or your IT provider."

const notExpected = "You said this is not expected."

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
	// an address of the internet is where something came from, not a computer to disconnect
	a, err := netip.ParseAddr(q.Address)
	inside := err == nil && a.Unmap().IsPrivate()
	switch {
	case q.IfNot != "":
		return q.IfNot
	case q.Kind == askNoticed && q.Account != "":
		return "Change the password of " + q.Account + " now, end its sessions, and check what it did."
	case q.Kind == askNoticed && inside:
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

// Why a yes leaves an incident open (Question.KeepsOpen).
const (
	KeptBySteps    = "steps"    // other steps of medium or higher happened in it
	KeptBySeverity = "severity" // it is serious enough that a person closes it after a look
)

// holdsOthers says whether the serious steps of an incident (both as JSON) hold one its question does not ask about.
func holdsOthers(question, serious string) (bool, error) {
	var q storyQuestion
	var steps []storyStep
	if err := errors.Join(json.Unmarshal([]byte(question), &q), json.Unmarshal([]byte(serious), &steps)); err != nil {
		return false, fmt.Errorf("notify: read what a question asks about: %w", err)
	}
	return slices.ContainsFunc(steps, func(t storyStep) bool { return !q.asksAbout(t) }), nil
}

// asksAbout says whether the step is what the question asks about. A sign-in question asks about sign-ins of its account, from its
// address, on its source (a field it does not have is not compared); a scan question about the scan of its computer; the question of a
// learned source about every sign-in of its list; the question of what the AI noticed about everything it noticed.
func (q storyQuestion) asksAbout(t storyStep) bool {
	switch q.Kind {
	case "scan":
		return t.Type == "scan" && sameAddress(q.Address, t.Address)
	case "learned":
		return t.Type == "signin"
	case askNoticed:
		return t.Type == askNoticed
	}
	return t.Type == "signin" && (q.Account == "" || normAccount(q.Account) == normAccount(t.Account)) &&
		(q.Address == "" || sameAddress(q.Address, t.Address)) && (q.SourceID == "" || q.SourceID == t.SourceID)
}

// normAccount is an account as the log rules compare it: lower case, without the domain ("OFFICE\Anna", "anna@office.example": "anna").
func normAccount(a string) string {
	a = a[strings.LastIndexByte(a, '\\')+1:]
	a, _, _ = strings.Cut(a, "@")
	return strings.ToLower(strings.TrimSpace(a))
}

// sameAddress compares addresses as the log rules follow them: an IPv6 one by its /64.
func sameAddress(a, b string) bool {
	x, errX := netip.ParseAddr(a)
	y, errY := netip.ParseAddr(b)
	if errX != nil || errY != nil {
		return a == b
	}
	followed := func(ip netip.Addr) netip.Addr {
		if ip = ip.Unmap().WithZone(""); ip.Is6() {
			return netip.PrefixFrom(ip, 64).Masked().Addr()
		}
		return ip
	}
	return followed(x) == followed(y)
}

// yesDoes is what a yes to the question of an incident does: it closes a medium incident in which nothing but what it asks about is
// medium or higher (others), and nothing serious is remembered (nor the list of a learned source, which the yes itself settles). What
// only the AI noticed closes at any level: the level is the AI's own, and it is what the person just answered. That it is expected is
// always remembered, so there is no choice to offer.
func yesDoes(kind string, sev Severity, others bool) (keeps string, remembers bool) {
	switch {
	case others:
		keeps = KeptBySteps
	case sev != Medium && kind != askNoticed:
		keeps = KeptBySeverity
	}
	return keeps, kind != "learned" && kind != askNoticed && sev.rank() < High.rank()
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
	action, said := whatToDoNow(q), notMe
	if q.Kind == askNoticed {
		said = notExpected
	}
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
	return s.tellAccess(ctx, tx, r.id, r.id+"-more-no", false, func(n *Notice) { n.What, n.Asks = said, false })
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
