package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/notify/channel"
)

// Reasons EmailReady gives (POST-5).
const (
	ReasonModuleOff       = "module_off"
	ReasonChannelNotReady = "channel_not_ready"
)

// ErrEmailNotReady is returned by SendCode when the email channel is off, missing or the module is off.
var ErrEmailNotReady = errors.New("notify: the email channel is not ready")

// EmailReady reports whether email can be sent now: the module is on and the email channel is
// configured and enabled (POST-5). The reason is one of ReasonModuleOff, ReasonChannelNotReady.
func (s *Service) EmailReady(ctx context.Context) (ok bool, reason string) {
	if !s.on() {
		return false, ReasonModuleOff
	}
	c, err := loadChannel(ctx, s.cfg.DB.Reader(), channel.Email)
	if err != nil || !c.Configured || !c.Enabled {
		return false, ReasonChannelNotReady
	}
	return true, ""
}

// CodeMailer is what core/auth wants (auth.CodeMailer): two-step sign-in codes over the email channel (INV-9).
type CodeMailer struct{ s *Service }

// CodeMailer returns the mailer of this service. Pass it as auth.Config.Mailer.
func (s *Service) CodeMailer() CodeMailer { return CodeMailer{s} }

// Available reports whether SendCode can work now.
func (m CodeMailer) Available(ctx context.Context) bool {
	ok, _ := m.s.EmailReady(ctx)
	return ok
}

// Proven reports whether the email channel has shown that it sends: it is ready (Available) and its last test, since the settings
// were last saved, succeeded. core asks it before a person may choose two-step sign-in by email (auth.ProvenMailer), so nobody
// waits for a code from a channel that was never seen working. Sign-in and step-up codes keep using Available: a failed test
// must not lock out an account that already uses email codes.
func (m CodeMailer) Proven(ctx context.Context) bool {
	if ok, _ := m.s.EmailReady(ctx); !ok {
		return false
	}
	c, err := loadChannel(ctx, m.s.cfg.DB.Reader(), channel.Email)
	return err == nil && c.LastTest != nil && c.LastTest.OK
}

const codeSendTimeout = 30 * time.Second

// SendCode mails the 6-digit code to one address through the saved SMTP settings. The code is not
// logged, not stored and not put into any error or history row. A failure is a fixed error that may carry
// the numeric SMTP status and nothing else: no server reply text (a banner can name internals) and no
// address (the caller may log the error, and an address is personal data).
func (m CodeMailer) SendCode(ctx context.Context, to, code string) error {
	s := m.s
	if ok, _ := s.EmailReady(ctx); !ok {
		return ErrEmailNotReady
	}
	rcpt, err := channel.ParseRecipients(to)
	if err != nil || len(rcpt) != 1 {
		return errCodeAddress
	}
	c, err := loadChannel(ctx, s.cfg.DB.Reader(), channel.Email)
	if err != nil {
		return errCodeSettings
	}
	snd, err := s.savedSender(ctx, c, rcpt)
	if err != nil {
		return errCodeSettings
	}
	return m.send(ctx, snd, channel.Message{ID: store.NewID("code"), Kind: "test", Severity: string(Info), Title: "Your Vedette sign-in code",
		What: "Your sign-in code is " + code + ". It expires in 10 minutes. If you did not try to sign in, tell your administrator.",
		Link: s.link("/login")})
}

// SendStepUpCode mails a step-up code (core/auth.StepUpMailer): the same SMTP path, the same availability and the same
// fixed errors as SendCode, but the message says what is being approved so it cannot be taken for a sign-in code.
// summary is one line built by the server; it still goes through the line cleaner of the channel package (control and bidi
// characters, line breaks). There is no link in the message and nothing in it but the code. The code is not logged or stored.
func (m CodeMailer) SendStepUpCode(ctx context.Context, to, code, summary string) error {
	s := m.s
	if ok, _ := s.EmailReady(ctx); !ok {
		return ErrEmailNotReady
	}
	rcpt, err := channel.ParseRecipients(to)
	if err != nil || len(rcpt) != 1 {
		return errCodeAddress
	}
	c, err := loadChannel(ctx, s.cfg.DB.Reader(), channel.Email)
	if err != nil {
		return errCodeSettings
	}
	snd, err := s.savedSender(ctx, c, rcpt)
	if err != nil {
		return errCodeSettings
	}
	what := channel.Line(summary, 300)
	if what == "" {
		what = "an action in Vedette"
	}
	return m.send(ctx, snd, channel.Message{ID: store.NewID("code"), Kind: "test", Severity: string(Info), Title: "Your Vedette approval code",
		What: "You are asked to approve: " + what + "\n\nYour approval code is " + code + ". It expires in 10 minutes.\nIf this was not you, do not share the code."})
}

func (m CodeMailer) send(ctx context.Context, snd channel.Sender, msg channel.Message) error {
	cctx, cancel := context.WithTimeout(ctx, codeSendTimeout)
	defer cancel()
	_, err := snd.Send(cctx, msg)
	if err != nil {
		var se *channel.StatusError
		if errors.As(err, &se) {
			return fmt.Errorf("notify: sign-in code: the mail server refused the message (SMTP status %d)", se.Code)
		}
		return errCodeSend
	}
	return nil
}

// Fixed errors of SendCode: none of them holds the address, the code or text from the server.
var (
	errCodeAddress  = errors.New("notify: sign-in code: the address is not valid")
	errCodeSettings = errors.New("notify: sign-in code: the email settings cannot be used")
	errCodeSend     = errors.New("notify: sign-in code: the message could not be sent")
)

// ApprovalChannel is a channel that takes approvals and the people who may approve on it.
type ApprovalChannel struct {
	Type      channel.Type
	Approvers []Approver
}

// ApprovalChannels lists the enabled channels with approvals on (IMPACT: other modules read the
// approval setup through this, never from the notify_ tables). Whether an approver is still an active
// operator or admin is for the caller to check again when a decision arrives (spec 3.5).
func (s *Service) ApprovalChannels(ctx context.Context) ([]ApprovalChannel, error) {
	db := s.cfg.DB.Reader()
	var out []ApprovalChannel
	for _, t := range channelTypes {
		c, err := loadChannel(ctx, db, t)
		if err != nil {
			return nil, err
		}
		if !c.Configured || !c.Enabled || !c.Approvals {
			continue
		}
		ap, err := loadApprovers(ctx, db, t)
		if err != nil {
			return nil, err
		}
		out = append(out, ApprovalChannel{Type: t, Approvers: ap})
	}
	return out, nil
}

func unmarshalMessage(raw string, m *channel.Message) error {
	if err := json.Unmarshal([]byte(raw), m); err != nil {
		return fmt.Errorf("notify: stored message: %w", err)
	}
	return nil
}

// ReportMail is the weekly report as an email: a digest with the things left to do, and the page of Vedette that holds the full
// report. The reports module builds it from the figures; every text field goes through the line cleaner of the channel package.
type ReportMail struct {
	Title, What, Action string
	Items               []string
	Path                string // a path on this box, for example "/reports"
	// Doc, when set, is the report itself: the mail is HTML with a plain-text alternative carrying the document's sections, cut to a
	// size the mail servers take with the link to the whole report (channel.Doc). Without it the mail is the plain-text digest.
	Doc *channel.Doc
}

// Fixed errors of SendReport: none of them holds an address or text from the server.
var (
	errReportAddress = errors.New("notify: report: a recipient address is not valid")
	errReportSend    = errors.New("notify: report: the message could not be sent")
)

// SendReport mails a report digest to the given addresses (at most 20) through the saved SMTP settings (reports INV-4: the
// email channel of notify, no mail path of its own). The message is not logged or put into the history of alerts. A failure is a
// fixed error that may carry the numeric SMTP status and nothing else.
func (s *Service) SendReport(ctx context.Context, to []string, r ReportMail) error {
	if ok, _ := s.EmailReady(ctx); !ok {
		return ErrEmailNotReady
	}
	rcpt, err := channel.ParseRecipients(strings.Join(to, ","))
	if err != nil || len(rcpt) != len(to) || len(rcpt) == 0 {
		return errReportAddress
	}
	return s.sendReport(ctx, rcpt, r)
}

// SendReportToChannel mails a report digest to the email channel's own recipients (an external scan's report, exposure INV-48),
// with the same rules as SendReport.
func (s *Service) SendReportToChannel(ctx context.Context, r ReportMail) (recipients int, err error) {
	if ok, _ := s.EmailReady(ctx); !ok {
		return 0, ErrEmailNotReady
	}
	c, err := loadChannel(ctx, s.cfg.DB.Reader(), channel.Email)
	if err != nil {
		return 0, errCodeSettings
	}
	rcpt, _ := channel.ParseRecipients(c.Fields["to"])
	return len(rcpt), s.sendReport(ctx, nil, r)
}

// sendReport sends r to rcpt, or to the channel's own recipients when rcpt is nil.
func (s *Service) sendReport(ctx context.Context, rcpt []string, r ReportMail) error {
	c, err := loadChannel(ctx, s.cfg.DB.Reader(), channel.Email)
	if err != nil {
		return errCodeSettings
	}
	snd, err := s.savedSender(ctx, c, rcpt)
	if err != nil {
		return errCodeSettings
	}
	cctx, cancel := context.WithTimeout(ctx, codeSendTimeout)
	defer cancel()
	_, err = snd.Send(cctx, channel.Message{ID: store.NewID("rpt"), Kind: "report", Severity: string(Info), Title: r.Title, What: r.What, Action: r.Action, Items: r.Items, Link: s.link(r.Path), Doc: r.Doc})
	if err != nil {
		var se *channel.StatusError
		if errors.As(err, &se) {
			return fmt.Errorf("notify: report: the mail server refused the message (SMTP status %d)", se.Code)
		}
		return errReportSend
	}
	return nil
}
