package notify

import (
	"context"
	"net/http"
	"time"

	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/modules/notify/channel"
)

// SetWebhookClientForTest lets a test replace the guarded client of the webhook adapter; production code cannot.
func (s *Service) SetWebhookClientForTest(c *http.Client) { s.webhookClient = c }

// ApproverProblemForTest runs the approver re-check for one channel.
func (s *Service) ApproverProblemForTest(ctx context.Context, ch channel.Type, a Approver) string {
	return s.approverProblem(ctx, ch, a)
}

// SetZaloToForTest replaces how the direct Zalo sender of an approver is made (channel.ZaloPersonalTo in production).
func (s *Service) SetZaloToForTest(f func(channel.Sender, string) (channel.Sender, error)) {
	s.zaloTo = f
}

// ReplyCodeHashForTest is the code_hash of spec approval-tokens.md 7.1.
func ReplyCodeHashForTest(requestID, userID string, approve bool, code string) string {
	return replyCodeHash(requestID, userID, approve, code)
}

// NewReplyCodesForTest makes the two codes of one approver.
func NewReplyCodesForTest() (approve, reject string, err error) { return newReplyCodes() }

// ZaloInboxForTest is an open Zalo message connection, as the listener reads it.
type ZaloInboxForTest = zaloInbox

// SetZaloListenForTest replaces how the Zalo listener opens its connection (channel.ZaloListen in production).
func (s *Service) SetZaloListenForTest(f func(context.Context, channel.Sender) (ZaloInboxForTest, error)) {
	s.zaloListen = f
}

// RotateEmailSecretForTest saves a rotated email secret as a send would, and waits for the save.
func (s *Service) RotateEmailSecretForTest(old, next string) {
	_ = s.rotateEmailSecret(context.Background(), secrets.NewValue(old), secrets.NewValue(next))
	s.rotations.Wait()
}

// CacheEmailSenderForTest builds the cached sender of the saved email channel, as a send would.
func (s *Service) CacheEmailSenderForTest(ctx context.Context) error {
	c, err := loadChannel(ctx, s.cfg.DB.Reader(), channel.Email)
	if err != nil {
		return err
	}
	_, err = s.savedSender(ctx, c, nil)
	return err
}

// EmailSenderCachedForTest says whether a cached email sender exists.
func (s *Service) EmailSenderCachedForTest() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.senders[channel.Email]
	return ok
}

// EmailSecretForTest opens the saved secret of the email channel.
func (s *Service) EmailSecretForTest(ctx context.Context) string {
	c, err := loadChannel(ctx, s.cfg.DB.Reader(), channel.Email)
	if err != nil {
		return err.Error()
	}
	v, err := s.openSecret(ctx, s.cfg.DB.Reader(), c.SecretID)
	if err != nil {
		return err.Error()
	}
	return v
}

// ListenZaloForTest runs the job "zalo-listen" once.
func (s *Service) ListenZaloForTest(ctx context.Context) error { return s.listenZalo(ctx) }

// ZaloWorkersForTest is how many replies the Zalo listener decides at once; a reply that finds them all busy is dropped.
const ZaloWorkersForTest = zaloWorkers

// ListenZaloNowForTest runs the job "zalo-listen" once without the wait after an earlier connection ended.
func (s *Service) ListenZaloNowForTest(ctx context.Context) error {
	s.zaloRetry.mu.Lock()
	s.zaloRetry.next = time.Time{}
	s.zaloRetry.mu.Unlock()
	return s.listenZalo(ctx)
}

// NormReplyCodeForTest is the normalisation of spec 7.1.
func NormReplyCodeForTest(s string) (string, bool, bool) { return normReplyCode(s) }

// ZaloQRFlowForTest is one QR sign-in, as the service drives it.
type ZaloQRFlowForTest = zaloQRFlow

// SetZaloStartQRForTest replaces how a QR sign-in starts (channel.StartZaloQR in production).
func (s *Service) SetZaloStartQRForTest(f func(context.Context, *http.Client) (ZaloQRFlowForTest, error)) {
	s.zaloStartQR = f
}

// WaitZaloForTest waits for the sign-ins and the link-code sends running in the background.
func (s *Service) WaitZaloForTest() { s.zalo.bg.Wait() }

// SetZaloSelfForTest replaces how the uid of the box's own Zalo account is read (channel.ZaloSelf in production).
func (s *Service) SetZaloSelfForTest(f func(context.Context, channel.Sender) (string, error)) {
	s.zaloSelf = f
}

// WaitRotationsForTest waits for the saves of rotated secrets a send started (email, Zalo OA).
func (s *Service) WaitRotationsForTest() { s.rotations.Wait() }

// SetZaloSaveFaultForTest makes the save of a rotated Zalo OA grant fail while f returns an error.
func (s *Service) SetZaloSaveFaultForTest(f func() error) { s.zaloSaveFault = f }

// IncidentsLimitForTest is incidentsLimit, the most rows GET /notify/incidents returns.
const IncidentsLimitForTest = incidentsLimit

// SavedSecretForTest opens the saved secret of a channel: the API returns only that one is saved, so a test of a rotation reads it here.
func (s *Service) SavedSecretForTest(ctx context.Context, t channel.Type) (string, error) {
	c, err := loadChannel(ctx, s.cfg.DB.Reader(), t)
	if err != nil {
		return "", err
	}
	return s.openSecret(ctx, s.cfg.DB.Reader(), c.SecretID)
}

// ReplaceNamesForTest runs the whole-name replacement of current device names.
func ReplaceNamesForTest(text string, pairs [][2]string) string { return replaceNames(text, pairs) }

// SessionWordsForTest is the title and description of a trap session whose hits were all read.
func SessionWordsForTest(src string, hits []SessionHit, loc *time.Location) (title, what string) {
	return sessionWords(src, SessionHits{Hits: hits, Total: len(hits)}, loc)
}

// SentSinceSQLForTest is the statement of SentSince.
const SentSinceSQLForTest = sentSinceSQL
