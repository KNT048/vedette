package feeds

import (
	"errors"
	"io"
	"net"
)

// A network that comes back is used soon. A built-in feed whose last failure was not an answer of its source (no HTTP answer: DNS,
// dial, TLS, a time-out; or a body cut on the way) is tried again within BackoffNoAnswerMax; one whose source answered and refused (an
// HTTP status, a body Vedette cannot use) keeps the full back-off. It is remembered in memory only: a failure from before this process
// counts as no answer. NVD's own waits, a source's download floor (Spamhaus) and the setup gate still hold.

// NoAnswerError is a request that got no HTTP answer at all.
type NoAnswerError struct{ Err error }

func (e *NoAnswerError) Error() string { return e.Err.Error() }
func (e *NoAnswerError) Unwrap() error { return e.Err }

// answered says the source itself answered a pull that failed with err.
func answered(err error) bool {
	var (
		status  *StatusError
		silent  *NoAnswerError
		network net.Error // a time-out or a connection lost while the body came
	)
	return errors.As(err, &status) || !errors.As(err, &silent) && !errors.As(err, &network) && !errors.Is(err, io.ErrUnexpectedEOF)
}

// noteAnswer remembers how feed id's pull ended: err nil is a good pull.
func (s *Service) noteAnswer(id string, err error) {
	if err != nil && answered(err) {
		s.refused.Store(id, true)
		return
	}
	s.refused.Delete(id)
}

// answeredLast says feed id's last failure in this run was an answer of its source.
func (s *Service) answeredLast(id string) bool {
	_, ok := s.refused.Load(id)
	return ok
}
