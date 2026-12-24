package feeds

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A request with no HTTP answer is a typed error whose text is unchanged; an HTTP status and an address the box refuses are not.
func TestFetch_NoAnswerIsTyped(t *testing.T) {
	t.Parallel()
	var na *NoAnswerError
	dial := fakeNet{"feeds.invalid": &net.DNSError{Err: "no such host", Name: "feeds.invalid", IsNotFound: true}}
	_, err := Fetcher{Client: &http.Client{Transport: dial}}.Fetch(t.Context(), Request{URL: "https://feeds.invalid/x.json?token=s3cret"})
	var dns *net.DNSError
	if !errors.As(err, &na) || !errors.As(err, &dns) || answered(err) || err.Error() != "feeds: fetch feeds.invalid: "+dns.Error() {
		t.Errorf("a name that does not resolve: %v", err)
	}
	e, origin := pullEnv(t)
	origin.serve("/refused", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	_, err = e.svc.Fetcher.Fetch(t.Context(), Request{URL: origin.url("/refused")})
	if errors.As(err, &na) || !answered(err) {
		t.Errorf("an HTTP status: %v", err)
	}
	guarded := Fetcher{Client: &http.Client{Transport: fakeNet{"feeds.invalid": ErrBlockedAddress}}}
	if _, err = guarded.Fetch(t.Context(), Request{URL: "https://feeds.invalid/x"}); errors.As(err, &na) {
		t.Errorf("an address the guard refuses: %v", err)
	}
	for _, err := range []error{context.DeadlineExceeded, fmt.Errorf("reading: %w", io.ErrUnexpectedEOF), &NoAnswerError{errors.New("tls: bad certificate")}} {
		if answered(err) {
			t.Errorf("%v: not an answer of the source", err)
		}
	}
	if !answered(fail(ErrBadSample, "not the list")) {
		t.Error("a body Vedette cannot use is an answer")
	}
}

// A feed whose source gave no answer is tried again within 30 minutes, also after a restart; one whose source refused keeps the
// long back-off. The Feeds page shows the same time.
func TestDueNow_NoAnswerIsRetriedSoon(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.only(epssAllFeedID)
	last := e.clock()
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET failures = 12, status = 'error', last_fetch = ? WHERE id = ?`, "2026-11-05T12:00:00.000Z", epssAllFeedID)
		return err
	})
	at := func() time.Time {
		t.Helper()
		r, err := e.svc.st.source(t.Context(), epssAllFeedID)
		if err != nil {
			t.Fatal(err)
		}
		_, next := e.svc.feedState(t.Context(), r, e.clock(), nil)
		if next == nil {
			t.Fatal("no next try")
		}
		return *next
	}
	if got := at(); got.Sub(last) != BackoffNoAnswerMax { // failed before this process: no answer
		t.Errorf("next try after %v, want %v", got.Sub(last), BackoffNoAnswerMax)
	}
	e.svc.noteAnswer(epssAllFeedID, &StatusError{Code: 503})
	if got := at(); got.Sub(last) != BackoffMax {
		t.Errorf("after a refusal: %v, want %v", got.Sub(last), BackoffMax)
	}
	e.svc.noteAnswer(epssAllFeedID, &NoAnswerError{errors.New("dial")})
	if got := at(); got.Sub(last) != BackoffNoAnswerMax {
		t.Errorf("after no answer: %v", got.Sub(last))
	}
	if s := (State{LastAttempt: last, Failures: 2, Unanswered: true}); s.RetryAt(24).Sub(last) != 10*time.Minute {
		t.Error("an early back-off is not raised to the cap")
	}
}

// A pull whose result could not be stored was answered: the full back-off, not the same download again every half hour.
func TestDueNow_AFailedStoreKeepsTheFullBackOff(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only()
	o.serve("/c2.csv", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("dst_ip\n185.220.101.47\n")) })
	_, b, _ := e.do("POST", "/feeds/custom", "admin", strings.Replace(customBody, `https://threat-share.example.net/c2.csv`, o.url("/c2.csv"), 1))
	id, _ := at(b, "id").(string)
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `CREATE TRIGGER feeds_test_break BEFORE INSERT ON feeds_ioc BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
		return err
	})
	e.fetch(id)
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET failures = 12 WHERE id = ?`, id)
		return err
	})
	r := e.feed(id)
	if r.Status != "error" || r.LastFetch == nil {
		t.Fatalf("%+v", r)
	}
	if _, next := e.svc.feedState(t.Context(), r, e.clock(), nil); next == nil || next.Sub(*r.LastFetch) != BackoffMax {
		t.Errorf("next try %v after %v, want %v later", next, r.LastFetch, BackoffMax)
	}
}
