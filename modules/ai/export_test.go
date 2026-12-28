package ai

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"time"

	"github.com/knt048/vedette/core/outproxy"
)

// HoldHookTest takes the one place for a hook test and returns the function that gives it back, so a test can make the next one wait.
func (s *Service) HoldHookTest() (release func()) {
	s.testSlot <- struct{}{}
	return func() { <-s.testSlot }
}

// MemoryLinesForCall returns the memory lines a call of the job would send (after the hooks) and the ids left out.
func (s *Service) MemoryLinesForCall(ctx context.Context, job Job) (sent string, left []string, err error) {
	mc, err := s.memoryForCall(ctx, s.Hooks(), job)
	return mc.block.Text, mc.left, err
}

// NewsControl is the socket Control hook of the fetcher.
func NewsControl(address string) error { return newsControl("tcp", address, nil) }

// SetNewsTimeouts shortens the fetch deadlines of CVE news.
func (s *Service) SetNewsTimeouts(one, total time.Duration) {
	s.news.timeout, s.news.total = one, total
}

// WaitIndexed waits until every document that was handed to the indexer is read.
func (s *Service) WaitIndexed() { s.indexing.Wait() }

// HoldIndexer takes the one place of the indexer and returns the function that gives it back, so a test can keep a document waiting.
func (s *Service) HoldIndexer() (release func()) {
	s.indexSlot <- struct{}{}
	return func() { <-s.indexSlot }
}

// KnowledgeForCall returns the text of the pieces a call of the job would carry for the search text (after the hooks), the pieces
// used ("<document id>:<number>") and the ones a hook kept out.
func (s *Service) KnowledgeForCall(ctx context.Context, job Job, query string) (sent string, used, left []string, err error) {
	kc, err := s.knowledgeForCall(ctx, s.Hooks(), job, query)
	return kc.block.Text, kc.refs, kc.left, err
}

// NewsCallsFor counts the news calls of a CVE that hold or wait for its lock.
func (s *Service) NewsCallsFor(cve string) int {
	s.news.mu.Lock()
	defer s.news.mu.Unlock()
	if l, ok := s.news.inflight[cve]; ok {
		return l.n
	}
	return 0
}

// HoldBudget holds tokens of the shared budget as a call in flight would, and returns the function that gives them back.
func (s *Service) HoldBudget(tokens int) (release func()) {
	r, err := s.meter.Reserve("test-hold", MaxMonthlyBudget, tokens)
	if err != nil {
		panic(err)
	}
	return r.Cancel
}

// HoldProfileBudget holds tokens of one profile's own budget as a call in flight would, and returns the function that gives them back.
func (s *Service) HoldProfileBudget(profileID string, profileCap, tokens int) (release func()) {
	r, err := s.meter.Reserve(profileID, profileCap, tokens)
	if err != nil {
		panic(err)
	}
	return r.Cancel
}

// SetPageServer makes the box's page reader (reference pages, fetch_page, the live quote check) reach srv for every public host, with
// resolve naming the addresses of a host: the address guard still runs on what resolve returns.
func (s *Service) SetPageServer(srv *httptest.Server, resolve func(context.Context, string) ([]netip.Addr, error)) {
	f := newRefFetcher(resolve, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}, nil)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr := f.client.Transport.(*outproxy.Transport).Direct()
	tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tr.TLSClientConfig.RootCAs = pool
	s.refs = f
}

// ExportVersionHeld is versionHeld for tests.
func ExportVersionHeld(text, v string) bool { return versionHeld(text, v) }

// RunLogQueue runs what is due of the AI watch and check, as the worker job does.
func (s *Service) RunLogQueue(ctx context.Context) error {
	for range 20 {
		if ran, err := s.runNextLog(ctx); err != nil || !ran {
			return err
		}
	}
	return errors.New("the queue of the logs never ends")
}

// LogPass is one run of the job that decides whether a look is due.
func (s *Service) LogPass(ctx context.Context) error { return s.logPass(ctx) }

// RunNextLog runs one run of the queue of the logs.
func (s *Service) RunNextLog(ctx context.Context) error {
	_, err := s.runNextLog(ctx)
	return err
}

// ModelsPassed stores a passed test for every model, as if the box had tested it.
func (s *Service) ModelsPassed() error {
	ctx, now := context.Background(), FormatTS(s.cfg.Clock())
	for id, p := range s.router.st.Load().profiles {
		if err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO ai_log_run (id, kind, subject, state, result, created_at, due_at, finished_at) VALUES (?, 'test', ?, 'done', ?, ?, ?, ?)`,
				"passed-"+id, testSubject(p), `{"caught":5,"attacks":5,"ordinary":4}`, now, now, now)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}
