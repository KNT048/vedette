package findings

import (
	"context"
	"time"
)

// The first load of the vulnerability data (ServiceConfig.DataLoad). Until every source it waits for has ended its first full pull, no
// device is matched: a finding opened then could rest on data still loading (an exploited-list entry matched on its product name
// before NVD's affected versions are in), and the closing gate rightly keeps an exploited finding open on any proof weaker than a
// statement, so such a finding would stay for good. The devices show waiting_data meanwhile (checkOf); the pass still hands feeds what
// the devices run (reached), so the load keeps their older CVEs as it stores them. Once the data has loaded, the pass matches every
// device at once (watchData), under the first load's baseline mark (firstLoadMark): what the first load finds is old news, told as one
// first-run summary, never one alert per finding. A person's change meanwhile is saved and its outcome says the device is matched when
// the load ends (heldWhy); "Rematch now" is kept for then (RequestRematch).

// dataPoll is how often a match held for the first load asks whether it has ended; dataWatchFor bounds that watch (feeds gives a
// source up after six hours, so by then the data counts as loaded, and the hourly pass would match the devices anyway). Vars for tests.
var (
	dataPoll     = 30 * time.Second
	dataWatchFor = 7 * time.Hour
)

// dataWaits says the first load of the vulnerability data has not ended. A read that fails says it has: the box never holds its
// matches back for good on an error.
func (s *Service) dataWaits(ctx context.Context) bool {
	switch {
	case s.cfg.DataLoad != nil:
		w, _, err := s.cfg.DataLoad(ctx)
		return err == nil && len(w) > 0
	case s.cfg.DataReady != nil:
		ok, err := s.cfg.DataReady(ctx)
		return err == nil && !ok
	}
	return false
}

// holdForData says a match must wait for the first load of the data; when it must, the watch that runs the pass once the load ended is
// started (one at a time).
func (s *Service) holdForData(ctx context.Context) bool {
	if !s.dataWaits(ctx) {
		return false
	}
	s.heldLoad.Store(true)
	if s.dataWatch.CompareAndSwap(false, true) {
		go s.watchData() //nolint:contextcheck // the watch outlives the request: it ends with the service's life
	}
	return true
}

// watchData asks every dataPoll whether the first load ended, and when it has asks for the match pass now (NoteNews): every device
// a held match left unmatched is matched at once, not at the next hour. It ends with the service, or after dataWatchFor.
func (s *Service) watchData() {
	defer s.dataWatch.Store(false)
	life := s.life()
	tick := time.NewTicker(dataPoll)
	defer tick.Stop()
	end := time.NewTimer(dataWatchFor)
	defer end.Stop()
	for {
		select {
		case <-life.Done():
			return
		case <-end.C:
			return
		case <-tick.C:
		}
		if !s.dataWaits(life) {
			s.loadEnded(life)
			return
		}
	}
}

// loadEnded asks for the match pass now that the first data load ended: a person's "Rematch now" made during the load runs as theirs
// (the devices identified again, every one matched in full), else the pass of the news.
func (s *Service) loadEnded(ctx context.Context) {
	s.cfg.Log.InfoContext(ctx, "findings: the vulnerability data has loaded; matching every device now")
	s.pass.mu.Lock()
	if s.pass.afterLoad != "" && !s.pass.asked {
		s.pass.asked, s.pass.by = true, s.pass.afterLoad
	}
	s.pass.afterLoad = ""
	s.pass.mu.Unlock()
	s.NoteNews()
}

// heldWhy is the outcome of a person's change whose match waited for the first data load: saved, matched once the load ends.
const heldWhy = "The change is saved. Vedette is still loading its vulnerability data; it matches the device as soon as the load ends."

// firstLoadMark is ctx under the first load's baseline (ServiceConfig.Backlog) while a match was held for the first data load and no
// pass has counted every device since: the findings of the load's end are old news (one first-run summary), as those of a first CISA
// load are, never one alert each. The first complete pass clears it (Reconcile).
func (s *Service) firstLoadMark(ctx context.Context) context.Context {
	if s.heldLoad.Load() && s.cfg.Backlog != nil {
		return s.cfg.Backlog(ctx)
	}
	return ctx
}
