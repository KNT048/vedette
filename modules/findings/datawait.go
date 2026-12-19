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
// device at once (watchData).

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
			s.cfg.Log.InfoContext(life, "findings: the vulnerability data has loaded; matching every device now")
			s.NoteNews()
			return
		}
	}
}
