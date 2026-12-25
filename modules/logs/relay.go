package logs

import (
	"context"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/store"
)

// maxRelayKept bounds the announcements kept for another relay: past it the least severe are dropped, the oldest first, with a WARN
// (the main database refused writes for that long; what they announce stays on the module's pages and in the digest).
const maxRelayKept = 2 * (2*IocEventsPerHour + AuthEventsPerHour) // two hours of the budgets: critical hits, the others, failed logins

// relayOrKeep relays each announcement (the events of one alert, relayed in one write) to the event log of the main database, after
// the ones kept by an earlier failure, in order. From the first one that fails on, they are kept and relayed again by the next call and
// by the purge pass (relayKept): a change of logs.db is announced at least once, never dropped because the main database was busy.
// A restart in between still loses what is kept (memory).
func (s *Service) relayOrKeep(ctx context.Context, what string, units ...[]events.Event) {
	if s.cfg.Events == nil {
		return
	}
	s.relayMu.Lock()
	all := append(s.relayKeep, units...)
	s.relayKeep = nil
	s.relayMu.Unlock()
	for i, u := range all {
		if err := s.cfg.Events.Relay(ctx, u...); err != nil {
			s.cfg.Log.WarnContext(ctx, "logs: announcing failed; it is tried again", "what", what, "err", err, "waiting", len(all)-i)
			s.keepRelay(ctx, all[i:])
			return
		}
	}
}

// relayKept relays what an earlier relay could not, on its own bounded context.
func (s *Service) relayKept(ctx context.Context) {
	s.relayMu.Lock()
	n := len(s.relayKeep)
	s.relayMu.Unlock()
	if n == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(store.Detach(ctx), iocAnnounceTimeout)
	defer cancel()
	s.relayOrKeep(ctx, "kept announcements")
}

func (s *Service) keepRelay(ctx context.Context, units [][]events.Event) {
	s.relayMu.Lock()
	defer s.relayMu.Unlock()
	s.relayKeep = append(units, s.relayKeep...)
	over := len(s.relayKeep) - maxRelayKept
	if over <= 0 {
		return
	}
	s.cfg.Log.WarnContext(ctx, "logs: too many announcements wait for the main database; the least severe are dropped", "dropped", over)
	for rank := 0; over > 0; rank++ {
		kept := make([][]events.Event, 0, len(s.relayKeep))
		for _, u := range s.relayKeep {
			if over > 0 && unitRank(u) <= rank {
				over--
				continue
			}
			kept = append(kept, u)
		}
		s.relayKeep = kept
	}
}

// unitRank is the severity (severityRank) of the worst event of an announcement.
func unitRank(u []events.Event) int {
	rank := 0
	for _, e := range u {
		switch d := e.Data.(type) {
		case BadAddressEvent:
			rank = max(rank, severityRank(d.Severity))
		case AnomalyEvent:
			rank = max(rank, severityRank(d.Severity))
		}
	}
	return rank
}
