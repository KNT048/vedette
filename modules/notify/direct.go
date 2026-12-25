package notify

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/notify/channel"
)

// An alert that the database cannot be written (INV-43) goes from channel settings kept in memory: each delivery run keeps a
// copy, before it writes anything.

const (
	directTimeout = 45 * time.Second
	// directAgain is how long the same problem is not sent directly again after a channel took it, directRetry after none did.
	directAgain = 6 * time.Hour
	directRetry = 5 * time.Minute
)

type directTarget struct {
	t      channel.Type
	floor  Severity
	sender channel.Sender
}

type directState struct {
	mu      sync.Mutex
	targets []directTarget
	trigger Triggers
	quiet   Quiet
	loc     *time.Location
	base    string
	next    map[string]time.Time // problem → when it may be sent again
	told    map[string]bool      // problem → a channel took the last send
}

// keepDirect copies what SendDirect needs. A read that fails leaves the copy before it.
func (s *Service) keepDirect(ctx context.Context) {
	db := s.cfg.DB.Reader()
	trigger, err := loadTriggers(ctx, db)
	if err != nil {
		return
	}
	rules, err := loadRules(ctx, db)
	if err != nil {
		return
	}
	channels, err := channelsNow(ctx, db)
	if err != nil {
		return
	}
	var targets []directTarget
	for _, c := range channels {
		if !c.on {
			continue
		}
		row, err := loadChannel(ctx, db, c.t)
		if err != nil {
			return
		}
		snd, err := s.savedSender(ctx, row, nil)
		if err != nil {
			continue // the settings cannot be used: the channel's own failure says so
		}
		targets = append(targets, directTarget{c.t, c.floor, snd})
	}
	loc, base := s.loc(ctx), s.baseURL()
	s.direct.mu.Lock()
	defer s.direct.mu.Unlock()
	s.direct.targets, s.direct.trigger, s.direct.quiet, s.direct.loc, s.direct.base = targets, trigger, rules.Quiet, loc, base
}

// SendDirect sends the alert now without reading or writing the database (health.Sink, INV-43). It returns nil only when a
// channel took it, now or within directAgain; otherwise the caller tries again, and a send is made at most once per directRetry.
func (s *Service) SendDirect(ctx context.Context, a health.Alert) error {
	if !s.on() {
		return health.ErrSinkOff
	}
	key, now, sev := string(a.Code)+"\x00"+a.ObjectID, s.now(), Severity(a.Level)
	s.direct.mu.Lock()
	targets, trigger, quiet, loc, base := s.direct.targets, s.direct.trigger, s.direct.quiet, s.direct.loc, s.direct.base
	wait := s.direct.next[key]
	if now.Before(wait) {
		told := s.direct.told[key]
		s.direct.mu.Unlock()
		if told {
			return nil
		}
		return health.ErrDirectWaiting
	}
	if s.direct.next == nil {
		s.direct.next, s.direct.told = map[string]time.Time{}, map[string]bool{}
	}
	s.direct.told[key] = false
	s.direct.next[key] = now.Add(directRetry) // taken before the send: two callers never send twice
	s.direct.mu.Unlock()
	if held, _ := trigger.holds(Notice{Kind: KindIncident, IncidentKind: string(IncidentSystem), Severity: sev}); held {
		return health.ErrDirectWaiting // the administrator's choice; it may change while the problem lasts
	}
	msg := channel.Message{ID: store.NewID("nt"), Kind: KindIncident, IncidentKind: string(IncidentSystem), Severity: string(sev),
		Title: systemTitle(a), What: a.What, Action: a.Action}
	if base != "" {
		msg.Link = base + systemPath(a.Link)
	}
	if loc == nil {
		loc = time.UTC
	}
	inc := sysIncident{code: string(a.Code), objectID: a.ObjectID}
	delivered := false
	for _, t := range targets {
		if verdict, _ := Decide(now.In(loc), t.floor, quiet, sev); verdict != Send || !inc.takes(t.t) {
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, directTimeout)
		delivered = Deliver(sctx, store.NewID("sd"), t.sender, msg, s.now).OK || delivered
		cancel()
	}
	if !delivered {
		return errors.New("notify: no channel took the direct alert")
	}
	s.direct.mu.Lock()
	defer s.direct.mu.Unlock()
	s.direct.next[key], s.direct.told[key] = now.Add(directAgain), true
	return nil
}
