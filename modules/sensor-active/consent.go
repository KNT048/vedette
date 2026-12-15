package sensoractive

import (
	"context"
	"errors"
	"net/netip"

	"github.com/knt048/vedette/core/run"
)

// ---- a person's consent to check a device outside the automatic scope (INV-21) ----
//
// The inventory marks a refusal a person's pick may cross (Decision.Consentable: the device's network scan turned off, added by hand,
// outside the automatic scope, its address in doubt). The person crosses it for one run of one device by naming the device in the
// pick's override: the consent is held in memory by run id, with the address the device had when the person consented, and never
// stored on the device. A restart before the check starts forgets it (the check is refused: "confirm again"); an address change since
// refuses it; it ends with its run. The vulnerability check's identification hands its consent in the context instead (WithConsent),
// since it calls IdentifyDevice in its own run.

// consentRef is one device a person consented to check, at the address it had then.
type consentRef struct {
	asset string
	ip    netip.Addr
}

type consentKey struct{}

// WithConsent marks ctx as carrying a person's consent to check device asset at address ip although the automatic scope leaves it out:
// the vulnerability check passes it to IdentifyDevice for a device the person overrode in Scan now (audited by the scan module).
func WithConsent(ctx context.Context, asset string, ip netip.Addr) context.Context {
	if asset == "" || !ip.IsValid() {
		return ctx
	}
	return context.WithValue(ctx, consentKey{}, consentRef{asset: asset, ip: ip.Unmap()})
}

func consentFrom(ctx context.Context) (consentRef, bool) {
	c, ok := ctx.Value(consentKey{}).(consentRef)
	return c, ok
}

// setConsent records the consent of run id. Called inside the transaction that queues the run (core/run kicks its dispatcher inside
// that transaction): the run never starts without it. A run id of a transaction that rolled back is never given a run.
func (s *Service) setConsent(id string, c consentRef) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.consents == nil {
		s.consents = map[string]consentRef{}
	}
	s.consents[id] = c
}

// dropConsent forgets the consent of run id.
func (s *Service) dropConsent(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.consents, id)
}

// consentOf is the consent a check of device asset runs with: the one its context carries, else the one recorded for its run. ok is
// false when there is none for that device.
func (s *Service) consentOf(ctx context.Context, asset string) (consentRef, bool) {
	if c, ok := consentFrom(ctx); ok && c.asset == asset {
		return c, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.consents[runIDOf(ctx)]
	return c, ok && c.asset == asset
}

// crosses says the consent c lets a check of the device decided by dec go on: the refusal is one a person may cross, and the device is
// still at the address the person consented to it at.
func crosses(dec Decision, c consentRef, ok bool) bool {
	return ok && !dec.Allowed && dec.Consentable && dec.IP.IsValid() && dec.IP.Unmap() == c.ip
}

// consentEnded forgets the consent of run id once its run has ended: the end of a run is recorded before its Ended runs (a wait, such
// as one for the scan worker, keeps it). A run that cannot be read any more has ended too.
func (s *Service) consentEnded(ctx context.Context, id string) {
	s.mu.Lock()
	_, held := s.consents[id]
	s.mu.Unlock()
	if !held {
		return
	}
	r, err := s.runs.Read(ctx, id)
	if errors.Is(err, run.ErrNotFound) || (err == nil && r.Status.Ended()) {
		s.dropConsent(id)
	}
}

// pruneConsents forgets the consent of every run that has ended without its Ended running (a queued run a person stopped: a stop
// before the run started does not call it). Tick reads it.
func (s *Service) pruneConsents(ctx context.Context) {
	s.mu.Lock()
	ids := make([]string, 0, len(s.consents))
	for id := range s.consents {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.consentEnded(ctx, id)
	}
}
