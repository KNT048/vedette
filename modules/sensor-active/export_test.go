package sensoractive

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-active/nmapargv"
)

// The driver looks for devices waiting for their turn every second in tests, not every minute.
func init() { sweepTurn = time.Second }

// SetBeforeSNMPBatch makes fn run as every SNMP batch starts, before it registers (a test acting in that window; #855).
func SetBeforeSNMPBatch(s *Service, fn func()) { s.beforeSNMPBatch = fn }

// SNMPJobAt builds the wire job for device asset's saved SNMP settings with its target at ip (snmpJob refuses any address
// but the device's stored read address; a test points it elsewhere).
func SNMPJobAt(ctx context.Context, s *Service, asset string, ip netip.Addr) (sensorlink.SNMPJob, error) {
	r, err := s.snmpRow(ctx, s.db.Reader(), asset)
	if err != nil || r == nil {
		return sensorlink.SNMPJob{}, fmt.Errorf("no settings for %s: %w", asset, err)
	}
	row := *r
	row.ReadFrom = ip // as a target built wrongly would carry it
	return s.snmpJob(ctx, 1, []snmpTarget{{asset: asset, ip: ip, row: row}})
}

// ErrSNMPNotReadAddress is the refusal of a job whose target is not its device's read address.
var ErrSNMPNotReadAddress = errSNMPNotReadAddress

// SetBeforeBoxResume makes fn run right before the box resumes a run it read as waiting (a test acting between that read and the
// resume).
func SetBeforeBoxResume(s *Service, fn func(id string)) { s.beforeBoxResume = fn }

// SetBeforeBackground makes fn run as a scan worker heartbeat's pass is about to be registered with Close.
func SetBeforeBackground(s *Service, fn func()) { s.beforeBackground = fn }

// WaitBackground waits for the heartbeat passes that were started (Close waits for them the same way).
func WaitBackground(s *Service) { s.bg.Wait() }

// MarkOwedQueued says the window's queue already ran in the window that started at start (as Tick does).
func MarkOwedQueued(s *Service, start time.Time) { s.owedQueued.Store(&start) }

// PickedPlan is pickedPlan with the shape named: normal, gentle, versions, or "" when refused.
func PickedPlan(dec Decision, rate int, consented bool) (string, int, string) {
	kind, r, why := pickedPlan(dec, rate, consented)
	name := map[nmapargv.Kind]string{nmapargv.Normal: "normal", nmapargv.Gentle: "gentle", nmapargv.Versions: "versions"}[kind]
	if why != "" {
		name = ""
	}
	return name, r, why
}

// HasConsent says whether the service holds a person's consent for run id.
func HasConsent(s *Service, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.consents[id]
	return ok
}

// HandSaysBack runs the hand-over of the stored SNMP answers (Tick does it first, then reads on).
func (s *Service) HandSaysBack(ctx context.Context) { s.handSaysBack(ctx) }
