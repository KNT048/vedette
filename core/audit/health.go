package audit

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/store"
)

// The conditions of the catalogue this package reports.
const (
	CodeBroken     health.Code = "audit.broken"
	CodeFailures   health.Code = "signin.failures"
	CodeNewAddress health.Code = "signin.new_address"
)

// When the log is verified and the sign-ins of it are reported.
const (
	// VerifyEvery is how often the chain is verified; the job also runs at every start.
	VerifyEvery = 24 * time.Hour
	// FailuresQuiet is how long an address has to stay without a failure before the report of it closes.
	FailuresQuiet = 6 * time.Hour
	// FailuresWithin and FailuresLimit: that many failed sign-ins from one address in that time are reported.
	FailuresWithin = 10 * time.Minute
	FailuresLimit  = 10
	// newAddressWithin is how long a sign-in from a new address is reported, so a pass a minute cannot miss it.
	newAddressWithin = 10 * time.Minute
)

// Watch is what the box checks about its audit log: that the chain holds, and the sign-ins in it.
type Watch struct {
	db  *store.DB
	now func() time.Time

	// Refused are the sign-ins turned away without a line in the audit log since a time, by address; nil for none.
	Refused func(since time.Time) map[string][]time.Time

	mu     sync.Mutex
	broken string // why the last verification failed; "" when it held or none has finished
	seen   bool   // a verification has finished since the start
}

// NewWatch returns a Watch over db. clock may be nil (time.Now).
func NewWatch(db *store.DB, clock func() time.Time) *Watch {
	if clock == nil {
		clock = time.Now
	}
	return &Watch{db: db, now: clock}
}

// Job verifies the chain, once at start and then daily.
func (w *Watch) Job() jobs.Job {
	return jobs.Job{Module: "core", Name: "audit-verify", Every: VerifyEvery, Run: w.verify}
}

func (w *Watch) verify(ctx context.Context) error {
	res, err := Verify(ctx, w.db.Reader())
	if err != nil {
		return err // unknown: what was found before stays
	}
	why := ""
	switch {
	case res.OK:
	case res.BrokenAt > 0:
		why = fmt.Sprintf("The audit log does not verify at line %d of %d (entry %s).", res.BrokenAt, res.Count, res.EntryID)
	default:
		why = fmt.Sprintf("The audit log does not match what the box recorded (%d lines): lines at its end may have been removed.", res.Count)
	}
	w.mu.Lock()
	w.broken, w.seen = why, true
	w.mu.Unlock()
	return nil
}

// HealthChecks are the checks of the audit log.
func (w *Watch) HealthChecks() []health.Check {
	return []health.Check{
		{Name: "core/audit_chain", Area: health.AreaBox, Module: "core", Codes: []health.Code{CodeBroken}, Run: w.chain},
		{Name: "core/signin_failures", Area: health.AreaAccounts, Module: "core", Codes: []health.Code{CodeFailures}, Run: w.failures,
			// The end of a row of guesses is not a recovery: nothing is told.
			Ended: func(context.Context, health.Code, string) (health.EndReason, error) { return health.EndQuiet, nil }},
		{Name: "core/signin_new_address", Area: health.AreaAccounts, Module: "core", Codes: []health.Code{CodeNewAddress}, Run: w.newAddresses},
	}
}

func (w *Watch) chain(context.Context) ([]health.Problem, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case !w.seen:
		return []health.Problem{{Code: CodeBroken, Unknown: true}}, true, nil
	case w.broken == "":
		return nil, true, nil
	}
	return []health.Problem{{Code: CodeBroken, Object: "Audit log", Detail: w.broken, Link: "/settings/audit"}}, true, nil
}

// failureSource is what an address counts as: an IPv6 host has its whole /64 to send from.
func failureSource(ip string) string {
	a, err := netip.ParseAddr(strings.TrimSuffix(ip, "/64"))
	if err != nil || a.Unmap().Is4() {
		return ip
	}
	p, err := a.WithZone("").Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

// failures reads the failed sign-ins of the last FailuresQuiet, by where they came from: those of the audit log and those
// turned away while blocked. SSO refusals are not guesses. A source with FailuresLimit of them within FailuresWithin now is
// reported; one that only failed lately is left as it is, so a pause neither closes the report nor makes a new one.
func (w *Watch) failures(ctx context.Context) ([]health.Problem, bool, error) {
	now := w.now()
	since := now.Add(-FailuresQuiet)
	rows, err := w.db.Reader().QueryContext(ctx, `SELECT ip, ts FROM core_audit
		WHERE ts >= ? AND ip IS NOT NULL AND action IN ('auth.login_failed', 'auth.reauth_failed', 'auth.stepup_failed')
		AND COALESCE(detail, '') NOT LIKE 'SSO:%'`, store.FormatTS(since))
	if err != nil {
		return nil, false, fmt.Errorf("audit: failed sign-ins: %w", err)
	}
	defer func() { _ = rows.Close() }()
	recent := map[string]int{} // source → failures within FailuresWithin; present: it failed within FailuresQuiet
	count := func(ip string, at time.Time) {
		n := 0
		if !at.Before(now.Add(-FailuresWithin)) {
			n = 1
		}
		recent[failureSource(ip)] += n
	}
	for rows.Next() {
		var ip, ts string
		if err := rows.Scan(&ip, &ts); err != nil {
			return nil, false, fmt.Errorf("audit: failed sign-ins: %w", err)
		}
		at, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return nil, false, fmt.Errorf("audit: failed sign-ins: %w", err)
		}
		count(ip, at)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("audit: failed sign-ins: %w", err)
	}
	if w.Refused != nil {
		refused := w.Refused(since)
		for ip, ats := range refused {
			// An IPv6 attempt is refused under its address or, at the higher limit, under its /64: both count for the /64.
			for _, at := range ats {
				count(ip, at)
			}
		}
	}
	var out []health.Problem
	for _, source := range slices.Sorted(maps.Keys(recent)) {
		n := recent[source]
		p := health.Problem{Code: CodeFailures, ObjectID: source, Object: source, Link: "/settings/audit"}
		if n < FailuresLimit {
			p.Unknown = true
			out = append(out, p)
			continue
		}
		p.Detail = fmt.Sprintf("%d failed sign-ins in the last %d minutes.", n, int(FailuresWithin.Minutes()))
		if a, err := netip.ParseAddr(source); err == nil {
			p.Link += "?audit.ip=" + source
			if ContainerGateway(a) {
				p.Detail += " The address is the container gateway, so the machine behind it is not known."
			}
		}
		out = append(out, p)
	}
	return out, true, nil
}

// newAddresses reads the sign-ins of the last minutes and keeps those from an address the person never came from, when the log
// already had them coming from somewhere.
func (w *Watch) newAddresses(ctx context.Context) ([]health.Problem, bool, error) {
	rows, err := w.db.Reader().QueryContext(ctx, `SELECT DISTINCT a.user, a.ip FROM core_audit a
		WHERE a.ts >= ? AND a.action = 'auth.login' AND a.ip IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM core_audit b WHERE b.user = a.user AND b.ip = a.ip AND b.seq < a.seq)
		AND EXISTS (SELECT 1 FROM core_audit c WHERE c.user = a.user AND c.ip IS NOT NULL AND c.seq < a.seq)`,
		store.FormatTS(w.now().Add(-newAddressWithin)))
	if err != nil {
		return nil, false, fmt.Errorf("audit: sign-ins: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []health.Problem
	for rows.Next() {
		var user, ip string
		if err := rows.Scan(&user, &ip); err != nil {
			return nil, false, fmt.Errorf("audit: sign-ins: %w", err)
		}
		out = append(out, health.Problem{Code: CodeNewAddress, ObjectID: clip(user+" "+ip, 200), Object: user,
			Detail: "Signed in from " + ip + ".", Link: "/settings/audit?audit.ip=" + ip})
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("audit: sign-ins: %w", err)
	}
	return out, true, nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
