package notify

import (
	"context"
	"strings"

	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/server"
)

// The incidents about accounts (sign-ins, single sign-on) name addresses and people: administrators only, wherever an
// incident is read, as in the system log (core/health HINV-17).

// notOfAccounts is the SQL condition on notify_incident.id that leaves them out. The codes are constants of the catalogue.
var notOfAccounts = func() string {
	var codes []string
	for _, e := range health.Catalogue() {
		if e.Area == health.AreaAccounts {
			codes = append(codes, "'"+string(e.Code)+"'")
		}
	}
	return `id NOT IN (SELECT incident_id FROM notify_system WHERE code IN (` + strings.Join(codes, ", ") + `))`
}()

// visible is the condition for the reader of ctx: everything for an administrator, else without the account incidents. A
// read with nobody signed in (a report, a job) is not an administrator's.
func visible(ctx context.Context) string {
	if p, ok := server.PrincipalFrom(ctx); ok && p.Role == routes.Admin {
		return "1"
	}
	return notOfAccounts
}
