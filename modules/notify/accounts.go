package notify

import (
	"context"

	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/server"
)

// The incidents about accounts (sign-ins, single sign-on) name addresses and people: administrators only, wherever an
// incident is read, as in the system log (core/health HINV-17).

// The conditions on notify_incident.id are constants, so that no query is built from a value. accountCodes must be the
// accounts area of the catalogue (TestTheAccountCodesAreTheCataloguesAccounts).
const (
	accountCodes = `'signin.failures', 'signin.new_address', 'sso.failing'`
	// notOfAccounts leaves the account incidents out.
	notOfAccounts = `id NOT IN (SELECT incident_id FROM notify_system WHERE code IN (` + accountCodes + `))`
	// visible takes seesAccounts: everything for an administrator, else without the account incidents.
	visible = `(? OR ` + notOfAccounts + `)`
)

// seesAccounts says whether the reader of ctx is an administrator. A read with nobody signed in (a report, a job) is not.
func seesAccounts(ctx context.Context) bool {
	p, ok := server.PrincipalFrom(ctx)
	return ok && p.Role == routes.Admin
}
