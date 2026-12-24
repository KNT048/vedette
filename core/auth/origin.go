package auth

import (
	"context"

	"github.com/knt048/vedette/core/audit"
)

// inSession is ctx with the session a sign-in opens (or a sign-out ends) added to the origin the router set.
func inSession(ctx context.Context, id string) context.Context {
	o, ok := audit.OriginFrom(ctx)
	if !ok {
		return ctx
	}
	o.Session = id
	return audit.WithOrigin(ctx, o)
}

// viaSSO is ctx whose origin says the sign-in came through the identity provider.
func viaSSO(ctx context.Context) context.Context {
	o, ok := audit.OriginFrom(ctx)
	if !ok {
		return ctx
	}
	o.Via = audit.ViaSSO
	return audit.WithOrigin(ctx, o)
}
